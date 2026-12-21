import time
from collections.abc import Iterator
from datetime import timedelta
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import AbstractUser
from django.http import HttpResponse
from django.urls import reverse
from django.utils import timezone
from joserfc import jwt
from joserfc.jwk import KeySet, KeySetSerialization, RSAKey
from kik_os.people.models import Hub, Membership

from kik_oidc import bearer, oauth
from kik_oidc.models import OidcCredential

User = get_user_model()

ISSUER = "https://idp.example.org"
CLAIMS = {
    "sub": "subject-1",
    "preferred_username": "person",
    "email": "p@example.org",
    "name": "Person",
    "given_name": "Ada",
    "family_name": "Lovelace",
    "organization": "leiden",
}


@pytest.fixture(autouse=True)
def mock_oidc_metadata():
    """Prevent real HTTP requests to the OIDC provider."""
    with patch("kik_oidc.views.oauth.oidc.load_server_metadata") as metadata:
        metadata.return_value = {
            "issuer": "https://idp.example.org",
            "authorization_endpoint": "https://idp.example.org/auth",
            "token_endpoint": "https://idp.example.org/token",
            "userinfo_endpoint": "https://idp.example.org/userinfo",
            "end_session_endpoint": "https://idp.example.org/logout",
        }
        yield


@pytest.fixture
def hub(db):
    return Hub.objects.create(name="Leiden", slug="leiden")


def login(client, claims=None, token_extra=None, next_url=None, **request_extra):
    claims = {**CLAIMS, **(claims or {})}
    token = {
        "access_token": "access",
        "id_token": "id-token",
        "expires_in": 3600,
        "refresh_token": "refresh",
        "userinfo": {"iss": ISSUER, "sub": claims["sub"]},
        **(token_extra or {}),
    }
    with patch("kik_oidc.views.oauth.oidc") as provider:
        provider.authorize_redirect.return_value = HttpResponse(status=302)
        provider.authorize_access_token.return_value = token
        provider.userinfo.return_value = claims
        provider.logout_redirect.side_effect = RuntimeError("No provider in tests")
        if next_url is not None:
            client.get(reverse("login"), {"next": next_url})
        return client.get(reverse("authorize"), **request_extra)


def logout(client):
    with patch("kik_oidc.views.oauth.oidc.logout_redirect", side_effect=RuntimeError):
        return client.post(reverse("logout"))


def expire_credential(**fields):
    OidcCredential.objects.update(
        expires_at=timezone.now() - timedelta(minutes=1), **fields
    )


def waiting_user(
    hub: Hub, email: str = "p@example.org", role: str | None = None, **fields: Any
) -> AbstractUser:
    """An account as Kik-OS's Admin app creates it for someone who has not
    signed in yet: username and email set to the address, an unusable
    password and an accepted membership."""
    user = User(username=email, email=email, **fields)
    user.set_unusable_password()
    user.save()
    Membership.objects.create(
        user=user,
        hub=hub,
        role=role or Membership.ROLE_MEMBER,
        state=Membership.STATE_ACCEPTED,
    )
    return user


class FakeApiProvider:
    """The provider as an API sees it: discovery metadata with a ``jwks_uri``
    and a key set, plus a local RSA key that signs access tokens."""

    def __init__(self) -> None:
        self.key = RSAKey.generate_key(2048, parameters={"kid": "key-1"})
        self._cached: KeySetSerialization | None = None
        # The mock of the client's fetch_jwk_set, set by the api_provider
        # fixture.
        self.fetch_jwk_set = MagicMock()

    def metadata(self) -> dict[str, str]:
        return {
            "issuer": ISSUER,
            "jwks_uri": ISSUER + "/certs",
        }

    def jwks(self, force: bool = False) -> KeySetSerialization:
        """Like Authlib's ``fetch_jwk_set``: the key set fetched first, until
        a forced fetch gets the one the provider publishes now."""
        if force or self._cached is None:
            self._cached = KeySet([self.key]).as_dict(private=False)
        return self._cached

    def rotate(self, kid: str = "key-2") -> None:
        """Sign with, and publish only, a new key."""
        self.key = RSAKey.generate_key(2048, parameters={"kid": kid})

    def claims(self, **claims: Any) -> dict[str, Any]:
        now = int(time.time())
        return {
            **CLAIMS,
            "iss": ISSUER,
            "aud": ["prompt-gallery-api", "potj-web-api"],
            "scope": "openid email profile prompt:write",
            "typ": "Bearer",
            "iat": now,
            "exp": now + 300,
            **claims,
        }

    def token(
        self,
        key: RSAKey | None = None,
        header: dict[str, Any] | None = None,
        **claims: Any,
    ) -> str:
        """An access token with the default claims, updated with *claims*;
        a claim given as ``None`` is left out."""
        key = key or self.key
        payload = {k: v for k, v in self.claims(**claims).items() if v is not None}
        return jwt.encode(
            {"alg": "RS256", "kid": key.kid, **(header or {})}, payload, key
        )


@pytest.fixture
def api_provider() -> Iterator[FakeApiProvider]:
    """A fake provider for bearer tokens. ``fetch_jwk_set`` is a mock, so tests
    can see when the key set is (re)fetched."""
    provider = FakeApiProvider()
    client = oauth.create_client("oidc")
    with (
        patch.object(client, "load_server_metadata", side_effect=provider.metadata),
        patch.object(client, "fetch_jwk_set", side_effect=provider.jwks) as fetch,
        patch.object(bearer, "_last_refetch", 0.0),
    ):
        provider.fetch_jwk_set = fetch
        yield provider
