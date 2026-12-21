import logging
import pickle
import time
from typing import Any
from unittest.mock import call

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import AbstractUser
from django.contrib.sessions.models import Session
from django.core.exceptions import ImproperlyConfigured, PermissionDenied
from django.http import HttpRequest
from django.test import RequestFactory
from joserfc import jwt
from joserfc.jwk import OctKey, RSAKey
from kik_os.people.models import Hub, Membership
from pytest_django.fixtures import Settings

from kik_oidc import bearer
from kik_oidc.bearer import Forbidden, Secret, Unauthorized, authenticate
from kik_oidc.models import SsoProfile

from .conftest import ISSUER, FakeApiProvider, waiting_user

User = get_user_model()

pytestmark = pytest.mark.django_db


def request(
    rf: RequestFactory, token: str | None = None, header: str | None = None
) -> HttpRequest:
    if header is None and token is not None:
        header = f"Bearer {token}"
    if header is None:
        return rf.post("/api/prompts/")
    return rf.post("/api/prompts/", HTTP_AUTHORIZATION=header)


def known_user(hub: Hub, **fields: Any) -> AbstractUser:
    user = User.objects.create_user(username="known", **fields)
    SsoProfile.objects.create(user=user, iss=ISSUER, sub="subject-1")
    Membership.objects.create(user=user, hub=hub, state=Membership.STATE_ACCEPTED)
    return user


def assert_nothing_stored() -> None:
    assert not User.objects.exists()
    assert not SsoProfile.objects.exists()
    assert not Membership.objects.exists()


def test_valid_token_returns_known_user_and_hub(
    rf: RequestFactory, hub: Hub, api_provider: FakeApiProvider
) -> None:
    user = known_user(hub)

    assert authenticate(request(rf, api_provider.token())) == (user, hub)
    assert not Session.objects.exists()
    user.refresh_from_db()
    assert user.email == "p@example.org"


def test_first_token_provisions_user_like_web_sign_in(
    rf: RequestFactory, hub: Hub, api_provider: FakeApiProvider
) -> None:
    user, got_hub = authenticate(request(rf, api_provider.token()))

    assert got_hub == hub
    assert user.username.startswith("oidc-")
    assert not user.has_usable_password()
    assert (user.email, user.first_name, user.last_name) == (
        "p@example.org",
        "Ada",
        "Lovelace",
    )
    profile = SsoProfile.objects.get(user=user)
    assert (profile.iss, profile.sub, profile.fullname) == (
        ISSUER,
        "subject-1",
        "Person",
    )
    assert Membership.objects.filter(
        user=user, hub=hub, state=Membership.STATE_ACCEPTED
    ).exists()
    assert not Session.objects.exists()


def test_first_token_links_waiting_account(
    rf: RequestFactory, hub: Hub, api_provider: FakeApiProvider
) -> None:
    waiting = waiting_user(hub, role=Membership.ROLE_ADMIN)

    user, _ = authenticate(request(rf, api_provider.token(email_verified=True)))

    assert user.pk == waiting.pk
    assert SsoProfile.objects.get().user == waiting
    assert Membership.objects.get().role == Membership.ROLE_ADMIN


@pytest.mark.parametrize("aud", ["potj-web-api", ["other", "potj-web-api"]])
def test_audience_may_be_string_or_list(
    rf: RequestFactory, hub: Hub, api_provider: FakeApiProvider, aud: str | list[str]
) -> None:
    authenticate(request(rf, api_provider.token(aud=aud)))


def test_audience_is_required(
    rf: RequestFactory,
    hub: Hub,
    api_provider: FakeApiProvider,
    settings: Settings,
) -> None:
    """No default: a forgotten setting fails loudly, even for a bad token,
    instead of accepting tokens for an audience nobody chose."""
    for value in (None, ""):
        if value is None:
            del settings.OIDC_API_AUDIENCE
        else:
            settings.OIDC_API_AUDIENCE = value
        with pytest.raises(ImproperlyConfigured):
            authenticate(request(rf, api_provider.token()))
        with pytest.raises(ImproperlyConfigured):
            authenticate(request(rf, "not-a-jwt"))
    assert_nothing_stored()


def test_audience_setting(
    rf: RequestFactory,
    hub: Hub,
    api_provider: FakeApiProvider,
    settings: Settings,
) -> None:
    settings.OIDC_API_AUDIENCE = "prompt-gallery-api"
    authenticate(request(rf, api_provider.token(aud="prompt-gallery-api")))
    with pytest.raises(Unauthorized):
        authenticate(request(rf, api_provider.token(aud="potj-web-api")))


@pytest.mark.parametrize(
    "header", [None, "", "Basic abc", "Bearer", "Bearer a b", "Token abc"]
)
def test_missing_or_malformed_header(
    rf: RequestFactory, hub: Hub, api_provider: FakeApiProvider, header: str | None
) -> None:
    with pytest.raises(Unauthorized):
        authenticate(request(rf, header=header))
    assert_nothing_stored()


def test_bearer_scheme_is_case_insensitive(
    rf: RequestFactory, hub: Hub, api_provider: FakeApiProvider
) -> None:
    authenticate(request(rf, header=f"bearer {api_provider.token()}"))


def test_expired_token(
    rf: RequestFactory, hub: Hub, api_provider: FakeApiProvider
) -> None:
    token = api_provider.token(exp=int(time.time()) - 120)

    with pytest.raises(Unauthorized) as exc:
        authenticate(request(rf, token))

    assert str(exc.value) == exc.value.reason == "token expired"
    assert exc.value.error == "invalid_token"
    assert exc.value.status_code == 401
    assert not isinstance(exc.value, PermissionDenied)
    assert_nothing_stored()


@pytest.mark.parametrize(
    "claims",
    [
        {"iss": "https://evil.example.org"},
        {"iss": ISSUER + "/other"},
        {"iss": None},
        {"aud": "potj-other-api"},
        {"aud": ["prompt-gallery-api"]},
        {"aud": None},
        {"exp": None},
        {"sub": None},
        {"typ": "ID"},
        {"typ": "Refresh"},
    ],
)
def test_invalid_claims_are_unauthorized(
    rf: RequestFactory, hub: Hub, api_provider: FakeApiProvider, claims: dict[str, Any]
) -> None:
    with pytest.raises(Unauthorized):
        authenticate(request(rf, api_provider.token(**claims)))
    assert_nothing_stored()


@pytest.mark.parametrize("scope", [None, "", "openid profile", "prompt:writer"])
def test_missing_scope_is_forbidden(
    rf: RequestFactory, hub: Hub, api_provider: FakeApiProvider, scope: str | None
) -> None:
    with pytest.raises(Forbidden) as exc:
        authenticate(request(rf, api_provider.token(scope=scope)))

    assert exc.value.error == "insufficient_scope"
    assert exc.value.status_code == 403
    assert isinstance(exc.value, PermissionDenied)
    assert str(exc.value) == "scope prompt:write required"
    assert_nothing_stored()


def test_scope_setting(
    rf: RequestFactory,
    hub: Hub,
    api_provider: FakeApiProvider,
    settings: Settings,
) -> None:
    settings.OIDC_API_SCOPE = "prompt:read"
    authenticate(request(rf, api_provider.token(scope="openid prompt:read")))


def test_foreign_signature_is_unauthorized(
    rf: RequestFactory, hub: Hub, api_provider: FakeApiProvider
) -> None:
    impostor = RSAKey.generate_key(2048, parameters={"kid": "key-1"})

    with pytest.raises(Unauthorized):
        authenticate(request(rf, api_provider.token(key=impostor)))
    assert_nothing_stored()


def test_symmetric_algorithm_is_refused(
    rf: RequestFactory, hub: Hub, api_provider: FakeApiProvider
) -> None:
    key = OctKey.generate_key(256, parameters={"kid": "key-1"})
    token = jwt.encode({"alg": "HS256", "kid": "key-1"}, api_provider.claims(), key)

    with pytest.raises(Unauthorized):
        authenticate(request(rf, token))


def test_garbage_token_is_unauthorized(
    rf: RequestFactory, hub: Hub, api_provider: FakeApiProvider
) -> None:
    with pytest.raises(Unauthorized):
        authenticate(request(rf, "not-a-jwt"))


def test_inactive_user_is_forbidden(
    rf: RequestFactory, hub: Hub, api_provider: FakeApiProvider
) -> None:
    known_user(hub, is_active=False)

    with pytest.raises(Forbidden) as exc:
        authenticate(request(rf, api_provider.token()))

    assert exc.value.error is None


def test_pending_membership_is_forbidden(
    rf: RequestFactory, hub: Hub, api_provider: FakeApiProvider
) -> None:
    user = known_user(hub)
    Membership.objects.filter(user=user).update(state=Membership.STATE_PENDING)

    with pytest.raises(Forbidden):
        authenticate(request(rf, api_provider.token()))


@pytest.mark.parametrize("organization", [None, "", "Leiden", 42, ["leiden"]])
def test_bad_organization_stores_nothing(
    rf: RequestFactory, hub: Hub, api_provider: FakeApiProvider, organization: object
) -> None:
    waiting = waiting_user(hub)
    token = api_provider.token(email_verified=True, organization=organization)

    with pytest.raises(Forbidden):
        authenticate(request(rf, token))

    assert not SsoProfile.objects.exists()
    assert list(User.objects.all()) == [waiting]


def test_unknown_organization_is_not_yet_available(
    rf: RequestFactory, hub: Hub, api_provider: FakeApiProvider
) -> None:
    with pytest.raises(Forbidden) as exc:
        authenticate(request(rf, api_provider.token(organization="utrecht")))

    assert str(exc.value) == "organization not yet available"
    assert_nothing_stored()
    assert list(Hub.objects.values_list("slug", flat=True)) == ["leiden"]


def test_inactive_hub_is_not_yet_available(
    rf: RequestFactory, hub: Hub, api_provider: FakeApiProvider
) -> None:
    hub.is_active = False
    hub.save()

    with pytest.raises(Forbidden) as exc:
        authenticate(request(rf, api_provider.token()))

    assert exc.value.reason == "organization not yet available"
    assert_nothing_stored()


def test_key_rotation_refetches_key_set_once(
    rf: RequestFactory, hub: Hub, api_provider: FakeApiProvider
) -> None:
    authenticate(request(rf, api_provider.token()))
    api_provider.rotate()

    authenticate(request(rf, api_provider.token()))
    authenticate(request(rf, api_provider.token()))

    assert api_provider.fetch_jwk_set.call_args_list == [
        call(),
        call(),
        call(force=True),
        call(),
    ]


def test_unknown_kid_refetches_at_most_once_per_interval(
    rf: RequestFactory, hub: Hub, api_provider: FakeApiProvider
) -> None:
    other = RSAKey.generate_key(2048, parameters={"kid": "made-up"})

    for _ in range(3):
        with pytest.raises(Unauthorized):
            authenticate(request(rf, api_provider.token(key=other)))

    assert api_provider.fetch_jwk_set.call_args_list.count(call(force=True)) == 1


def test_secret_is_redacted() -> None:
    secret = Secret("eyJhbGciOi.secret.value")

    assert "secret" not in repr(secret).replace("Secret", "")
    assert "eyJ" not in repr(secret)
    assert "eyJ" not in str(secret)
    assert "eyJ" not in f"{secret}"
    assert secret.expose() == "eyJhbGciOi.secret.value"
    with pytest.raises(TypeError):
        pickle.dumps(secret)


def test_token_is_never_logged(
    rf: RequestFactory,
    hub: Hub,
    api_provider: FakeApiProvider,
    caplog: pytest.LogCaptureFixture,
) -> None:
    token = api_provider.token(aud="other")
    caplog.set_level(logging.DEBUG, logger=bearer.__name__)

    with pytest.raises(Unauthorized) as exc:
        authenticate(request(rf, token))

    assert token not in caplog.text
    assert token not in repr(exc.value)
    assert "subject-1" in caplog.text
