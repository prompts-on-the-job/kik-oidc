"""Authenticate API requests that carry the provider's access token.

An API client, such as an MCP server acting for a user, sends
``Authorization: Bearer <access token>``. :func:`authenticate` verifies the
token against the ``oidc`` client's provider and returns the user and hub,
provisioning the user exactly as a first web sign-in does. It never logs the
user in and creates no session."""

import logging
import threading
import time
from typing import Any, NoReturn

from authlib.integrations.django_client import DjangoOAuth2App
from django.conf import settings
from django.contrib.auth.models import AbstractUser
from django.core.exceptions import ImproperlyConfigured, PermissionDenied
from django.db import transaction
from django.db.models import Model
from django.http import HttpRequest
from joserfc import jwt
from joserfc.errors import InvalidKeyIdError, JoseError
from joserfc.jwk import KeySet
from kik_os import people

from kik_oidc import oauth
from kik_oidc.auth import SsoAuthenticationBackend
from kik_oidc.hubs import OrganizationUnavailable

__all__ = ["Forbidden", "Secret", "Unauthorized", "authenticate"]

logger = logging.getLogger(__name__)

#: Asymmetric signature algorithms only: a key set holds public keys, and an
#: HMAC algorithm must never turn one into a shared secret.
ALGORITHMS = (
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES256",
    "ES384",
    "ES512",
)
#: Clock skew allowed for ``exp``, ``nbf`` and ``iat``, in seconds.
LEEWAY = 30
#: The least time between two key-set refetches caused by an unknown ``kid``,
#: so tokens with made-up key ids cannot make us hammer the provider.
REFETCH_INTERVAL = 60

_refetch_lock = threading.Lock()
_last_refetch = 0.0


class Unauthorized(Exception):
    """No valid access token: answer 401 with
    ``WWW-Authenticate: Bearer error="invalid_token"``. ``str()`` and
    ``reason`` are a short, plain message that is safe to show."""

    status_code = 401
    error = "invalid_token"

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class Forbidden(PermissionDenied):
    """A valid token that does not grant access: answer 403. ``error`` is
    ``"insufficient_scope"`` when the token lacks the required scope (use it
    in ``WWW-Authenticate`` if you like), otherwise ``None``. ``str()`` and
    ``reason`` are a short, plain message that is safe to show. Being a
    :class:`~django.core.exceptions.PermissionDenied`, Django answers 403 when
    a caller does not catch it."""

    status_code = 403

    def __init__(self, reason: str, error: str | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.error = error


class Secret:
    """A token that must not leak through ``repr``, ``str``, tracebacks or
    error reports. Only :meth:`expose` returns the value."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def expose(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "Secret('**********')"

    __str__ = __repr__

    def __reduce__(self) -> NoReturn:
        raise TypeError("a Secret cannot be pickled")


def audience() -> str:
    """The audience a token must have (``OIDC_API_AUDIENCE``). There is no
    default: a missing setting would otherwise go unnoticed, and accept
    tokens for an audience nobody chose."""
    value = getattr(settings, "OIDC_API_AUDIENCE", None)
    if not isinstance(value, str) or not value:
        raise ImproperlyConfigured(
            "Set OIDC_API_AUDIENCE to the audience API tokens must have."
        )
    return value


def scope() -> str:
    """The scope a token must have (``OIDC_API_SCOPE``)."""
    return getattr(settings, "OIDC_API_SCOPE", "prompt:write")


def _bearer_token(request: HttpRequest) -> Secret:
    header = request.headers.get("Authorization", "")
    if not header:
        raise Unauthorized("missing bearer token")
    parts = header.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise Unauthorized("malformed authorization header")
    return Secret(parts[1])


def _may_refetch() -> bool:
    global _last_refetch
    with _refetch_lock:
        now = time.monotonic()
        if _last_refetch and now - _last_refetch < REFETCH_INTERVAL:
            return False
        _last_refetch = now
        return True


def _decode(client: DjangoOAuth2App, token: Secret) -> dict[str, Any]:
    """Verify *token*'s signature against the provider's key set and return
    its claims, refetching the key set once when its key id is unknown (the
    provider rotated its keys)."""
    try:
        return jwt.decode(
            token.expose(),
            KeySet.import_key_set(client.fetch_jwk_set()),
            algorithms=ALGORITHMS,
        ).claims
    except InvalidKeyIdError:
        if not _may_refetch():
            raise
        return jwt.decode(
            token.expose(),
            KeySet.import_key_set(client.fetch_jwk_set(force=True)),
            algorithms=ALGORITHMS,
        ).claims


def verify(token: Secret) -> dict[str, Any]:
    """The verified claims of the access token *token* (a :class:`Secret`).

    Checks the signature, ``iss`` against the provider's issuer, ``exp``,
    that ``aud`` contains :func:`audience` and that ``scope`` contains
    :func:`scope`. Raises :class:`Unauthorized` or :class:`Forbidden`.
    Provider errors (metadata or key set unavailable) propagate."""
    # First, so a missing setting shows on any token, not only a good one.
    required_audience = audience()
    client = oauth.create_client("oidc")
    metadata = client.load_server_metadata()
    try:
        claims = _decode(client, token)
    except JoseError as exc:
        logger.info("Bearer token refused: %s", exc.error)
        raise Unauthorized("invalid token") from None
    registry = jwt.JWTClaimsRegistry(
        leeway=LEEWAY,
        iss={"essential": True, "value": metadata["issuer"]},
        sub={"essential": True},
        exp={"essential": True},
        aud={"essential": True, "value": required_audience},
    )
    try:
        registry.validate(claims)
    except JoseError as exc:
        logger.info(
            "Bearer token for sub %r refused: %s", claims.get("sub"), exc.description
        )
        raise Unauthorized(
            "token expired" if exc.error == "expired_token" else "invalid token"
        ) from None
    typ = claims.get("typ", "Bearer")
    if not isinstance(typ, str) or typ.lower() != "bearer":
        # A provider may sign ID or refresh tokens with the same key.
        logger.info(
            "Bearer token for sub %r refused: not an access token", claims["sub"]
        )
        raise Unauthorized("not an access token")
    scopes = claims.get("scope")
    if not isinstance(scopes, str) or scope() not in scopes.split():
        logger.info("Bearer token for sub %r refused: missing scope", claims["sub"])
        raise Forbidden(f"scope {scope()} required", error="insufficient_scope")
    return claims


def authenticate(request: HttpRequest) -> tuple[AbstractUser, Model]:
    """The ``(user, hub)`` that *request*'s bearer token belongs to.

    The verified claims go through
    :class:`kik_oidc.auth.SsoAuthenticationBackend`, so a first request
    creates or links the user and their membership exactly as a first web
    sign-in does. Raises :class:`Unauthorized` (no valid token) or
    :class:`Forbidden` (refused user, organization or scope); a refusal
    stores nothing."""
    claims = verify(_bearer_token(request))
    try:
        with transaction.atomic():
            user = SsoAuthenticationBackend().authenticate(request, claims=claims)
    except OrganizationUnavailable:
        logger.info("Bearer token for sub %r refused: no hub", claims["sub"])
        raise Forbidden("organization not yet available") from None
    if user is None:
        logger.info("Bearer token for sub %r refused: user", claims["sub"])
        raise Forbidden("access refused")
    hub = people.hub(claims["organization"])
    if hub is None:
        raise Forbidden("organization not yet available")
    return user, hub
