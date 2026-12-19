import hashlib

from django.contrib.auth import get_user_model
from django.db import models, transaction

from kik_oidc.hubs import ensure_hub, is_accepted_member
from kik_oidc.models import SsoProfile

User = get_user_model()

_USER_CLAIMS = [
    ("email", "email"),
    ("given_name", "first_name"),
    ("family_name", "last_name"),
]


def _username(claims):
    digest = hashlib.md5(
        f"{claims['iss']}\0{claims['sub']}".encode(), usedforsecurity=False
    ).hexdigest()
    return f"oidc-{digest}"


def update_from_claims(
    obj: models.Model, claims: dict[str, str], field_list: list[tuple[str, str]]
):
    changed = []
    for claim, field in field_list:
        v = claims.get(claim)
        if v and getattr(obj, field) != v:
            setattr(obj, field, v)
            changed.append(field)
    if changed:
        obj.save(update_fields=changed)


def email_verified(claims) -> bool:
    """Whether *claims* state that their ``email`` is verified.

    Strict: only the JSON boolean ``true`` or the exact string ``"true"`` (as
    some providers send it) count. Anything else, a missing claim included,
    means the address is not verified."""
    value = claims.get("email_verified")
    return value is True or value == "true"


def _waiting_user(claims):
    """The account waiting for this identity's first sign-in, or ``None``.

    A hub admin can add someone by e-mail address before they have signed in;
    Kik-OS then creates a user with that address and an unusable password.
    That account is linked to an SSO identity at most once, and only when:

    - the provider says the ``email`` claim is verified,
    - exactly one active user has that address (case-insensitively),
    - that user has no SSO profile, no usable password and is not a
      superuser, and
    - that user already is an accepted member of the hub named by the
      ``organization`` claim. Organizations can have their own identity
      provider, and one must not be able to claim another's accounts by
      asserting their addresses.

    In every other case a new user is created. The row is locked, so two
    concurrent first sign-ins cannot both claim it."""
    email = claims.get("email")
    if not isinstance(email, str) or not email.strip() or not email_verified(claims):
        return None
    candidates = list(
        User.objects.select_for_update()
        .filter(email__iexact=email.strip(), is_active=True)
        .order_by("pk")[:2]
    )
    if len(candidates) != 1:
        return None
    (user,) = candidates
    if (
        user.is_superuser
        or user.has_usable_password()
        or SsoProfile.objects.filter(user=user).exists()
        or not is_accepted_member(user, claims.get("organization"))
    ):
        return None
    return user


class SsoAuthenticationBackend:
    @transaction.atomic
    def authenticate(self, request, claims=None):
        if (
            not claims
            or not isinstance(claims.get("iss"), str)
            or not claims["iss"]
            or not isinstance(claims.get("sub"), str)
            or not claims["sub"]
        ):
            return None
        iss, sub = claims["iss"], claims["sub"]
        with transaction.atomic():
            profile = (
                SsoProfile.objects.select_related("user")
                .filter(iss=iss, sub=sub)
                .first()
            )
            if profile is not None:
                user = profile.user
                if not user.is_active:
                    return None
                update_from_claims(user, claims, _USER_CLAIMS)
                update_from_claims(profile, claims, [("name", "fullname")])
            elif (user := _waiting_user(claims)) is not None:
                update_from_claims(user, claims, _USER_CLAIMS)
                SsoProfile.objects.create(
                    user=user, iss=iss, sub=sub, fullname=claims.get("name") or ""
                )
            else:
                user = User(
                    username=_username(claims),
                    email=claims.get("email") or "",
                    first_name=claims.get("given_name") or "",
                    last_name=claims.get("family_name") or "",
                )
                user.set_unusable_password()
                user.save()
                SsoProfile.objects.create(
                    user=user, iss=iss, sub=sub, fullname=claims.get("name") or ""
                )
            if not ensure_hub(user, claims.get("organization")):
                # A refused sign-in stores nothing: a user or link left behind
                # would use up the waiting account. This undoes the innermost
                # atomic block only, so a caller's transaction stays usable.
                transaction.set_rollback(True)
                return None
            return user

    def get_user(self, user_id):
        return User.objects.filter(pk=user_id).first()
