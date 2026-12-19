from hashlib import md5

import pytest
from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction
from kik_os import people
from kik_os.people.models import Hub, Membership

from kik_oidc.auth import SsoAuthenticationBackend
from kik_oidc.models import OidcCredential, SsoProfile

from .conftest import CLAIMS, ISSUER, login, logout

User = get_user_model()

pytestmark = pytest.mark.django_db


def test_login_creates_user_profile_and_membership(client, hub):
    response = login(client, next_url="/private")

    assert response.status_code == 302
    assert response.url == "/private"
    user = User.objects.get()
    assert user.username == (
        "oidc-"
        + md5(b"https://idp.example.org\0subject-1", usedforsecurity=False).hexdigest()
    )
    assert not user.has_usable_password()
    assert user.email == "p@example.org"
    assert user.first_name == "Ada"
    assert user.last_name == "Lovelace"
    assert user.ssoprofile.iss == ISSUER  # ty: ignore[missing-attribute]
    assert user.ssoprofile.sub == "subject-1"  # ty: ignore[missing-attribute]
    assert Hub.objects.get().name == "Leiden"
    assert Membership.objects.filter(
        user=user, hub__slug="leiden", state="accepted"
    ).exists()

    credential = OidcCredential.objects.get()
    assert credential.decrypted("refresh_token") == "refresh"
    assert credential.refresh_token != "refresh"
    assert credential.id_token != "id-token"
    assert credential.decrypted("access_token") == "access"
    assert credential.access_token != "access"


def test_returning_user_updates_email_and_names(client, hub):
    login(client)
    username = User.objects.get().username
    logout(client)

    response = login(
        client,
        claims={
            "preferred_username": "changed",
            "email": "new@example.org",
            "name": "Grace Hopper",
            "given_name": "Grace",
            "family_name": "Hopper",
        },
    )

    assert response.status_code == 302
    assert (
        User.objects.filter(ssoprofile__iss=ISSUER, ssoprofile__sub="subject-1").count()
        == 1
    )
    user = User.objects.get()
    assert user.username == username
    assert user.email == "new@example.org"
    assert user.first_name == "Grace"
    assert user.last_name == "Hopper"
    assert SsoProfile.objects.get().fullname == "Grace Hopper"


def test_missing_claims_preserve_existing_values(client, hub):
    login(client)
    logout(client)

    response = login(
        client,
        claims={"name": None, "given_name": None, "family_name": "", "email": ""},
    )

    assert response.status_code == 302
    user = User.objects.get()
    assert user.email == "p@example.org"
    assert user.first_name == "Ada"
    assert user.last_name == "Lovelace"
    assert SsoProfile.objects.get().fullname == "Person"


def test_same_subject_from_different_issuers_gets_distinct_users(client, hub):
    assert login(client).status_code == 302
    other_issuer = ISSUER + "/realm"
    response = login(
        client,
        token_extra={"userinfo": {"iss": other_issuer, "sub": "subject-1"}},
    )
    assert response.status_code == 302

    profiles = SsoProfile.objects.filter(sub="subject-1")
    assert set(profiles.values_list("iss", flat=True)) == {ISSUER, other_issuer}
    assert len(set(profiles.values_list("user__username", flat=True))) == 2

    with pytest.raises(IntegrityError), transaction.atomic():
        SsoProfile.objects.create(
            user=User.objects.create(username="duplicate"), iss=ISSUER, sub="subject-1"
        )


def test_inactive_user_is_rejected(client, hub):
    user = User.objects.create_user(username="inactive", is_active=False)
    SsoProfile.objects.create(user=user, iss=ISSUER, sub="subject-1")

    response = login(client)
    assert response.status_code == 403


def test_pending_membership_is_rejected_and_role_preserved(client, hub):
    login(client)
    membership = Membership.objects.get()
    membership.role = membership.ROLE_ADMIN
    membership.state = membership.STATE_PENDING
    membership.save()
    logout(client)

    assert login(client).status_code == 403

    membership.state = membership.STATE_ACCEPTED
    membership.save()
    assert login(client).status_code == 302
    membership.refresh_from_db()
    assert membership.role == membership.ROLE_ADMIN


def waiting_user(hub, email="p@example.org", role=None, **fields):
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


@pytest.mark.parametrize("verified", [True, "true"])
def test_first_login_links_waiting_account(client, hub, verified):
    waiting = waiting_user(hub, "P@Example.org", role=Membership.ROLE_ADMIN)

    response = login(client, claims={"email_verified": verified})

    assert response.status_code == 302
    user = User.objects.get()
    assert user.pk == waiting.pk
    assert user.username == "P@Example.org"
    assert not user.has_usable_password()
    assert user.email == "p@example.org"
    assert user.first_name == "Ada"
    assert user.last_name == "Lovelace"
    profile = SsoProfile.objects.get()
    assert (profile.user_id, profile.iss, profile.sub) == (user.pk, ISSUER, "subject-1")
    assert profile.fullname == "Person"
    membership = Membership.objects.get()
    assert membership.user_id == user.pk
    assert membership.role == Membership.ROLE_ADMIN
    assert membership.state == Membership.STATE_ACCEPTED


def test_linked_account_is_found_by_identity_afterwards(client, hub):
    waiting = waiting_user(hub)
    login(client, claims={"email_verified": True})
    logout(client)

    response = login(client, claims={"email": "new@example.org"})

    assert response.status_code == 302
    assert User.objects.get().pk == waiting.pk
    assert User.objects.get().email == "new@example.org"


def _sso_users():
    return User.objects.filter(ssoprofile__iss=ISSUER, ssoprofile__sub="subject-1")


@pytest.mark.parametrize(
    "claims",
    [
        {},
        {"email_verified": None},
        {"email_verified": False},
        {"email_verified": "false"},
        {"email_verified": "True"},
        {"email_verified": "yes"},
        {"email_verified": 1},
        {"email_verified": [True]},
        {"email_verified": True, "email": ""},
        {"email_verified": True, "email": None},
        {"email_verified": True, "email": ["p@example.org"]},
    ],
)
def test_unverified_email_does_not_link(client, hub, claims):
    waiting = waiting_user(hub)

    assert login(client, claims=claims).status_code == 302

    assert _sso_users().get().pk != waiting.pk
    assert not SsoProfile.objects.filter(user=waiting).exists()


def test_no_matching_account_creates_user(client, hub):
    other = waiting_user(hub, "someone-else@example.org")

    assert login(client, claims={"email_verified": True}).status_code == 302

    assert User.objects.count() == 2
    assert _sso_users().get().pk != other.pk
    assert _sso_users().get().username.startswith("oidc-")


def test_two_matching_accounts_do_not_link(client, hub):
    first = waiting_user(hub, "p@example.org")
    second = waiting_user(hub, "P@EXAMPLE.ORG")

    assert login(client, claims={"email_verified": True}).status_code == 302

    assert _sso_users().get().pk not in {first.pk, second.pk}
    assert not SsoProfile.objects.filter(user__in=[first, second]).exists()


def test_account_with_usable_password_is_not_linked(client, hub):
    waiting = waiting_user(hub)
    waiting.set_password("a password")
    waiting.save()

    assert login(client, claims={"email_verified": True}).status_code == 302

    assert _sso_users().get().pk != waiting.pk
    assert not SsoProfile.objects.filter(user=waiting).exists()


def test_superuser_is_not_linked(client, hub):
    waiting = waiting_user(hub, is_superuser=True, is_staff=True)

    assert login(client, claims={"email_verified": True}).status_code == 302

    assert _sso_users().get().pk != waiting.pk
    assert not SsoProfile.objects.filter(user=waiting).exists()


def test_already_linked_account_is_not_linked_again(client, hub):
    assert login(client, claims={"email_verified": True}).status_code == 302
    existing = _sso_users().get()
    logout(client)

    response = login(
        client,
        claims={"sub": "subject-2", "email_verified": True},
        token_extra={"userinfo": {"iss": ISSUER, "sub": "subject-2"}},
    )

    assert response.status_code == 302
    second = User.objects.get(ssoprofile__sub="subject-2")
    assert second.pk != existing.pk
    assert SsoProfile.objects.get(user=existing).sub == "subject-1"


def test_inactive_waiting_account_is_not_linked(client, hub):
    waiting = waiting_user(hub, is_active=False)

    assert login(client, claims={"email_verified": True}).status_code == 302

    assert _sso_users().get().pk != waiting.pk
    assert not SsoProfile.objects.filter(user=waiting).exists()
    waiting.refresh_from_db()
    assert not waiting.is_active


def test_inactive_duplicate_does_not_block_link(client, hub):
    waiting_user(hub, "p@example.org", is_active=False)
    active = waiting_user(hub, "P@example.org")

    assert login(client, claims={"email_verified": True}).status_code == 302

    assert _sso_users().get().pk == active.pk


def test_other_organization_does_not_link(client, hub):
    waiting = waiting_user(hub, role=Membership.ROLE_ADMIN)
    utrecht = Hub.objects.create(name="Utrecht", slug="utrecht")

    response = login(client, claims={"email_verified": True, "organization": "utrecht"})

    assert response.status_code == 302
    user = _sso_users().get()
    assert user.pk != waiting.pk
    assert not SsoProfile.objects.filter(user=waiting).exists()
    assert not people.is_member(user, hub)
    assert not people.is_admin(user, hub)
    membership = Membership.objects.get(user=user)
    assert membership.hub == utrecht
    assert membership.role == Membership.ROLE_MEMBER
    assert people.is_admin(waiting, hub)


def test_waiting_account_links_for_any_of_its_hubs(client, hub):
    waiting = waiting_user(hub, role=Membership.ROLE_ADMIN)
    utrecht = Hub.objects.create(name="Utrecht", slug="utrecht")
    Membership.objects.create(user=waiting, hub=utrecht)

    response = login(client, claims={"email_verified": True, "organization": "utrecht"})

    assert response.status_code == 302
    assert _sso_users().get().pk == waiting.pk
    assert people.is_admin(waiting, hub)


@pytest.mark.parametrize("state", [Membership.STATE_PENDING, Membership.STATE_INACTIVE])
def test_membership_that_is_not_accepted_does_not_link(client, hub, state):
    waiting = waiting_user(hub)
    Membership.objects.update(state=state)

    assert login(client, claims={"email_verified": True}).status_code == 302

    assert _sso_users().get().pk != waiting.pk
    assert Membership.objects.get(user=waiting).state == state


@pytest.mark.parametrize(
    "organization", [None, "", "Leiden", "lei\0den", 42, ["leiden"], {"leiden": {}}]
)
def test_refused_first_login_keeps_account_waiting(client, hub, organization):
    waiting = waiting_user(hub, role=Membership.ROLE_ADMIN)

    response = login(
        client, claims={"email_verified": True, "organization": organization}
    )

    assert response.status_code == 403
    assert "_auth_user_id" not in client.session
    assert User.objects.get().pk == waiting.pk
    assert User.objects.get().first_name == ""
    assert not SsoProfile.objects.exists()
    assert Membership.objects.get().user_id == waiting.pk

    response = login(
        client,
        claims={"sub": "subject-2", "email_verified": True},
        token_extra={"userinfo": {"iss": ISSUER, "sub": "subject-2"}},
    )

    assert response.status_code == 302
    assert User.objects.get().pk == waiting.pk
    assert SsoProfile.objects.get().sub == "subject-2"
    assert people.is_admin(waiting, hub)


def test_refused_returning_user_is_unchanged(client, hub):
    login(client)
    logout(client)

    response = login(
        client,
        claims={"organization": None, "email": "new@example.org", "name": "Changed"},
    )

    assert response.status_code == 403
    assert "_auth_user_id" not in client.session
    assert User.objects.get().email == "p@example.org"
    assert SsoProfile.objects.get().fullname == "Person"
    assert Membership.objects.get().state == Membership.STATE_ACCEPTED

    assert login(client).status_code == 302


@pytest.mark.django_db(transaction=True)
def test_refusal_without_outer_transaction_stores_nothing(hub):
    claims = {**CLAIMS, "iss": ISSUER, "organization": None}

    assert SsoAuthenticationBackend().authenticate(None, claims=claims) is None

    assert not User.objects.exists()
    assert not SsoProfile.objects.exists()


def test_refusal_leaves_outer_transaction_usable(hub):
    claims = {**CLAIMS, "iss": ISSUER, "organization": None}

    with transaction.atomic():
        User.objects.create(username="before")
        assert SsoAuthenticationBackend().authenticate(None, claims=claims) is None
        User.objects.create(username="after")

    assert set(User.objects.values_list("username", flat=True)) == {"before", "after"}
