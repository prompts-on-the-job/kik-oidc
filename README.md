# kik-oidc

OpenID Connect (OIDC) authentication for Kik-OS Django projects. kik-oidc
uses [Authlib](https://authlib.org/) for the authorization-code flow and
provides login, callback and logout views, user provisioning, and session
token refresh.

## Requirements

- Python 3.12 or later
- Django 4.2 or later, before 5.3
- Kik-OS with its Django components
- An OIDC provider that supports discovery, ID tokens and UserInfo

Install the package in your Django project's environment:

```console
uv add kik-oidc
```

## Django configuration

Add `kik_oidc` to `INSTALLED_APPS`. Its application config registers the
Authlib client named `oidc`.

Configure the client using your provider's issuer, client ID and client
secret. Load secrets from your deployment's secret store rather than
committing them to settings.

<!-- markdownlint-capture -->
<!-- markdownlint-disable line-length -->
```python
import os

INSTALLED_APPS = [
    # Your existing applications...
    "kik_oidc",
]

OIDC_HTTP_TIMEOUT = 10
OIDC_RP_SCOPES = "openid email profile"

AUTHLIB_OAUTH_CLIENTS = {
    "oidc": {
        "client_id": os.environ["OIDC_CLIENT_ID"],
        "client_secret": os.environ["OIDC_CLIENT_SECRET"],
        "server_metadata_url": (
            os.environ["OIDC_ISSUER"].rstrip("/") + "/.well-known/openid-configuration"
        ),
        "client_kwargs": {
            "scope": OIDC_RP_SCOPES,
            "default_timeout": OIDC_HTTP_TIMEOUT,
        },
    },
}

AUTHENTICATION_BACKENDS = [
    "kik_oidc.auth.SsoAuthenticationBackend",
    # Optional: retain local authentication for administrators.
    "django.contrib.auth.backends.ModelBackend",
]

MIDDLEWARE.insert(
    MIDDLEWARE.index("django.contrib.auth.middleware.AuthenticationMiddleware") + 1,
    "kik_oidc.middleware.OidcSessionMiddleware",
)

LOGIN_URL = "/oidc/login"
LOGIN_REDIRECT_URL = "/"

# A stable, secret key used to encrypt OIDC tokens in the database.
KIK_OS_SECRET_KEY = os.environ["KIK_OS_SECRET_KEY"]
```
<!-- markdownlint-restore -->

`OidcSessionMiddleware` must come after `AuthenticationMiddleware`. Do not
remove `SessionMiddleware` or Django's session authentication machinery:
OIDC credentials are tied to Django sessions.

To enable PKCE with S256, add the following to `client_kwargs`:

```python
"code_challenge_method": "S256",
```

Use PKCE only when your provider supports it.

### URLs

Include the OIDC URLs and use the package's logout view. The following
example keeps local login and logout available when OIDC is disabled:

```python
from django.conf import settings
from django.contrib.auth import views as auth_views
from django.urls import include, path

from kik_oidc.views import logout

urlpatterns = [
    path("login/", auth_views.LoginView.as_view(), name="login"),
    path("logout/", logout, name="logout"),
    path("oidc/", include("kik_oidc.urls")),
    # Your existing URLs...
]
```

When OIDC is the only authentication method, use
`kik_oidc.views.login` for `/login/` as well, or set `LOGIN_URL` to
`/oidc/login` as shown above. Mounting the URLs at `/oidc/` provides:

| URL | Purpose |
| --- | --- |
| `/oidc/login` | Start the authorization-code flow |
| `/oidc/callback` | Handle the provider callback |
| `/oidc/logged-out` | Local post-logout page |

Register these callback URLs with the provider, using the public origin of
your application:

```text
https://app.example.org/oidc/callback
https://app.example.org/oidc/logged-out
```

The callback URI is generated with `request.build_absolute_uri()`. Configure
Django's host and proxy settings correctly when running behind a reverse
proxy, including `ALLOWED_HOSTS`, `SECURE_PROXY_SSL_HEADER` and HTTPS
redirects as appropriate.

Log out with a POST request, for example:

```html
<form method="post" action="{% url 'logout' %}">
  {% csrf_token %}
  <button type="submit">Sign out</button>
</form>
```

GET requests to the OIDC logout view are rejected. If the provider supports
end-session, logout includes an `id_token_hint` and a post-logout redirect.

## Provider claims

The requested scopes must produce a verified ID token containing `iss` and
`sub`, and a UserInfo response whose `sub` matches the ID token. The
`organization` claim is required in UserInfo.

The standard `openid email profile` scopes normally provide the identity
claims below. Configure your provider to add `organization` as a custom
UserInfo claim; it is not supplied by all providers by default.

| Claim | Use |
| --- | --- |
| `iss`, `sub` | Stable OIDC identity |
| `organization` | Kik-OS hub slug, as a plain string |
| `email` | User email address |
| `email_verified` | Whether `email` may link a waiting account |
| `given_name`, `family_name` | User first and last name |
| `name` | SSO profile full name |

The `organization` claim must be a plain string, for example `"leiden"`.
Any other shape, such as a list or an object, is refused.

A user is identified by the unique `(iss, sub)` pair, not by username or
email address. New users receive an unusable password and a deterministic
OIDC username derived from the issuer and subject. Returning users have
non-empty changed profile claims updated.

### Linking an account added before the first sign-in

A Kik-OS hub admin can add someone by email address before they have signed
in. Kik-OS then creates a waiting account with that address, an unusable
password and an accepted membership. At that person's first SSO sign-in,
when no account has their `(iss, sub)` yet, the new identity is linked to
the waiting account instead of creating a new user, so the membership and
its role apply to the account they use. This only happens when:

- the `email_verified` claim is the boolean `true`, or the exact string
  `"true"`; any other value, or no claim, counts as unverified,
- exactly one active user has the address in the `email` claim, compared
  case-insensitively,
- that user has no SSO identity yet, has no usable password and is not a
  superuser, and
- that user already has an accepted membership of the hub named by the
  `organization` claim, so a sign-in for one organization never takes over
  an account waiting in another.

In every other case a new user is created as above. The linked account
keeps its username, and its email and names are updated from the claims.
After the link, the account is found by `(iss, sub)` only.

A refused sign-in stores nothing: no user, no link and no changed profile
claims. A waiting account therefore stays available for a later, valid first
sign-in.

## Hubs and memberships

`organization` must be a valid lowercase hub slug. The user must be active,
the hub must be active, and the user must be an accepted member.

With Kik-OS schema tenancy (`KIK_TENANCY = "schemas"`), a missing valid hub
is created and provisioned, and the user receives an ordinary accepted
membership. Existing membership roles and states are preserved. Ambiguous
schema names and reserved slugs are rejected.

With single-hub tenancy (`KIK_TENANCY = "single"`), the hub must already
exist. An unknown organization is rejected rather than creating a hub.

### Hubs provisioned elsewhere

Set `OIDC_CREATE_HUBS = False` when hubs are created by other means, for
example from a list kept as code with Kik-OS's `manage.py kik_hubs_sync`.
The default, `True`, keeps the behaviour described above.

```python
OIDC_CREATE_HUBS = False
```

With `OIDC_CREATE_HUBS = False` a sign-in never creates a hub or a schema,
so the web process needs no rights to change the database schema. A
sign-in is refused when the organization's hub is unknown, inactive, or
(with schema tenancy) has no schema yet.

Whenever the organization is valid but its hub is unknown or inactive, in
any mode, no user or membership is stored and the person sees a page saying
that their organization is not yet available on this platform (HTTP 403,
template `kik_oidc/organization_unavailable.html`, which extends the
project's `base.html`). The text is translated; the package ships Dutch and
English.

Do not use the first OIDC login as the only way to grant administrative
access: newly provisioned users receive ordinary memberships.

## Sessions and token storage

The session middleware checks OIDC credentials on authenticated requests
and refreshes tokens shortly before access-token expiry. Access, refresh and
ID tokens are encrypted in the database.
Sessions still expire at their normal Django expiry, even if the provider
allows longer-lived refresh tokens.

Keep `KIK_OS_SECRET_KEY` stable and secret. Losing all configured decryption
keys makes stored tokens unusable. A project can instead set
`KIK_OS_SECRET_BOX` to a dotted path for a Kik-OS-compatible encryption
module.

Paths beginning with `/oidc/` or `/logout/` are excluded from session
refresh checks by default. Set `OIDC_PUBLIC_PATHS` to override this tuple.
If your Kik-OS project uses sign-in gating or schema-aware hub middleware,
also allow the OIDC endpoints through those layers, for example:

```python
KIK_EXTRA_OPEN_PATHS = ("/oidc",)
KIK_CENTRAL_PATHS = ("/oidc/", "/logout/")
```

### Calling APIs as the signed-in user

`kik_oidc.tokens.access_token(session_key)` returns a valid access token for
a session, refreshing it at the provider when it expires within a minute. Use
it to call another service that accepts the same provider's tokens, such as
an MCP server, as an `Authorization: Bearer` header. Request the scopes that
service needs (for example an audience-granting scope) in `OIDC_SCOPES`.

The function works outside a request, for example in a background worker.
Capture the session key while handling the request, and fetch the token at
the moment of each call because access tokens are short-lived:

```python
from kik_oidc.tokens import NoAccessToken, access_token

session_key = request.session.session_key


def token():
    return access_token(session_key)
```

It raises `NoAccessToken` when the session has no credentials, has expired,
or cannot be refreshed. It never logs the user out; the session middleware
handles the session on its next request.

Use a scheduled call to `kik_oidc.sessions.cleanup()` if you want to remove
credentials associated with expired Django sessions.

## Authenticating API requests with bearer tokens

An API client acting for a user, such as an MCP server, can send that
user's access token from the same provider as
`Authorization: Bearer <token>`. `kik_oidc.bearer.authenticate(request)`
returns the `(user, hub)` the token belongs to:

```python
from django.http import JsonResponse

from kik_oidc.bearer import Forbidden, Unauthorized, authenticate


def create_prompt(request):
    try:
        user, hub = authenticate(request)
    except (Unauthorized, Forbidden) as exc:
        response = JsonResponse({"message": str(exc)}, status=exc.status_code)
        if isinstance(exc, Unauthorized):
            response["WWW-Authenticate"] = 'Bearer error="invalid_token"'
        return response
    ...
```

The token must be a JWT signed with an asymmetric key from the provider's
key set (`jwks_uri` in the `oidc` client's discovery metadata), and have:

- `iss` equal to the provider's issuer, a `sub` and an unexpired `exp`,
- an `aud` (a string or a list) that contains `OIDC_API_AUDIENCE`,
- a space-separated `scope` that contains `OIDC_API_SCOPE`, and
- no `typ` claim, or `typ` `Bearer`, so ID and refresh tokens are refused.

| Setting | Default | Meaning |
| --- | --- | --- |
| `OIDC_API_AUDIENCE` | required | Audience the token must have |
| `OIDC_API_SCOPE` | `"prompt:write"` | Scope the token must have |

`OIDC_API_AUDIENCE` has no default: unset or empty, every request raises
`ImproperlyConfigured`, so a forgotten setting cannot go unnoticed.

The verified token claims go through `SsoAuthenticationBackend`, the code
path of a web sign-in: the first request of someone who never visited the
site creates their user, SSO identity and membership, or links their
waiting account, and later requests update their profile claims. The
access token therefore needs the [provider claims](#provider-claims),
`organization` included; configure the provider to add them to access
tokens, not only to UserInfo. No Django session is created and nobody is
logged in.

`authenticate` raises `Unauthorized` (`status_code` 401) when there is no
valid token: a missing or malformed header, a bad signature, an expired
token or a wrong `iss` or `aud`; its `error` is `invalid_token`. It raises
`Forbidden` (`status_code` 403, a subclass of Django's `PermissionDenied`)
for a valid token that grants no access: `error` is `insufficient_scope`
when the scope is missing, and `None` when the user or organization is
refused (an inactive user, a missing membership, an invalid organization,
or one without a usable hub, with message `organization not yet
available`). The `str()` of both is a short, plain message that is safe to
return to the client and never contains the token. A refusal stores
nothing. Any other error, such as a failure to fetch the provider's metadata
or key set, is not caught.

When a token names an unknown key id, the key set is fetched again once, so
key rotation works without a restart. Such refetches happen at most once a
minute per process. The token is wrapped in `kik_oidc.bearer.Secret` as soon
as it is read, so it does not appear in tracebacks or error reports, and it
is never logged; refusals log the token's `sub`.

## Development

Run the test suite and linter with:

```console
uv run --frozen pytest
uv run ruff check tests
```

The test suite uses SQLite and mocked provider responses; no external OIDC
provider is needed.

Releases are managed with Release Please. Merging its release pull request
creates a GitHub release and publishes the package to PyPI through trusted
publishing.
