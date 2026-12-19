# AGENTS.md

Guidance for contributors and coding agents working in this repository.

## Purpose and architecture

kik-oidc is a reusable Django application that integrates OpenID Connect
(OIDC) with Kik-OS. It is deliberately an application, not a deployment:
host projects own their settings, URL layout, secret loading and deployment
configuration. Keep OIDC-specific behavior in this package rather than
adding it to individual Kik-OS projects.

The package uses Authlib for the authorization-code flow and Django's
built-in users and database-backed sessions.

### Authentication flow

- `kik_oidc.apps.KikOidcConfig` registers the Authlib client named `oidc`.
  Authlib reads `AUTHLIB_OAUTH_CLIENTS` only when a client is created, so do
  not remove this registration.
- `kik_oidc.views.login` validates the optional `next` URL, constructs the
  callback URI and starts authorization. Only local, safe redirect targets
  are allowed.
- `kik_oidc.views.authorize` exchanges the code, relies on Authlib for state
  and nonce validation, obtains UserInfo, and verifies its subject against
  the ID token. It also requires `iss` and `sub` in the verified identity.
- `kik_oidc.auth.SsoAuthenticationBackend` finds users by the unique
  `(iss, sub)` identity. It creates users with unusable passwords and updates
  non-empty profile claims on returning logins. Never key an identity by
  email address or preferred username: once an `SsoProfile` exists, only
  `(iss, sub)` finds the user.
- The one exception is the first sign-in of an identity, which may link a
  waiting account instead of creating a user. A hub admin can add someone
  by email address in Kik-OS's Admin app before they have signed in; that
  creates a user with that address, an unusable password and an accepted
  membership. When no `SsoProfile` matches `(iss, sub)`, the backend
  attaches the new profile to that user only if all of these hold:
  `email_verified` is the boolean `true` or the exact string `"true"`
  (anything else, a missing claim included, is unverified); exactly one
  active user has the `email` claim's address, compared case-insensitively;
  that user has no `SsoProfile`, no usable password and is not a superuser;
  and that user already has an accepted membership of the hub named by the
  `organization` claim. The last condition keeps one organization's identity
  provider from claiming another's accounts by asserting their addresses; a
  missing or invalid claim never links. Otherwise a new user is created. The
  link happens once: the profile then identifies the user by `(iss, sub)`
  alone. Do not loosen these conditions, and do not use email to find a user
  in any other case.
- A refused sign-in stores nothing. When `ensure_hub` returns `False`, the
  backend rolls back its own atomic block before returning `None`, so no
  user, `SsoProfile` or claim update remains and a waiting account is not
  used up. Keep this when adding another reason to refuse.
- `kik_oidc.hubs.ensure_hub` checks the `organization` claim, hub state and
  membership. It may create and provision hubs only in schema-tenancy mode
  and only while `OIDC_CREATE_HUBS` is true (the default); single-hub
  installations require an existing hub. A valid organization without a
  usable hub raises `OrganizationUnavailable`, which the callback view turns
  into the "not yet available" page. Preserve existing membership roles and
  states.
- `kik_oidc.sessions.bind_credentials` associates encrypted credentials with
  the Django session after `django.contrib.auth.login()` has rotated the
  session key. The middleware calls `check_session` for authenticated
  requests, refreshes near expiry, and handles provider failures.
- `kik_oidc.tokens.refresh` performs the provider refresh request. Access,
  refresh and ID tokens are encrypted through Kik-OS's `secret_box`; do not
  store plaintext credentials or log tokens.
- `kik_oidc.tokens.access_token(session_key)` returns a valid access token for
  calls to downstream APIs (such as an MCP server), refreshing it through
  `kik_oidc.sessions.refresh_credential` when needed. It runs outside a
  request, so it must never log a user out; it raises `NoAccessToken`.
- `kik_oidc.views.logout` is POST-only, deletes local credentials before any
  provider redirect, logs out the Django session, and uses an ID-token hint
  when available.

### Relevant Kik-OS APIs

Use Kik-OS extension points instead of depending on concrete project models:

- `kik_os.people.hub_model()` and `membership_model()` provide the hub and
  membership models. Membership has a `HUB_FIELD`, accepted/member states,
  and roles. `kik_os.people.is_member(user, hub)` is the membership check.
- `kik_os.project.hubs` owns tenancy enablement, reserved names and schema
  provisioning. Call `provision(hub)` outside the central transaction so
  schema setup does not hold a user-creation transaction open.
- `kik_os.tenancy` supplies database/schema-name mapping and lookup. Schema
  aliases must not collide; `-` and `_` can map to the same schema.
- `kik_os.secret_box.box()` supplies token encryption and decryption.
  Decryption failures must not silently expose or discard security-relevant
  state.
- Host projects integrate `KIK_EXTRA_OPEN_PATHS` and `KIK_CENTRAL_PATHS` so
  sign-in gates and hub middleware permit OIDC endpoints without treating
  them as tenant application routes.

Middleware order matters: session and authentication middleware must run
before `OidcSessionMiddleware`. Settings that Kik-OS consumes during import,
such as `KIK_TENANCY`, must be established before importing
`kik_os.project.settings`.

## Development requirements

### Commits

Use [Conventional Commits](https://www.conventionalcommits.org/) for every
commit, for example `feat: support PKCE` or `fix: reject mismatched subject`.
Release Please derives releases and changelogs from these messages. Do not
bypass commit hooks or amend generated release commits unnecessarily.

### Python style and linting

All Python code must comply with the repository's Ruff checks and formatting.
Run:

```console
uv run ruff check .
uv run ruff format --check .
```

Do not disable a rule to avoid fixing a defect. Narrow, justified ignores for
framework-generated files or intentional behavior require a clear reason.
Keep the existing architecture and APIs; avoid new dependencies when the
standard library, Authlib, Django or Kik-OS already provides the facility.

### Tests

Use **pytest**, with function-based tests and normal `assert` statements.
Do not add `unittest.TestCase` classes or Django `TestCase` classes.

Tests belong in the top-level `tests/` directory, with a separate
`test_<module>.py` for each package module being tested. Shared fixtures and
provider fakes belong in `tests/conftest.py`; test-only Django configuration
belongs in `tests/settings.py` and `tests/urls.py`.

Run the suite with:

```console
uv run --frozen pytest
```

Tests must not contact a real identity provider. Mock Authlib/provider HTTP
boundaries and use the test settings' isolated database. Cover success and
failure behavior for authentication, subject matching, claim updates,
membership handling, token expiry/refresh, logout and security-sensitive
redirects. Update fixtures and callers when changing an interface.

Before finishing a change, also run Ruff and `git diff --check`. Never report
work as complete with failing or unrun relevant tests.

## Security and data invariants

- Never commit provider secrets, session keys, access tokens, refresh tokens,
  ID tokens or real user claims. Use environment variables or a secret store
  in examples.
- Validate provider identity and UserInfo subject binding before creating or
  authenticating a user. Keep `iss` in the identity key; `sub` is unique only
  within an issuer.
- Preserve state/nonce validation and safe-next checks. Logout must remain
  POST-only. Do not weaken inactive-user, inactive-hub or membership checks.
- Store credentials encrypted and tie them to the current server-side Django
  session. Respect Django session expiry and refresh-token deadlines.
- Treat provider outages differently from definitive authentication failures
  where existing behavior requires it; do not convert every provider error
  into a successful login or silently retain expired access.
- Model changes require a migration and tests. Migration changes affecting
  existing identities or credentials need an explicit safe migration path,
  not implicit issuer or subject guessing.

## Documentation and releases

Update `README.md` when installation, settings, URLs, claims, tenancy or
operational behavior changes. Keep examples generic to the reusable package;
do not add host-project secrets or deployment-only settings here.

The CI workflow runs Markdown linting, Ruff and pytest. Release Please uses
`release-please-config.json` and `.release-please-manifest.json`; let it own
version and changelog updates. A created release triggers the PyPI publishing
job through trusted publishing.
