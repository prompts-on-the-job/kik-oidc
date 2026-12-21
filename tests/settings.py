"""Django settings for the kik-oidc test suite."""

import os

# kik_os reads this while importing settings and configures its middleware then.
os.environ["KIK_TENANCY"] = "single"
os.environ["KIK_TEST_SQLITE"] = "1"
os.environ.setdefault("KIK_SECRET_KEY", "kik-oidc-test-only")

from kik_os.project.settings import *

OIDC_REQUIRED = True
OIDC_HTTP_TIMEOUT = 10
KIK_OS_SECRET_KEY = "kik-oidc-test-secret"
KIK_TENANCY = "single"
KIK_EXTRA_OPEN_PATHS = ("/oidc",)
KIK_CENTRAL_PATHS = ("/oidc/", "/logout/")
LOGIN_URL = "/oidc/login"
LOGIN_REDIRECT_URL = "/"
OIDC_RP_SCOPES = "openid email profile"
AUTHLIB_OAUTH_CLIENTS = {
    "oidc": {
        "client_id": "test-client-id",
        "client_secret": "test-client-secret",
        "server_metadata_url": "https://idp.example.org/.well-known/openid-configuration",
        "client_kwargs": {
            "scope": OIDC_RP_SCOPES,
            "default_timeout": OIDC_HTTP_TIMEOUT,
        },
    },
}
INSTALLED_APPS.append("kik_oidc")
AUTHENTICATION_BACKENDS = [
    "kik_oidc.auth.SsoAuthenticationBackend",
    "django.contrib.auth.backends.ModelBackend",
]
MIDDLEWARE.insert(
    MIDDLEWARE.index("django.contrib.auth.middleware.AuthenticationMiddleware") + 1,
    "kik_oidc.middleware.OidcSessionMiddleware",
)
ROOT_URLCONF = "tests.urls"
# kik_oidc.bearer requires it; there is no default.
OIDC_API_AUDIENCE = "potj-web-api"
if os.environ.get("KIK_TEST_SQLITE") or not os.environ.get("KIK_DATABASE_NAME"):
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": ":memory:",
        }
    }
