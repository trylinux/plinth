"""Application configuration.

Reads settings from web.config (INI format) if present, then falls back
to environment variables, then to built-in defaults.  Copy
web.config.example to web.config and edit for your environment.
"""

import os
import configparser

_cfg = configparser.ConfigParser()
_cfg.read(os.path.join(os.path.dirname(__file__), "web.config"))


def _get(section, key, env_var, default, *, raw=False):
    """Read from web.config → env var → default."""
    try:
        return _cfg.get(section, key, raw=raw)
    except (configparser.NoSectionError, configparser.NoOptionError):
        return os.environ.get(env_var, default)


def isolation_options(uri):
    """Engine isolation setting for a database URI.

    MariaDB 11.6+ defaults innodb_snapshot_isolation=ON, under which a
    REPEATABLE READ transaction that read a row and then updates it fails
    with error 1020 ("Record has changed since last read") if another
    transaction committed that row in between. Every API write reads the
    caller's users row during auth and later bumps contribution_count on
    it, so two concurrent writes from one account -- or one write and that
    account's login -- became HTTP 500s. READ COMMITTED takes a fresh view
    per statement, so a contended UPDATE waits for the row lock instead of
    failing. Nothing here relies on repeatable reads within a request.
    MySQL/MariaDB only: SQLite has no such level.
    """
    if uri.startswith(("mysql", "mariadb")):
        return {"isolation_level": _get("database", "isolation_level",
                                        "DB_ISOLATION_LEVEL", "READ COMMITTED")}
    return {}


class Config:
    # Treat branding as literal text so copy can contain percent signs.
    SITE_NAME = _get("app", "site_name", "SITE_NAME", "", raw=True).strip() or "airplane.museum"
    SITE_TAGLINE = _get("app", "site_tagline", "SITE_TAGLINE", "", raw=True).strip()
    SITE_DESCRIPTION = _get("app", "site_description", "SITE_DESCRIPTION", "", raw=True).strip()

    OFFLINE_CATALOG_DIR = _get('app', 'offline_catalog_dir', 'OFFLINE_CATALOG_DIR',
                               os.path.join(os.path.dirname(__file__), 'instance', 'offline-catalog'))
    # Public map tiles; keep provider attribution visible when changing providers.
    MAP_TILE_URL = _get("map", "tile_url", "MAP_TILE_URL", "https://tile.openstreetmap.org/{z}/{x}/{y}.png")
    MAP_ATTRIBUTION = _get("map", "attribution", "MAP_ATTRIBUTION", '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors')

    # Google Routes API (trip planner road routes). Leave empty to disable —
    # the planner then falls back to straight-line estimates. Restrict the
    # key to the Routes API in Google Cloud; it never reaches the browser.
    GOOGLE_MAPS_API_KEY = _get("google", "api_key", "GOOGLE_MAPS_API_KEY", "").strip()
    ROUTES_CACHE_TTL = int(_get("google", "routes_cache_ttl", "ROUTES_CACHE_TTL", str(24 * 60 * 60)))
    ROUTES_TIMEOUT = float(_get("google", "routes_timeout", "ROUTES_TIMEOUT", "10"))
    ROUTES_RATE_LIMIT = _get("google", "routes_rate_limit", "ROUTES_RATE_LIMIT", "20 per minute")

    SECRET_KEY = _get("app", "secret_key", "SECRET_KEY", "change-me-in-production")

    # Canonical public origin used in emailed links. Requiring an explicit
    # value avoids building security-sensitive links from a Host header.
    PUBLIC_BASE_URL = _get("app", "public_base_url", "PUBLIC_BASE_URL", "").strip().rstrip("/")

    # Brevo transactional email (sign-up verification, password reset).
    # Active only when the API key, sender address and an https
    # PUBLIC_BASE_URL are all set; until then sign-up works as before.
    BREVO_API_KEY = _get("email", "brevo_api_key", "BREVO_API_KEY", "").strip()
    EMAIL_SENDER = _get("email", "sender_email", "EMAIL_SENDER", "").strip().lower()
    EMAIL_SENDER_NAME = _get("email", "sender_name", "EMAIL_SENDER_NAME", SITE_NAME).strip()
    EMAIL_TIMEOUT = float(_get("email", "timeout", "EMAIL_TIMEOUT", "8"))
    EMAIL_VERIFY_MAX_AGE = int(_get("email", "verify_max_age", "EMAIL_VERIFY_MAX_AGE", str(24 * 60 * 60)))
    PASSWORD_RESET_MAX_AGE = int(_get("email", "reset_max_age", "PASSWORD_RESET_MAX_AGE", str(60 * 60)))

    # Server (used by app.run in __main__)
    SERVER_HOST = _get("server", "host", "SERVER_HOST", "127.0.0.1")
    SERVER_PORT = int(_get("server", "port", "SERVER_PORT", "5000"))
    SERVER_DEBUG = _get("server", "debug", "SERVER_DEBUG", "false").lower() in ("1", "true", "yes")
    RATELIMIT_STORAGE_URI = _get('security', 'ratelimit_storage_uri', 'RATELIMIT_STORAGE_URI', 'memory://')
    API_RATE_LIMIT = _get('security', 'api_rate_limit', 'API_RATE_LIMIT', '120 per minute')
    # (GEOCODE_RATE_LIMIT is defined once, further down.)

    # How many reverse proxies sit in front of gunicorn. Every per-client
    # control -- the API and geocoding limits, login throttling, the login
    # IP recorded on the account -- keys on the client address. Behind
    # nginx with this at 0, that address is nginx's own (127.0.0.1), so
    # every visitor shares ONE bucket: one busy minute 429s the whole site
    # and one attacker can lock everyone out of login. Set it to 1 for a
    # single nginx that sets X-Forwarded-For with $proxy_add_x_forwarded_for
    # (and X-Forwarded-Proto). Never set it when nothing in front adds that
    # header, or clients can choose their own address.
    PROXY_FIX_X_FOR = int(_get('security', 'proxy_fix_x_for', 'PROXY_FIX_X_FOR', '0'))

    # MySQL connection
    MYSQL_HOST = _get("database", "host", "MYSQL_HOST", "127.0.0.1")
    MYSQL_PORT = int(_get("database", "port", "MYSQL_PORT", "3306"))
    MYSQL_USER = _get("database", "user", "MYSQL_USER", "root")
    MYSQL_PASSWORD = _get("database", "password", "MYSQL_PASSWORD", "")
    MYSQL_DB = _get("database", "database", "MYSQL_DB", "airplane_museum_tracker")

    SQLALCHEMY_DATABASE_URI = (
        f"mysql+pymysql://{MYSQL_USER}:{MYSQL_PASSWORD}"
        f"@{MYSQL_HOST}:{MYSQL_PORT}/{MYSQL_DB}?charset=utf8mb4"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Engine pool: MySQL closes idle connections after wait_timeout (default
    # 8 hours, but shorter on many managed providers). pool_pre_ping issues a
    # cheap SELECT 1 before handing a connection to the app so stale
    # connections are replaced instead of surfacing as OperationalError, and
    # pool_recycle caps the lifetime of a pooled connection below the server's
    # timeout.
    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_size": int(_get("database", "pool_size", "DB_POOL_SIZE", "10")),
        "max_overflow": int(_get("database", "max_overflow", "DB_MAX_OVERFLOW", "20")),
        "pool_recycle": int(_get("database", "pool_recycle", "DB_POOL_RECYCLE", "1800")),
        "pool_pre_ping": True,
    }
    SQLALCHEMY_ENGINE_OPTIONS.update(isolation_options(SQLALCHEMY_DATABASE_URI))

    # Logging
    LOG_DIR = _get("app", "log_dir", "LOG_DIR", os.path.join(os.path.dirname(__file__), "logs"))

    # Pagination
    RESULTS_PER_PAGE = int(_get("app", "results_per_page", "RESULTS_PER_PAGE", "20"))

    # ─── Auth security ────────────────────────────────────────────────────
    # Idle timeout: log a user out after this many seconds of no activity.
    # Tighter for higher-privilege roles since they can do more damage if
    # someone walks up to an unattended browser.
    SESSION_IDLE_TIMEOUT_ADMIN   = int(_get("auth", "idle_timeout_admin",   "SESSION_IDLE_TIMEOUT_ADMIN",   str(15 * 60)))   # 15 min
    SESSION_IDLE_TIMEOUT_MANAGER = int(_get("auth", "idle_timeout_manager", "SESSION_IDLE_TIMEOUT_MANAGER", str(30 * 60)))   # 30 min
    SESSION_IDLE_TIMEOUT_VIEWER  = int(_get("auth", "idle_timeout_viewer",  "SESSION_IDLE_TIMEOUT_VIEWER",  str(60 * 60)))   # 60 min

    # Absolute timeout: regardless of activity, log out after this many
    # seconds since login. Caps the blast radius of a stolen session cookie.
    SESSION_ABSOLUTE_TIMEOUT     = int(_get("auth", "absolute_timeout",     "SESSION_ABSOLUTE_TIMEOUT",     str(12 * 60 * 60)))   # 12 hours

    # Failed-login lockout: lock the account for this many seconds after
    # this many consecutive failed attempts. Keyed by username; clears on
    # any successful login.
    LOGIN_LOCKOUT_MAX_ATTEMPTS   = int(_get("auth", "lockout_max_attempts", "LOGIN_LOCKOUT_MAX_ATTEMPTS", "5"))
    LOGIN_LOCKOUT_DURATION       = int(_get("auth", "lockout_duration",     "LOGIN_LOCKOUT_DURATION",     str(15 * 60)))   # 15 min
    # LOGIN_LOCKOUT_MAX_ATTEMPTS applies per (username, client address), so
    # a stranger guessing at an account locks out their own address and not
    # the account's owner. The account-wide lock still exists as a backstop
    # against guessing spread over many addresses, at this higher threshold.
    LOGIN_LOCKOUT_GLOBAL_MAX_ATTEMPTS = int(_get("auth", "lockout_global_max_attempts", "LOGIN_LOCKOUT_GLOBAL_MAX_ATTEMPTS", "50"))

    # Password policy: minimum length and required character classes.
    # Enforced on register, admin-create-user, and any password change.
    PASSWORD_MIN_LENGTH          = int(_get("auth", "password_min_length",  "PASSWORD_MIN_LENGTH",  "8"))
    # When True, password must contain at least one letter AND one digit.
    PASSWORD_REQUIRE_MIXED       = _get("auth", "password_require_mixed", "PASSWORD_REQUIRE_MIXED", "true").lower() in ("1", "true", "yes")

    # ─── Cookie + transport security ──────────────────────────────────────
    # Default to "secure when not running in debug" — local dev typically
    # uses plain HTTP and SECURE cookies would never be sent. Override
    # explicitly via env var if you need a different policy.
    _SECURE_DEFAULT = "false" if SERVER_DEBUG else "true"
    SESSION_COOKIE_SECURE   = _get("security", "cookie_secure",   "COOKIE_SECURE",   _SECURE_DEFAULT).lower() in ("1", "true", "yes")
    SESSION_COOKIE_HTTPONLY = True   # JS should never read the session cookie
    SESSION_COOKIE_SAMESITE = _get("security", "cookie_samesite", "COOKIE_SAMESITE", "Lax")

    # Mirror the same flags onto the Flask-Login remember-me cookie.
    REMEMBER_COOKIE_SECURE   = SESSION_COOKIE_SECURE
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = SESSION_COOKIE_SAMESITE
    # This is only the browser-side Max-Age. It does NOT bound a copied
    # cookie: the value carries no timestamp. What bounds it is server-side:
    # the cookie embeds User.session_token (rotated on logout and password
    # change), and a session re-created from it has no login clock, which
    # the timeout middleware treats as expired.
    REMEMBER_COOKIE_DURATION = SESSION_ABSOLUTE_TIMEOUT

    # Sessions are marked permanent at login so the signed session cookie,
    # which carries the login and activity clocks, survives a browser
    # restart. Flask also enforces this age server-side when it verifies
    # the cookie signature.
    PERMANENT_SESSION_LIFETIME = SESSION_ABSOLUTE_TIMEOUT

    # Reject obscenely large request bodies. The largest legitimate POST is
    # an aircraft/museum create with a description — kilobytes at most. 1 MB
    # is plenty of headroom and protects against trivial DoS via huge bodies.
    MAX_CONTENT_LENGTH = int(_get("security", "max_content_length", "MAX_CONTENT_LENGTH", str(1 * 1024 * 1024)))

    # Rate limit on the bulk-import endpoints, as a Flask-Limiter string.
    #
    # This started at a hard-coded "10 per hour", which is fine for the
    # occasional hand-uploaded spreadsheet but far too tight for a real
    # data load: importing one file per museum means dozens of requests in
    # a few minutes, and a dry run doubles it. The limit is not what keeps
    # a bulk import from tying up a worker — _BULK_MAX_ROWS (5,000 rows)
    # and MAX_CONTENT_LENGTH already do that — so it can be generous while
    # still stopping a runaway loop.
    BULK_IMPORT_RATE_LIMIT = _get("security", "bulk_import_rate_limit",
                                  "BULK_IMPORT_RATE_LIMIT", "200 per hour")

    # Per-address limit on the public endpoints that geocode a free-text
    # location. A cache miss is a blocking call to the public Nominatim
    # service, whose usage policy is about one request a second.
    GEOCODE_RATE_LIMIT = _get("security", "geocode_rate_limit",
                              "GEOCODE_RATE_LIMIT", "30 per minute")
    # API-key creation, on both the self-service and the per-user route.
    API_KEY_RATE_LIMIT = _get("security", "api_key_rate_limit",
                              "API_KEY_RATE_LIMIT", "10 per hour")
    # Most active (not revoked) keys one user may hold.
    API_KEY_MAX_ACTIVE = int(_get("security", "api_key_max_active",
                                  "API_KEY_MAX_ACTIVE", "25"))

    # Toggle for adding HSTS / strict cookies / CSP. Off in debug so local
    # HTTP dev works; on otherwise.
    SECURITY_HEADERS_ENABLED = _get("security", "headers_enabled", "SECURITY_HEADERS_ENABLED",
                                     "false" if SERVER_DEBUG else "true").lower() in ("1", "true", "yes")
