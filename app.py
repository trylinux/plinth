"""Flask application – Aircraft Finder.

Features:
  - Flask-Login session auth for the web admin panel
  - Bearer-token (API key) auth for the JSON REST API
  - Role-based access: admin, aircraft_admin, manager, viewer
  - Museum/exhibit writes respect assignments; public reads expose the catalog
  - Full CRUD on aircraft, museums, and exhibit links
  - Public read-only search + proximity endpoints
  - International museum support (optional coordinates)
  - Structured logging: auth, changes, access
"""

import csv
import hashlib
import hmac
import io
import json
import re
import secrets
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import urlparse, urljoin, urlencode

from flask import (
    Flask, render_template, request, jsonify,
    redirect, url_for, flash, abort, g, session, current_app,
)
from flask_login import (
    LoginManager, login_user, logout_user,
    login_required, current_user,
)
from flask_wtf.csrf import CSRFProtect, CSRFError
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from math import isfinite

from sqlalchemy import or_, and_, func, false, update as sa_update
from sqlalchemy.exc import IntegrityError, DataError
from sqlalchemy.orm.attributes import set_committed_value
from werkzeug.exceptions import HTTPException
from sqlalchemy.orm import joinedload, selectinload, contains_eager

from models import (
    db, User, ApiKey, LoginThrottle,
    Museum, Aircraft, AircraftAlias, AircraftMuseum, AircraftFact, ZipCode, haversine,
    UserMuseumAssignment, UserCountryAssignment,
    AircraftTemplate, AircraftTemplateAlias,
    AircraftType, AircraftTypeAlias, type_match_key, manufacturer_matches,
    Source, AircraftCitation, MuseumCitation,
    DISPLAY_STATUSES, DISPLAY_STATUS_VIEWABLE as _DISPLAY_STATUS_VIEWABLE,
    join_designation, split_designations,
)
from geocoder import resolve_location
from email_service import EmailDeliveryError, email_is_configured, send_transactional_email
from config import Config
from logger import auth_log, change_log, access_log
from validation import safe_http_url, model_text_errors, alias_errors
from catalog_identity import is_usable_construction_number
from validators import http_url_error
import citations as cite


# ══════════════════════════════════════════════
# App factory
# ══════════════════════════════════════════════

def _api_prefers_json():
    accepts = request.accept_mimetypes
    return (request.path.startswith("/api/v1/")
            and accepts["application/json"] > accepts["text/html"])


class _ApiAwareLoginManager(LoginManager):
    def unauthorized(self):
        if _api_prefers_json():
            return jsonify({"error": "Sign in to access this endpoint."}), 401
        return super().unauthorized()


class _BearerAwareCSRF(CSRFProtect):
    """CSRF protection that skips validation for requests authenticated via
    Authorization: Bearer header.

    Bearer-token auth is not vulnerable to CSRF because browsers do not attach
    the header automatically — possession of the token IS the authorization.
    Session (cookie) requests still go through the full CSRF flow; session AJAX
    from the admin UI includes the X-CSRFToken header set in base.html.

    The previous implementation mutated the view function's ``__dict__`` to mark
    it exempt after the first Bearer request, which leaked that exemption to
    every subsequent caller — including unauthenticated ones.
    """

    def protect(self):
        view = current_app.view_functions.get(request.endpoint)
        if (request.headers.get("Authorization", "").startswith("Bearer ")
                and getattr(view, "required_api_permission", None)):
            # This view rejects invalid headers instead of using session auth.
            return
        return super().protect()


csrf = _BearerAwareCSRF()
limiter = Limiter(key_func=get_remote_address, default_limits=[Config.API_RATE_LIMIT],
                  default_limits_exempt_when=lambda: not request.path.startswith('/api/'))


_DEFAULT_SECRET_KEY = "change-me-in-production"


def create_app():
    # Static files are served by Flask under /assets rather than /static.
    # Production's nginx has a `location /static/` that serves a stale copy
    # of the directory from before the app moved to /storage (last modified
    # 14 Sep 2026), so every deploy shipped new templates against old CSS
    # and JS. /assets is proxied to gunicorn like every other path, so the
    # files always match the deployed commit. Point nginx's static location
    # at /storage/AirplaneFinder/static before moving this back.
    app = Flask(__name__, static_url_path="/assets")
    app.config.from_object(Config)
    # Fingerprinted by the ?v= query string in the templates.
    app.config.setdefault("SEND_FILE_MAX_AGE_DEFAULT", 60 * 60 * 24 * 7)

    # Refuse to boot in production with the placeholder SECRET_KEY. Sessions
    # are signed with this key — a known value means anyone can forge a
    # session cookie and impersonate any user.
    if not Config.SECRET_KEY or Config.SECRET_KEY == _DEFAULT_SECRET_KEY:
        if not Config.SERVER_DEBUG:
            raise RuntimeError(
                "SECRET_KEY is missing or the default placeholder. Set the SECRET_KEY env var "
                "(or [app] secret_key in web.config) before running outside debug mode."
            )
        # Dev mode: still loud about it.
        import logging as _logging
        _logging.warning("SECRET_KEY is the default placeholder. OK in debug, never in prod.")

    if Config.PROXY_FIX_X_FOR > 0:
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=Config.PROXY_FIX_X_FOR,
                                x_proto=Config.PROXY_FIX_X_FOR)

    db.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    @app.errorhandler(CSRFError)
    def _handle_csrf_error(e):
        return jsonify({"error": "CSRF validation failed. Reload the page and try again."}), 400

    login_manager = _ApiAwareLoginManager()
    login_manager.login_view = "login_page"
    login_manager.login_message_category = "warning"
    login_manager.init_app(app)

    @login_manager.user_loader
    def load_user(user_id):
        # The identity is "<id>:<session_token>" (User.get_id). A bare id is
        # a cookie from before the token existed; a token that no longer
        # matches is one the user has since rotated away (logout, password
        # change, deactivation). Neither authenticates.
        raw_id, sep, token = str(user_id).partition(":")
        if not sep or not token or not raw_id.isdigit():
            return None
        user = db.session.get(User, int(raw_id))
        if not user or not user.is_active or not user.session_token:
            return None
        if not hmac.compare_digest(user.session_token, token):
            return None
        return user

    return app


app = create_app()
app.jinja_env.filters['safe_http_url'] = safe_http_url


@app.errorhandler(HTTPException)
def _http_error(error):
    if request.path.startswith('/api/'):
        response = error.get_response()
        response.data = app.json.dumps({'error': error.description})
        response.content_type = 'application/json'
        return response
    return error


@app.errorhandler(IntegrityError)
@app.errorhandler(DataError)
def _database_write_error(error):
    db.session.rollback()
    # Do not expose SQL, bound values, password hashes, or keys in a response.
    app.logger.warning('Database write rejected: %s', type(error).__name__)
    status = 409 if isinstance(error, IntegrityError) else 400
    return jsonify(error='The record conflicts with existing data or contains invalid values.'), status


@app.after_request
def _private_response(response):
    if (current_user.is_authenticated or request.headers.get('Authorization')
            or request.path.startswith(('/account', '/admin', '/api/v1/keys', '/api/v1/users'))):
        # "private" too, and never weaken a header a handler already set.
        if 'no-store' not in response.headers.get('Cache-Control', ''):
            response.headers['Cache-Control'] = 'private, no-store'
    if response.status_code >= 400:
        db.session.rollback()
    return response


# ══════════════════════════════════════════════
# Request logging middleware
# ══════════════════════════════════════════════

@app.before_request
def _validate_json_object():
    if request.path.startswith('/api/') and request.is_json:
        if not isinstance(request.get_json(), dict):
            return jsonify({"error": "JSON body must be an object."}), 400


@app.before_request
def _log_request():
    """Stash request start time; identify user for logging."""
    g.request_start = datetime.now(timezone.utc)
    g.log_user = "anonymous"
    if current_user.is_authenticated:
        g.log_user = current_user.username


@app.after_request
def _log_response(response):
    """Log every request to the appropriate log file."""
    user = getattr(g, "log_user", "anonymous")
    method = request.method
    path = request.path
    status = response.status_code
    ip = request.remote_addr

    line = f"{ip} {user} {method} {path} → {status}"

    if method == "GET":
        access_log.info(line)
    elif method in ("POST", "PUT", "PATCH", "DELETE"):
        change_log.info(line)

    return response


# ══════════════════════════════════════════════
# Session timeout
# ══════════════════════════════════════════════

# Endpoints that must keep working even when an idle session has just been
# timed out — otherwise we can't render the login page or process the logout.
_TIMEOUT_EXEMPT_ENDPOINTS = {
    "login_page", "logout", "register_page", "static",
    "desktop_only_page", "verify_email", "resend_verification",
    "forgot_password", "reset_password",
}


def _idle_timeout_for(user):
    """Idle-timeout in seconds for ``user``'s role."""
    if user.is_admin:
        return Config.SESSION_IDLE_TIMEOUT_ADMIN
    if user.is_manager:
        return Config.SESSION_IDLE_TIMEOUT_MANAGER
    return Config.SESSION_IDLE_TIMEOUT_VIEWER


def _full_logout():
    """Tear the session down completely AND make sure the remember-me cookie
    actually gets cleared on the response.

    Naive version is broken: ``logout_user(); session.clear()`` wipes the
    ``_remember = 'clear'`` flag that Flask-Login sets to signal cookie
    deletion, so the long-lived remember cookie survives and on the very
    next request Flask-Login auto-re-authenticates the user. (We hit this
    on the explicit /logout route AND on the timeout middleware — both
    routes need the same dance.)

    We capture _remember and _remember_seconds before the clear and put
    them back, so Flask-Login's response handler can still issue the
    expiring Set-Cookie header.
    """
    logout_user()
    remember_signal  = session.get("_remember")
    remember_seconds = session.get("_remember_seconds")
    session.clear()
    if remember_signal is not None:
        session["_remember"] = remember_signal
    if remember_seconds is not None:
        session["_remember_seconds"] = remember_seconds


def _expired_session_response(message):
    if _api_prefers_json():
        # The session has been cleared. Let the endpoint enforce its own
        # access policy, including allowing public reads.
        return None
    flash(message, "warning")
    return redirect(url_for("login_page"))


@app.before_request
def _enforce_session_timeout():
    """Log out an authenticated user whose session is idle or too old.

    Called on every request. Two conditions can trigger logout:
      - Idle:     more than ``role idle timeout`` since the last activity.
      - Absolute: more than SESSION_ABSOLUTE_TIMEOUT since login_time.
    Browser requests redirect to /login with a message. API clients that
    prefer JSON continue with the expired session cleared.
    """
    # Skip for endpoints that need to work even when the session just expired
    # (login page, logout endpoint, static files, the desktop-only page).
    if request.endpoint in _TIMEOUT_EXEMPT_ENDPOINTS:
        return None

    view = current_app.view_functions.get(request.endpoint)
    if request.headers.get("Authorization") and getattr(view, "required_api_permission", None):
        # API credentials are independent of any expired browser session.
        return None

    if not current_user.is_authenticated:
        # Anonymous: just refresh last_activity so any subsequent login starts
        # with a clean clock; nothing to enforce.
        session["last_activity"] = datetime.now(timezone.utc).isoformat()
        return None

    now = datetime.now(timezone.utc)
    login_time_iso = session.get("login_time")
    last_activity_iso = session.get("last_activity")

    # An authenticated session with no login clock was not created by the
    # login form: it was rebuilt from the remember-me cookie. That cookie
    # carries no timestamp, so there is nothing to measure the absolute
    # timeout against. Seeding fresh clocks here (the old behaviour) meant a
    # copied cookie never timed out. Treat it as expired instead; the signed
    # session cookie is what carries a login across a browser restart.
    if not login_time_iso or not last_activity_iso:
        username = current_user.username
        _full_logout()
        auth_log.info(f"SESSION_NO_CLOCK user={username} ip={request.remote_addr}")
        return _expired_session_response("Your session has expired. Please sign in again.")

    login_time = datetime.fromisoformat(login_time_iso)
    last_activity = datetime.fromisoformat(last_activity_iso)

    # Absolute timeout: from login, regardless of activity.
    if (now - login_time).total_seconds() > Config.SESSION_ABSOLUTE_TIMEOUT:
        username = current_user.username
        _full_logout()
        auth_log.info(f"SESSION_TIMEOUT_ABSOLUTE user={username} ip={request.remote_addr}")
        return _expired_session_response("Your session has expired. Please sign in again.")

    # Idle timeout: per-role.
    idle_limit = _idle_timeout_for(current_user)
    if (now - last_activity).total_seconds() > idle_limit:
        username = current_user.username
        _full_logout()
        auth_log.info(f"SESSION_TIMEOUT_IDLE user={username} ip={request.remote_addr}")
        return _expired_session_response("You have been signed out due to inactivity.")

    # Activity recorded — bump the idle clock.
    session["last_activity"] = now.isoformat()
    return None


# ══════════════════════════════════════════════
# Password policy
# ══════════════════════════════════════════════

def _validate_password_strength(password):
    """Validate ``password`` against the configured policy.

    Returns ``None`` if valid; otherwise returns a human-readable error
    string suitable for showing to the user.
    """
    if not isinstance(password, str):
        return "Password is required."
    if len(password) > 1024:
        return "Password must be at most 1024 characters."
    if len(password) < Config.PASSWORD_MIN_LENGTH:
        return f"Password must be at least {Config.PASSWORD_MIN_LENGTH} characters."
    if Config.PASSWORD_REQUIRE_MIXED:
        has_letter = any(c.isalpha() for c in password)
        has_digit = any(c.isdigit() for c in password)
        if not (has_letter and has_digit):
            return "Password must contain at least one letter and one digit."
    return None


# ══════════════════════════════════════════════
# Account email: verification and password reset
# ══════════════════════════════════════════════
#
# Links carry a signed, timed token (itsdangerous, keyed on SECRET_KEY).
# A verification token names the user and the address it was sent to, so
# it dies if the address changes; a reset token also carries a marker of
# the current password hash, so it is single-use: the reset changes the
# hash and every earlier link for that account stops working.

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_VERIFY_EMAIL_SALT = "airplane-museum-email-verification-v1"
_RESET_TOKEN_SALT = "airplane-museum-password-reset-v1"
# Pages whose URL can carry a token: kept out of caches and Referer headers.
_TOKEN_PAGE_ENDPOINTS = {"forgot_password", "reset_password", "verify_email",
                         "resend_verification"}


def _normalize_email(value):
    """A stable lower-case address, or None when it is not one."""
    if not isinstance(value, str):
        return None
    address = value.strip().lower()
    if not address or len(address) > 200 or not _EMAIL_RE.fullmatch(address):
        return None
    return address


def _email_serializer():
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"])


def _password_marker(user):
    """Not secret: changes whenever the password does."""
    return hashlib.sha256(user.password_hash.encode("utf-8")).hexdigest()


def _make_email_token(user, purpose):
    payload = {"user_id": user.id, "email": user.email}
    if purpose == "verify":
        salt = _VERIFY_EMAIL_SALT
    elif purpose == "reset":
        salt = _RESET_TOKEN_SALT
        payload["password"] = _password_marker(user)
    else:  # pragma: no cover - programming error
        raise ValueError("Unknown email-token purpose.")
    return _email_serializer().dumps(payload, salt=salt)


def _load_email_token(token, purpose):
    if not isinstance(token, str) or not token or len(token) > 1000:
        return None
    if purpose == "verify":
        salt, max_age = _VERIFY_EMAIL_SALT, Config.EMAIL_VERIFY_MAX_AGE
    elif purpose == "reset":
        salt, max_age = _RESET_TOKEN_SALT, Config.PASSWORD_RESET_MAX_AGE
    else:  # pragma: no cover - programming error
        return None
    try:
        payload = _email_serializer().loads(token, salt=salt, max_age=max_age)
        user_id = int(payload["user_id"])
        email = str(payload["email"])
    except (BadSignature, SignatureExpired, KeyError, TypeError, ValueError):
        return None
    user = db.session.get(User, user_id)
    if not user or not user.is_active or not user.email \
            or not secrets.compare_digest(user.email, email):
        return None
    if purpose == "reset":
        marker = str(payload.get("password", ""))
        if not secrets.compare_digest(_password_marker(user), marker):
            return None
    return user


def _public_email_url(endpoint, **values):
    # PUBLIC_BASE_URL, never the request's Host header: a forged Host would
    # otherwise put an attacker's domain into a password-reset link.
    return f"{Config.PUBLIC_BASE_URL}{url_for(endpoint, _external=False, **values)}"


def _duration_label(seconds):
    if seconds % 3600 == 0:
        hours = seconds // 3600
        return f"{hours} hour" + ("" if hours == 1 else "s")
    minutes = max(1, seconds // 60)
    return f"{minutes} minute" + ("" if minutes == 1 else "s")


def _send_account_email(user, purpose):
    site_name = current_app.config["SITE_NAME"]
    if purpose == "verify":
        link = _public_email_url("verify_email", token=_make_email_token(user, "verify"))
        context = {"user": user, "verification_url": link,
                   "expires_in": _duration_label(Config.EMAIL_VERIFY_MAX_AGE)}
        subject, template, tag = (f"Confirm your email for {site_name}", "verify_email",
                                  "email-verification")
    else:
        link = _public_email_url("reset_password", token=_make_email_token(user, "reset"))
        context = {"user": user, "reset_url": link,
                   "expires_in": _duration_label(Config.PASSWORD_RESET_MAX_AGE)}
        subject, template, tag = (f"Reset your {site_name} password", "reset_password",
                                  "password-reset")
    message_id = send_transactional_email(
        to_email=user.email, to_name=user.username, subject=subject,
        html_content=render_template(f"emails/{template}.html", **context),
        text_content=render_template(f"emails/{template}.txt", **context),
        tag=tag,
    )
    auth_log.info(f"EMAIL_SENT purpose={purpose} user={user.username} message_id={message_id}")



# ══════════════════════════════════════════════
# Security headers + safe-redirect helper
# ══════════════════════════════════════════════

# Per-request CSP nonce. Generated in _generate_csp_nonce (before_request)
# and exposed to templates via the _csp_nonce context processor. Inline
# <script nonce="{{ csp_nonce }}"> tags execute; anything injected via XSS
# will not have the nonce and will be blocked by the browser.


def _build_csp(nonce):
    """Construct the Content-Security-Policy header value for THIS request.

    Built per-request because the script-src directive embeds a fresh nonce
    each time. The other directives are static.

    Notes on the rules:
      default-src 'self'              only load resources from our origin
                                      unless explicitly allowed below
      script-src                      our origin + cdnjs (jQuery, Three.js,
                                      Font Awesome) + a per-request nonce
                                      that legitimate inline <script> tags
                                      carry. NO 'unsafe-inline' — that's the
                                      whole point of the nonce.
      style-src                       still has 'unsafe-inline' because the
                                      templates have many inline `style=`
                                      attributes and inline <style> blocks.
                                      Lower XSS risk than script.
      font-src                        our origin (self-hosted fonts) and Font Awesome.
      img-src 'self' data: https:     museum/site images from any HTTPS origin.
      connect-src                     'self' + jsDelivr (world-borders GeoJSON).
                                      Tight allowlist — not 'https:' — so an
                                      XSS payload can't exfiltrate to any host.
      frame-ancestors 'none'          no one can iframe us (clickjacking).
      base-uri 'self'                 block <base href="evil"> tricks.
      form-action 'self'              POSTs only go to us.
      object-src 'none'               <object>/<embed> are blocked entirely.
    """
    return (
        f"default-src 'self'; "
        f"script-src 'nonce-{nonce}' 'self' https://cdnjs.cloudflare.com; "
        f"style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; "
        f"font-src 'self' https://cdnjs.cloudflare.com data:; "
        f"img-src 'self' data: https:; "
        f"connect-src 'self' https://cdn.jsdelivr.net; "
        f"frame-ancestors 'none'; "
        f"base-uri 'self'; "
        f"form-action 'self'; "
        f"object-src 'none'"
    )


@app.before_request
def _generate_csp_nonce():
    """Mint a fresh nonce per request. Stored on flask.g so the after_request
    handler and the template context processor see the same value within
    one request lifecycle. 16 bytes = 128 bits of entropy, base64 url-safe.
    """
    g.csp_nonce = secrets.token_urlsafe(16)


# Hand-curated enum labels. MUST stay in sync with PRETTY_ENUM_OVERRIDES in
# static/js/app.js — the same values are
# rendered server-side on the detail pages and client-side in the directories.
PRETTY_ENUM_OVERRIDES = {
    "missile_rocket": "Missile / Rocket",
    "air_to_air": "Air-to-Air",
    "surface_to_air": "Surface-to-Air",
    "air_to_surface": "Air-to-Surface",
    "anti_ship": "Anti-Ship",
}


@app.template_filter("paragraphs")
def _paragraphs(value):
    return cite.description_paragraphs(value)


_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


@app.template_filter("source_date")
def _source_date(value):
    """'2024' / '2024-11' / '2024-11-26' -> '2024' / 'Nov 2024' / '26 Nov 2024'."""
    parts = (value or "").split("-")
    try:
        if len(parts) == 3:
            return f"{int(parts[2])} {_MONTHS[int(parts[1]) - 1]} {parts[0]}"
        if len(parts) == 2:
            return f"{_MONTHS[int(parts[1]) - 1]} {parts[0]}"
    except (ValueError, IndexError):
        pass
    return value or ""


@app.template_filter("pretty_enum")
def _pretty_enum(value):
    """snake_case enum -> Title Case label. Empty renders as an em dash.

    Never use the result as a CSS class name — keep the raw value for that.
    """
    if value is None or value == "":
        return "\u2014"
    if value in PRETTY_ENUM_OVERRIDES:
        return PRETTY_ENUM_OVERRIDES[value]
    return str(value).replace("_", " ").title()


@app.context_processor
def _csp_nonce():
    """Expose ``csp_nonce`` to every Jinja template — used as
    ``<script nonce="{{ csp_nonce }}">`` on every legitimate inline script."""
    return {"csp_nonce": getattr(g, "csp_nonce", "")}


@app.after_request
def _add_security_headers(response):
    """Apply standard security response headers.

    All gated by SECURITY_HEADERS_ENABLED so local HTTP dev isn't disrupted
    (HSTS over HTTP is wasted; some browsers also bicker about it).
    """
    if request.endpoint in _TOKEN_PAGE_ENDPOINTS:
        # Tokens can arrive in the query string: keep them out of caches and
        # out of the Referer of anything the page links to.
        response.headers["Cache-Control"] = "private, no-store"
        response.headers["Referrer-Policy"] = "no-referrer"

    if not Config.SECURITY_HEADERS_ENABLED:
        return response

    # Don't ever let the page be framed (clickjacking + UI-redress attacks).
    response.headers.setdefault("X-Frame-Options", "DENY")
    # Defense against MIME-type sniffing.
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    # Don't leak full URLs as Referer to third-party origins.
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    # Block APIs we don't use; tightens the surface against compromised JS.
    response.headers.setdefault(
        "Permissions-Policy",
        "geolocation=(self), camera=(), microphone=(), payment=(), usb=()",
    )
    # CSP is per-request — the script-src directive embeds the nonce so
    # legitimate inline <script> blocks can execute while injected ones can't.
    response.headers.setdefault(
        "Content-Security-Policy",
        _build_csp(getattr(g, "csp_nonce", "")),
    )

    # HSTS only makes sense on a secure connection. Set max-age 6 months,
    # preload-eligible. Trust X-Forwarded-Proto if a reverse proxy is
    # terminating TLS in front of us.
    is_secure = request.is_secure or (
        request.headers.get("X-Forwarded-Proto", "").lower() == "https"
    )
    if is_secure:
        response.headers.setdefault(
            "Strict-Transport-Security",
            "max-age=15552000; includeSubDomains",
        )
    return response


def _safe_next_url(target):
    """Return ``target`` if it's a same-origin URL, else None.

    Mitigates open-redirect via ``?next=https://evil.com``. Allows relative
    paths (most common case) and absolute URLs whose netloc matches this
    request's host. Anything else gets dropped — caller falls back to a
    safe default.
    """
    if not target:
        return None
    # Browsers read a backslash as a slash and drop tabs and newlines, so
    # "/\evil.example" is "//evil.example" to them. Werkzeug happens to
    # percent-encode the backslash in Location today; don't depend on it.
    if "\\" in target or any(ord(ch) < 32 for ch in target) or target != target.strip():
        return None
    # urljoin resolves a relative target against the current URL; absolute
    # targets pass through unchanged. urlparse then lets us inspect them.
    try:
        test_url = urlparse(urljoin(request.host_url, target))
    except ValueError:
        return None
    ref_url = urlparse(request.host_url)
    same_scheme = test_url.scheme in ("http", "https")
    same_host = test_url.netloc == ref_url.netloc
    if same_scheme and same_host:
        # Return the original (so a caller-supplied relative URL stays
        # relative when redirected — preserves clean URLs).
        return target
    return None


# ══════════════════════════════════════════════
# Mobile dispatch
# ══════════════════════════════════════════════

# A small regex covering the User-Agent strings of phones and small tablets.
# Intentionally conservative — better to render desktop for an ambiguous UA
# (an unknown bot, e.g.) than to ship a half-broken mobile layout. Users on a
# desktop browser in mobile-emulation mode trip this regex too, which is fine
# for testing.
_MOBILE_UA_RE = re.compile(
    r"(iPhone|iPod|Android.*Mobile|BlackBerry|IEMobile|Opera Mini|"
    r"Mobile Safari|Windows Phone|webOS)",
    re.IGNORECASE,
)


def _is_mobile_request():
    """True if the current request looks like it's from a phone.

    Honors a per-session override: visiting any URL with ``?desktop=1`` flips
    a session flag that forces the desktop layout for the rest of the session.
    Visiting ``?desktop=0`` clears the override. The override exists so users
    can request the full site from a phone (and so devs can verify mobile
    routing without spoofing UA).
    """
    if request.args.get("desktop") == "1":
        session["force_desktop"] = True
    elif request.args.get("desktop") == "0":
        session.pop("force_desktop", None)
    if session.get("force_desktop"):
        return False
    ua = request.headers.get("User-Agent", "")
    return bool(_MOBILE_UA_RE.search(ua))


@app.before_request
def _detect_mobile():
    """Stash is_mobile on flask.g so route handlers and templates can branch."""
    g.is_mobile = _is_mobile_request()


@app.context_processor
def _inject_mobile_flag():
    """Make ``is_mobile`` available inside every Jinja template."""
    return {"is_mobile": getattr(g, "is_mobile", False),
            "account_email_enabled": email_is_configured()}


def mobile_render(name, **context):
    """Render a public template — the same one on every device.

    Phones used to get separate ``mobile/<name>`` templates.
    """
    # The Register redesign (Nov 2026) folded the separate phone templates
    # into one responsive set, so every device gets the same page. The
    # helper stays so routes keep one call site and is_mobile is still
    # available to templates that want it.
    return render_template(name, **context)


@app.route("/desktop-only")
def desktop_only_page():
    """Keep old bookmarks working now that management supports phones."""
    return redirect(url_for("admin_page"))


# ══════════════════════════════════════════════
# API-key authentication decorator
# ══════════════════════════════════════════════

_LAST_USED_THROTTLE_SECONDS = 60


def _get_api_user():
    """Return (User, ApiKey) from the Authorization header, or (None, None)."""
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        raw_key = auth[7:].strip()
        api_key = ApiKey.lookup(raw_key)
        if api_key and api_key.user.is_active:
            # Throttle last_used writes: only update if the previous value is
            # missing or stale. This keeps the auth-check path read-only on hot
            # traffic instead of committing a row on every request.
            now = datetime.now(timezone.utc)
            prev = api_key.last_used
            if prev is not None and prev.tzinfo is None:
                prev = prev.replace(tzinfo=timezone.utc)
            if prev is None or (now - prev).total_seconds() > _LAST_USED_THROTTLE_SECONDS:
                api_key.last_used = now
                db.session.commit()
            return api_key.user, api_key
    return None, None


def api_auth_required(min_permission="read"):
    """Decorator: require a valid API key with at least *min_permission*.

    Permission levels: read < readwrite < admin
    Also accepts a logged-in web session as a fallback.
    """
    levels = {"read": 0, "readwrite": 1, "admin": 2}

    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user, api_key = _get_api_user()

            # Explicit credentials must not silently fall back to another identity.
            if request.headers.get("Authorization") and user is None:
                return jsonify({"error": "Invalid or inactive API credentials."}), 401

            # Fallback: logged-in web session
            if user is None and current_user.is_authenticated:
                user = current_user
                # Map web session role to permission level. The 'admin'
                # permission level here means "can perform admin-level data
                # operations" — both 'admin' and 'aircraft_admin' qualify.
                # User-management endpoints use the separate @admin_required
                # decorator, which strictly checks is_admin (role == 'admin').
                if user.is_data_admin:
                    perm_level = 2
                elif user.is_manager:
                    perm_level = 1
                else:
                    perm_level = 0
            elif api_key:
                role_level = 2 if user.is_data_admin else (1 if user.is_manager else 0)
                perm_level = min(levels.get(api_key.permissions, 0), role_level)
            else:
                return jsonify({"error": "Authentication required. Supply 'Authorization: Bearer <api_key>' header."}), 401

            if perm_level < levels.get(min_permission, 0):
                return jsonify({"error": f"Insufficient permissions. Requires '{min_permission}'."}), 403

            # Store the resolved user on g for scope checks
            g.api_user = user
            g.log_user = user.username
            return fn(*args, **kwargs)
        wrapper.required_api_permission = min_permission
        return wrapper
    return decorator


def catalog_fields(model):
    """Validate supplied catalog fields before a create/update handler runs."""
    def decorate(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            errors = _catalog_payload_errors(request.get_json() or {}, model)
            if errors:
                # Name the problems in "error" too, as every other endpoint does:
                # callers read that field first.
                return jsonify(error='Invalid fields: ' + '; '.join(
                    f"{e['field']} {e['message']}" for e in errors[:3]), errors=errors), 400
            return fn(*args, **kwargs)
        return wrapped
    return decorate


def admin_required(fn):
    """Decorator: require admin role (web session only)."""
    @wraps(fn)
    @login_required
    def wrapper(*args, **kwargs):
        if not current_user.is_admin:
            abort(403)
        return fn(*args, **kwargs)
    return wrapper


def _get_effective_user():
    """Return the authenticated user from either API key or web session."""
    return getattr(g, "api_user", current_user if current_user.is_authenticated else None)


def _increment_contribution():
    """Bump the contribution counter for the effective user.

    A single atomic UPDATE rather than read-modify-write on the ORM object:
    the old ``user.contribution_count += 1`` lost increments under
    concurrency and widened the window in which two writes from the same
    account contend on the users row (see the isolation note in config.py).
    The in-memory object is kept in step so the rest of the request sees it.
    """
    user = _get_effective_user()
    if user:
        db.session.execute(
            sa_update(User)
            .where(User.id == user.id)
            .values(contribution_count=func.coalesce(User.contribution_count, 0) + 1)
            .execution_options(synchronize_session=False)
        )
        set_committed_value(user, "contribution_count", (user.contribution_count or 0) + 1)


def _user_can_write_museum(museum_id):
    """Check if the current user has write access to a museum (by ID)."""
    user = _get_effective_user()
    if not user:
        return False
    if user.is_data_admin:
        return True
    museum = Museum.query.get(museum_id)
    if not museum:
        return False
    return user.can_access_museum(museum)


# ══════════════════════════════════════════════
# Web page routes (public)
# ══════════════════════════════════════════════

@app.route("/")
def index():
    stats = {
        "aircraft": Aircraft.query.count(),
        "museums": Museum.query.count(),
        "countries": db.session.query(func.count(func.distinct(Museum.country))).scalar() or 0,
    }
    counts = _type_airframe_counts()
    top_types = sorted(
        (t for t in _published_types() if counts.get(t.id)),
        key=lambda t: (-counts[t.id], t.designation),
    )[:24]
    return mobile_render("index.html", stats=stats, top_types=top_types,
                         type_counts=counts, type_total=len(_published_types()))


@app.route("/aircraft")
def aircraft_page():
    return mobile_render("aircraft.html")


@app.route("/museums")
def museums_page():
    return mobile_render("museums.html")


def _facts_for_airframe(aircraft):
    """Active facts about this airframe: pinned to it, or to its designation.

    The facts table is small (trivia, written by hand), so matching the
    designations in Python is cheaper and simpler than a key column.
    """
    own = {type_match_key(aircraft.model), type_match_key(aircraft.model, aircraft.variant)}
    own.discard(None)
    out = []
    for f in (AircraftFact.query.filter(AircraftFact.is_active.is_(True))
              .order_by(AircraftFact.id.desc())):
        if f.aircraft_id == aircraft.id or own.intersection(f.match_keys()):
            out.append(f)
    return out


@app.route("/aircraft/<int:aircraft_id>")
def aircraft_detail_page(aircraft_id):
    """Dedicated aircraft page.

    Server-rendered, and the same template serves desktop and mobile — it
    picks its layout from ``is_mobile``. This used to bounce desktop users
    to /aircraft?focus=<id> and pop a modal, which had no room for the
    description, the aliases or the airframe history.

    Museum links are filtered to publicly viewable ones: this is a public
    page and it should not advertise that an aircraft sits somewhere a
    visitor cannot actually see it.
    """
    aircraft = Aircraft.query.get_or_404(aircraft_id)
    links = (
        AircraftMuseum.query
        .options(joinedload(AircraftMuseum.museum))
        .filter_by(aircraft_id=aircraft_id)
        .filter(AircraftMuseum.display_status == _DISPLAY_STATUS_VIEWABLE)
        .all()
    )
    links.sort(key=lambda lnk: (lnk.museum.name or "").lower())
    facts = _facts_for_airframe(aircraft)
    # Type-level write-up, inherited rather than stored per airframe. An
    # exact variant record wins, a base model record catches the rest --
    # see AircraftType.resolve_for(). None is the normal case until the
    # type library covers this designation, and the template just omits
    # the card.
    aircraft_type_info = AircraftType.resolve_for(
        aircraft.model, aircraft.variant, aircraft.manufacturer
    )
    siblings, sibling_total = [], 0
    if aircraft_type_info is not None and aircraft_type_info.is_published:
        sib_ids = [i for i in _type_airframe_ids([aircraft_type_info]).get(aircraft_type_info.id, [])
                   if i != aircraft.id]
        sibling_total = len(sib_ids)
        if sib_ids:
            siblings = (Aircraft.query.filter(Aircraft.id.in_(sib_ids))
                        .order_by(Aircraft.aircraft_name.is_(None), Aircraft.aircraft_name,
                                  Aircraft.tail_number)
                        .limit(6).all())
    record_sources, batch_sources = cite.split_citations(cite.load_citations(aircraft))
    return render_template(
        "aircraft_detail.html",
        aircraft=aircraft,
        links=links,
        facts=facts,
        type_info=aircraft_type_info,
        siblings=siblings,
        sibling_total=sibling_total,
        record_sources=record_sources,
        batch_sources=batch_sources,
    )


@app.route("/museums/<int:museum_id>")
def museum_detail_page(museum_id):
    """Dedicated museum page — same server-rendered pattern as above."""
    museum = Museum.query.get_or_404(museum_id)
    links = (
        AircraftMuseum.query
        .options(joinedload(AircraftMuseum.aircraft))
        .filter_by(museum_id=museum_id)
        .filter(AircraftMuseum.display_status == _DISPLAY_STATUS_VIEWABLE)
        .all()
    )
    links.sort(key=lambda lnk: (
        (lnk.aircraft.manufacturer or "").lower(),
        (lnk.aircraft.full_designation or lnk.aircraft.model or "").lower(),
        lnk.aircraft.tail_number or "",
    ))
    record_sources, batch_sources = cite.split_citations(cite.load_citations(museum))
    return render_template("museum_detail.html", museum=museum, links=links,
                           learn_types=_learn_types_for([lnk.aircraft for lnk in links]),
                           record_sources=record_sources, batch_sources=batch_sources)


# ══════════════════════════════════════════════
# Type pages: "every surviving B-17"
# ══════════════════════════════════════════════
#
# A type page lists every airframe that answers to one AircraftType record.
# Matching mirrors AircraftType.resolve_for() from the other direction: a
# base type (no variant) claims every airframe whose MODEL normalises to its
# key, a variant type claims those whose model+variant does, and an alias
# claims either. Manufacturer scope is honoured exactly as on the airframe
# page, so the Pitts S-2s never turn up on the Grumman Tracker page.
#
# All of it runs off one pass over (id, model, variant, manufacturer) for
# the whole catalogue, which is a few hundred milliseconds cold. In
# production that pass is cached for ten minutes; tests bypass the cache so
# a record created in a test is visible on the next request.

_TYPE_MATCH_CACHE = {"at": 0.0, "rows": None}
_TYPE_MATCH_TTL = 600


def _published_types():
    return (AircraftType.query
            .filter(AircraftType.is_published.is_(True))
            .order_by(AircraftType.model, AircraftType.variant)
            .all())


def _airframe_key_rows():
    import time as _time
    now = _time.monotonic()
    use_cache = not app.config.get("TESTING")
    if use_cache and _TYPE_MATCH_CACHE["rows"] is not None and now - _TYPE_MATCH_CACHE["at"] < _TYPE_MATCH_TTL:
        return _TYPE_MATCH_CACHE["rows"]
    rows = [
        (aid, type_match_key(model), type_match_key(model, variant), manufacturer)
        for aid, model, variant, manufacturer in db.session.query(
            Aircraft.id, Aircraft.model, Aircraft.variant, Aircraft.manufacturer)
    ]
    if use_cache:
        _TYPE_MATCH_CACHE.update(at=now, rows=rows)
    return rows


def _type_key_index(types):
    """match_key -> [(type_id, scope)], from types and their aliases."""
    index = {}
    for t in types:
        if t.match_key:
            index.setdefault(t.match_key, []).append((t.id, t.manufacturer_scope or ""))
        for alias in t.aliases:
            if alias.match_key:
                index.setdefault(alias.match_key, []).append((t.id, alias.manufacturer_scope or ""))
    return index


def _type_airframe_ids(types):
    """{type_id: [aircraft_id, ...]} for the given types."""
    index = _type_key_index(types)
    out = {}
    for aid, model_key, full_key, manufacturer in _airframe_key_rows():
        seen = set()
        for key in {model_key, full_key}:
            for type_id, scope in index.get(key, ()):
                if type_id in seen:
                    continue
                if manufacturer_matches(scope, manufacturer):
                    seen.add(type_id)
                    out.setdefault(type_id, []).append(aid)
    return out


def _museums_for_airframes(aircraft_ids):
    """[(museum, n)] -- public sites holding these airframes, most first.
    For "where to see one" lists; restricted and stored airframes are left
    out exactly as on the type page."""
    ids = list(aircraft_ids)
    if not ids:
        return []
    counts = {}
    for lnk in (AircraftMuseum.query
                .options(joinedload(AircraftMuseum.museum))
                .filter(AircraftMuseum.aircraft_id.in_(ids))
                .filter(AircraftMuseum.display_status == _DISPLAY_STATUS_VIEWABLE)):
        m = lnk.museum
        counts[m.id] = (m, counts.get(m.id, (m, 0))[1] + 1)
    return sorted(counts.values(), key=lambda mc: (-mc[1], (mc[0].name or "").lower()))


def _learn_types_for(aircraft_list):
    """[(type, n)] -- profiled types among these airframes, most first.

    Resolves each airframe the way its own page does (variant key before
    model key, manufacturer scope honoured), but in memory against the
    small set of types that have a published history, so a 300-aircraft
    museum page costs no extra queries per row.
    """
    from learn import published_history_types
    types = published_history_types()
    if not types:
        return []
    index, by_id, counts = _type_key_index(types), {t.id: t for t in types}, {}
    for a in aircraft_list:
        for key in (type_match_key(a.model, a.variant), type_match_key(a.model)):
            hits = [tid for tid, scope in index.get(key, ())
                    if manufacturer_matches(scope, a.manufacturer)]
            if hits:
                counts[hits[0]] = counts.get(hits[0], 0) + 1
                break
    return sorted(((by_id[i], n) for i, n in counts.items()),
                  key=lambda tn: (-tn[1], tn[0].designation))


def _type_airframe_counts():
    return {tid: len(ids) for tid, ids in _type_airframe_ids(_published_types()).items()}


def _airframe_ids_for_keys(keys):
    """Aircraft ids whose model, or model+variant, has one of these match keys.

    The same two keys the type library joins on, so a designation reaches
    an airframe exactly when a type record for it would.
    """
    keys = set(k for k in keys if k)
    if not keys:
        return []
    return [aid for aid, model_key, full_key, _ in _airframe_key_rows()
            if model_key in keys or full_key in keys]


def _fact_link(fact, published=None, type_index=None):
    """Where a fact should send the reader in the catalogue, or None.

    A published type write-up wins -- it is the richer page and already
    lists every airframe. Otherwise the aircraft list, filtered to these
    designations by match key (never the free-text search: that is a
    substring match, so "U-2" also returns every Po-2 and MU-2).
    """
    keys = fact.match_keys()
    if not keys:
        return None
    if type_index is None:
        published = _published_types() if published is None else published
        type_index = _type_key_index(published)
    by_id = {t.id: t for t in (published or [])}
    for key in keys:
        for type_id, scope in type_index.get(key, ()):
            t = by_id.get(type_id) or AircraftType.query.get(type_id)
            # A scoped type (Grumman S-2 vs Pitts S-2) only applies when the
            # designation itself is unambiguous; a bare fact cannot tell, so
            # it links to the scoped write-up only if that is the sole match.
            if scope and len(type_index.get(key, ())) > 1:
                continue
            if t is not None and t.is_published:
                count = len(_type_airframe_ids([t]).get(t.id, []))
                from learn import published_history
                h = published_history(t)
                return {"kind": "type", "url": f"/types/{t.slug}",
                        "label": t.display_name, "airframe_count": count,
                        "learn_url": f"/learn/{t.slug}" if h is not None else None}
    count = len(_airframe_ids_for_keys(keys))
    if not count:
        return None
    names = fact.designation_list()
    return {"kind": "airframes",
            "url": "/aircraft?" + urlencode({"designation": ", ".join(names)}),
            "label": " / ".join(names), "airframe_count": count}


def _fact_dict(fact, published=None, type_index=None):
    d = fact.to_dict()
    d["link"] = _fact_link(fact, published, type_index)
    return d


def _facts_dicts(facts):
    published = _published_types()
    index = _type_key_index(published)
    return [_fact_dict(f, published, index) for f in facts]


@app.route("/types")
def types_page():
    types = _published_types()
    counts = _type_airframe_counts()
    types.sort(key=lambda t: ((t.manufacturer or "").lower(), t.designation))
    from learn import published_history_types
    return render_template("types.html", types=types, counts=counts,
                           profiled={t.id for t in published_history_types()},
                           total=sum(counts.values()))


@app.route("/types/<slug>")
def type_detail_page(slug):
    t = AircraftType.query.filter_by(slug=slug, is_published=True).first_or_404()
    ids = _type_airframe_ids([t]).get(t.id, [])
    airframes, links_by_aircraft = [], {}
    if ids:
        airframes = Aircraft.query.filter(Aircraft.id.in_(ids)).all()
        # Aircraft.museum_links is a dynamic relationship, so the public
        # links are fetched in one separate query rather than eager-loaded.
        for lnk in (AircraftMuseum.query
                    .options(joinedload(AircraftMuseum.museum))
                    .filter(AircraftMuseum.aircraft_id.in_(ids))
                    .filter(AircraftMuseum.display_status == _DISPLAY_STATUS_VIEWABLE)):
            links_by_aircraft.setdefault(lnk.aircraft_id, []).append(lnk)
    rows = []
    for a in airframes:
        viewable = links_by_aircraft.get(a.id, [])
        viewable.sort(key=lambda lnk: (lnk.museum.name or "").lower())
        rows.append({"aircraft": a, "link": viewable[0] if viewable else None,
                     "more": len(viewable) - 1 if viewable else 0})
    # Viewable first, then by country and site, then serial.
    rows.sort(key=lambda r: (
        r["link"] is None,
        (r["link"].museum.country or "").lower() if r["link"] else "",
        (r["link"].museum.name or "").lower() if r["link"] else "",
        r["aircraft"].tail_number or "~",
    ))
    countries = sorted({r["link"].museum.country for r in rows if r["link"] and r["link"].museum.country})
    return render_template("type_detail.html", t=t, rows=rows, countries=countries,
                           viewable=sum(1 for r in rows if r["link"]))


# ══════════════════════════════════════════════
# Auth: login / logout / register
# ══════════════════════════════════════════════

# Rate-limit login by username AND by IP. The username key blocks an
# attacker spreading attempts across a botnet against one account, while
# the IP key blocks a single client trying many usernames.
def _login_username_key():
    # Username AND address: keyed on the username alone, this limit also
    # counted against the account's real owner, so anyone could use it to
    # keep a named user from signing in.
    username = (request.form.get("username") or "").strip().lower()[:80]
    return f"{username}|{get_remote_address()}"


# One message for every failure. A distinct "account locked" message was
# shown only for usernames that exist, which confirmed them to a stranger.
_LOGIN_FAILED_MESSAGE = ("Invalid username or password, or too many failed "
                         "attempts. If you are sure of your password, wait "
                         "15 minutes and try again.")
_LOGIN_THROTTLE_RETENTION = timedelta(days=1)


def _record_failed_login(user, throttle, username_key, ip):
    """Count a failure against the (username, address) pair and, more
    slowly, against the account. Returns (pair_locked, account_locked)."""
    now = datetime.now(timezone.utc)
    if throttle is None:
        throttle = LoginThrottle(username=username_key, ip=ip, failed_count=0)
        db.session.add(throttle)
    elif throttle.locked_until is not None and not throttle.is_locked:
        # A previous lock has run out: start counting again.
        throttle.failed_count, throttle.locked_until = 0, None
    throttle.failed_count = (throttle.failed_count or 0) + 1
    throttle.updated_at = now
    pair_locked = throttle.failed_count >= Config.LOGIN_LOCKOUT_MAX_ATTEMPTS
    if pair_locked:
        throttle.locked_until = now + timedelta(seconds=Config.LOGIN_LOCKOUT_DURATION)
    account_locked = bool(user) and user.register_failed_login(
        Config.LOGIN_LOCKOUT_GLOBAL_MAX_ATTEMPTS, Config.LOGIN_LOCKOUT_DURATION)
    # Keep the table small: rows nobody has touched for a day are dead.
    LoginThrottle.query.filter(
        LoginThrottle.updated_at < now - _LOGIN_THROTTLE_RETENTION
    ).delete(synchronize_session=False)
    db.session.commit()
    return pair_locked, account_locked


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
@limiter.limit("10 per hour", key_func=_login_username_key, methods=["POST"])
def login_page():
    if current_user.is_authenticated:
        return redirect(url_for("admin_page"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        client_ip = request.remote_addr or ""
        username_key = username.lower()[:80]
        user = User.query.filter_by(username=username).first()
        throttle = LoginThrottle.query.filter_by(username=username_key, ip=client_ip).first()

        # Lockout check runs before the password check so a locked client
        # learns nothing about whether its password is correct. Two locks:
        # the (username, address) pair, which is what a guesser trips, and
        # the account-wide backstop on the user row.
        if (throttle and throttle.is_locked) or (user and user.is_locked):
            scope = "pair" if (throttle and throttle.is_locked) else "account"
            auth_log.warning(
                f"LOGIN_BLOCKED_LOCKED user={username} ip={client_ip} scope={scope}"
            )
            flash(_LOGIN_FAILED_MESSAGE, "error")
            return mobile_render("login.html")

        if user and user.check_password(password) and user.is_active:
            if user.email_verification_required:
                # Only reached with the right password, so it tells a
                # guesser nothing they could not already sign in with.
                auth_log.info(f"LOGIN_BLOCKED_UNVERIFIED user={username} ip={client_ip}")
                flash("Confirm your email before signing in. The link is in the message "
                      "we sent; you can ask for another below.", "warning")
                return mobile_render("login.html")
            user.last_login = datetime.now(timezone.utc)
            # remote_addr, never X-Forwarded-For read by hand: the header is
            # whatever the client chose to send. Behind nginx, remote_addr is
            # only the real client once PROXY_FIX_X_FOR is set (config.py).
            user.last_login_ip = client_ip
            user.reset_failed_logins()
            user.ensure_session_token()
            if throttle is not None:
                db.session.delete(throttle)
            db.session.commit()

            # Session-fixation defense: clear any pre-existing session before
            # we mark the user as authenticated, so an attacker who planted
            # a session ID via an XSS or shared-link vector can't elevate it
            # by waiting for the victim to log in. Flask's signed-session
            # implementation derives the cookie from session content, so a
            # cleared-then-rebuilt session effectively rotates the cookie.
            session.clear()

            login_user(user, remember=True)
            # Permanent = the session cookie outlives the browser window, up
            # to PERMANENT_SESSION_LIFETIME. It carries the clocks below, so
            # the timeouts hold across a restart.
            session.permanent = True
            # Stamp absolute and idle clocks for the timeout middleware.
            now_iso = datetime.now(timezone.utc).isoformat()
            session["login_time"] = now_iso
            session["last_activity"] = now_iso
            auth_log.info(f"LOGIN_SUCCESS user={username} ip={client_ip}")

            # Open-redirect defense: only redirect to ?next= if it's a URL
            # on this host. Anything else (full external URL, missing host)
            # falls back to /admin.
            next_url = _safe_next_url(request.args.get("next")) or url_for("admin_page")
            return redirect(next_url)

        # Failed authentication: count it, for unknown usernames too, so
        # the response is the same whether or not the account exists.
        pair_locked, account_locked = _record_failed_login(
            user, throttle, username_key, client_ip)
        if pair_locked:
            auth_log.warning(
                f"LOGIN_LOCKOUT user={username} ip={client_ip} scope=pair "
                f"after {Config.LOGIN_LOCKOUT_MAX_ATTEMPTS} failed attempts"
            )
        if account_locked:
            auth_log.warning(
                f"LOGIN_LOCKOUT user={username} ip={client_ip} scope=account "
                f"after {user.failed_login_count} failed attempts"
            )

        auth_log.warning(f"LOGIN_FAILED user={username} ip={client_ip}")
        flash(_LOGIN_FAILED_MESSAGE, "error")

    return mobile_render("login.html")


@app.route("/logout", methods=['POST'])
@login_required
def logout():
    # Capture identity BEFORE we tear the session down — current_user
    # becomes anonymous as soon as logout_user() runs.
    username = current_user.username
    user_id = current_user.id

    # Stamp last_logout on the database row.
    user = User.query.get(user_id)
    if user:
        user.last_logout = datetime.now(timezone.utc)
        # Signing out ends every session for this account, including any
        # copy of its cookies held somewhere else.
        user.rotate_session_token()
        db.session.commit()

    auth_log.info(f"LOGOUT user={username} ip={request.remote_addr}")

    # See _full_logout for the why-is-this-so-fiddly comment. Same dance
    # is used by the session-timeout middleware so the two paths can't
    # silently drift apart.
    _full_logout()

    # flash() must come AFTER session.clear() (flash messages live in the
    # session). Redirect to /login (not /) so the user gets unambiguous
    # feedback that they're signed out — the topbar on the index page
    # only updates after the next render, which can confuse on cache.
    flash("You have been signed out.", "info")
    return redirect(url_for("login_page"))


@app.route("/register", methods=["GET", "POST"])
@limiter.limit("3 per minute", methods=["POST"])
def register_page():
    if current_user.is_authenticated:
        return redirect(url_for("admin_page"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        raw_email = request.form.get("email", "").strip()
        email = _normalize_email(raw_email) if raw_email else None
        password = request.form.get("password", "")
        password2 = request.form.get("password2", "")
        verify = email_is_configured()

        password_error = _validate_password_strength(password) if password else None
        if not username or not password:
            flash("Username and password are required.", "error")
        elif len(username) > 80 or any(ord(c) < 32 for c in username):
            flash("Username is invalid or too long.", "error")
        elif verify and not raw_email:
            flash("An email address is required so you can confirm your account.", "error")
        elif raw_email and not email:
            flash("Enter a valid email address.", "error")
        elif password != password2:
            flash("Passwords do not match.", "error")
        elif password_error:
            flash(password_error, "error")
        elif User.query.filter_by(username=username).first():
            flash("Username already taken.", "error")
        elif email and User.query.filter(func.lower(User.email) == email).first():
            flash("An account with that email already exists.", "error")
        else:
            # Administrator bootstrap is an explicit local operation (README).
            role = "viewer"
            user = User(username=username, email=email, role=role,
                        email_verification_required=verify)
            user.set_password(password)
            db.session.add(user)
            try:
                db.session.commit()
            except IntegrityError:
                db.session.rollback()
                flash("That username or email is already registered.", "error")
                return mobile_render("register.html")
            auth_log.info(f"REGISTER user={username} role={role} ip={request.remote_addr}")
            if verify:
                try:
                    _send_account_email(user, "verify")
                    flash("Account created. Check your email for a link to confirm it, "
                          "then sign in.", "success")
                except EmailDeliveryError as exc:
                    auth_log.error(f"EMAIL_VERIFY_FAILED user={username} error={exc}")
                    flash("Account created, but the confirmation email could not be sent. "
                          "Ask for another from the sign-in page in a few minutes.", "warning")
                return redirect(url_for("login_page"))
            # Email not configured: sign the new account straight in, as before.
            session.clear()
            login_user(user)
            session.permanent = True
            now_iso = datetime.now(timezone.utc).isoformat()
            session["login_time"] = now_iso
            session["last_activity"] = now_iso
            flash("Account created!", "success")
            return redirect(url_for("admin_page"))

    return mobile_render("register.html")


@app.route("/verify-email", methods=["GET", "POST"])
@limiter.limit("10 per hour")
def verify_email():
    token = request.values.get("token", "")
    user = _load_email_token(token, "verify")
    if not user:
        flash("That confirmation link is invalid or has expired.", "error")
        return redirect(url_for("resend_verification"))
    # GET only shows a button. Mail scanners follow links, so the account
    # changes state only when a person submits the form.
    if request.method == "POST":
        if user.email_verification_required or user.email_verified_at is None:
            user.email_verified_at = datetime.now(timezone.utc)
            user.email_verification_required = False
            db.session.commit()
            auth_log.info(f"EMAIL_VERIFIED user={user.username} ip={request.remote_addr}")
        flash("Email confirmed. You can sign in now.", "success")
        return redirect(url_for("login_page"))
    return mobile_render("verify_email.html", token=token, email=user.email)


def _email_form_key():
    return (request.form.get("email") or "").strip().lower()[:200] or get_remote_address()


@app.route("/resend-verification", methods=["GET", "POST"])
@limiter.limit("5 per hour", methods=["POST"])
@limiter.limit("3 per hour", key_func=_email_form_key, methods=["POST"])
def resend_verification():
    if request.method == "POST":
        email = _normalize_email(request.form.get("email", ""))
        user = User.query.filter(func.lower(User.email) == email).first() if email else None
        if email_is_configured() and user and user.is_active and user.email_verification_required:
            try:
                _send_account_email(user, "verify")
            except EmailDeliveryError as exc:
                auth_log.error(f"EMAIL_VERIFY_RESEND_FAILED user={user.username} error={exc}")
        # Same answer whether or not the address exists.
        flash("If that address belongs to an account waiting for confirmation, "
              "a new link is on its way.", "info")
        return redirect(url_for("login_page"))
    return mobile_render("resend_verification.html")


@app.route("/forgot-password", methods=["GET", "POST"])
@limiter.limit("5 per hour", methods=["POST"])
@limiter.limit("3 per hour", key_func=_email_form_key, methods=["POST"])
def forgot_password():
    if request.method == "POST":
        email = _normalize_email(request.form.get("email", ""))
        user = User.query.filter(func.lower(User.email) == email).first() if email else None
        if email_is_configured() and user and user.is_active:
            try:
                _send_account_email(user, "reset")
            except EmailDeliveryError as exc:
                auth_log.error(f"PASSWORD_RESET_EMAIL_FAILED user={user.username} error={exc}")
        flash("If an account uses that address, a password-reset link is on its way.", "info")
        return redirect(url_for("login_page"))
    return mobile_render("forgot_password.html")


@app.route("/reset-password", methods=["GET", "POST"])
@limiter.limit("10 per hour")
def reset_password():
    token = request.values.get("token", "")
    user = _load_email_token(token, "reset")
    if not user:
        flash("That password-reset link is invalid, already used, or expired.", "error")
        return redirect(url_for("forgot_password"))
    if request.method == "POST":
        password = request.form.get("password", "")
        password2 = request.form.get("password2", "")
        error = _validate_password_strength(password)
        if password != password2:
            flash("Passwords do not match.", "error")
        elif error:
            flash(error, "error")
        else:
            user.set_password(password)
            user.reset_failed_logins()
            # Ends every existing session of this account, as an admin
            # password change does (load_user checks session_token).
            user.rotate_session_token()
            # Receiving the link proves the address, so an unconfirmed
            # account is confirmed by a completed reset.
            if user.email_verified_at is None:
                user.email_verified_at = datetime.now(timezone.utc)
                user.email_verification_required = False
            db.session.commit()
            if current_user.is_authenticated:
                _full_logout()
            auth_log.info(f"PASSWORD_RESET_COMPLETE user={user.username} ip={request.remote_addr}")
            flash("Password updated. Sign in with your new password.", "success")
            return redirect(url_for("login_page"))
    return mobile_render("reset_password.html", token=token)


# ══════════════════════════════════════════════
# User account page (session-protected)
# ══════════════════════════════════════════════

@app.route("/account")
@login_required
def account_page():
    return mobile_render("account.html")


# ══════════════════════════════════════════════
# Admin panel (session-protected)
# ══════════════════════════════════════════════

@app.route("/admin")
@login_required
def admin_page():
    return render_template("admin.html")


@app.route("/admin/aircraft")
@login_required
def admin_aircraft_page():
    return render_template("admin_aircraft.html")


@app.route("/admin/aircraft/new")
@login_required
def admin_aircraft_new_page():
    return render_template("admin_aircraft_new.html")


@app.route("/admin/museums")
@login_required
def admin_museums_page():
    return render_template("admin_museums.html")


@app.route("/admin/museums/new")
@login_required
def admin_museums_new_page():
    return render_template("admin_museums_new.html")


@app.route("/admin/exhibits")
@login_required
def admin_exhibits_page():
    """Flat overview of every aircraft-museum link.

    Link *creation* lives in the aircraft and museum edit modals; this page
    is the cross-cutting view those modals can't give — every exhibit in
    one sortable table, with duplicate detection and quick unlink/status
    edits. Backed by GET /api/v1/exhibits."""
    return render_template("admin_exhibits.html")


@app.route("/admin/templates")
@login_required
def admin_templates_page():
    return render_template("admin_templates.html")


@app.route("/admin/aircraft-types")
@login_required
def admin_aircraft_types_page():
    """Manage the shared type library. Writes go through
    /api/v1/aircraft-types, which enforces the real permissions."""
    return render_template("admin_aircraft_types.html")


@app.route("/admin/facts")
@login_required
def admin_facts_page():
    """Manage aviation facts. Writes go through /api/v1/facts, which
    enforces the real permissions."""
    return render_template("admin_facts.html")


@app.route("/admin/import")
@login_required
def admin_import_page():
    """Bulk-import landing page. Auth handled by the login_required decorator;
    the API endpoints behind the form enforce the admin-data role gate."""
    return render_template("admin_import.html")


@app.route("/admin/users")
@admin_required
def admin_users_page():
    return render_template("users.html")


@app.route("/admin/api-keys")
@login_required
def api_keys_page():
    return render_template("api_keys.html")


# ══════════════════════════════════════════════
# Public: contributions leaderboard
# ══════════════════════════════════════════════

@app.route("/near-me")
def near_me_page():
    """Find museums near you. Mobile gets the GPS-first layout; desktop
    gets the same search with a typed location."""
    return mobile_render("near_me.html")


@app.route("/facts")
def facts_page():
    """Random aviation facts."""
    return mobile_render("facts.html")


@app.route("/contributors")
def contributors_page():
    return mobile_render("contributors.html")


@app.route("/api/v1/contributors")
def api_contributors():
    """Public endpoint: list users with contribution counts, sorted by most contributions."""
    # Column-only query: avoids loading full User rows (and their relationships)
    # just to serialize three fields.
    rows = (
        db.session.query(User.username, User.contribution_count)
        .filter(User.contribution_count > 0)
        .order_by(User.contribution_count.desc())
        .all()
    )
    # Roles are deliberately not published: a public list of which usernames
    # are admins is a target list.
    return jsonify([
        {"username": username, "contributions": count}
        for username, count in rows
    ])


# ══════════════════════════════════════════════
# API: Public read-only (no auth needed)
# ══════════════════════════════════════════════

# Sortable-column whitelists. Only columns listed here can be sorted via
# ?sort_by=...; anything else is silently ignored and the endpoint falls back
# to its default ORDER BY. This stops "?sort_by=password_hash" style probes
# in case someone tries to sort by a column we never meant to expose.
_AIRCRAFT_SORT_COLUMNS = {
    "id":                lambda: Aircraft.id,
    "model":             lambda: Aircraft.model,
    "variant":           lambda: Aircraft.variant,
    "model_name":        lambda: Aircraft.model_name,
    "aircraft_name":     lambda: Aircraft.aircraft_name,
    "tail_number":       lambda: Aircraft.tail_number,
    "manufacturer":      lambda: Aircraft.manufacturer,
    "aircraft_type":     lambda: Aircraft.aircraft_type,
    "military_civilian": lambda: Aircraft.military_civilian,
    "role_type":         lambda: Aircraft.role_type,
    "year_built":        lambda: Aircraft.year_built,
    "full_designation":  lambda: Aircraft.full_designation,
}

_MUSEUM_SORT_COLUMNS = {
    "id":             lambda: Museum.id,
    "name":           lambda: Museum.name,
    "city":           lambda: Museum.city,
    "state_province": lambda: Museum.state_province,
    "country":        lambda: Museum.country,
    "region":         lambda: Museum.region,
}


def _apply_sort(query, column_map, default_order):
    """Apply ?sort_by=…&sort_dir=… to ``query`` if the requested column is
    in the ``column_map`` whitelist; otherwise fall back to ``default_order``.

    column_map values are zero-arg callables returning the column expression
    so we evaluate them only when used (avoids touching the model at module
    import time before the app is configured).
    """
    sort_by = (request.args.get("sort_by") or "").strip()
    sort_dir = (request.args.get("sort_dir") or "asc").strip().lower()
    column_factory = column_map.get(sort_by)
    if column_factory is None:
        return query.order_by(*default_order, query.column_descriptions[0]["entity"].id)
    column = column_factory()
    return query.order_by(column.desc() if sort_dir == "desc" else column.asc(), query.column_descriptions[0]["entity"].id)


def _build_aircraft_filter(q):
    """Build an OR filter that matches aircraft by model, name, tail, manufacturer, or alias."""
    like = f"%{q}%"
    # Subquery: aircraft IDs that match via aliases. Use scalar_subquery() so
    # SQLAlchemy 2.x doesn't emit a coercion warning when this is fed into
    # in_(); the older .subquery() form is deprecated for that use case.
    alias_ids = db.session.query(AircraftAlias.aircraft_id).filter(
        AircraftAlias.alias.ilike(like)
    ).scalar_subquery()
    return or_(
        Aircraft.tail_number.ilike(like),
        Aircraft.model_name.ilike(like),
        Aircraft.aircraft_name.ilike(like),
        Aircraft.model.ilike(like),
        Aircraft.variant.ilike(like),
        # Use the STORED generated column (indexed as idx_full_desig) instead
        # of computing CONCAT(model, '-', variant) per row, which would defeat
        # the index and force a full table scan.
        Aircraft.full_designation.ilike(like),
        Aircraft.manufacturer.ilike(like),
        Aircraft.id.in_(alias_ids),
    )


@app.route("/api/v1/aircraft/search")
def api_aircraft_search():
    """Search aircraft by tail number, model, variant, name, manufacturer, or alias."""
    q = request.args.get("q", "").strip()
    page = request.args.get("page", 1, type=int)
    per_page = max(1, min(request.args.get("per_page", Config.RESULTS_PER_PAGE, type=int), 100))

    query = Aircraft.query
    if q:
        query = query.filter(_build_aircraft_filter(q))
    # ?designation=SR-71 (comma-separated for several) is an EXACT designation
    # filter on the type-library match key -- what a fact or Learn page links
    # to. Unlike q it does not substring-match, so U-2 stays the U-2.
    designation = request.args.get("designation", "").strip()[:255]
    if designation:
        keys = [type_match_key(d) for d in split_designations(designation)]
        ids = _airframe_ids_for_keys(keys)
        query = query.filter(Aircraft.id.in_(ids) if ids else false())
    # Honor ?sort_by=field&sort_dir=asc|desc; default ordering otherwise.
    query = _apply_sort(
        query, _AIRCRAFT_SORT_COLUMNS,
        default_order=(Aircraft.model, Aircraft.variant, Aircraft.model_name),
    )
    p = query.paginate(page=page, per_page=per_page, error_out=False)
    return jsonify({"results": [a.to_dict() for a in p.items], "total": p.total, "page": p.page, "pages": p.pages})


@app.route("/api/v1/aircraft/<int:aircraft_id>")
def api_aircraft_detail(aircraft_id):
    """Get a single aircraft with its museum locations.

    ``?visible_only=true`` restricts the museums list to links the public
    can actually see (display_status=on_display). Public detail pages pass
    it; admin edit modals don't (they need to manage non-viewable links).
    """
    aircraft = Aircraft.query.get_or_404(aircraft_id)
    visible_only = request.args.get("visible_only", "").lower() in ("1", "true", "yes")
    q = (
        AircraftMuseum.query
        .options(joinedload(AircraftMuseum.museum))
        .filter_by(aircraft_id=aircraft_id)
    )
    if visible_only:
        q = q.filter(AircraftMuseum.display_status == _DISPLAY_STATUS_VIEWABLE)
    links = q.all()
    # NOTE on key ordering: spread museum.to_dict() FIRST, then add the link
    # fields after — otherwise the museum's `id` would clobber a link `id`.
    # We expose the AircraftMuseum primary key as `link_id` so the UI can call
    # DELETE /api/v1/exhibits/<link_id> to unlink without ambiguity.
    museums = [
        {
            **lnk.museum.to_dict(),
            "display_status": lnk.display_status,
            "notes": lnk.notes,
            "link_id": lnk.id,
        }
        for lnk in links
    ]
    # Inherited type information, resolved from the designation. Clients get
    # it as a sibling key rather than merged into `aircraft` so it stays
    # obvious which fields describe THIS airframe and which describe the type.
    type_info = AircraftType.resolve_for(
        aircraft.model, aircraft.variant, aircraft.manufacturer
    )
    return jsonify({
        "aircraft": aircraft.to_dict(),
        "museums": museums,
        "type": type_info.to_dict() if type_info else None,
        "sources": [c.to_dict() for c in cite.load_citations(aircraft)],
    })


@app.route("/api/v1/museums/search")
def api_museum_search():
    """Search museums by name, city, state/province, country, or region."""
    q = request.args.get("q", "").strip()
    region = request.args.get("region", "").strip()
    country = request.args.get("country", "").strip()
    state = request.args.get("state", "").strip()
    page = request.args.get("page", 1, type=int)
    per_page = max(1, min(request.args.get("per_page", Config.RESULTS_PER_PAGE, type=int), 100))

    query = Museum.query
    if q:
        like = f"%{q}%"
        query = query.filter(or_(
            Museum.name.ilike(like),
            Museum.city.ilike(like),
            Museum.state_province.ilike(like),
            Museum.country.ilike(like),
        ))
    if region:
        query = query.filter(Museum.region == region)
    if country:
        query = query.filter(Museum.country.ilike(country))
    if state:
        query = query.filter(Museum.state_province.ilike(state))
    query = _apply_sort(
        query, _MUSEUM_SORT_COLUMNS,
        default_order=(Museum.name,),
    )
    p = query.paginate(page=page, per_page=per_page, error_out=False)
    return jsonify({"results": [m.to_dict() for m in p.items], "total": p.total, "page": p.page, "pages": p.pages})


@app.route("/api/v1/museums/<int:museum_id>")
def api_museum_detail(museum_id):
    """Get a single museum with its aircraft collection.

    ``?visible_only=true`` restricts the aircraft list to links the public
    can actually see (display_status=on_display). See api_aircraft_detail.
    """
    museum = Museum.query.get_or_404(museum_id)
    visible_only = request.args.get("visible_only", "").lower() in ("1", "true", "yes")
    q = (
        AircraftMuseum.query
        .options(joinedload(AircraftMuseum.aircraft))
        .filter_by(museum_id=museum_id)
    )
    if visible_only:
        q = q.filter(AircraftMuseum.display_status == _DISPLAY_STATUS_VIEWABLE)
    links = q.all()
    # See note on api_aircraft_detail — link_id is the AircraftMuseum primary
    # key, exposed for the UI's unlink action.
    aircraft_list = [
        {
            **lnk.aircraft.to_dict(),
            "display_status": lnk.display_status,
            "notes": lnk.notes,
            "link_id": lnk.id,
        }
        for lnk in links
    ]
    return jsonify({"museum": museum.to_dict(), "aircraft": aircraft_list,
                    "sources": [c.to_dict() for c in cite.load_citations(museum)]})


@app.route("/api/v1/museums/nearest")
@limiter.shared_limit(lambda: Config.GEOCODE_RATE_LIMIT, scope='proximity')
def api_museums_nearest():
    """Museums near a point, closest first — no aircraft filter.

    ``/api/v1/nearest`` answers "where can I see a B-17?". This answers the
    other question a visitor actually asks: "what's near me?" Mobile passes
    lat/lon straight from the browser's geolocation API; the web form
    passes a typed zip or city, which goes through the same geocoder as the
    aircraft search.

    Query params
        lat, lon    decimal degrees — takes precedence if both are present
        location    zip/postal code or city name (used when lat/lon absent)
        radius      optional cap in miles; omit for no limit
        limit       max results, default 10, cap 50

    ``aircraft_count`` counts only ``on_display`` links — the same
    visitor-perspective rule the globe uses, so a museum's count here
    matches what they'll actually be able to see.
    """
    limit = max(1, min(request.args.get("limit", 10, type=int), 50))
    radius = request.args.get("radius", type=float)
    if "radius" in request.args and (radius is None or not isfinite(radius) or radius < 0):
        return jsonify({"error": "radius must be a finite, non-negative number."}), 400

    lat = request.args.get("lat", type=float)
    lon = request.args.get("lon", type=float)
    origin_label = None

    if lat is None or lon is None:
        location = request.args.get("location", "").strip()
        if not location:
            return jsonify({
                "error": "Provide either 'lat' and 'lon', or a 'location' "
                         "(zip/postal code or city name)."
            }), 400
        lat, lon = _resolve_location(location)
        if lat is None:
            return jsonify({"error": f"Could not resolve location: {location}"}), 404
        origin_label = location

    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return jsonify({"error": "lat must be -90..90 and lon must be -180..180."}), 400

    # One grouped query for the on_display counts rather than a query per
    # museum. The count lives on the join so museums with zero viewable
    # aircraft still appear — they're still somewhere you can go.
    rows = (
        db.session.query(Museum, func.count(AircraftMuseum.id))
        .outerjoin(
            AircraftMuseum,
            and_(AircraftMuseum.museum_id == Museum.id,
                 AircraftMuseum.display_status == _DISPLAY_STATUS_VIEWABLE),
        )
        .filter(Museum.latitude.isnot(None), Museum.longitude.isnot(None))
    )
    # "What's near me?" means places a visitor can actually walk into.
    # Base-access collections are real and recorded, but they stay out of
    # the default answer — pass include_restricted=1 to see them.
    if not _wants_restricted(request):
        rows = rows.filter(Museum.access_type != _ACCESS_TYPE_HIDDEN)
    rows = (
        rows
        .group_by(*Museum.__table__.columns)
        .all()
    )

    results = []
    for museum, count in rows:
        dist = haversine(lat, lon, float(museum.latitude), float(museum.longitude))
        if radius is not None and dist > radius:
            continue
        results.append({
            "distance_miles": round(dist, 1),
            "aircraft_count": count,
            "museum": museum.to_dict(),
        })
    results.sort(key=lambda r: r["distance_miles"])

    return jsonify({
        "origin": {"location": origin_label, "latitude": lat, "longitude": lon},
        "radius_miles": radius,
        "count": len(results[:limit]),
        "total_in_range": len(results),
        "results": results[:limit],
    })


@app.route("/api/v1/museums/regions")
def api_museum_regions():
    """List all regions with museum counts."""
    rows = db.session.query(Museum.region, func.count(Museum.id)).group_by(Museum.region).all()
    return jsonify([{"region": r, "count": c} for r, c in rows])


@app.route("/api/v1/museums/globe")
def api_museums_globe():
    """Lightweight endpoint for the 3D globe view.

    Returns only the fields needed to plot each museum as a pin plus the
    total number of aircraft linked to it. Museums without coordinates are
    skipped.
    """
    # Visitor-facing endpoint: aircraft_count reflects what visitors can
    # actually see on display, not the museum's total inventory. Note this
    # has to live on the join (not as a separate WHERE) so museums with
    # zero on_display links still appear as pins with aircraft_count=0,
    # rather than being dropped entirely.
    rows = (
        db.session.query(
            Museum.id, Museum.name, Museum.city, Museum.country,
            Museum.latitude, Museum.longitude,
            func.count(AircraftMuseum.id),
        )
        .outerjoin(
            AircraftMuseum,
            and_(
                AircraftMuseum.museum_id == Museum.id,
                AircraftMuseum.display_status == _DISPLAY_STATUS_VIEWABLE,
            ),
        )
        .filter(Museum.latitude.isnot(None), Museum.longitude.isnot(None))
        # Group by every selected non-aggregate column so this stays valid
        # under MySQL's ONLY_FULL_GROUP_BY sql_mode (the default in 5.7+).
        .group_by(
            Museum.id, Museum.name, Museum.city, Museum.country,
            Museum.latitude, Museum.longitude,
        )
        .all()
    )
    resp = jsonify([
        {
            "id": mid,
            "name": name,
            "city": city,
            "country": country,
            "latitude": float(lat),
            "longitude": float(lon),
            "aircraft_count": int(count),
        }
        for (mid, name, city, country, lat, lon, count) in rows
    ])
    # The globe preloads this on page load; let the browser reuse it across
    # page views and revalidate cheaply (304) once it goes stale.
    resp.cache_control.public = True
    resp.cache_control.max_age = 300
    resp.add_etag()
    return resp.make_conditional(request)


@app.route("/api/v1/museums/countries")
def api_museum_countries():
    """List all countries with museum counts."""
    rows = db.session.query(Museum.country, func.count(Museum.id)).group_by(Museum.country).all()
    return jsonify([{"country": c, "count": n} for c, n in rows])


@app.route("/api/v1/nearest")
@limiter.shared_limit(lambda: Config.GEOCODE_RATE_LIMIT, scope='proximity')
def api_nearest_museum():
    """Find nearest museum(s) with a specific aircraft to a location.

    The 'aircraft' param can match model, name, tail, manufacturer, or alias.
    Optionally filter by 'museum' name as well.
    Only museums with known coordinates are included in distance results.
    Museums without coordinates are listed separately.
    """
    aircraft_query = request.args.get("aircraft", "").strip()
    museum_query = request.args.get("museum", "").strip()
    location = request.args.get("location", "").strip()
    limit = max(1, min(request.args.get("limit", 5, type=int), 25))

    if not aircraft_query or not location:
        return jsonify({"error": "Both 'aircraft' and 'location' parameters are required."}), 400

    lat, lon = _resolve_location(location)
    if lat is None:
        return jsonify({"error": f"Could not resolve location: {location}"}), 404

    matching = Aircraft.query.filter(_build_aircraft_filter(aircraft_query)).all()
    if not matching:
        return jsonify({"error": f"No aircraft matching '{aircraft_query}' found."}), 404

    # Visitor-facing endpoint: only return links the public can actually
    # see. in_storage / under_restoration links are hidden — telling a
    # visitor "drive to museum X to see Y" only to find Y not on display
    # is the bug this filter prevents.
    links_query = (
        AircraftMuseum.query
        .options(
            joinedload(AircraftMuseum.museum),
            joinedload(AircraftMuseum.aircraft),
        )
        .filter(AircraftMuseum.aircraft_id.in_([a.id for a in matching]))
        .filter(AircraftMuseum.display_status == _DISPLAY_STATUS_VIEWABLE)
    )

    # Same rule at the museum level: an airframe parked inside a base gate
    # is not somewhere this endpoint should send someone. The aircraft is
    # still in the database and still findable by search — it just doesn't
    # win a "nearest place I can see one" query unless asked for.
    if not _wants_restricted(request):
        public_ids = (
            db.session.query(Museum.id)
            .filter(Museum.access_type != _ACCESS_TYPE_HIDDEN)
            .scalar_subquery()
        )
        links_query = links_query.filter(AircraftMuseum.museum_id.in_(public_ids))

    # Optional museum name filter — single subquery instead of two round-trips.
    # scalar_subquery() so SQLAlchemy 2.x doesn't warn about coercion in IN().
    if museum_query:
        museum_like = f"%{museum_query}%"
        matching_museum_ids = db.session.query(Museum.id).filter(Museum.name.ilike(museum_like)).scalar_subquery()
        links_query = links_query.filter(AircraftMuseum.museum_id.in_(matching_museum_ids))

    links = links_query.all()
    if not links:
        return jsonify({"error": f"No museums found displaying aircraft matching '{aircraft_query}'."}), 404

    results = []
    no_coords = []
    for lnk in links:
        museum = lnk.museum
        if museum.has_coordinates:
            dist = haversine(lat, lon, float(museum.latitude), float(museum.longitude))
            results.append({
                "distance_miles": round(dist, 1),
                "museum": museum.to_dict(),
                "aircraft": lnk.aircraft.to_dict(),
                "display_status": lnk.display_status,
            })
        else:
            no_coords.append({
                "museum": museum.to_dict(),
                "aircraft": lnk.aircraft.to_dict(),
                "display_status": lnk.display_status,
                "note": "Distance unavailable — museum coordinates not on file.",
            })

    results.sort(key=lambda x: x["distance_miles"])
    response = {
        "origin": {"location": location, "latitude": lat, "longitude": lon},
        "results": results[:limit],
    }
    if no_coords:
        response["no_coordinates"] = no_coords
    return jsonify(response)


@app.route("/api/v1/museums/nearby")
@limiter.shared_limit(lambda: Config.GEOCODE_RATE_LIMIT, scope='proximity')
def api_nearby_museums():
    """Find museums nearest to a given location.

    Parameters:
        location (required) — zip/postal code or city name.
        region   (optional) — filter by museum region.
        limit    (optional) — max results (default 10, max 50).
    """
    location = request.args.get("location", "").strip()
    region = request.args.get("region", "").strip()
    limit = max(1, min(request.args.get("limit", 10, type=int), 50))

    if not location:
        return jsonify({"error": "The 'location' parameter is required."}), 400

    lat, lon = _resolve_location(location)
    if lat is None:
        return jsonify({"error": f"Could not resolve location: {location}"}), 404

    # Split the query so coord-less rows are fetched only when they need to be
    # reported, instead of loading every museum into Python just to filter.
    base = Museum.query
    if region:
        base = base.filter(Museum.region == region)

    with_coords = base.filter(
        Museum.latitude.isnot(None), Museum.longitude.isnot(None)
    ).all()
    without_coords = base.filter(
        or_(Museum.latitude.is_(None), Museum.longitude.is_(None))
    ).all()

    results = [
        {
            "distance_miles": round(
                haversine(lat, lon, float(m.latitude), float(m.longitude)), 1
            ),
            "museum": m.to_dict(),
        }
        for m in with_coords
    ]
    no_coords = [
        {"museum": m.to_dict(), "note": "Distance unavailable — coordinates not on file."}
        for m in without_coords
    ]

    results.sort(key=lambda x: x["distance_miles"])
    response = {
        "origin": {"location": location, "latitude": lat, "longitude": lon},
        "results": results[:limit],
    }
    if no_coords:
        response["no_coordinates"] = no_coords
    return jsonify(response)


@app.route("/api/v1/stats")
def api_stats():
    """Dashboard statistics.

    ``link_count`` reflects visitor-viewable exhibits only (on_display).
    The dashboard reads as "how many aircraft can a visitor go see" —
    counting in_storage / under_restoration links would inflate the
    number in a way that doesn't match what the proximity search returns.
    """
    return jsonify({
        "aircraft_count": Aircraft.query.count(),
        "museum_count": Museum.query.count(),
        "link_count": AircraftMuseum.query.filter(
            AircraftMuseum.display_status == _DISPLAY_STATUS_VIEWABLE
        ).count(),
        "country_count": db.session.query(func.count(func.distinct(Museum.country))).scalar(),
    })


# ── Backward-compat aliases (old /api/ routes) ──

@app.route("/api/aircraft/search")
def aircraft_search_compat():
    return api_aircraft_search()

@app.route("/api/aircraft/<int:aircraft_id>")
def aircraft_detail_compat(aircraft_id):
    return api_aircraft_detail(aircraft_id)

@app.route("/api/museums/search")
def museum_search_compat():
    return api_museum_search()

@app.route("/api/museums/<int:museum_id>")
def museum_detail_compat(museum_id):
    return api_museum_detail(museum_id)

@app.route("/api/museums/regions")
def museum_regions_compat():
    return api_museum_regions()

@app.route("/api/nearest")
def nearest_compat():
    return api_nearest_museum()

@app.route("/api/museums/nearby")
def nearby_museums_compat():
    return api_nearby_museums()

@app.route("/api/stats")
def stats_compat():
    return api_stats()


# ══════════════════════════════════════════════
# API: Authenticated CRUD (requires API key or session)
# ══════════════════════════════════════════════

# ══════════════════════════════════════════════
# Bulk import (aircraft + museums, CSV + JSON)
# ══════════════════════════════════════════════

# Hard cap on rows per request. Keeps any single import bounded so a 100k-row
# upload can't tie up a worker for minutes; users with bigger batches should
# split them.
_BULK_MAX_ROWS = 5000

# Enum allowlists used by the validators below. Must match the schema ENUMs.
_AIRCRAFT_TYPE_VALUES = {
    "fixed_wing", "rotary_wing", "lighter_than_air", "spacecraft",
    # Missiles, rockets, and unmanned expendable flight vehicles. See
    # migrate_missile_rocket.sql for the schema-side enum change.
    "missile_rocket",
}
_WING_TYPE_VALUES = {"monoplane", "biplane", "triplane"}
_MILITARY_CIVILIAN_VALUES = {"military", "civilian"}
# display_status is a visitor-perspective field: "can I see this aircraft
# at this museum right now?" The old `on_loan` value was ambiguous (it
# meant opposite things depending on whose curator wrote the row) and is
# no longer accepted. See migrate_display_status_drop_on_loan.sql.
_DISPLAY_STATUS_VALUES = set(DISPLAY_STATUSES)
_REGION_VALUES = {
    "North America", "Europe", "Asia", "Asia-Pacific", "South America",
    "Oceania", "Africa", "Middle East",
}

# access_type answers "can an ordinary visitor get in?" — the museum-level
# counterpart to display_status. Some of the biggest collections sit on
# active air bases (NAS Fallon, Nellis, Gowen Field) and need a DoD ID or a
# sponsored escort; recording them without this field would send visitors to
# a gate they can't pass. Proximity search hides 'restricted' by default and
# takes ?include_restricted=1 to opt back in.
_ACCESS_TYPE_VALUES = {"public", "appointment", "restricted"}
_ACCESS_TYPE_DEFAULT = "public"
_ACCESS_TYPE_HIDDEN = "restricted"  # excluded from visitor-facing proximity results


def _wants_restricted(req):
    """True when the caller explicitly opted into base-access museums."""
    return (req.args.get("include_restricted", "") or "").strip().lower() in (
        "1", "true", "yes", "on",
    )


def _parse_bulk_payload(raw, fmt):
    """Parse ``raw`` (a string) as ``fmt`` ('csv' or 'json') and return a list
    of dicts. Raises ValueError on malformed input.

    'auto' format detection picks JSON if the text starts with [ or {,
    otherwise CSV. This matches both pasted-text and uploaded-file flows.
    """
    fmt = (fmt or "auto").lower()
    text = raw.strip() if isinstance(raw, str) else raw.decode("utf-8").strip()

    if fmt == "auto":
        fmt = "json" if text[:1] in ("[", "{") else "csv"

    if fmt == "json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as e:
            raise ValueError(f"JSON parse error: {e.msg} at line {e.lineno}, col {e.colno}")
        if not isinstance(data, list):
            raise ValueError("JSON payload must be a list of objects.")
        if not all(isinstance(row, dict) for row in data):
            raise ValueError("Every entry in the JSON list must be an object.")
        return data

    if fmt == "csv":
        # csv.DictReader handles quoted fields with embedded commas, etc.
        reader = csv.DictReader(io.StringIO(text))
        rows = list(reader)
        if not rows:
            raise ValueError("CSV is empty or missing a header row.")
        return rows

    raise ValueError(f"Unsupported format: {fmt!r}. Use 'csv', 'json', or 'auto'.")


def _split_aliases(value):
    """Aliases are JSON arrays in JSON payloads, semicolon-separated strings
    in CSV. Normalize both into a clean list of unique non-empty strings."""
    if value is None or value == "":
        return []
    if isinstance(value, list):
        return list(dict.fromkeys(a.strip() for a in value if isinstance(a, str) and a.strip()))
    if isinstance(value, str):
        # Both ; and , can show up in user CSVs. Default to ; (since aircraft
        # designations contain commas inside aliases like "B-29, Superfortress").
        parts = [p.strip() for p in value.split(";")]
        return list(dict.fromkeys(p for p in parts if p))
    return []


def _coerce_int(value, field_name, errors):
    """Try to parse ``value`` as int; record an error and return None if not."""
    if value is None or value == "":
        return None
    try:
        result = int(str(value).strip())
        if not -2147483648 <= result <= 2147483647:
            raise ValueError('outside database integer range')
        return result
    except (ValueError, TypeError):
        errors.append({"field": field_name, "message": f"must be an integer (got {value!r})"})
        return None


def _coerce_float(value, field_name, errors):
    if value is None or value == "":
        return None
    try:
        result = float(str(value).strip())
        if not isfinite(result):
            raise ValueError("non-finite number")
        return result
    except (ValueError, TypeError):
        errors.append({"field": field_name, "message": f"must be a number (got {value!r})"})
        return None


def _validate_text_fields(row, fields, errors):
    row = dict(row)
    for field in fields:
        value = row.get(field)
        if value is not None and not isinstance(value, str):
            errors.append({"field": field, "message": "must be a string"})
            row[field] = None
    return row


def _catalog_payload_errors(data, model):
    errors = model_text_errors(data, model)
    for field in ('website', 'source_url', 'wikipedia_url'):
        if field in data and data[field] not in (None, '') and not safe_http_url(data[field]):
            errors.append({'field': field, 'message': 'must be an absolute HTTP or HTTPS URL without credentials or control characters'})
    for field, allowed in (
        ('aircraft_type', _AIRCRAFT_TYPE_VALUES), ('wing_type', _WING_TYPE_VALUES),
        ('military_civilian', _MILITARY_CIVILIAN_VALUES), ('access_type', _ACCESS_TYPE_VALUES),
    ):
        value = data.get(field)
        if value not in (None, '') and (not isinstance(value, str) or value.strip() and value.strip().lower() not in allowed):
            errors.append({'field': field, 'message': f'must be one of {sorted(allowed)}'})
    if model in (Aircraft, AircraftTemplate) and 'aliases' in data:
        errors.extend(alias_errors(data['aliases']))
    for field in ('is_active', 'is_published'):
        if field in data and not isinstance(data[field], bool):
            errors.append({'field': field, 'message': 'must be a JSON boolean'})
    return errors


_OPERATOR_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")


def _validate_aircraft_row(row):
    """Return (clean_dict, errors). clean_dict is None if errors is non-empty."""
    errors = _catalog_payload_errors(row, Aircraft)
    row = _validate_text_fields(row, (
        "manufacturer", "model", "variant", "model_name", "aircraft_name",
        "aircraft_type", "wing_type", "military_civilian", "role_type",
        "description", "museum_name", "display_status",
        "construction_number", "operator_country",
    ), errors)
    # Trim every string field for safety.
    g = lambda k: (row.get(k) or "").strip() if isinstance(row.get(k), str) else row.get(k)

    manufacturer = g("manufacturer")
    model = g("model")
    if not manufacturer:
        errors.append({"field": "manufacturer", "message": "required"})
    if not model:
        errors.append({"field": "model", "message": "required"})

    aircraft_type = g("aircraft_type") or "fixed_wing"
    if aircraft_type not in _AIRCRAFT_TYPE_VALUES:
        errors.append({"field": "aircraft_type",
                       "message": f"must be one of {sorted(_AIRCRAFT_TYPE_VALUES)}"})

    wing_type = g("wing_type") or None
    if wing_type and wing_type not in _WING_TYPE_VALUES:
        errors.append({"field": "wing_type",
                       "message": f"must be one of {sorted(_WING_TYPE_VALUES)} or empty"})

    mil_civ = g("military_civilian") or "military"
    if mil_civ not in _MILITARY_CIVILIAN_VALUES:
        errors.append({"field": "military_civilian",
                       "message": f"must be one of {sorted(_MILITARY_CIVILIAN_VALUES)}"})

    year_built = _coerce_int(row.get("year_built"), "year_built", errors)

    # Part of the uniqueness key, so it is a controlled code and not free
    # text: ISO 3166-1 alpha-2, uppercased, or blank for unknown. Shape only
    # -- validating against the real ISO list would mean carrying the list,
    # and a well-formed wrong code is a research error, not a schema one.
    operator_country = (g("operator_country") or "").upper() or None
    if operator_country and not _OPERATOR_COUNTRY_RE.match(operator_country):
        errors.append({"field": "operator_country",
                       "message": "must be a 2-letter ISO 3166-1 alpha-2 code "
                                  "(the operator's nationality, not the "
                                  "display country) or empty"})

    # Optional museum link. A row may name the museum by id OR by name, not
    # both — accepting both invites a row where they disagree, and silently
    # picking one would link the aircraft somewhere the curator didn't mean.
    # The name is resolved against the DB later (in _bulk_import_aircraft);
    # this validator only checks shape.
    museum_id = _coerce_int(row.get("museum_id"), "museum_id", errors)
    museum_name = g("museum_name") or None
    if museum_id is not None and museum_name:
        errors.append({
            "field": "museum_id/museum_name",
            "message": "set one or the other, not both",
        })

    display_status = g("display_status") or _DISPLAY_STATUS_VIEWABLE
    if display_status not in _DISPLAY_STATUS_VALUES:
        errors.append({"field": "display_status",
                       "message": f"must be one of {sorted(_DISPLAY_STATUS_VALUES)}"})

    if errors:
        return None, errors

    return {
        "manufacturer": manufacturer,
        "model": model,
        "variant": g("variant") or None,
        "construction_number": (g("construction_number")
                                if is_usable_construction_number(g("construction_number"))
                                else None),
        "operator_country": operator_country,
        "tail_number": _normalize_tail_number(g("tail_number")),
        "model_name": g("model_name") or None,
        "aircraft_name": g("aircraft_name") or None,
        "aircraft_type": aircraft_type,
        "wing_type": wing_type,
        "military_civilian": mil_civ,
        "role_type": g("role_type") or None,
        "year_built": year_built,
        "description": g("description") or None,
        "aliases": _split_aliases(row.get("aliases")),
        # Link fields — popped off before the Aircraft(**clean) construction.
        "museum_id": museum_id,
        "museum_name": museum_name,
        "display_status": display_status,
    }, []


def _validate_museum_row(row):
    """Return (clean_dict, errors). clean_dict is None if errors is non-empty."""
    errors = _catalog_payload_errors(row, Museum)
    row = _validate_text_fields(row, (
        "name", "city", "country", "region", "state_province", "postal_code", "address", "website", "access_type",
    ), errors)
    g = lambda k: (row.get(k) or "").strip() if isinstance(row.get(k), str) else row.get(k)

    name = g("name")
    city = g("city")
    country = g("country") or "United States"
    region = g("region")

    if not name:    errors.append({"field": "name", "message": "required"})
    if not city:    errors.append({"field": "city", "message": "required"})
    if not region:  errors.append({"field": "region", "message": "required"})

    if region and region not in _REGION_VALUES:
        errors.append({"field": "region",
                       "message": f"must be one of {sorted(_REGION_VALUES)}"})

    # Blank/absent means 'public'. A CSV written before this column existed
    # imports unchanged, which is the whole point of defaulting rather than
    # requiring it.
    access_type = (g("access_type") or _ACCESS_TYPE_DEFAULT).lower()
    if access_type not in _ACCESS_TYPE_VALUES:
        errors.append({"field": "access_type",
                       "message": f"must be one of {sorted(_ACCESS_TYPE_VALUES)}"})

    latitude = _coerce_float(row.get("latitude"), "latitude", errors)
    longitude = _coerce_float(row.get("longitude"), "longitude", errors)
    if latitude is not None and not -90 <= latitude <= 90:
        errors.append({"field": "latitude", "message": "must be between -90 and 90"})
    if longitude is not None and not -180 <= longitude <= 180:
        errors.append({"field": "longitude", "message": "must be between -180 and 180"})
    # Either both coordinates or neither.
    if (latitude is None) != (longitude is None):
        errors.append({"field": "latitude/longitude",
                       "message": "set both latitude AND longitude, or neither"})

    website_error = http_url_error(g("website"), "website")
    if website_error:
        errors.append({"field": "website", "message": website_error})

    if errors:
        return None, errors

    return {
        "name": name,
        "city": city,
        "state_province": g("state_province") or None,
        "country": country,
        "postal_code": g("postal_code") or None,
        "region": region,
        "address": g("address") or None,
        "website": g("website") or None,
        "access_type": access_type,
        "latitude": latitude,
        "longitude": longitude,
    }, []


def _resolve_import_museum(clean, row_index, report):
    """Resolve a row's museum_id/museum_name into a concrete Museum id.

    Returns the id, or None when the row asks for no link. Appends to
    ``report['errors']`` (and returns None) when the museum can't be
    resolved or the user lacks write access to it.
    """
    museum_id = clean.get("museum_id")
    museum_name = clean.get("museum_name")

    if museum_id is None and not museum_name:
        return None

    if museum_name:
        # Case-insensitive exact match. Deliberately not a LIKE/prefix match:
        # "Air Museum" shouldn't silently bind to whichever row sorts first.
        matches = Museum.query.filter(
            func.lower(Museum.name) == museum_name.lower()
        ).all()
        if not matches:
            report["errors"].append({
                "row": row_index, "field": "museum_name",
                "message": f"no museum named {museum_name!r} (create it first)",
            })
            return None
        if len(matches) > 1:
            report["errors"].append({
                "row": row_index, "field": "museum_name",
                "message": (f"{len(matches)} museums named {museum_name!r} — "
                            f"use museum_id instead (ids: "
                            f"{sorted(m.id for m in matches)})"),
            })
            return None
        museum_id = matches[0].id
    elif Museum.query.get(museum_id) is None:
        report["errors"].append({
            "row": row_index, "field": "museum_id",
            "message": f"no museum with id={museum_id}",
        })
        return None

    # Scoped users can only attach aircraft to museums they administer.
    if not _user_can_write_museum(museum_id):
        report["errors"].append({
            "row": row_index, "field": "museum_id",
            "message": f"you do not have write access to museum id={museum_id}",
        })
        return None

    return museum_id


def _warn_near_duplicate(report, i, clean):
    """Note, without blocking, a row that shares designation + tail with an
    airframe recorded under a different operator. See
    _find_aircraft_near_duplicate for why this is a warning and not an error."""
    other = _find_cn_other_model(
        clean.get("manufacturer"), clean["model"], clean.get("construction_number"))
    if other is not None:
        report["warnings"].append({
            "row": i,
            "field": "construction_number",
            "message": (
                f"id={other.id} is the same manufacturer and construction number "
                f"under model {other.model!r}. A c/n is unique only within a type "
                f"series, so this is probably two aircraft - but check whether one "
                f"of them has the wrong type."
            ),
        })
    near = _find_aircraft_near_duplicate(
        clean["model"], clean["tail_number"],
        variant=clean.get("variant"),
        operator_country=clean.get("operator_country"),
    )
    if near is not None:
        report["warnings"].append({
            "row": i,
            "field": "(full_designation, tail_number)",
            "message": (
                f"id={near.id} has the same designation and tail number under "
                f"operator_country={near.operator_country!r}. Distinct national "
                f"serials, or the same airframe entered twice? Check before "
                f"trusting this row."
            ),
        })


def _bulk_import_aircraft(rows, dry_run):
    """Validate + (optionally) insert aircraft rows. Atomic: any error
    triggers rollback so an import never half-applies.

    A row may carry ``museum_id`` or ``museum_name`` (plus an optional
    ``display_status``) to create the exhibit link in the same pass — so one
    file can populate both the aircraft and where to go see it.
    """
    report = {"created": 0, "skipped": 0, "linked": 0, "errors": [],
              "warnings": [], "dry_run": dry_run}

    # First pass: validate every row, collect errors with row indices.
    cleaned = []
    seen_pairs = set()  # uq_airframe key collisions within the batch
    for i, raw in enumerate(rows):
        clean, errs = _validate_aircraft_row(raw)
        if errs:
            for e in errs:
                report["errors"].append({"row": i, **e})
            continue
        # Within-batch duplicate detection (DB unique index would catch it too,
        # but we want a clean error report instead of an opaque IntegrityError).
        if clean["tail_number"]:
            pair = _airframe_key(clean)
            if pair in seen_pairs:
                report["errors"].append({
                    "row": i,
                    "field": "(full_designation, tail_number, operator_country)",
                    "message": f"duplicate of an earlier row in this batch: {pair}",
                })
                continue
            seen_pairs.add(pair)
        cleaned.append((i, clean))

    # Resolve museum references before deciding whether to write anything —
    # a typo'd museum_name should fail the whole import at validation time,
    # not halfway through the insert loop.
    resolved_museums = {}
    for i, clean in cleaned:
        resolved_museums[i] = _resolve_import_museum(clean, i, report)

    # If validation failed anywhere, bail without writing.
    if report["errors"]:
        return report

    if dry_run:
        for i, clean in cleaned:
            existing = _find_aircraft_duplicate(
                clean["model"], clean["tail_number"],
                variant=clean.get("variant"),
                operator_country=clean.get("operator_country"),
                manufacturer=clean.get("manufacturer"),
                construction_number=clean.get("construction_number"),
            )
            if existing is not None:
                report["skipped"] += 1
                report["errors"].append({
                    "row": i,
                    "field": "(full_designation, tail_number, operator_country)",
                    "message": f"already exists in DB (id={existing.id}); skipped"})
            else:
                _warn_near_duplicate(report, i, clean)
        if report["errors"]:
            return report
        report["created"] = len(cleaned)
        report["linked"] = sum(1 for v in resolved_museums.values() if v is not None)
        return report

    # Second pass: insert. Existing-DB duplicate check uses our helper.
    try:
        for i, clean in cleaned:
            existing = _find_aircraft_duplicate(
                clean["model"], clean["tail_number"],
                variant=clean.get("variant"),
                operator_country=clean.get("operator_country"),
                manufacturer=clean.get("manufacturer"),
                construction_number=clean.get("construction_number"),
            )
            if existing is not None:
                report["skipped"] += 1
                report["errors"].append({
                    "row": i,
                    "field": "(full_designation, tail_number, operator_country)",
                    "message": f"already exists in DB (id={existing.id}); skipped",
                })
                continue
            _warn_near_duplicate(report, i, clean)
            aliases = clean.pop("aliases")
            # Link fields aren't Aircraft columns — pull them out before
            # constructing the model.
            clean.pop("museum_id", None)
            clean.pop("museum_name", None)
            display_status = clean.pop("display_status")
            ac = Aircraft(**clean)
            db.session.add(ac)
            db.session.flush()
            for alias in aliases:
                db.session.add(AircraftAlias(aircraft_id=ac.id, alias=alias))
            museum_id = resolved_museums.get(i)
            if museum_id is not None:
                db.session.add(AircraftMuseum(
                    aircraft_id=ac.id,
                    museum_id=museum_id,
                    display_status=display_status,
                ))
                report["linked"] += 1
            report["created"] += 1
        # Roll back if ANY row triggered a "skipped because duplicate" error —
        # the alternative is partial success which is hard to recover from.
        # Comment out the rollback here if you want skip-and-continue semantics.
        if report["errors"]:
            db.session.rollback()
            report["created"] = 0   # report rolls back too
            report["linked"] = 0
        else:
            db.session.commit()
    except Exception as exc:
        db.session.rollback()
        app.logger.warning("Bulk import rolled back: %s", type(exc).__name__)
        report["errors"].append({"row": -1, "field": "_db", "message": "Database write failed; no rows were imported."})
        report["created"] = 0
        report["linked"] = 0
    return report


def _bulk_import_museums(rows, dry_run):
    """Validate + (optionally) insert museum rows. Same atomic semantics."""
    report = {"created": 0, "skipped": 0, "errors": [], "dry_run": dry_run}

    cleaned = []
    seen_names = set()
    for i, raw in enumerate(rows):
        clean, errs = _validate_museum_row(raw)
        if errs:
            for e in errs:
                report["errors"].append({"row": i, **e})
            continue
        # Within-batch dup: same name + city + country = same museum.
        key = (clean["name"].lower(), clean["city"].lower(), clean["country"].lower())
        if key in seen_names:
            report["errors"].append({
                "row": i, "field": "name+city+country",
                "message": f"duplicate of an earlier row in this batch",
            })
            continue
        seen_names.add(key)
        cleaned.append((i, clean))

    if report["errors"]:
        return report
    if dry_run:
        for i, clean in cleaned:
            existing = Museum.query.filter(
                func.lower(Museum.name) == clean["name"].lower(),
                func.lower(Museum.city) == clean["city"].lower(),
                func.lower(Museum.country) == clean["country"].lower(),
            ).first()
            if existing is not None:
                report["skipped"] += 1
                report["errors"].append({"row": i, "field": "name+city+country",
                                         "message": f"already exists in DB (id={existing.id}); skipped"})
        if report["errors"]:
            return report
        report["created"] = len(cleaned)
        return report

    try:
        for i, clean in cleaned:
            # Existing-DB dedupe: same name+city+country already in DB?
            existing = Museum.query.filter(
                func.lower(Museum.name) == clean["name"].lower(),
                func.lower(Museum.city) == clean["city"].lower(),
                func.lower(Museum.country) == clean["country"].lower(),
            ).first()
            if existing is not None:
                report["skipped"] += 1
                report["errors"].append({
                    "row": i, "field": "name+city+country",
                    "message": f"already exists in DB (id={existing.id}); skipped",
                })
                continue
            db.session.add(Museum(**clean))
            report["created"] += 1
        if report["errors"]:
            db.session.rollback()
            report["created"] = 0
        else:
            db.session.commit()
    except Exception as exc:
        db.session.rollback()
        app.logger.warning("Bulk import rolled back: %s", type(exc).__name__)
        report["errors"].append({"row": -1, "field": "_db", "message": "Database write failed; no rows were imported."})
        report["created"] = 0
    return report


def _bulk_import_request_payload():
    """Pull the import payload from EITHER a multipart file upload OR a JSON
    body. Returns (raw_text, fmt, dry_run). Raises ValueError on malformed
    input or oversize payload."""
    dry_run = False
    fmt = "auto"
    raw = None

    # 1. Multipart upload (the admin web UI uses this path).
    if "file" in request.files and request.files["file"].filename:
        f = request.files["file"]
        # Detect format from filename extension if format wasn't specified.
        if request.form.get("format"):
            fmt = request.form["format"]
        elif f.filename.lower().endswith(".json"):
            fmt = "json"
        else:
            fmt = "csv"
        dry_run_value = request.form.get("dry_run", "").lower()
        dry_run = dry_run_value in ("1", "true", "yes", "on")
        if not dry_run and dry_run_value not in ("", "0", "false", "no", "off"):
            raise ValueError("dry_run must be a boolean form value.")
        raw = f.read().decode("utf-8")
    else:
        # 2. JSON body: {"format": "csv"|"json", "data": "...", "dry_run": bool}
        body = request.get_json(silent=True) or {}
        fmt = body.get("format", "auto")
        if "dry_run" in body and not isinstance(body["dry_run"], bool):
            raise ValueError("dry_run must be a JSON boolean.")
        dry_run = body.get("dry_run", False)
        raw = body.get("data")
        if not raw:
            raise ValueError(
                "Provide either a 'file' upload (multipart) or a JSON body "
                "with a 'data' field containing the CSV/JSON text."
            )

    if not isinstance(raw, str) or not isinstance(fmt, str):
        raise ValueError("data and format must be strings.")
    if len(raw) > Config.MAX_CONTENT_LENGTH:
        raise ValueError(f"Payload exceeds {Config.MAX_CONTENT_LENGTH:,}-byte limit.")
    return raw, fmt, dry_run


def _bulk_import_response(report):
    # Existing v1 clients read row errors from a 200 response.
    if report["errors"]:
        outcome = "rejected"
    elif report["dry_run"]:
        outcome = "preview"
    else:
        outcome = "applied"
    return jsonify(**report, outcome=outcome)


@app.route("/api/v1/aircraft/bulk_import", methods=["POST"])
@api_auth_required("admin")
@limiter.limit(lambda: Config.BULK_IMPORT_RATE_LIMIT)
def api_bulk_import_aircraft():
    """Bulk-create aircraft from a CSV or JSON payload. aircraft_admin+."""
    try:
        raw, fmt, dry_run = _bulk_import_request_payload()
        rows = _parse_bulk_payload(raw, fmt)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if len(rows) > _BULK_MAX_ROWS:
        return jsonify({"error": f"At most {_BULK_MAX_ROWS} rows per import."}), 400
    report = _bulk_import_aircraft(rows, dry_run=dry_run)
    user = _get_effective_user()
    change_log.info(
        f"BULK_IMPORT_AIRCRAFT created={report['created']} linked={report['linked']} "
        f"skipped={report['skipped']} errors={len(report['errors'])} "
        f"dry_run={dry_run} by={user.username}"
    )
    return _bulk_import_response(report)


@app.route("/api/v1/museums/bulk_import", methods=["POST"])
@api_auth_required("admin")
@limiter.limit(lambda: Config.BULK_IMPORT_RATE_LIMIT)
def api_bulk_import_museums():
    """Bulk-create museums from a CSV or JSON payload. aircraft_admin+."""
    try:
        raw, fmt, dry_run = _bulk_import_request_payload()
        rows = _parse_bulk_payload(raw, fmt)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if len(rows) > _BULK_MAX_ROWS:
        return jsonify({"error": f"At most {_BULK_MAX_ROWS} rows per import."}), 400
    report = _bulk_import_museums(rows, dry_run=dry_run)
    user = _get_effective_user()
    change_log.info(
        f"BULK_IMPORT_MUSEUMS created={report['created']} skipped={report['skipped']} "
        f"errors={len(report['errors'])} dry_run={dry_run} by={user.username}"
    )
    return _bulk_import_response(report)


# ── Aircraft CRUD ──

def _normalize_tail_number(raw):
    """Normalize a tail-number value: empty/whitespace becomes None.

    Tail numbers are optional. Treating "" the same as NULL keeps duplicate
    detection sane — multiple unmarked airframes shouldn't collide with each
    other, only real tail-number reuses should.
    """
    if raw is None:
        return None
    s = str(raw).strip()
    return s or None


def _airframe_key(clean):
    """The identity tuple uq_airframe is built on, computed from a validated
    row the same way MySQL computes it from the stored columns."""
    return (
        join_designation(clean.get("model"), clean.get("variant")),
        clean.get("tail_number"),
        clean.get("operator_country"),
    )


def _find_aircraft_duplicate(model, tail_number, exclude_id=None, variant=None,
                             operator_country=None, manufacturer=None,
                             construction_number=None):
    """Return the existing Aircraft that is the same airframe as the one
    described, or None.

    Two ways a row can be the same airframe:

      1. Same manufacturer and construction number. A c/n identifies one
         physical airframe for life, so this holds even when the tail numbers
         differ — which is exactly the case that matters, because an airframe
         that changed hands changes registration. This is why the c/n is worth
         having as a column at all.

      2. The uq_airframe key: same full designation, same tail number, same
         operator country. Matching is strict — an unknown operator (NULL)
         matches only another unknown, never a known one — so that the answer
         here always agrees with what the database will do on insert. Rows
         with no tail number never collide, as before.

    Callers that don't pass variant/operator_country get the old, narrower
    behaviour, which is a subset of this one.
    """
    if manufacturer and is_usable_construction_number(construction_number):
        # Scoped by MODEL as well as manufacturer. A construction number is only
        # unique within a type series, not across a manufacturer's whole output:
        # Bell model 47 c/n 1090 and Bell model 204 c/n 1090 are different
        # helicopters, as are Grumman G-63 and G-1159 c/n 1, Fairchild PT-26 and
        # C-119 c/n 10846, and FMA IA-50 and IA-35 c/n 22. Matching on
        # manufacturer alone reported all four as the same airframe.
        #
        # The variant is deliberately NOT part of this: the whole reason the c/n
        # is worth having is that it follows one airframe across a change of
        # registration and of sub-mark.
        q = Aircraft.query.filter(
            Aircraft.manufacturer == manufacturer,
            Aircraft.model == model,
            Aircraft.construction_number == construction_number,
        )
        if exclude_id is not None:
            q = q.filter(Aircraft.id != exclude_id)
        hit = q.first()
        if hit is not None:
            return hit

    if not tail_number:
        return None
    q = Aircraft.query.filter(
        Aircraft.full_designation == join_designation(model, variant),
        Aircraft.tail_number == tail_number,
    )
    if operator_country:
        q = q.filter(Aircraft.operator_country == operator_country)
    else:
        q = q.filter(Aircraft.operator_country.is_(None))
    if exclude_id is not None:
        q = q.filter(Aircraft.id != exclude_id)
    return q.first()


def _find_cn_other_model(manufacturer, model, construction_number, exclude_id=None):
    """Return an Aircraft with the same manufacturer and construction number but
    a DIFFERENT model, or None.

    Not a duplicate - c/n is only unique within a type series - but worth
    saying out loud, because the other possibility is that one of the two rows
    has its type wrong. Adjudicating these in September 2026 turned up exactly
    that: a record filed as an Il-86 was really an Il-103, and one filed as a
    Grumman G-63 was the first G-1159 Gulfstream II.
    """
    if not (manufacturer and is_usable_construction_number(construction_number)):
        return None
    q = Aircraft.query.filter(
        Aircraft.manufacturer == manufacturer,
        Aircraft.construction_number == construction_number,
        Aircraft.model != model,
    )
    if exclude_id is not None:
        q = q.filter(Aircraft.id != exclude_id)
    return q.first()


def _find_aircraft_near_duplicate(model, tail_number, variant=None,
                                  operator_country=None):
    """Return an Aircraft sharing designation + tail but recorded under a
    DIFFERENT operator country, or None.

    Not a duplicate — that is the whole point of the new key — but worth
    saying out loud. Either it is two genuinely different national airframes
    that happen to share a serial (fine, and the reason the key changed), or
    it is one airframe being entered twice because the earlier pass didn't
    know the operator. Only a human can tell those apart, so this is reported
    as a warning and never blocks an import.
    """
    if not tail_number:
        return None
    q = Aircraft.query.filter(
        Aircraft.full_designation == join_designation(model, variant),
        Aircraft.tail_number == tail_number,
    )
    if operator_country:
        q = q.filter(db.or_(Aircraft.operator_country.is_(None),
                            Aircraft.operator_country != operator_country))
    else:
        q = q.filter(Aircraft.operator_country.isnot(None))
    return q.first()


@app.route("/api/v1/aircraft", methods=["POST"])
@api_auth_required("readwrite")
@catalog_fields(Aircraft)
def api_create_aircraft():
    """Create a new aircraft record.

    Optional: pass ``museum_id`` and ``display_status`` to automatically
    link the aircraft to a museum on creation.
    Scoped users can only link to museums they have access to.
    """
    data = request.get_json() or {}
    required = ["manufacturer", "model"]
    missing = [f for f in required if not data.get(f)]
    if missing:
        return jsonify({"error": f"Missing required fields: {', '.join(missing)}"}), 400

    clean, errors = _validate_aircraft_row(data)
    if errors:
        return jsonify({"error": "Invalid aircraft fields.", "errors": errors}), 400
    data = clean
    museum_id = data.get("museum_id")
    if museum_id is not None:
        Museum.query.get_or_404(museum_id)
        if not _user_can_write_museum(museum_id):
            return jsonify({"error": "You do not have access to that museum."}), 403

    # Sanity check: refuse to create a duplicate. Identity is the uq_airframe
    # key (designation + tail + operator country) or a matching construction
    # number. Unknown tails and unknown operators never collide.
    tail = _normalize_tail_number(data.get("tail_number"))
    designation = join_designation(data["model"], data.get("variant"))
    dup = _find_aircraft_duplicate(
        data["model"], tail,
        variant=data.get("variant"),
        operator_country=data.get("operator_country"),
        manufacturer=data.get("manufacturer"),
        construction_number=data.get("construction_number"),
    )
    if dup:
        return jsonify({
            "error": (
                f"An aircraft matching '{designation}' / tail '{tail}' / "
                f"operator '{data.get('operator_country')}' already exists "
                f"(id={dup.id})."
            ),
            "existing_id": dup.id,
        }), 409

    aircraft = Aircraft(
        tail_number=tail,
        model_name=data.get("model_name"),
        aircraft_name=data.get("aircraft_name"),
        manufacturer=data["manufacturer"],
        model=data["model"],
        variant=data.get("variant"),
        construction_number=data.get("construction_number"),
        operator_country=data.get("operator_country"),
        aircraft_type=data.get("aircraft_type", "fixed_wing"),
        wing_type=data.get("wing_type") or None,
        military_civilian=data.get("military_civilian", "military"),
        role_type=data.get("role_type") or None,
        year_built=data.get("year_built"),
        description=data.get("description"),
    )
    db.session.add(aircraft)
    db.session.flush()

    # Add aliases if provided
    for alias_str in data.get("aliases", []):
        alias_str = alias_str.strip()
        if alias_str:
            db.session.add(AircraftAlias(aircraft_id=aircraft.id, alias=alias_str))

    # Optionally link to a museum right away
    if museum_id:
        museum = Museum.query.get(museum_id)
        if museum:
            status = data.get("display_status", "on_display")
            if status not in _DISPLAY_STATUS_VALUES:
                return jsonify({
                    "error": "Invalid display_status",
                    "message": f"must be one of {sorted(_DISPLAY_STATUS_VALUES)}",
                }), 400
            link = AircraftMuseum(
                aircraft_id=aircraft.id,
                museum_id=museum.id,
                display_status=status,
            )
            db.session.add(link)

    _increment_contribution()
    db.session.commit()
    user = _get_effective_user()
    change_log.info(f"AIRCRAFT_CREATE id={aircraft.id} model={aircraft.model} by={user.username}")
    return jsonify(aircraft.to_dict()), 201


@app.route("/api/v1/aircraft/<int:aircraft_id>", methods=["PUT", "PATCH"])
@api_auth_required("readwrite")
@catalog_fields(Aircraft)
def api_update_aircraft(aircraft_id):
    """Update an existing aircraft record. Include 'aliases' array to replace all aliases."""
    aircraft = Aircraft.query.get_or_404(aircraft_id)
    data = request.get_json() or {}

    clean, errors = _validate_aircraft_row({**aircraft.to_dict(), **data})
    if errors:
        return jsonify({"error": "Invalid aircraft fields.", "errors": errors}), 400
    data = {field: clean[field] for field in data if field in clean}

    # Pre-flight uniqueness check: figure out what the uq_airframe key would
    # be after this update and reject if it would clash with another row.
    # Every component can be edited, so every one has to be resolved here.
    def _after(field):
        return data[field] if field in data and data[field] else getattr(aircraft, field)

    new_model = _after("model")
    new_variant = data["variant"] if "variant" in data else aircraft.variant
    new_country = (data["operator_country"] if "operator_country" in data
                   else aircraft.operator_country)
    new_cn = (data["construction_number"] if "construction_number" in data
              else aircraft.construction_number)
    new_tail = (
        _normalize_tail_number(data["tail_number"])
        if "tail_number" in data
        else aircraft.tail_number
    )
    dup = _find_aircraft_duplicate(
        new_model, new_tail, exclude_id=aircraft.id,
        variant=new_variant, operator_country=new_country,
        manufacturer=_after("manufacturer"), construction_number=new_cn,
    )
    if dup:
        return jsonify({
            "error": (
                f"Another aircraft (id={dup.id}) is already recorded as "
                f"'{join_designation(new_model, new_variant)}' / tail "
                f"'{new_tail}' / operator '{new_country}'."
            ),
            "existing_id": dup.id,
        }), 409

    for field in ["tail_number", "model_name", "aircraft_name",
                   "manufacturer", "model", "variant",
                   "construction_number", "operator_country",
                   "aircraft_type", "wing_type", "military_civilian", "role_type",
                   "year_built", "description"]:
        if field in data:
            if field == "tail_number":
                val = _normalize_tail_number(data[field])
            else:
                val = data[field] if data[field] else None  # treat empty string as None
            setattr(aircraft, field, val)
    # Replace aliases if provided
    if "aliases" in data:
        AircraftAlias.query.filter_by(aircraft_id=aircraft_id).delete()
        for alias_str in data["aliases"]:
            alias_str = alias_str.strip()
            if alias_str:
                db.session.add(AircraftAlias(aircraft_id=aircraft_id, alias=alias_str))
    _increment_contribution()
    db.session.commit()
    user = _get_effective_user()
    change_log.info(f"AIRCRAFT_UPDATE id={aircraft_id} by={user.username}")
    return jsonify(aircraft.to_dict())


@app.route("/api/v1/aircraft/<int:aircraft_id>", methods=["DELETE"])
@api_auth_required("admin")
def api_delete_aircraft(aircraft_id):
    """Delete an aircraft record (admin only)."""
    aircraft = Aircraft.query.get_or_404(aircraft_id)
    db.session.delete(aircraft)
    _increment_contribution()
    db.session.commit()
    user = _get_effective_user()
    change_log.info(f"AIRCRAFT_DELETE id={aircraft_id} by={user.username}")
    return jsonify({"deleted": True, "id": aircraft_id})


# ── Museum CRUD ──

@app.route("/api/v1/museums", methods=["POST"])
@api_auth_required("readwrite")
@catalog_fields(Museum)
def api_create_museum():
    """Create a new museum record.

    Required: name, city, country, region.
    Optional: state_province, postal_code, address, website, latitude, longitude.
    """
    data = request.get_json() or {}
    required = ["name", "city", "country", "region"]
    missing = [f for f in required if not isinstance(data.get(f), str) or not data[f].strip()]
    if missing:
        return jsonify({"error": f"Missing required fields: {', '.join(missing)}"}), 400

    data, errors = _validate_museum_row(data)
    if errors:
        return jsonify({"error": "Invalid museum fields.", "errors": errors}), 400

    museum = Museum(
        name=data["name"],
        city=data["city"],
        state_province=data.get("state_province"),
        country=data["country"],
        postal_code=data.get("postal_code"),
        region=data["region"],
        address=data.get("address"),
        website=data.get("website"),
        access_type=data.get("access_type") or _ACCESS_TYPE_DEFAULT,
        latitude=data.get("latitude"),
        longitude=data.get("longitude"),
    )
    db.session.add(museum)
    _increment_contribution()
    db.session.commit()
    user = _get_effective_user()
    change_log.info(f"MUSEUM_CREATE id={museum.id} name={museum.name} by={user.username}")
    return jsonify(museum.to_dict()), 201


@app.route("/api/v1/museums/<int:museum_id>", methods=["PUT", "PATCH"])
@api_auth_required("readwrite")
@catalog_fields(Museum)
def api_update_museum(museum_id):
    """Update an existing museum record. Scoped users can only edit assigned museums."""
    museum = Museum.query.get_or_404(museum_id)

    # Scope check
    user = _get_effective_user()
    if not user.can_access_museum(museum):
        return jsonify({"error": "You do not have access to this museum."}), 403

    data = request.get_json() or {}
    if "country" in data and (not isinstance(data["country"], str) or not data["country"].strip()):
        return jsonify({"error": "Country cannot be empty."}), 400
    merged = {**museum.to_dict(), **data}
    if "website" not in data:
        # Only judge the website when this request is changing it. A legacy
        # value that would fail today must not block an unrelated edit.
        merged["website"] = None
    clean, errors = _validate_museum_row(merged)
    if errors:
        return jsonify({"error": "Invalid museum fields.", "errors": errors}), 400
    data = {field: clean[field] for field in data if field in clean}
    for field in ["name", "city", "state_province", "country", "postal_code", "region",
                   "address", "website", "access_type", "latitude", "longitude"]:
        if field in data:
            setattr(museum, field, data[field])
    _increment_contribution()
    db.session.commit()
    change_log.info(f"MUSEUM_UPDATE id={museum_id} by={user.username}")
    return jsonify(museum.to_dict())


@app.route("/api/v1/museums/<int:museum_id>", methods=["DELETE"])
@api_auth_required("admin")
def api_delete_museum(museum_id):
    """Delete a museum record (admin only)."""
    museum = Museum.query.get_or_404(museum_id)
    db.session.delete(museum)
    _increment_contribution()
    db.session.commit()
    user = _get_effective_user()
    change_log.info(f"MUSEUM_DELETE id={museum_id} by={user.username}")
    return jsonify({"deleted": True, "id": museum_id})


# ── Exhibit links ──

# Sortable columns for the flat exhibits list. Same whitelist pattern as
# _AIRCRAFT_SORT_COLUMNS — keeps "?sort_by=password_hash"-style probes from
# reaching a column we never meant to order by.
_EXHIBIT_SORT_COLUMNS = {
    "id":       lambda: AircraftMuseum.id,
    "aircraft": lambda: Aircraft.full_designation,
    "museum":   lambda: Museum.name,
    "status":   lambda: AircraftMuseum.display_status,
}


@app.route("/api/v1/exhibits", methods=["GET"])
@limiter.limit("60 per minute")
def api_list_exhibits():
    """Flat list of every aircraft-museum link.

    The /admin/exhibits overview needs one row per exhibit across the whole
    dataset. The per-aircraft and per-museum detail endpoints can't serve
    that without N round-trips, so this joins all three tables and returns
    the assembled rows directly.

    Query params
        q         case-insensitive filter on aircraft designation / name /
                  manufacturer / tail number, or museum name / city
        sort_by   one of: id, aircraft, museum, status
        sort_dir  asc (default) | desc

    Not paginated: the overview detects duplicates client-side, which needs
    the whole set in hand. One row per exhibit keeps the payload small.
    """
    q = request.args.get("q", "").strip()
    query = (
        AircraftMuseum.query
        .join(AircraftMuseum.aircraft)
        .join(AircraftMuseum.museum)
        # contains_eager: the joins above already pulled aircraft + museum,
        # so populate the relationships from them instead of re-querying
        # (which would be an N+1 once to_dict() touches each link).
        .options(
            contains_eager(AircraftMuseum.aircraft).joinedload(Aircraft.aliases),
            contains_eager(AircraftMuseum.museum),
        )
    )
    if q:
        like = f"%{q}%"
        query = query.filter(or_(
            Aircraft.full_designation.ilike(like),
            Aircraft.model.ilike(like),
            Aircraft.model_name.ilike(like),
            Aircraft.aircraft_name.ilike(like),
            Aircraft.manufacturer.ilike(like),
            Aircraft.tail_number.ilike(like),
            Museum.name.ilike(like),
            Museum.city.ilike(like),
        ))
    query = _apply_sort(
        query, _EXHIBIT_SORT_COLUMNS,
        default_order=(Museum.name, Aircraft.full_designation),
    )
    links = query.all()
    return jsonify({
        "results": [lnk.to_dict() for lnk in links],
        "total": len(links),
    })


@app.route("/api/v1/exhibits", methods=["POST"])
@api_auth_required("readwrite")
@catalog_fields(AircraftMuseum)
def api_create_exhibit():
    """Link an aircraft to a museum. Scoped users can only link to assigned museums."""
    data = request.get_json() or {}
    if not data.get("aircraft_id") or not data.get("museum_id"):
        return jsonify({"error": "Both 'aircraft_id' and 'museum_id' are required."}), 400

    errors = []
    for field in ("aircraft_id", "museum_id"):
        data[field] = _coerce_int(data[field], field, errors)
    if errors:
        return jsonify({"error": "Invalid exhibit IDs.", "errors": errors}), 400
    Aircraft.query.get_or_404(data["aircraft_id"])
    Museum.query.get_or_404(data["museum_id"])

    # Scope check
    if not _user_can_write_museum(int(data["museum_id"])):
        return jsonify({"error": "You do not have access to that museum."}), 403
    if AircraftMuseum.query.filter_by(aircraft_id=data['aircraft_id'], museum_id=data['museum_id']).first():
        return jsonify(error='This aircraft is already linked to this museum.'), 409

    status = data.get("display_status", "on_display")
    if not isinstance(status, str) or status not in _DISPLAY_STATUS_VALUES:
        return jsonify({
            "error": "Invalid display_status",
            "message": f"must be one of {sorted(_DISPLAY_STATUS_VALUES)}",
        }), 400
    if data.get("notes") is not None and not isinstance(data["notes"], str):
        return jsonify({"error": "notes must be text."}), 400

    link = AircraftMuseum(
        aircraft_id=data["aircraft_id"],
        museum_id=data["museum_id"],
        display_status=status,
        notes=data.get("notes"),
    )
    db.session.add(link)
    _increment_contribution()
    db.session.commit()
    user = _get_effective_user()
    change_log.info(f"EXHIBIT_CREATE aircraft={data['aircraft_id']} museum={data['museum_id']} by={user.username}")
    return jsonify(link.to_dict()), 201


@app.route("/api/v1/exhibits/<int:link_id>", methods=["PUT", "PATCH"])
@api_auth_required("readwrite")
@catalog_fields(AircraftMuseum)
def api_update_exhibit(link_id):
    """Update an exhibit link (status, notes)."""
    link = AircraftMuseum.query.get_or_404(link_id)

    # Scope check
    if not _user_can_write_museum(link.museum_id):
        return jsonify({"error": "You do not have access to this museum."}), 403

    data = request.get_json() or {}
    for field in ("aircraft_id", "museum_id"):
        if field in data and _coerce_int(data[field], field, []) != getattr(link, field):
            return jsonify({"error": f"{field} cannot change on an existing exhibit."}), 400
    if "display_status" in data and (not isinstance(data["display_status"], str) or data["display_status"] not in _DISPLAY_STATUS_VALUES):
        return jsonify({
            "error": "Invalid display_status",
            "message": f"must be one of {sorted(_DISPLAY_STATUS_VALUES)}",
        }), 400
    if data.get("notes") is not None and not isinstance(data["notes"], str):
        return jsonify({"error": "notes must be text."}), 400
    for field in ["display_status", "notes"]:
        if field in data:
            setattr(link, field, data[field])
    _increment_contribution()
    db.session.commit()
    user = _get_effective_user()
    change_log.info(f"EXHIBIT_UPDATE id={link_id} by={user.username}")
    return jsonify(link.to_dict())


@app.route("/api/v1/exhibits/<int:link_id>", methods=["DELETE"])
@api_auth_required("admin")
def api_delete_exhibit(link_id):
    """Remove an exhibit link (admin only)."""
    link = AircraftMuseum.query.get_or_404(link_id)
    db.session.delete(link)
    _increment_contribution()
    db.session.commit()
    user = _get_effective_user()
    change_log.info(f"EXHIBIT_DELETE id={link_id} by={user.username}")
    return jsonify({"deleted": True, "id": link_id})


# ── Aviation facts ──

def _fact_or_404(fact_id):
    return AircraftFact.query.get_or_404(fact_id)


def _validate_fact_payload(data, require_text=True):
    """Return (clean, error_response). Shared by POST and PUT."""
    errors = _catalog_payload_errors(data, AircraftFact)
    if errors:
        return None, (jsonify(error='Invalid fact fields.', errors=errors), 400)
    url_error = http_url_error((data.get("source_url") or "").strip(), "source_url")
    if url_error:
        return None, (jsonify({"error": url_error}), 400)
    text = (data.get("fact") or "").strip()
    if require_text and not text:
        return None, (jsonify({"error": "'fact' is required and cannot be empty."}), 400)
    if text and len(text) > 5000:
        return None, (jsonify({"error": "'fact' is limited to 5000 characters."}), 400)

    aircraft_id = data.get("aircraft_id")
    if aircraft_id not in (None, ""):
        id_errors = []
        aircraft_id = _coerce_int(aircraft_id, 'aircraft_id', id_errors)
        if id_errors or aircraft_id is None or aircraft_id < 1:
            return None, (jsonify({"error": "'aircraft_id' must be an integer."}), 400)
        if Aircraft.query.get(aircraft_id) is None:
            return None, (jsonify({"error": f"No aircraft with id={aircraft_id}."}), 404)
    else:
        aircraft_id = None

    designations = data.get("designations")
    if isinstance(designations, list):
        if not all(isinstance(d, str) for d in designations):
            return None, (jsonify({"error": "'designations' must be text."}), 400)
        designations = ", ".join(designations)
    if designations is not None and not isinstance(designations, str):
        return None, (jsonify({"error": "'designations' must be text or a list of text."}), 400)
    names = split_designations(designations)
    if any(len(n) > 50 for n in names):
        return None, (jsonify({"error": "Each designation is limited to 50 characters."}), 400)
    designations = ", ".join(names) or None
    if designations and len(designations) > 255:
        return None, (jsonify({"error": "'designations' is limited to 255 characters."}), 400)

    return {
        "fact": text,
        "source_url": (data.get("source_url") or "").strip() or None,
        "aircraft_id": aircraft_id,
        "designations": designations,
    }, None


@app.route("/api/v1/facts")
def api_list_facts():
    """List facts. Public; ?include_inactive adds hidden facts for staff only.

    ``?aircraft_id=`` filters to facts about one airframe — that's what the
    aircraft detail page uses.
    """
    q = AircraftFact.query.options(joinedload(AircraftFact.aircraft))
    # Hidden facts are hidden from the public; only staff may ask for them.
    wants_inactive = request.args.get("include_inactive", "").lower() in ("1", "true", "yes")
    if not (wants_inactive and _caller_is_staff()):
        q = q.filter(AircraftFact.is_active.is_(True))
    aircraft_id = request.args.get("aircraft_id", type=int)
    if aircraft_id:
        q = q.filter(AircraftFact.aircraft_id == aircraft_id)
    facts = q.order_by(AircraftFact.id.desc()).all()
    return jsonify({"results": _facts_dicts(facts), "total": len(facts)})


@app.route("/api/v1/facts/random")
def api_random_fact():
    """One random active fact.

    Ordering by RAND()/RANDOM() keeps the work in the database instead of
    loading every fact to pick one. ``func.random()`` renders correctly on
    both SQLite (tests) and MySQL (production), so this needs no dialect
    branch.
    """
    q = AircraftFact.query.filter(AircraftFact.is_active.is_(True))
    aircraft_id = request.args.get("aircraft_id", type=int)
    if aircraft_id:
        q = q.filter(AircraftFact.aircraft_id == aircraft_id)
    fact = q.order_by(func.random()).first()
    if fact is None:
        return jsonify({"error": "No facts available."}), 404
    return jsonify(_fact_dict(fact))


@app.route("/api/v1/facts", methods=["POST"])
@api_auth_required("readwrite")
@catalog_fields(AircraftFact)
def api_create_fact():
    """Add a fact. Optionally attach it to an aircraft via aircraft_id."""
    clean, err = _validate_fact_payload(request.get_json() or {})
    if err:
        return err
    user = _get_effective_user()
    fact = AircraftFact(**clean, created_by=user.id if user else None)
    db.session.add(fact)
    _increment_contribution()
    db.session.commit()
    change_log.info(f"FACT_CREATE id={fact.id} by={user.username}")
    return jsonify(_fact_dict(fact)), 201


@app.route("/api/v1/facts/<int:fact_id>", methods=["PUT", "PATCH"])
@api_auth_required("readwrite")
@catalog_fields(AircraftFact)
def api_update_fact(fact_id):
    """Update a fact's text, source, aircraft link, or active flag."""
    fact = _fact_or_404(fact_id)
    data = request.get_json() or {}
    if "is_active" in data and not isinstance(data["is_active"], bool):
        return jsonify({"error": "is_active must be a JSON boolean."}), 400
    clean, err = _validate_fact_payload(data, require_text="fact" in data)
    if err:
        return err
    if "fact" in data:
        fact.fact = clean["fact"]
    if "source_url" in data:
        fact.source_url = clean["source_url"]
    if "aircraft_id" in data:
        fact.aircraft_id = clean["aircraft_id"]
    if "designations" in data:
        fact.designations = clean["designations"]
    if "is_active" in data:
        fact.is_active = bool(data["is_active"])
    _increment_contribution()
    db.session.commit()
    user = _get_effective_user()
    change_log.info(f"FACT_UPDATE id={fact_id} by={user.username}")
    return jsonify(_fact_dict(fact))


@app.route("/api/v1/facts/<int:fact_id>", methods=["DELETE"])
@api_auth_required("admin")
def api_delete_fact(fact_id):
    """Delete a fact outright. To hide one instead, PATCH is_active=false."""
    fact = _fact_or_404(fact_id)
    db.session.delete(fact)
    _increment_contribution()
    db.session.commit()
    user = _get_effective_user()
    change_log.info(f"FACT_DELETE id={fact_id} by={user.username}")
    return jsonify({"deleted": True, "id": fact_id})


# ── Aircraft templates ──

# Fields that a template can set on a fresh aircraft when used to prefill the
# admin create form. Kept as a module-level tuple so the client and server
# agree on the shape and we don't scatter the list of names across files.
_TEMPLATE_FIELDS = (
    "name", "manufacturer", "model", "variant", "model_name",
    "aircraft_type", "wing_type", "military_civilian", "role_type", "description",
)


def _json_shape_error(data, text_fields, alias_field="aliases"):
    """Message when a text field holds a non-string, or the alias list is not
    a list of strings; None when the shapes are fine. Handlers below call
    .strip() on these values, so a number or object there used to surface as
    a 500 instead of a 400."""
    for field in text_fields:
        if data.get(field) is not None and not isinstance(data[field], str):
            return f"{field} must be text."
    if alias_field and alias_field in data:
        aliases = data[alias_field]
        if not isinstance(aliases, list) or not all(isinstance(a, str) for a in aliases):
            return f"{alias_field} must be a list of text values."
    return None


@app.route("/api/v1/templates")
def api_template_list():
    """Public: list all aircraft templates, alphabetized by name. Supports
    an optional ``q`` query that fuzzy-matches name / manufacturer / model."""
    q = request.args.get("q", "").strip()
    query = AircraftTemplate.query
    if q:
        like = f"%{q}%"
        query = query.filter(or_(
            AircraftTemplate.name.ilike(like),
            AircraftTemplate.manufacturer.ilike(like),
            AircraftTemplate.model.ilike(like),
            AircraftTemplate.model_name.ilike(like),
        ))
    templates = query.order_by(AircraftTemplate.name).all()
    return jsonify([t.to_dict() for t in templates])


@app.route("/api/v1/templates/<int:template_id>")
def api_template_detail(template_id):
    """Public: single template with its aliases."""
    t = AircraftTemplate.query.get_or_404(template_id)
    return jsonify(t.to_dict())


@app.route("/api/v1/templates", methods=["POST"])
@api_auth_required("readwrite")
@catalog_fields(AircraftTemplate)
def api_create_template():
    """Create a new aircraft template.

    Required: name, manufacturer, model.
    Optional: variant, model_name, aircraft_type, wing_type,
              military_civilian, role_type, description, aliases[].
    """
    data = request.get_json() or {}
    shape_error = _json_shape_error(data, _TEMPLATE_FIELDS)
    if shape_error:
        return jsonify({"error": shape_error}), 400
    name = (data.get('name') or '').strip()
    missing = [f for f in ("name", "manufacturer", "model") if not (data.get(f) or '').strip()]
    if missing:
        return jsonify({"error": f"Missing required fields: {', '.join(missing)}"}), 400
    clean, errors = _validate_aircraft_row(data)
    if errors:
        return jsonify(error='Template name, manufacturer, and model must be valid.', errors=errors), 400
    if AircraftTemplate.query.filter_by(name=name).first():
        return jsonify(error=f"A template named '{name}' already exists."), 409
    t = AircraftTemplate(name=name, **{f: clean[f] for f in _TEMPLATE_FIELDS if f != 'name'})
    t.aliases = [AircraftTemplateAlias(alias=value) for value in clean['aliases']]
    db.session.add(t)

    _increment_contribution()
    db.session.commit()
    user = _get_effective_user()
    change_log.info(f"TEMPLATE_CREATE id={t.id} name={t.name} by={user.username}")
    return jsonify(t.to_dict()), 201


@app.route("/api/v1/templates/<int:template_id>", methods=["PUT", "PATCH"])
@api_auth_required("readwrite")
@catalog_fields(AircraftTemplate)
def api_update_template(template_id):
    """Update a template. Include 'aliases' to replace the full alias set."""
    t = AircraftTemplate.query.get_or_404(template_id)
    data = request.get_json() or {}
    shape_error = _json_shape_error(data, _TEMPLATE_FIELDS)
    if shape_error:
        return jsonify({"error": shape_error}), 400

    merged = {**t.to_dict(), **data}
    name = (merged.get('name') or '').strip()
    clean, errors = _validate_aircraft_row(merged)
    if not name or errors:
        return jsonify(error='Template name, manufacturer, and model must be valid.', errors=errors), 400
    if AircraftTemplate.query.filter(AircraftTemplate.name == name, AircraftTemplate.id != template_id).first():
        return jsonify(error=f"A template named '{name}' already exists."), 409
    t.name = name
    for field in _TEMPLATE_FIELDS:
        if field != 'name':
            setattr(t, field, clean[field])
    if 'aliases' in data:
        t.aliases = [AircraftTemplateAlias(alias=value) for value in clean['aliases']]

    _increment_contribution()
    db.session.commit()
    user = _get_effective_user()
    change_log.info(f"TEMPLATE_UPDATE id={template_id} by={user.username}")
    return jsonify(t.to_dict())


@app.route("/api/v1/templates/<int:template_id>", methods=["DELETE"])
@api_auth_required("admin")
def api_delete_template(template_id):
    """Delete a template (admin only). Does not touch aircraft that were
    originally created from this template — once an Aircraft exists it has
    its own copy of the type fields."""
    t = AircraftTemplate.query.get_or_404(template_id)
    name = t.name
    db.session.delete(t)
    _increment_contribution()
    db.session.commit()
    user = _get_effective_user()
    change_log.info(f"TEMPLATE_DELETE id={template_id} name={name} by={user.username}")
    return jsonify({"deleted": True, "id": template_id})


# ── Aircraft types (shared, inherited type information) ──

def _caller_is_staff():
    """True when the caller is a manager or above, by API key or by web
    session. For public endpoints that show a little more to staff: they
    carry no auth decorator, so nothing has resolved the caller yet."""
    user = None
    if request.headers.get("Authorization"):
        # Any key of a staff account reads drafts, read-only keys included:
        # reading a draft is a read. Pinned by test_security_review_nov2026
        # (TestHiddenContent.test_manager_api_key_sees_draft_types).
        user, _ = _get_api_user()
    elif current_user.is_authenticated:
        user = current_user
    return bool(user and user.is_manager)


def _can_see_unpublished_types():
    """Unpublished types are drafts, visible to staff only. "Any signed-in
    account" used to be the bar, but registration is open, so that put every
    draft one sign-up away from the public. Explicit credentials never fall
    back to the session: a bad Bearer key sees what the public sees."""
    return _caller_is_staff()


# Fields an API caller may set on a type. model/variant are handled
# separately because changing either has to resync match_key, and match_key
# / slug are derived rather than accepted from the client.
_AIRCRAFT_TYPE_FIELDS = (
    "display_name", "manufacturer", "manufacturer_scope", "model_name", "also_built_by",
    "origin_country", "description", "aircraft_type", "role_type",
    "wing_type", "military_civilian", "first_flight_year", "introduced_year",
    "retired_year", "number_built", "spec_basis", "crew", "engines", "length_m",
    "wingspan_m", "height_m", "max_speed_kmh", "range_km", "ceiling_m",
    "source_name", "source_url", "wikipedia_url", "is_published",
)

_AIRCRAFT_TYPE_INT_FIELDS = (
    "first_flight_year", "introduced_year", "retired_year", "number_built",
    "max_speed_kmh", "range_km", "ceiling_m",
)
_AIRCRAFT_TYPE_DECIMAL_FIELDS = ("length_m", "wingspan_m", "height_m")
# Keys the type handlers call .strip() on before _coerce_type_payload runs.
_AIRCRAFT_TYPE_TEXT_KEYS = ("model", "variant", "display_name", "description",
                            "manufacturer_scope")


def _type_slug(model, variant=None):
    """URL slug for a designation: "T-33" + "A" -> "t-33a"."""
    text = join_designation((model or "").strip(), (variant or "").strip())
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug or None


def _unique_type_slug(model, variant=None, exclude_id=None, scope=None):
    """_type_slug, disambiguated by scope and then by a numeric suffix.

    Two records can now share a designation when they are scoped to
    different manufacturers, so the scope goes into the slug first — that
    yields the readable "s-2-grumman" and "s-2-pitts" rather than
    "s-2" and "s-2-2". The numeric suffix stays as the backstop for the
    cases the scope does not separate, such as "F-4 C" and "F-4C"
    normalizing to the same string.
    """
    base = _type_slug(model, variant)
    # A "|" scope lists alternative builders; the first one names the slug
    # ("buccaneer-blackburn", not "buccaneer-blackburn-hawker-siddeley").
    first = (scope or "").split("|")[0].strip()
    if base and first:
        base = f"{base}-{re.sub(r'[^a-z0-9]+', '-', first.lower()).strip('-')}"
    if not base:
        return None
    candidate, n = base, 1
    while True:
        q = AircraftType.query.filter_by(slug=candidate)
        if exclude_id is not None:
            q = q.filter(AircraftType.id != exclude_id)
        if not q.first():
            return candidate
        n += 1
        candidate = f"{base}-{n}"


_TYPE_ENUM_FIELDS = {
    "aircraft_type": _AIRCRAFT_TYPE_VALUES,
    "wing_type": _WING_TYPE_VALUES,
    "military_civilian": _MILITARY_CIVILIAN_VALUES,
}


def _coerce_type_payload(data):
    """Normalize numeric fields from JSON. Returns (values, error)."""
    values = {}
    for field in _AIRCRAFT_TYPE_FIELDS:
        if field not in data:
            continue
        raw = data[field]
        if field == "is_published":
            if not isinstance(raw, bool):
                return None, 'is_published must be a JSON boolean.'
            values[field] = raw
            continue
        if raw in ("", None):
            values[field] = None
            continue
        if field in _AIRCRAFT_TYPE_INT_FIELDS:
            try:
                values[field] = int(str(raw).strip())
                if not 0 <= values[field] <= 2147483647:
                    raise ValueError()
            except (TypeError, ValueError, OverflowError):
                return None, f"{field} must be a whole number."
        elif field in _AIRCRAFT_TYPE_DECIMAL_FIELDS:
            try:
                values[field] = float(raw)
                if isinstance(raw, bool) or not isfinite(values[field]) or not 0 <= values[field] <= 9999.99:
                    raise ValueError()
            except (TypeError, ValueError, OverflowError):
                return None, f"{field} must be a number."
        elif field in _TYPE_ENUM_FIELDS:
            # The schema columns are ENUMs. MariaDB in strict mode rejects an
            # unknown value at flush time with a 500 (SQLite stores anything),
            # so refuse it here with a 400 that names the allowed values.
            value = str(raw).strip()
            if value not in _TYPE_ENUM_FIELDS[field]:
                allowed = ", ".join(sorted(_TYPE_ENUM_FIELDS[field]))
                return None, f"{field} must be one of: {allowed}."
            values[field] = value
        elif field == "origin_country":
            code = str(raw).strip().upper()
            if len(code) != 2 or not code.isalpha():
                return None, "origin_country must be a two-letter ISO 3166-1 code."
            values[field] = code
        else:
            if isinstance(raw, (dict, list, bool)):
                return None, f"{field} must be text."
            values[field] = str(raw).strip() or None
            if field in ("source_url", "wikipedia_url"):
                url_error = http_url_error(values[field], field)
                if url_error:
                    return None, url_error
    return values, None


def _apply_type_aliases(t, raw):
    """Replace a type's alias set from an API payload. Returns an error
    string, or None.

    Replace rather than merge, matching how aircraft aliases already behave
    on this API: a caller that sends the list owns the list, so removing an
    alias is a PATCH with it left out rather than a second endpoint.

    Accepts plain strings ("AT-6") or objects
    ({"designation": "204", "manufacturer_scope": "Bell"}). A bare-number
    alias without a scope is refused outright -- "204" unscoped would
    silently attach the UH-1 write-up to every airframe in the collection
    whose model is spelled 204, and that failure is invisible on the page
    that suffers it.
    """
    if not isinstance(raw, list):
        return "aliases must be a list."
    if len(raw) > 500:
        return 'At most 500 aliases are allowed.'
    parsed = []
    seen = set()
    for entry in raw:
        if isinstance(entry, str):
            designation, scope = entry.strip(), ""
        elif isinstance(entry, dict):
            if model_text_errors(entry, AircraftTypeAlias):
                return 'Alias designation and scope must be bounded text.'
            designation = (entry.get("designation") or "").strip()
            scope = (entry.get("manufacturer_scope") or "").strip()
        else:
            return "each alias must be a string or an object with a designation."
        if len(designation) > 100 or len(scope) > 100:
            return 'Alias designation and scope must be at most 100 characters.'
        key = type_match_key(designation)
        if not key:
            return "each alias needs a designation with at least one letter or digit."
        if key.isdigit() and not scope:
            return (f"alias '{designation}' is a bare number and needs a "
                    f"manufacturer_scope, or it will match unrelated aircraft.")
        if (key, scope) in seen:
            continue
        seen.add((key, scope))
        parsed.append((designation, key, scope))

    # An alias may not shadow a real type, nor another type's alias. Both
    # would leave resolution picking between two answers for one string.
    for designation, key, scope in parsed:
        clash = AircraftType.query.filter_by(match_key=key,
                                             manufacturer_scope=scope).first()
        if clash and clash.id != t.id:
            return (f"alias '{designation}' is already a type of its own "
                    f"(id {clash.id}, {clash.display_name}).")
        owned = AircraftTypeAlias.query.filter_by(match_key=key,
                                                  manufacturer_scope=scope).first()
        if owned and owned.type_id != t.id:
            return (f"alias '{designation}' already points at type "
                    f"{owned.type_id}.")

    t.aliases.clear()
    db.session.flush()
    for designation, key, scope in parsed:
        a = AircraftTypeAlias(designation=designation, match_key=key,
                              manufacturer_scope=scope)
        t.aliases.append(a)
    return None


def _count_inheriting_airframes(t):
    """How many airframes currently inherit this type's write-up.

    The match is normalized (punctuation and case dropped), which no index
    can express, so this narrows on the indexed `model` column first and
    settles the rest in Python. That candidate set is small even for the
    worst case -- the largest model in the collection is UH-1 at ~700 rows
    -- and this runs on one admin detail view, never on a list or a public
    page. A more exact type must not steal the count: an airframe resolves
    to its variant record when one exists, so ask the resolver.
    """
    candidates = (
        Aircraft.query
        .with_entities(Aircraft.id, Aircraft.model, Aircraft.variant,
                       Aircraft.manufacturer)
        .filter(Aircraft.model.ilike(t.model))
        .all()
    )
    if not candidates:
        return 0
    # Resolve once per distinct designation+manufacturer rather than once per
    # airframe. Manufacturer is part of the key because a scoped type answers
    # differently for a Grumman S-2 than for a Pitts one.
    resolved = {}
    count = 0
    for _id, model, variant, manufacturer in candidates:
        key = (model, variant, manufacturer)
        if key not in resolved:
            winner = AircraftType.resolve_for(model, variant, manufacturer,
                                              published_only=False)
            resolved[key] = winner.id if winner else None
        if resolved[key] == t.id:
            count += 1
    return count


@app.route("/api/v1/aircraft-types")
def api_aircraft_type_list():
    """Public: list types. ``q`` fuzzy-matches designation / name /
    manufacturer. Unpublished types are admin-only, so an anonymous caller
    never sees a half-written write-up."""
    q = request.args.get("q", "").strip()
    query = AircraftType.query
    if not _can_see_unpublished_types():
        query = query.filter(AircraftType.is_published.is_(True))
    if q:
        like = f"%{q}%"
        clauses = [
            AircraftType.display_name.ilike(like),
            AircraftType.model.ilike(like),
            AircraftType.model_name.ilike(like),
            AircraftType.manufacturer.ilike(like),
        ]
        # A designation typed without punctuation ("mig21") should still
        # find the type — that is exactly what match_key is for.
        key = type_match_key(q)
        if key:
            clauses.append(AircraftType.match_key.like(f'{key}%'))
        query = query.filter(or_(*clauses))
    types = query.order_by(AircraftType.model, AircraftType.variant).all()
    return jsonify([t.to_dict() for t in types])


@app.route("/api/v1/aircraft-types/<int:type_id>")
def api_aircraft_type_detail(type_id):
    """Public: a single type, with the airframes that inherit from it."""
    t = AircraftType.query.get_or_404(type_id)
    if not t.is_published and not _can_see_unpublished_types():
        abort(404)
    payload = t.to_dict()
    payload["inherits_count"] = _count_inheriting_airframes(t)
    return jsonify(payload)


@app.route("/api/v1/aircraft-types/resolve")
def api_aircraft_type_resolve():
    """Public: what type would an airframe with this designation inherit?

    ``?model=T-33&variant=A``. This is the same call the detail page makes,
    exposed so the admin UI can show an editor which write-up a designation
    lands on before anything is saved.
    """
    model = request.args.get("model", "").strip()
    if not model:
        return jsonify({"error": "model is required"}), 400
    variant = request.args.get("variant", "").strip() or None
    # Optional, but a scoped type cannot be resolved without it -- so the
    # admin preview should always pass the manufacturer it has.
    manufacturer = request.args.get("manufacturer", "").strip() or None
    t, alias = AircraftType.resolve_detail_for(model, variant, manufacturer)
    return jsonify({
        "model": model,
        "variant": variant,
        "manufacturer": manufacturer,
        "match_key": type_match_key(model, variant),
        "resolved": t.to_dict() if t else None,
        "matched_on": (None if not t else ("base" if t.is_base_type else "variant")),
        # Which door it came in by. An editor checking why a CF-104 shows
        # the F-104 write-up needs to see the alias, not just the winner.
        "matched_via_alias": alias.to_dict() if alias else None,
        "scoped": bool(t and t.manufacturer_scope),
    })


@app.route("/api/v1/aircraft-types", methods=["POST"])
@api_auth_required("readwrite")
@catalog_fields(AircraftType)
def api_create_aircraft_type():
    """Create a type. Required: model, display_name, description.

    variant omitted = a base type, which is what most entries should be:
    one UH-1 write-up serves every UH-1 in the collection regardless of
    suffix, and a UH-1H record is only worth adding when the H genuinely
    needs its own text.
    """
    data = request.get_json() or {}
    shape_error = _json_shape_error(data, _AIRCRAFT_TYPE_TEXT_KEYS, alias_field=None)
    if shape_error:
        return jsonify({"error": shape_error}), 400
    model = (data.get("model") or "").strip()
    variant = (data.get("variant") or "").strip() or None
    missing = [f for f in ("model", "display_name", "description") if not (data.get(f) or "").strip()]
    if missing:
        return jsonify({"error": f"Missing required fields: {', '.join(missing)}"}), 400

    key = type_match_key(model, variant)
    if not key:
        return jsonify({"error": "model must contain at least one letter or digit."}), 400

    # Uniqueness is (designation, manufacturer_scope): a Grumman S-2 and a
    # Pitts S-2 are two legitimate records, two unscoped S-2s are not.
    scope = (data.get("manufacturer_scope") or "").strip()
    existing = AircraftType.query.filter_by(match_key=key, manufacturer_scope=scope).first()
    if existing:
        scope_note = f" scoped to {scope}" if scope else ""
        return jsonify({
            "error": f"A type for '{join_designation(model, variant)}'{scope_note} already "
                     f"exists (id {existing.id}, {existing.display_name}).",
            "existing_id": existing.id,
        }), 409

    values, err = _coerce_type_payload(data)
    if err:
        return jsonify({"error": err}), 400
    values["manufacturer_scope"] = scope

    t = AircraftType(model=model, variant=variant, match_key=key,
                     slug=_unique_type_slug(model, variant, scope=scope), **values)
    t.created_by = _get_effective_user().id
    db.session.add(t)
    if "aliases" in data:
        db.session.flush()
        err = _apply_type_aliases(t, data["aliases"])
        if err:
            db.session.rollback()
            return jsonify({"error": err}), 400
    _increment_contribution()
    db.session.commit()
    user = _get_effective_user()
    change_log.info(f"TYPE_CREATE id={t.id} key={t.match_key} by={user.username}")
    return jsonify(t.to_dict()), 201


@app.route("/api/v1/aircraft-types/<int:type_id>", methods=["PUT", "PATCH"])
@api_auth_required("readwrite")
@catalog_fields(AircraftType)
def api_update_aircraft_type(type_id):
    """Update a type. Changing model or variant resyncs match_key and slug,
    so the set of airframes inheriting this write-up moves with it."""
    t = AircraftType.query.get_or_404(type_id)
    data = request.get_json() or {}
    shape_error = _json_shape_error(data, _AIRCRAFT_TYPE_TEXT_KEYS, alias_field=None)
    if shape_error:
        return jsonify({"error": shape_error}), 400

    for field in ("display_name", "description"):
        if field in data and not (data[field] or "").strip():
            return jsonify({"error": f"{field} cannot be empty."}), 400

    redesignated = "manufacturer_scope" in data
    if "model" in data:
        model = (data["model"] or "").strip()
        if not model:
            return jsonify({"error": "model cannot be empty."}), 400
        t.model = model
        redesignated = True
    if "variant" in data:
        t.variant = (data["variant"] or "").strip() or None
        redesignated = True

    values, err = _coerce_type_payload(data)
    if err:
        return jsonify({"error": err}), 400
    if "manufacturer_scope" in values:
        values["manufacturer_scope"] = (values["manufacturer_scope"] or "").strip()
    for field, val in values.items():
        setattr(t, field, val)

    if redesignated:
        key = type_match_key(t.model, t.variant)
        if not key:
            return jsonify({"error": "model must contain at least one letter or digit."}), 400
        scope = (t.manufacturer_scope or "").strip()
        clash = AircraftType.query.filter(
            AircraftType.match_key == key,
            AircraftType.manufacturer_scope == scope,
            AircraftType.id != type_id,
        ).first()
        if clash:
            scope_note = f" scoped to {scope}" if scope else ""
            return jsonify({
                "error": f"A type for '{join_designation(t.model, t.variant)}'{scope_note} "
                         f"already exists (id {clash.id}).",
                "existing_id": clash.id,
            }), 409
        t.match_key = key
        t.manufacturer_scope = scope
        t.slug = _unique_type_slug(t.model, t.variant, exclude_id=type_id, scope=scope)

    if "aliases" in data:
        err = _apply_type_aliases(t, data["aliases"])
        if err:
            db.session.rollback()
            return jsonify({"error": err}), 400

    _increment_contribution()
    db.session.commit()
    user = _get_effective_user()
    change_log.info(f"TYPE_UPDATE id={type_id} key={t.match_key} by={user.username}")
    return jsonify(t.to_dict())


@app.route("/api/v1/aircraft-types/<int:type_id>", methods=["DELETE"])
@api_auth_required("admin")
def api_delete_aircraft_type(type_id):
    """Delete a type (admin only). No aircraft row is touched: airframes
    inherit by designation lookup, so they simply stop showing the type
    card. Unpublishing is the reversible way to do the same thing."""
    t = AircraftType.query.get_or_404(type_id)
    key = t.match_key
    db.session.delete(t)
    _increment_contribution()
    db.session.commit()
    user = _get_effective_user()
    change_log.info(f"TYPE_DELETE id={type_id} key={key} by={user.username}")
    return jsonify({"deleted": True, "id": type_id})


# ══════════════════════════════════════════════
# Sources and citations
# ══════════════════════════════════════════════
#
# /api/v1/sources is the registry; /api/v1/{aircraft,museums}/<id>/sources
# reads or replaces one record's citations; /api/v1/sources/bulk_cite
# replaces many records' citations in one transaction. Replacement rather
# than append is deliberate: the caller always sends the whole list, so a
# re-run converges instead of accumulating. See citations.py.

_BULK_CITE_MAX_RECORDS = 500


@app.route("/api/v1/sources")
def api_list_sources():
    """The source registry, with how many records cite each source.

    ?q= narrows to sources whose slug or name contains it (at most 20, best
    first) -- the editor's source lookup. The registry is 5,000+ rows, far
    too many to ship to a browser for an autocomplete.
    """
    q = (request.args.get("q") or "").strip()[:100]
    if q:
        like = f"%{q}%"
        hits = (Source.query
                .filter(or_(Source.slug.ilike(like), Source.name.ilike(like)))
                .order_by(func.length(Source.name), Source.name)
                .limit(20).all())
        return jsonify({"results": [s.to_dict() for s in hits], "total": len(hits)})
    counts = dict(
        db.session.query(AircraftCitation.source_id, func.count(AircraftCitation.id))
        .group_by(AircraftCitation.source_id).all()
    )
    mcounts = dict(
        db.session.query(MuseumCitation.source_id, func.count(MuseumCitation.id))
        .group_by(MuseumCitation.source_id).all()
    )
    out = []
    for src in Source.query.order_by(Source.name).all():
        d = src.to_dict()
        d["aircraft_citations"] = counts.get(src.id, 0)
        d["museum_citations"] = mcounts.get(src.id, 0)
        out.append(d)
    return jsonify({"results": out, "total": len(out)})


@app.route("/api/v1/sources", methods=["POST"])
@api_auth_required("admin")
def api_create_source():
    """Register a source. 409 (with the existing record) if the slug is taken."""
    clean, errors = cite.validate_source(request.get_json() or {})
    if errors:
        return jsonify({"error": "Invalid source.", "errors": errors}), 400
    existing = Source.query.filter_by(slug=clean["slug"]).first()
    if existing:
        return jsonify({"error": "Slug already registered.", "source": existing.to_dict()}), 409
    src = Source(**{k: v for k, v in clean.items() if v is not None})
    src.kind = src.kind or "other"
    db.session.add(src)
    db.session.commit()
    change_log.info(f"SOURCE_CREATE slug={src.slug} by={_get_effective_user().username}")
    return jsonify(src.to_dict()), 201


@app.route("/api/v1/sources/<int:source_id>", methods=["PUT", "PATCH"])
@api_auth_required("admin")
def api_update_source(source_id):
    src = Source.query.get_or_404(source_id)
    clean, errors = cite.validate_source(request.get_json() or {}, partial=True)
    if "slug" in clean and not clean["slug"]:
        errors.append("slug cannot be blank.")
    if "name" in clean and not clean["name"]:
        errors.append("name cannot be blank.")
    if errors:
        return jsonify({"error": "Invalid source.", "errors": errors}), 400
    if clean.get("slug") and clean["slug"] != src.slug:
        if Source.query.filter_by(slug=clean["slug"]).first():
            return jsonify({"error": "Slug already registered."}), 409
    for field, value in clean.items():
        setattr(src, field, value if field != "kind" else (value or "other"))
    db.session.commit()
    change_log.info(f"SOURCE_UPDATE id={src.id} by={_get_effective_user().username}")
    return jsonify(src.to_dict())


def _citations_response(record):
    return jsonify({"id": record.id, "sources": [c.to_dict() for c in cite.load_citations(record)]})


def _put_citations(record, kind):
    data = request.get_json(silent=True)
    items = data.get("sources") if isinstance(data, dict) else data
    rows, errors = cite.validate_citations(items, cite.SourceResolver())
    if errors:
        return jsonify({"error": "Invalid citations.", "errors": errors}), 400
    cite.replace_citations(record, rows)
    _increment_contribution()
    db.session.commit()
    db.session.refresh(record)
    change_log.info(f"CITATIONS_REPLACE {kind}={record.id} n={len(rows)} "
                    f"by={_get_effective_user().username}")
    return _citations_response(record)


@app.route("/api/v1/aircraft/<int:aircraft_id>/sources")
def api_aircraft_sources(aircraft_id):
    return _citations_response(Aircraft.query.get_or_404(aircraft_id))


@app.route("/api/v1/aircraft/<int:aircraft_id>/sources", methods=["PUT"])
@api_auth_required("readwrite")
def api_put_aircraft_sources(aircraft_id):
    """Replace this aircraft's citations with the list sent."""
    return _put_citations(Aircraft.query.get_or_404(aircraft_id), "aircraft")


@app.route("/api/v1/museums/<int:museum_id>/sources")
def api_museum_sources(museum_id):
    return _citations_response(Museum.query.get_or_404(museum_id))


@app.route("/api/v1/museums/<int:museum_id>/sources", methods=["PUT"])
@api_auth_required("readwrite")
def api_put_museum_sources(museum_id):
    """Replace this museum's citations with the list sent."""
    museum = Museum.query.get_or_404(museum_id)
    if not _get_effective_user().can_access_museum(museum):
        return jsonify({"error": "You do not have access to this museum."}), 403
    return _put_citations(museum, "museum")


@app.route("/api/v1/sources/bulk_cite", methods=["POST"])
@api_auth_required("admin")
@limiter.limit(lambda: Config.BULK_IMPORT_RATE_LIMIT)
def api_bulk_cite():
    """Replace citations on many records in one transaction.

    Body: {"aircraft": {"<id>": [citation, ...]}, "museums": {"<id>": [...]},
           "dry_run": false}

    All-or-nothing: any unknown record id or invalid citation rejects the
    whole call with a per-record error list and nothing written, so the
    caller fixes the batch and resends. Records not named are untouched.
    """
    data = request.get_json(silent=True) or {}
    dry_run = data.get("dry_run", False)
    if not isinstance(dry_run, bool):
        return jsonify({"error": "dry_run must be a JSON boolean."}), 400
    groups = {"aircraft": (Aircraft, data.get("aircraft", {})),
              "museums": (Museum, data.get("museums", {}))}
    errors = [
        {"group": group, "errors": ["must be an object keyed by id."]}
        for group, (_, payload) in groups.items()
        if not isinstance(payload, dict)
    ]
    if errors:
        return jsonify({"error": "Invalid batch; nothing written.", "errors": errors}), 400
    total = sum(len(payload) for _, payload in groups.values())
    if not total:
        return jsonify({"error": "Nothing to cite."}), 400
    if total > _BULK_CITE_MAX_RECORDS:
        return jsonify({"error": f"At most {_BULK_CITE_MAX_RECORDS} records per call."}), 400
    resolver = cite.SourceResolver()
    plan = []
    for group, (model, payload) in groups.items():
        items_by_id = {}
        for raw_id, items in payload.items():
            try:
                rid = int(raw_id)
            except ValueError:
                rid = 0
            if not 0 < rid <= 2_147_483_647:
                errors.append({"group": group, "id": raw_id,
                               "errors": ["id must be a positive 32-bit integer."]})
                continue
            if rid in items_by_id:
                errors.append({"group": group, "id": rid,
                               "errors": ["duplicate record id."]})
                continue
            items_by_id[rid] = items
        if not items_by_id:
            continue
        found = {r.id: r for r in model.query.filter(model.id.in_(list(items_by_id)))}
        for rid, items in items_by_id.items():
            if rid not in found:
                errors.append({"group": group, "id": rid, "errors": ["no such record."]})
                continue
            rows, errs = cite.validate_citations(items, resolver)
            if errs:
                errors.append({"group": group, "id": rid, "errors": errs})
                continue
            plan.append((found[rid], rows))
    if errors:
        return jsonify({"error": "Invalid batch; nothing written.", "errors": errors}), 400
    n = sum(len(rows) for _, rows in plan)
    if dry_run:
        return jsonify({"dry_run": True, "records": len(plan), "citations": n})
    for record, rows in plan:
        cite.replace_citations(record, rows)
    db.session.commit()
    change_log.info(f"CITATIONS_BULK records={len(plan)} citations={n} "
                    f"by={_get_effective_user().username}")
    return jsonify({"dry_run": False, "records": len(plan), "citations": n})


# ── Backward-compat write aliases ──

@app.route("/api/aircraft", methods=["POST"])
@api_auth_required("readwrite")
def create_aircraft_compat():
    return api_create_aircraft()

@app.route("/api/aircraft/<int:aid>", methods=["PUT"])
@api_auth_required("readwrite")
def update_aircraft_compat(aid):
    return api_update_aircraft(aid)

@app.route("/api/aircraft/<int:aid>", methods=["DELETE"])
@api_auth_required("admin")
def delete_aircraft_compat(aid):
    return api_delete_aircraft(aid)

@app.route("/api/museums", methods=["POST"])
@api_auth_required("readwrite")
def create_museum_compat():
    return api_create_museum()

@app.route("/api/museums/<int:mid>", methods=["PUT"])
@api_auth_required("readwrite")
def update_museum_compat(mid):
    return api_update_museum(mid)

@app.route("/api/museums/<int:mid>", methods=["DELETE"])
@api_auth_required("admin")
def delete_museum_compat(mid):
    return api_delete_museum(mid)

@app.route("/api/aircraft_museum", methods=["POST"])
@api_auth_required("readwrite")
def link_compat():
    return api_create_exhibit()

@app.route("/api/aircraft_museum/<int:lid>", methods=["DELETE"])
@api_auth_required("admin")
def unlink_compat(lid):
    return api_delete_exhibit(lid)


# ══════════════════════════════════════════════
# API: Key management (session-auth only)
# ══════════════════════════════════════════════

# One quota for both key-creation routes, counted per signed-in user, so the
# /users/<id>/keys alias cannot double API_KEY_RATE_LIMIT.
_key_creation_limit = limiter.shared_limit(
    lambda: Config.API_KEY_RATE_LIMIT, scope="key-creation",
    key_func=lambda: str(current_user.id),
)


def _new_key_options(data, user_id):
    """Validate the parts of a key request both creation routes share.

    Returns ((label, expires_at), None) or (None, error_response). The two
    routes had drifted: only one of them was rate limited or could set an
    expiry, and neither capped how many keys an account could hold.
    """
    label = data.get("label", "default")
    if not isinstance(label, str) or not label.strip() or len(label) > 100:
        return None, (jsonify({"error": "label must be text of at most 100 characters."}), 400)

    expires_at = None
    expires_in = data.get("expires_in_days")
    if expires_in is not None:
        bad = (jsonify({"error": "expires_in_days must be a positive integer."}), 400)
        if isinstance(expires_in, bool):
            return None, bad
        try:
            days = int(expires_in)
            if days < 1:
                return None, bad
            expires_at = datetime.now(timezone.utc) + timedelta(days=days)
        except (ValueError, TypeError, OverflowError):
            return None, bad

    active = ApiKey.query.filter_by(user_id=user_id, is_active=True).count()
    if active >= Config.API_KEY_MAX_ACTIVE:
        return None, (jsonify({
            "error": f"This account already has {active} active API keys "
                     f"(limit {Config.API_KEY_MAX_ACTIVE}). Revoke one first.",
        }), 400)
    return (label.strip(), expires_at), None


def _other_active_admins(user_id):
    """How many active admins exist besides ``user_id``."""
    return User.query.filter(
        User.role == "admin", User.is_active_user.is_(True), User.id != user_id
    ).count()


@app.route("/api/v1/keys", methods=["GET"])
@login_required
def api_list_keys():
    """List current user's API keys."""
    keys = ApiKey.query.filter_by(user_id=current_user.id).all()
    return jsonify([k.to_dict() for k in keys])


@app.route("/api/v1/keys", methods=["POST"])
@login_required
@_key_creation_limit
def api_create_key():
    """Generate a new API key for the current user.

    Optional ``expires_in_days``: set to a positive integer to auto-expire the
    key after that many days.  Omit or pass ``null`` for a key that never expires.
    """
    data = request.get_json() or {}
    permissions = data.get("permissions", "read")
    if permissions not in ("read", "readwrite", "admin"):
        return jsonify({"error": "permissions must be 'read', 'readwrite', or 'admin'."}), 400
    if permissions == "admin" and not current_user.is_data_admin:
        return jsonify({"error": "Only data admins can create admin-level keys."}), 403
    if permissions == "readwrite" and not current_user.is_manager:
        return jsonify({"error": "Your role cannot create readwrite keys."}), 403

    options, err = _new_key_options(data, current_user.id)
    if err:
        return err
    label, expires_at = options

    api_key, raw_key = ApiKey.generate(current_user.id, label=label, permissions=permissions, expires_at=expires_at)
    db.session.add(api_key)
    db.session.commit()
    auth_log.info(f"API_KEY_CREATE user={current_user.username} label={label} perms={permissions}")
    return jsonify({"key": raw_key, "id": api_key.id, "label": label, "permissions": permissions}), 201


@app.route("/api/v1/keys/<int:key_id>", methods=["DELETE"])
@login_required
def api_revoke_key(key_id):
    """Revoke (deactivate) an API key."""
    api_key = ApiKey.query.get_or_404(key_id)
    if api_key.user_id != current_user.id and not current_user.is_admin:
        abort(403)
    api_key.is_active = False
    db.session.commit()
    auth_log.info(f"API_KEY_REVOKE key_id={key_id} by={current_user.username}")
    return jsonify({"revoked": True, "id": key_id})


# ── Admin: manage keys for any user ──

@app.route("/api/v1/users/<int:user_id>/keys", methods=["GET"])
@login_required
def api_list_user_keys(user_id):
    """List API keys for a user. Admins can view any user; users can view their own."""
    if not current_user.is_admin and current_user.id != user_id:
        abort(403)
    User.query.get_or_404(user_id)
    keys = ApiKey.query.filter_by(user_id=user_id).all()
    return jsonify([k.to_dict() for k in keys])


@app.route("/api/v1/users/<int:user_id>/keys", methods=["POST"])
@login_required
@_key_creation_limit
def api_create_user_key(user_id):
    """Create an API key for a user. Admins can create for anyone; users can create for themselves.

    The key inherits the user's scope (museum/country assignments).
    Optional: label, permissions (read/readwrite/admin, default based on user role).
    """
    if not current_user.is_admin and current_user.id != user_id:
        abort(403)
    target_user = User.query.get_or_404(user_id)
    data = request.get_json() or {}
    options, err = _new_key_options(data, user_id)
    if err:
        return err
    label, expires_at = options

    # Default permissions based on user role
    # aircraft_admin gets admin-level keys (full data CRUD); only the strict
    # 'admin' role gets user-management endpoints, which API keys can't reach
    # anyway since those use the @admin_required (session) decorator.
    role_perm_map = {"admin": "admin", "aircraft_admin": "admin",
                     "manager": "readwrite", "viewer": "read"}
    permissions = data.get("permissions", role_perm_map.get(target_user.role, "read"))

    if permissions not in ("read", "readwrite", "admin"):
        return jsonify({"error": "permissions must be 'read', 'readwrite', or 'admin'."}), 400

    # Don't allow creating admin-level keys for users whose role doesn't
    # already imply admin-level data access. Both 'admin' and 'aircraft_admin'
    # qualify (they're the two data-admin roles).
    if permissions == "admin" and target_user.role not in ("admin", "aircraft_admin"):
        return jsonify({"error": "Cannot create admin-level keys for users without an admin-level role."}), 400

    # Don't allow readwrite keys for viewers
    if permissions == "readwrite" and target_user.role == "viewer":
        return jsonify({"error": "Cannot create readwrite keys for viewer users."}), 400

    api_key, raw_key = ApiKey.generate(user_id, label=label, permissions=permissions,
                                       expires_at=expires_at)
    db.session.add(api_key)
    db.session.commit()
    auth_log.info(f"API_KEY_CREATE for_user={target_user.username} label={label} perms={permissions} by={current_user.username}")
    return jsonify({
        "key": raw_key,
        "id": api_key.id,
        "user_id": user_id,
        "label": label,
        "permissions": permissions,
        "note": f"Key inherits {target_user.username}'s scope ({target_user.role} role).",
    }), 201


# ══════════════════════════════════════════════
# API: User management (admin only)
# ══════════════════════════════════════════════

@app.route("/api/v1/users", methods=["GET"])
@login_required
def api_list_users():
    """List all users. Admins see all; others see only themselves."""
    if current_user.is_admin:
        # Eager-load assignments + api_keys because to_dict() needs them for
        # every row. Without this we'd fire 3 queries per user.
        users = (
            User.query
            .options(
                selectinload(User.museum_assignments),
                selectinload(User.country_assignments),
                selectinload(User.api_keys),
            )
            .order_by(User.username)
            .all()
        )
    else:
        users = [current_user]
    return jsonify([u.to_dict() for u in users])


def _user_payload_error(data):
    """Message when a user payload has a wrong JSON type, else None."""
    for field in ("username", "password", "email", "role"):
        if data.get(field) is not None and not isinstance(data[field], str):
            return f"{field} must be text."
    if "assigned_museums" in data:
        ids = data["assigned_museums"]
        if not isinstance(ids, list) or not all(
                isinstance(i, int) and not isinstance(i, bool) for i in ids):
            return "assigned_museums must be a list of museum ids."
    if "assigned_countries" in data:
        names = data["assigned_countries"]
        if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
            return "assigned_countries must be a list of country names."
    return None


def _user_payload_errors(data):
    errors = model_text_errors(data, User)
    for field in ('username', 'email'):
        value = data.get(field)
        if isinstance(value, str) and any(ord(c) < 32 for c in value):
            errors.append({'field': field, 'message': 'must not contain control characters'})
    if 'role' in data and data['role'] not in ('admin', 'aircraft_admin', 'manager', 'viewer'):
        errors.append({'field': 'role', 'message': 'invalid role'})
    if 'password' in data and data['password']:
        error = _validate_password_strength(data['password'])
        if error:
            errors.append({'field': 'password', 'message': error})
    for field in ('assigned_museums', 'assigned_countries'):
        if field not in data:
            continue
        values = data[field]
        if not isinstance(values, list) or len(values) > 1000:
            errors.append({'field': field, 'message': 'must be an array of at most 1000 entries'})
            continue
        if field == 'assigned_museums':
            valid = all(type(v) is int and 0 < v <= 2147483647 for v in values)
        else:
            valid = all(isinstance(v, str) and 0 < len(v.strip()) <= 100 for v in values)
        if not valid:
            errors.append({'field': field, 'message': 'invalid assignment values'})
        else:
            data[field] = list(dict.fromkeys(v.strip() if isinstance(v, str) else v for v in values))
    return errors


@app.route("/api/v1/users", methods=["POST"])
@admin_required
def api_create_user():
    """Create a new user (admin only).

    Required: username, password.
    Optional: email, role (admin/aircraft_admin/manager/viewer).
    """
    data = request.get_json() or {}
    shape_error = _user_payload_error(data)
    if shape_error:
        return jsonify({"error": shape_error}), 400
    errors = _user_payload_errors(data)
    if errors:
        return jsonify(error='Invalid user fields.', errors=errors), 400
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    raw_email = (data.get("email") or "").strip()
    email = _normalize_email(raw_email) if raw_email else None
    role = data.get("role", "viewer")
    if raw_email and not email:
        return jsonify({"error": "Enter a valid email address."}), 400

    if not username or not password:
        return jsonify({"error": "username and password are required."}), 400
    if role not in ("admin", "aircraft_admin", "manager", "viewer"):
        return jsonify({"error": "role must be 'admin', 'aircraft_admin', 'manager', or 'viewer'."}), 400
    pw_error = _validate_password_strength(password)
    if pw_error:
        return jsonify({"error": pw_error}), 400
    if User.query.filter_by(username=username).first():
        return jsonify({"error": "Username already taken."}), 409
    if email and User.query.filter(func.lower(User.email) == email).first():
        return jsonify({"error": "Email already registered."}), 409

    user = User(username=username, email=email, role=role)
    user.set_password(password)
    db.session.add(user)
    db.session.flush()

    # Assign museums
    for mid in data.get("assigned_museums", []):
        museum = Museum.query.get(mid)
        if museum:
            db.session.add(UserMuseumAssignment(user_id=user.id, museum_id=mid))

    # Assign countries
    for country in data.get("assigned_countries", []):
        if country.strip():
            db.session.add(UserCountryAssignment(user_id=user.id, country=country.strip()))

    # Auto-generate an API key based on user role
    perm_map = {"admin": "admin", "aircraft_admin": "admin",
                "manager": "readwrite", "viewer": "read"}
    auto_perms = perm_map.get(role, "read")
    api_key_obj, raw_key = ApiKey.generate(user_id=user.id, label="auto", permissions=auto_perms)
    db.session.add(api_key_obj)

    db.session.commit()
    auth_log.info(f"USER_CREATE user={username} role={role} by={current_user.username}")
    change_log.info(f"USER_CREATE id={user.id} user={username} role={role} by={current_user.username}")
    resp = user.to_dict()
    resp["generated_api_key"] = raw_key
    return jsonify(resp), 201


@app.route("/api/v1/users/<int:user_id>", methods=["GET"])
@login_required
def api_user_detail(user_id):
    """Get user details. Admins can view any user; others can only view themselves."""
    if not current_user.is_admin and current_user.id != user_id:
        abort(403)
    user = User.query.get_or_404(user_id)
    return jsonify(user.to_dict())


@app.route("/api/v1/users/<int:user_id>", methods=["PUT", "PATCH"])
@admin_required
def api_update_user(user_id):
    """Update a user (admin only). Can change role, email, active status, and assignments."""
    user = User.query.get_or_404(user_id)
    data = request.get_json() or {}
    errors = _user_payload_errors(data)
    if errors:
        return jsonify(error='Invalid user fields.', errors=errors), 400
    if "is_active" in data and not isinstance(data["is_active"], bool):
        return jsonify({"error": "is_active must be a JSON boolean."}), 400
    shape_error = _user_payload_error(data)
    if shape_error:
        return jsonify({"error": shape_error}), 400

    new_role = data.get("role") if data.get("role") in (
        "admin", "aircraft_admin", "manager", "viewer") else None
    # Never leave the site with no active admin: user management would then
    # be unreachable without editing the database by hand.
    loses_admin = user.is_admin and user.is_active and (
        (new_role is not None and new_role != "admin") or data.get("is_active") is False)
    if loses_admin and _other_active_admins(user.id) == 0:
        return jsonify({"error": "This is the only active admin. Promote "
                                 "another user to admin first."}), 409

    revoke_sessions = False
    if "email" in data:
        raw_email = (data["email"] or "").strip()
        email = _normalize_email(raw_email) if raw_email else None
        if raw_email and not email:
            return jsonify({"error": "Enter a valid email address."}), 400
        if email and User.query.filter(func.lower(User.email) == email,
                                       User.id != user.id).first():
            return jsonify({"error": "Email already registered."}), 409
        if user.email != email:
            user.email = email
            # A new address is unconfirmed; existing links to the old one die.
            user.email_verified_at = None
    if new_role is not None and new_role != user.role:
        user.role = new_role
        revoke_sessions = True
    if "is_active" in data:
        if user.is_active_user and not data["is_active"]:
            revoke_sessions = True
        user.is_active_user = bool(data["is_active"])
    if "password" in data and data["password"]:
        pw_error = _validate_password_strength(data["password"])
        if pw_error:
            return jsonify({"error": pw_error}), 400
        user.set_password(data["password"])
        # New password = clean slate, drop any pending lockout.
        user.reset_failed_logins()
        revoke_sessions = True
    if revoke_sessions:
        # A password reset, role change or deactivation ends that user's
        # existing sessions, so a reset actually evicts whoever held them.
        user.rotate_session_token()
        if user.id == current_user.id:
            # An admin editing their own row: every OTHER session of theirs
            # is revoked, and the one making this request is re-bound to the
            # new token so they are not thrown out mid-edit.
            session["_user_id"] = user.get_id()
            session["_remember"] = "set"

    # Replace museum assignments
    if "assigned_museums" in data:
        UserMuseumAssignment.query.filter_by(user_id=user_id).delete()
        for mid in data["assigned_museums"]:
            museum = Museum.query.get(mid)
            if museum:
                db.session.add(UserMuseumAssignment(user_id=user_id, museum_id=mid))

    # Replace country assignments
    if "assigned_countries" in data:
        UserCountryAssignment.query.filter_by(user_id=user_id).delete()
        for country in data["assigned_countries"]:
            if country.strip():
                db.session.add(UserCountryAssignment(user_id=user_id, country=country.strip()))

    db.session.commit()
    change_log.info(f"USER_UPDATE id={user_id} by={current_user.username}")
    return jsonify(user.to_dict())


@app.route("/api/v1/users/<int:user_id>", methods=["DELETE"])
@admin_required
def api_delete_user(user_id):
    """Delete a user (admin only). Cannot delete yourself."""
    if current_user.id == user_id:
        return jsonify({"error": "Cannot delete your own account."}), 400
    user = User.query.get_or_404(user_id)
    if user.is_admin and user.is_active and _other_active_admins(user.id) == 0:
        return jsonify({"error": "Cannot delete the only active admin."}), 409
    db.session.delete(user)
    db.session.commit()
    change_log.info(f"USER_DELETE id={user_id} username={user.username} by={current_user.username}")
    return jsonify({"deleted": True, "id": user_id})


# ══════════════════════════════════════════════
# API documentation page
# ══════════════════════════════════════════════

@app.route("/api/v1/docs")
def api_docs():
    endpoints = []
    for rule in sorted(current_app.url_map.iter_rules(), key=lambda r: (r.rule, sorted(r.methods))):
        if not rule.rule.startswith("/api/v1/"):
            continue
        view = current_app.view_functions[rule.endpoint]
        permission = getattr(view, "required_api_permission", None)
        access = permission or ("Session" if rule.rule.startswith(("/api/v1/keys", "/api/v1/users")) else "Public")
        endpoints.append({
            "path": rule.rule,
            "methods": ", ".join(sorted(rule.methods - {"HEAD", "OPTIONS"})),
            "access": access,
        })
    return render_template("api_docs.html", endpoints=endpoints)


# ══════════════════════════════════════════════
# Helper
# ══════════════════════════════════════════════

@limiter.shared_limit(lambda: Config.GEOCODE_RATE_LIMIT, scope='geocoding')
def _resolve_location(location_str):
    """Return (lat, lon) for a zip/postal code or city name.

    Delegates to the geocoder module which tries, in order:
      1. Database cache (zip_codes table)
      2. pgeocode — offline postal-code data for 80+ countries
      3. geopy/Nominatim — online fallback for city names & addresses

    Successful external lookups are cached in the DB automatically.
    """
    return resolve_location(location_str, db=db, ZipCode=ZipCode)


from learn import register_learn
register_learn(app, api_auth_required, _get_effective_user, _increment_contribution,
               _caller_is_staff, _type_airframe_ids, _facts_dicts, _museums_for_airframes)

from exploration import register_exploration


@app.route('/api/v1/aircraft/<int:keep_id>/merge', methods=['POST'])
@api_auth_required('admin')
def api_merge_aircraft(keep_id):
    from merging import merge_aircraft
    try:
        keep = merge_aircraft(keep_id, (request.get_json() or {}).get('drop_id'))
        db.session.commit()
    except ValueError as exc:
        db.session.rollback()
        return jsonify(error=str(exc)), 409
    change_log.info('AIRCRAFT_MERGE keep=%s drop=%s by=%s', keep_id,
                    request.json.get('drop_id'), _get_effective_user().username)
    return jsonify(keep.to_dict())


@app.route('/api/v1/museums/<int:keep_id>/merge', methods=['POST'])
@api_auth_required('admin')
def api_merge_museums(keep_id):
    from merging import merge_museums
    data = request.get_json() or {}
    try:
        keep = merge_museums(keep_id, data.get('drop_id'), data.get('expected_aircraft_ids'))
        db.session.commit()
    except ValueError as exc:
        db.session.rollback()
        return jsonify(error=str(exc)), 409
    change_log.info('MUSEUM_MERGE keep=%s drop=%s by=%s', keep_id,
                    data.get('drop_id'), _get_effective_user().username)
    return jsonify(keep.to_dict())


register_exploration(app, api_auth_required, _get_effective_user, _increment_contribution,
                     lambda location: _resolve_location(location), limiter)

from offline_catalog import register_offline
register_offline(app)

from catalog import register_catalog
register_catalog(app, api_auth_required, _user_can_write_museum, _increment_contribution)

if __name__ == "__main__":
    app.run(
        host=Config.SERVER_HOST,
        port=Config.SERVER_PORT,
        debug=Config.SERVER_DEBUG,
    )
