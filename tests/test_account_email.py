"""Sign-up verification, password reset and Brevo delivery.

Ported from the September draft (PR #10) onto the post-redesign, post-
security-review code: sessions end through session_token rotation, not an
auth_version column, and there are no separate phone templates.
"""
import json

import pytest


@pytest.fixture
def configured_email(monkeypatch):
    from config import Config
    monkeypatch.setattr(Config, "BREVO_API_KEY", "test-brevo-key")
    monkeypatch.setattr(Config, "EMAIL_SENDER", "no-reply@airplane.test")
    monkeypatch.setattr(Config, "EMAIL_SENDER_NAME", "airplane.museum")
    monkeypatch.setattr(Config, "PUBLIC_BASE_URL", "https://airplane.test")
    monkeypatch.setattr(Config, "EMAIL_TIMEOUT", 2.0)
    monkeypatch.setattr(Config, "EMAIL_VERIFY_MAX_AGE", 86400)
    monkeypatch.setattr(Config, "PASSWORD_RESET_MAX_AGE", 3600)


@pytest.fixture
def captured_email(monkeypatch, configured_email):
    import app as appmod
    messages = []

    def fake_send(**message):
        messages.append(message)
        return f"message-{len(messages)}"
    monkeypatch.setattr(appmod, "send_transactional_email", fake_send)
    return messages


def _register(client, email="Pilot@Example.com", username="new_pilot"):
    return client.post("/register", data={
        "username": username, "email": email,
        "password": "Strong-pass-123", "password2": "Strong-pass-123"})


def _waiting_user(db_session, username="waiting", email="waiting@example.com"):
    import models
    user = models.User(username=username, email=email, role="viewer",
                       email_verification_required=True)
    user.set_password("Strong-pass-123")
    db_session.add(user)
    db_session.commit()
    return user


def test_account_emails_use_the_configured_site_name(app, client, captured_email, monkeypatch):
    monkeypatch.setitem(app.config, "SITE_NAME", "Museum & Archive")

    assert _register(client).status_code == 302
    client.post("/forgot-password", data={"email": "pilot@example.com"})

    assert [message["subject"] for message in captured_email] == [
        "Confirm your email for Museum & Archive",
        "Reset your Museum & Archive password",
    ]
    for message in captured_email:
        assert "Museum &amp; Archive account" in message["html_content"]
        assert "Museum & Archive account" in message["text_content"]


# ── sign-up ──

class TestRegistration:
    def test_email_required_when_configured(self, client, captured_email):
        r = _register(client, email="")
        assert r.status_code == 200 and b"email address is required" in r.data
        assert captured_email == []

    def test_unconfigured_signup_is_unchanged(self, client, db_session):
        """No Brevo settings: sign-up signs straight in, email optional."""
        import models
        r = _register(client, email="")
        assert r.status_code == 302
        u = models.User.query.filter_by(username="new_pilot").one()
        assert not u.email_verification_required and u.role == "viewer"
        with client.session_transaction() as s:
            assert "_user_id" in s

    def test_signup_normalises_sends_and_does_not_sign_in(self, client, db_session,
                                                          captured_email):
        import models
        r = _register(client)
        assert r.status_code == 302 and r.headers["Location"].endswith("/login")
        u = models.User.query.filter_by(username="new_pilot").one()
        assert u.email == "pilot@example.com" and u.role == "viewer"
        assert u.email_verification_required and u.email_verified_at is None
        assert [m["tag"] for m in captured_email] == ["email-verification"]
        assert "https://airplane.test/verify-email?token=" in captured_email[0]["html_content"]
        assert captured_email[0]["to_email"] == "pilot@example.com"
        with client.session_transaction() as s:
            assert "_user_id" not in s

    def test_link_ignores_a_forged_host_header(self, client, db_session, captured_email):
        client.post("/register", headers={"Host": "evil.example"}, data={
            "username": "p2", "email": "p2@example.com",
            "password": "Strong-pass-123", "password2": "Strong-pass-123"})
        assert "evil.example" not in captured_email[0]["html_content"]
        assert "https://airplane.test/verify-email" in captured_email[0]["text_content"]

    def test_duplicate_email_rejected_case_insensitively(self, client, db_session,
                                                         captured_email):
        _waiting_user(db_session, "existing", "pilot@example.com")
        r = _register(client, email="PILOT@example.com")
        assert r.status_code == 200 and b"account with that email already exists" in r.data
        assert captured_email == []

    def test_invalid_email_rejected(self, client, captured_email):
        r = _register(client, email="not-an-address")
        assert r.status_code == 200 and b"valid email address" in r.data

    def test_delivery_failure_still_creates_the_account(self, client, db_session,
                                                        configured_email, monkeypatch):
        import app as appmod
        import models
        from email_service import EmailDeliveryError

        def boom(**_):
            raise EmailDeliveryError("down")
        monkeypatch.setattr(appmod, "send_transactional_email", boom)
        r = _register(client)
        assert r.status_code == 302
        assert models.User.query.filter_by(username="new_pilot").one().email_verification_required


# ── confirming ──

class TestVerification:
    def test_unconfirmed_account_cannot_sign_in(self, client, db_session):
        _waiting_user(db_session)
        r = client.post("/login", data={"username": "waiting", "password": "Strong-pass-123"})
        assert r.status_code == 200 and b"Confirm your email" in r.data
        with client.session_transaction() as s:
            assert "_user_id" not in s

    def test_get_shows_a_button_post_confirms(self, client, db_session, configured_email):
        import app as appmod
        user = _waiting_user(db_session)
        token = appmod._make_email_token(user, "verify")
        r = client.get("/verify-email", query_string={"token": token})
        assert r.status_code == 200 and b"Confirm email" in r.data
        db_session.refresh(user)
        assert user.email_verification_required        # a link scanner changes nothing
        r = client.post("/verify-email", data={"token": token})
        assert r.status_code == 302
        db_session.refresh(user)
        assert not user.email_verification_required and user.email_verified_at is not None
        r = client.post("/login", data={"username": "waiting", "password": "Strong-pass-123"})
        assert r.status_code == 302

    def test_bad_or_expired_token(self, client, db_session, configured_email, monkeypatch):
        import app as appmod
        from config import Config
        r = client.get("/verify-email", query_string={"token": "invalid"})
        assert r.status_code == 302 and r.headers["Location"].endswith("/resend-verification")
        token = appmod._make_email_token(_waiting_user(db_session), "verify")
        monkeypatch.setattr(Config, "EMAIL_VERIFY_MAX_AGE", -1)
        assert client.get("/verify-email", query_string={"token": token}).status_code == 302

    def test_token_dies_when_the_address_changes(self, client, db_session, configured_email):
        import app as appmod
        user = _waiting_user(db_session)
        token = appmod._make_email_token(user, "verify")
        user.email = "other@example.com"
        db_session.commit()
        assert client.get("/verify-email", query_string={"token": token}).status_code == 302

    def test_resend_is_generic(self, client, db_session, captured_email):
        _waiting_user(db_session)
        known = client.post("/resend-verification", data={"email": "WAITING@example.com"},
                            follow_redirects=True)
        unknown = client.post("/resend-verification", data={"email": "nobody@example.com"},
                              follow_redirects=True)
        msg = b"If that address belongs to an account waiting for confirmation"
        assert msg in known.data and msg in unknown.data
        assert [m["to_email"] for m in captured_email] == ["waiting@example.com"]


# ── password reset ──

class TestPasswordReset:
    def test_request_is_generic(self, client, viewer_user, captured_email, db_session):
        viewer_user.email = "viewer@example.com"
        db_session.commit()
        known = client.post("/forgot-password", data={"email": "viewer@example.com"},
                            follow_redirects=True)
        unknown = client.post("/forgot-password", data={"email": "missing@example.com"},
                              follow_redirects=True)
        msg = b"If an account uses that address"
        assert msg in known.data and msg in unknown.data
        assert [m["tag"] for m in captured_email] == ["password-reset"]
        assert "https://airplane.test/reset-password?token=" in captured_email[0]["html_content"]

    def test_reset_changes_password_ends_sessions_and_is_single_use(
            self, app, admin_client, admin_user, db_session, configured_email):
        import app as appmod
        admin_user.email = "admin@example.com"
        db_session.commit()
        assert admin_client.get("/account").status_code == 200
        token = appmod._make_email_token(admin_user, "reset")
        other = app.test_client()
        r = other.post("/reset-password", data={
            "token": token, "password": "New-password-456", "password2": "New-password-456"})
        assert r.status_code == 302
        db_session.refresh(admin_user)
        assert admin_user.check_password("New-password-456")
        assert other.get("/reset-password", query_string={"token": token}).status_code == 302
        # The session that was signed in before the reset is gone.
        assert admin_client.get("/account").status_code == 302

    def test_mismatched_passwords_keep_the_token(self, client, viewer_user, db_session,
                                                 configured_email):
        import app as appmod
        viewer_user.email = "viewer@example.com"
        db_session.commit()
        token = appmod._make_email_token(viewer_user, "reset")
        r = client.post("/reset-password", data={
            "token": token, "password": "New-password-456", "password2": "Different-789"})
        assert r.status_code == 200 and b"Passwords do not match" in r.data
        assert viewer_user.check_password("Tester-1234")
        assert client.get("/reset-password", query_string={"token": token}).status_code == 200

    def test_completed_reset_confirms_an_unconfirmed_address(self, client, db_session,
                                                             configured_email):
        import app as appmod
        user = _waiting_user(db_session)
        token = appmod._make_email_token(user, "reset")
        client.post("/reset-password", data={
            "token": token, "password": "New-password-456", "password2": "New-password-456"})
        db_session.refresh(user)
        assert not user.email_verification_required and user.email_verified_at is not None

    def test_expired_reset_token(self, client, viewer_user, db_session, configured_email,
                                 monkeypatch):
        import app as appmod
        from config import Config
        viewer_user.email = "viewer@example.com"
        db_session.commit()
        token = appmod._make_email_token(viewer_user, "reset")
        monkeypatch.setattr(Config, "PASSWORD_RESET_MAX_AGE", -1)
        r = client.get("/reset-password", query_string={"token": token})
        assert r.status_code == 302 and r.headers["Location"].endswith("/forgot-password")

    def test_token_pages_are_not_cached_or_leaked(self, client, configured_email):
        r = client.get("/forgot-password")
        assert r.status_code == 200
        assert r.cache_control.no_store and r.headers["Referrer-Policy"] == "no-referrer"


# ── pages and admin API ──

def test_login_links_appear_only_when_email_is_configured(client, monkeypatch):
    from config import Config
    assert b"/forgot-password" not in client.get("/login").data
    monkeypatch.setattr(Config, "BREVO_API_KEY", "k")
    monkeypatch.setattr(Config, "EMAIL_SENDER", "a@b.test")
    monkeypatch.setattr(Config, "PUBLIC_BASE_URL", "https://airplane.test")
    assert b"/forgot-password" in client.get("/login").data


def test_http_public_base_url_disables_email(monkeypatch):
    from config import Config
    import email_service
    monkeypatch.setattr(Config, "BREVO_API_KEY", "k")
    monkeypatch.setattr(Config, "EMAIL_SENDER", "a@b.test")
    monkeypatch.setattr(Config, "PUBLIC_BASE_URL", "http://airplane.test")
    assert not email_service.email_is_configured()


def test_admin_email_changes_are_validated(admin_client, viewer_user, admin_user, db_session):
    from datetime import datetime, timezone
    viewer_user.email_verified_at = datetime.now(timezone.utc)
    viewer_user.email = "viewer@example.com"
    admin_user.email = "admin@example.com"
    db_session.commit()
    url = f"/api/v1/users/{viewer_user.id}"
    assert admin_client.patch(url, json={"email": "nope"}).status_code == 400
    assert admin_client.patch(url, json={"email": "ADMIN@example.com"}).status_code == 409
    r = admin_client.patch(url, json={"email": "New@Example.com"})
    assert r.status_code == 200 and r.get_json()["email"] == "new@example.com"
    assert r.get_json()["email_verified"] is False


# ── Brevo client ──

def test_brevo_payload_and_message_id(monkeypatch, configured_email):
    import email_service
    captured = {}

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def read(self):
            return b'{"messageId":"brevo-message-id"}'

    def fake_urlopen(request, timeout):
        captured["request"], captured["timeout"] = request, timeout
        return FakeResponse()
    monkeypatch.setattr(email_service, "urlopen", fake_urlopen)
    mid = email_service.send_transactional_email(
        to_email="pilot@example.com", to_name="Pilot", subject="Test",
        html_content="<p>Test</p>", text_content="Test", tag="test-message")
    assert mid == "brevo-message-id" and captured["timeout"] == 2.0
    payload = json.loads(captured["request"].data)
    assert payload["to"] == [{"email": "pilot@example.com", "name": "Pilot"}]
    assert payload["sender"] == {"email": "no-reply@airplane.test", "name": "airplane.museum"}
    assert dict(captured["request"].header_items())["Api-key"] == "test-brevo-key"


def test_brevo_errors_do_not_leak_the_key(monkeypatch, configured_email):
    import email_service
    from urllib.error import URLError

    def fail(*_a, **_k):
        raise URLError("connection refused")
    monkeypatch.setattr(email_service, "urlopen", fail)
    with pytest.raises(email_service.EmailDeliveryError) as exc:
        email_service.send_transactional_email(
            to_email="a@b.test", to_name="a", subject="s", html_content="h",
            text_content="t", tag="x")
    assert "test-brevo-key" not in str(exc.value)
