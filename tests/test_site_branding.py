import runpy
from pathlib import Path


def test_branding_from_web_config_takes_precedence_over_environment(tmp_path, monkeypatch):
    import config

    config_module = tmp_path / "config.py"
    config_module.write_bytes(Path(config.__file__).read_bytes())
    web_config = tmp_path / "web.config"
    web_config.write_text(
        "[app]\nsite_name = Museum & Archive\nsite_description = 100% volunteer-run\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SITE_NAME", "Ignored name")
    monkeypatch.setenv("SITE_TAGLINE", "Plan your museum visits")
    monkeypatch.delenv("EMAIL_SENDER_NAME", raising=False)

    settings = runpy.run_path(str(config_module))["Config"]
    assert settings.SITE_NAME == "Museum & Archive"
    assert settings.SITE_TAGLINE == "Plan your museum visits"
    assert settings.SITE_DESCRIPTION == "100% volunteer-run"
    assert settings.EMAIL_SENDER_NAME == "Museum & Archive"


def test_configured_branding_appears_on_public_pages_and_admin(
    app, client, admin_client, monkeypatch
):
    monkeypatch.setitem(app.config, "SITE_NAME", "Museum & Archive")
    monkeypatch.setitem(app.config, "SITE_TAGLINE", "Plan your museum visits")
    monkeypatch.setitem(app.config, "SITE_DESCRIPTION", "An independent museum guide.")

    home = client.get("/").get_data(as_text=True)
    assert "<title>Museum &amp; Archive — Plan your museum visits</title>" in home
    assert '<meta name="description" content="An independent museum guide.">' in home
    assert 'aria-label="Museum &amp; Archive home"' in home
    assert "<h1>Plan your museum visits</h1>" in home
    assert "<b>Museum &amp; Archive</b> An independent museum guide." in home

    directory = client.get("/museums").get_data(as_text=True)
    assert "<title>Museums — Museum &amp; Archive</title>" in directory

    management = admin_client.get("/admin").get_data(as_text=True)
    assert "<title>Admin — Museum &amp; Archive</title>" in management
    assert "<span>Museum &amp; Archive</span>" in management
