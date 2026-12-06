"""Where the dashboard sends its requests (``XPRISK_API_URL``).

The deployed dashboard once fell back to ``http://127.0.0.1:8000`` because
``XPRISK_API_URL`` was not configured, so repository scans ran on a developer's
workstation instead of the deployed backend. Locked down here:

* local development may still fall back to the local API (unchanged behaviour);
* production (Streamlit Community Cloud, or ``XPRISK_DASHBOARD_ENV``/``APP_ENV``
  set to production) never falls back, and refuses http:// or local URLs;
* the URL and token can come from Streamlit secrets as well as the environment;
* a misconfigured production dashboard says so and sends no request.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import streamlit

from dashboard import api_client
from dashboard.api_client import DashboardConfigError, XPRiskClient

APP = Path(__file__).resolve().parent.parent / "dashboard" / "app.py"
RENDER_URL = "https://xprisk-backend.onrender.com"


class FakeSecrets:
    def __init__(self, values: dict | None):
        self.values = values

    def load_if_toml_exists(self) -> bool:
        return self.values is not None

    def get(self, key, default=None):
        return (self.values or {}).get(key, default)


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    for name in (api_client.API_URL_ENV, api_client.API_TOKEN_ENV, *api_client.DASHBOARD_ENV_VARS):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(streamlit, "secrets", FakeSecrets(None))
    monkeypatch.setattr(api_client, "on_streamlit_cloud", lambda: False)


@pytest.mark.unit
def test_local_development_falls_back_to_the_local_api():
    assert api_client.configured_api_url() == "http://127.0.0.1:8000"


@pytest.mark.unit
@pytest.mark.parametrize("env", ["development", "test", "local"])
def test_explicit_development_environments_may_use_localhost(monkeypatch, env):
    monkeypatch.setenv("XPRISK_DASHBOARD_ENV", env)
    assert api_client.configured_api_url() == "http://127.0.0.1:8000"
    monkeypatch.setenv(api_client.API_URL_ENV, "http://localhost:8000/")
    assert api_client.configured_api_url() == "http://localhost:8000"


@pytest.mark.unit
@pytest.mark.parametrize("var, value", [("XPRISK_DASHBOARD_ENV", "production"), ("APP_ENV", "prod"),
                                        ("XPRISK_DASHBOARD_ENV", "staging")])
def test_production_never_falls_back_to_localhost(monkeypatch, var, value):
    monkeypatch.setenv(var, value)
    with pytest.raises(DashboardConfigError, match="XPRISK_API_URL is not set"):
        api_client.configured_api_url()


@pytest.mark.unit
def test_streamlit_cloud_is_production_even_without_an_environment_variable(monkeypatch):
    monkeypatch.setattr(api_client, "on_streamlit_cloud", lambda: True)
    with pytest.raises(DashboardConfigError):
        api_client.configured_api_url()
    monkeypatch.setenv(api_client.API_URL_ENV, RENDER_URL)
    assert api_client.configured_api_url() == RENDER_URL


@pytest.mark.unit
def test_streamlit_cloud_is_detected_from_its_checkout_directory(monkeypatch):
    monkeypatch.undo()  # use the real detector
    monkeypatch.setattr(api_client.Path, "cwd", classmethod(lambda cls: Path("/mount/src/xprisk")))
    assert api_client.on_streamlit_cloud() is True
    monkeypatch.setattr(api_client.Path, "cwd", classmethod(lambda cls: Path("/home/me/xprisk")))
    assert api_client.on_streamlit_cloud() is False


@pytest.mark.unit
def test_production_accepts_the_render_https_url(monkeypatch):
    monkeypatch.setenv("XPRISK_DASHBOARD_ENV", "production")
    monkeypatch.setenv(api_client.API_URL_ENV, RENDER_URL + "/")
    assert api_client.configured_api_url() == RENDER_URL
    assert XPRiskClient().base_url == RENDER_URL


@pytest.mark.unit
@pytest.mark.parametrize("url", [
    "http://xprisk-backend.onrender.com",
    "https://127.0.0.1:8000",
    "https://localhost:8000",
    "https://api.localhost",
    "https://[::1]:8000",
    "https://0.0.0.0:8000",
    "https://169.254.169.254",
    "not-a-url",
])
def test_production_rejects_insecure_or_local_urls(monkeypatch, url):
    monkeypatch.setenv("XPRISK_DASHBOARD_ENV", "production")
    monkeypatch.setenv(api_client.API_URL_ENV, url)
    with pytest.raises(DashboardConfigError):
        api_client.configured_api_url()


@pytest.mark.unit
def test_url_environment_and_token_can_come_from_streamlit_secrets(monkeypatch):
    monkeypatch.setattr(streamlit, "secrets", FakeSecrets({
        "XPRISK_API_URL": RENDER_URL, "XPRISK_DASHBOARD_ENV": "production", "XPRISK_API_TOKEN": "s3cret"}))
    assert api_client.is_production()
    assert api_client.configured_api_url() == RENDER_URL
    assert api_client.request_headers()["Authorization"] == "Bearer s3cret"


@pytest.mark.unit
def test_the_environment_wins_over_secrets(monkeypatch):
    monkeypatch.setattr(streamlit, "secrets", FakeSecrets({"XPRISK_API_URL": "https://from-secrets.example"}))
    monkeypatch.setenv(api_client.API_URL_ENV, "https://from-env.example")
    assert api_client.configured_api_url() == "https://from-env.example"


@pytest.mark.unit
def test_an_unreadable_secrets_file_counts_as_not_set(monkeypatch):
    class Broken(FakeSecrets):
        def load_if_toml_exists(self):
            raise ValueError("malformed toml")

    monkeypatch.setattr(streamlit, "secrets", Broken({}))
    assert api_client.configured_api_url() == "http://127.0.0.1:8000"


@pytest.mark.integration
def test_a_misconfigured_production_dashboard_shows_an_error_and_sends_nothing(monkeypatch):
    from streamlit.testing.v1 import AppTest

    sent = []
    monkeypatch.setattr(api_client.httpx.Client, "request", lambda self, *a, **k: sent.append(a))
    monkeypatch.setenv("XPRISK_DASHBOARD_ENV", "production")
    at = AppTest.from_file(str(APP), default_timeout=60)
    at.run()
    assert not at.exception
    assert any("XPRISK_API_URL is not set" in e.value for e in at.error)
    assert sent == []
