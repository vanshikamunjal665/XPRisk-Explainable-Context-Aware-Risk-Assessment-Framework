"""Meaningful tests for the deployable demo application.

These tests exercise the same ``demo-app/app`` source directory that the
default SonarQube application scope analyzes. The intentionally insecure
scenario code is static-analysis fixture material, not executable application
code, so it is not covered here.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

DEMO_ROOT = Path(__file__).resolve().parents[1] / "demo-app"
DEMO_PACKAGE = "xprisk_demo_app_under_test"
_spec = importlib.util.spec_from_file_location(
    DEMO_PACKAGE,
    DEMO_ROOT / "app" / "__init__.py",
    submodule_search_locations=[str(DEMO_ROOT / "app")],
)
assert _spec and _spec.loader
_module = importlib.util.module_from_spec(_spec)
sys.modules[DEMO_PACKAGE] = _module
_spec.loader.exec_module(_module)

from xprisk_demo_app_under_test.config import Settings  # noqa: E402
from xprisk_demo_app_under_test.main import create_app  # noqa: E402
from flask import jsonify  # noqa: E402
from flask_wtf.csrf import generate_csrf  # noqa: E402
from xprisk_demo_app_under_test.services.greeting import (  # noqa: E402
    calculate,
    describe_operation,
    greeting_for,
)


@pytest.fixture
def client():
    return create_app(
        Settings(
            app_name="test-demo",
            version="9.9.9",
            environment="test",
            scenario="clean",
            debug=False,
        )
    ).test_client()


@pytest.mark.unit
def test_application_metadata_and_health_endpoints(client):
    assert client.get("/").status_code == 200
    assert client.get("/api/info").get_json()["name"] == "test-demo"
    assert client.get("/health").get_json()["status"] == "healthy"
    assert client.get("/health/live").get_json()["status"] == "alive"
    assert client.get("/health/ready").get_json()["status"] == "ready"


@pytest.mark.unit
def test_application_greeting_and_calculation_behaviour(client):
    assert client.get("/api/greet/Ada").get_json()["greeting"].startswith("Hello, Ada!")
    assert client.get("/api/greet/").status_code == 404
    assert client.get("/api/calculate?left=6&right=7&operation=add").get_json()["result"] == 13
    assert client.get("/api/calculate?left=6&right=7&operation=subtract").get_json()["result"] == -1
    assert client.get("/api/calculate?left=6&right=7&operation=multiply").get_json()["result"] == 42
    assert client.get("/api/calculate").get_json()["result"] == 0


@pytest.mark.unit
def test_application_rejects_invalid_requests(client):
    invalid_operand = client.get("/api/calculate?left=not-a-number")
    assert invalid_operand.status_code == 400
    assert invalid_operand.get_json()["error"] == "invalid_operand"

    unsupported = client.get("/api/calculate?operation=divide")
    assert unsupported.status_code == 400
    assert unsupported.get_json()["error"] == "unsupported_operation"

    assert client.get("/does-not-exist").status_code == 404
    assert client.post("/api/info").status_code == 405


@pytest.mark.unit
def test_state_changing_routes_require_and_accept_csrf_tokens():
    app = create_app(
        Settings(
            environment="test",
            csrf_secret_key="test-only-csrf-secret",
        )
    )

    @app.post("/test-state-change")
    def state_change():
        return jsonify({"changed": True})

    @app.get("/test-csrf-token")
    def csrf_token():
        return jsonify({"token": generate_csrf()})

    client = app.test_client()
    missing_token = client.post("/test-state-change")
    assert missing_token.status_code == 400
    assert missing_token.get_json() == {
        "error": "csrf_validation_failed",
        "detail": "The CSRF token is missing.",
    }

    invalid_token = client.post(
        "/test-state-change",
        headers={"X-CSRFToken": "invalid"},
    )
    assert invalid_token.status_code == 400
    assert invalid_token.get_json() == {
        "error": "csrf_validation_failed",
        "detail": "The CSRF session token is missing.",
    }

    token = client.get("/test-csrf-token").get_json()["token"]
    response = client.post(
        "/test-state-change",
        headers={"X-CSRFToken": token},
    )
    assert response.status_code == 200
    assert response.get_json() == {"changed": True}


@pytest.mark.unit
def test_application_business_rules_and_configuration(monkeypatch):
    assert greeting_for(None).startswith("Hello, World!")
    assert greeting_for("   ") == greeting_for(None)
    assert greeting_for("x" * 100) == greeting_for("x" * 64)
    assert calculate(2, 3, "add") == 5
    assert calculate(2, 3, "subtract") == -1
    assert calculate(2, 3, "multiply") == 6
    with pytest.raises(ValueError):
        calculate(2, 3, "divide")
    assert "addition" in describe_operation(" ADD ")
    assert "not supported" in describe_operation("divide")

    monkeypatch.setenv("DEMO_PORT", "not-an-int")
    monkeypatch.setenv("DEMO_DEBUG", "yes")
    monkeypatch.setenv("DEMO_SCENARIO", "unknown")
    settings = Settings.from_env()
    assert settings.port == 5000
    assert settings.debug is True
    assert settings.scenario == "clean"
