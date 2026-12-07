"""
REWS - Integration Tests: Web Routes & REST API Endpoints
Verifies that all 8 web pages and REST endpoints respond with HTTP 200 and truthful payloads.
"""

import json
import pytest
from rews.app import create_app


@pytest.fixture
def client():
    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client


def test_page_routes_status_200(client):
    pages = [
        "/",
        "/dashboard",
        "/activity",
        "/incidents",
        "/processes",
        "/file-monitor",
        "/configuration",
        "/reports",
        "/system-health",
        "/settings",
    ]
    for url in pages:
        resp = client.get(url)
        assert resp.status_code == 200, f"Page {url} returned status {resp.status_code}"
        assert b"REWS" in resp.data


def test_api_metrics_endpoint(client):
    resp = client.get("/api/metrics")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "success"
    assert "open_incidents" in data["data"]
    assert "total_file_events" in data["data"]


def test_api_events_endpoint(client):
    resp = client.get("/api/events")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "success"
    assert isinstance(data["data"], list)


def test_api_incidents_endpoint(client):
    resp = client.get("/api/incidents")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "success"
    assert isinstance(data["data"], list)


def test_api_health_endpoint(client):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "success"
    assert "daemon" in data


def test_api_alerts_and_notification_endpoints(client):
    # Alerts list
    resp = client.get("/api/alerts")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "success"
    assert "data" in data

    # Unacknowledged count
    resp = client.get("/api/alerts/unacknowledged-count")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "success"
    assert "count" in data

    # Notifications config
    resp = client.get("/api/notifications/config")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "success"

    # Test dashboard SSE notification
    resp = client.post("/api/notifications/test/dashboard_sse")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "success"

    # Notification history
    resp = client.get("/api/notifications/history")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "success"

