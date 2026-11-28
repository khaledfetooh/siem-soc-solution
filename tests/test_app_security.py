"""Security hygiene: login, role checks, remote shell off by default, no known default password."""
import pytest

import app as app_module


@pytest.fixture(scope="module")
def client():
    app_module.app.config["TESTING"] = True
    app_module.init_db()
    with app_module.app.test_client() as c:
        yield c


def login(client, user="admin", password="Test-Pass-12345"):
    return client.post("/login", data={"username": user, "password": password}, follow_redirects=False)


def test_pages_require_login(client):
    for path in ("/", "/pcap", "/api/agent/execute"):
        r = client.get(path) if path != "/api/agent/execute" else client.post(path, json={"command": "echo hi"})
        assert r.status_code in (302, 401, 403, 405)


def test_wrong_password_rejected(client):
    r = login(client, password="admin123")
    assert r.status_code == 200  # login page shown again, no redirect
    with client.session_transaction() as s:
        assert "user_id" not in s


def test_admin_can_log_in(client):
    r = login(client)
    assert r.status_code == 302
    with client.session_transaction() as s:
        assert s.get("role") == "admin"


def test_remote_shell_disabled_by_default(client):
    login(client)
    r = client.post("/api/agent/execute", json={"command": "echo hello"})
    assert r.status_code == 403
    assert "disabled" in r.get_json()["error"].lower()


def test_default_password_is_never_used():
    """If ADMIN_PASSWORD is unset or the old default, a random password must be generated."""
    import os
    from database import User, db
    with app_module.app.app_context():
        User.query.filter_by(username="admin").delete()
        db.session.commit()
    os.environ["ADMIN_PASSWORD"] = "admin123"
    try:
        app_module.init_db()
    finally:
        os.environ["ADMIN_PASSWORD"] = "Test-Pass-12345"
    with app_module.app.app_context():
        admin = User.query.filter_by(username="admin").first()
        assert admin is not None
        assert not admin.check_password("admin123")
