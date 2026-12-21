import os
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from secure_app import app as secure_module          # noqa: E402
from vulnerable_app import app as vulnerable_module  # noqa: E402


def _prepare(module, tmp_path):
    module.app.config.update(
        TESTING=True,
        DATABASE=str(tmp_path / "test.db"),
        UPLOAD_FOLDER=str(tmp_path / "uploads"),
    )
    module.init_db()
    os.makedirs(module.app.config["UPLOAD_FOLDER"], exist_ok=True)
    return module.app.test_client()


@pytest.fixture
def vuln_client(tmp_path):
    return _prepare(vulnerable_module, tmp_path)


@pytest.fixture
def secure_client(tmp_path, monkeypatch):
    monkeypatch.setenv("NOTEKEEPER_ADMIN_PASSWORD", "Very-Long-Admin-Passw0rd")
    secure_module._failed_logins.clear()
    return _prepare(secure_module, tmp_path)


def csrf(client, path="/login"):
    """Load a page and return the CSRF token rendered into it."""
    html = client.get(path).get_data(as_text=True)
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match, "page has no CSRF token"
    return match.group(1)


def secure_register_and_login(client, username, password="Correct-Horse-9"):
    token = csrf(client, "/register")
    client.post("/register", data={"username": username, "password": password, "csrf_token": token})
    token = csrf(client, "/login")
    return client.post("/login", data={"username": username, "password": password, "csrf_token": token})


def vuln_register_and_login(client, username, password="password1"):
    client.post("/register", data={"username": username, "password": password})
    return client.post("/login", data={"username": username, "password": password})
