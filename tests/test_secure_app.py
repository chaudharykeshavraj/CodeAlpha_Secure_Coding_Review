"""
The same attacks as test_vulnerable_app.py, run against the fixed
application. Every one of them must now fail.
"""
import base64
import io
import pickle

import pytest

from conftest import csrf, secure_register_and_login
from secure_app import app as secure_module


def test_sql_injection_login_bypass_blocked(secure_client):
    token = csrf(secure_client)
    resp = secure_client.post("/login", data={"username": "admin' --", "password": "x", "csrf_token": token})
    assert resp.status_code == 200
    assert "Invalid username or password." in resp.get_data(as_text=True)


def test_search_injection_is_treated_as_text(secure_client):
    secure_register_and_login(secure_client, "alice")
    payload = "zzz' UNION SELECT id, username || ':' || password FROM users --"
    html = secure_client.get("/search", query_string={"q": payload}).get_data(as_text=True)
    assert "admin:" not in html and "No matching notes." in html


def test_template_injection_not_evaluated(secure_client):
    secure_register_and_login(secure_client, "alice")
    html = secure_client.get("/search", query_string={"q": "{{ 7 * 7 }}"}).get_data(as_text=True)
    assert "Results for: 49" not in html
    assert "{{ 7 * 7 }}" in html


def test_reflected_xss_escaped(secure_client):
    secure_register_and_login(secure_client, "alice")
    html = secure_client.get("/search", query_string={"q": "<script>alert(1)</script>"}).get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_stored_xss_escaped(secure_client):
    secure_register_and_login(secure_client, "alice")
    token = csrf(secure_client, "/")
    secure_client.post("/notes/new", data={"title": "hi", "body": "<img src=x onerror=alert(1)>",
                                           "csrf_token": token})
    html = secure_client.get("/notes/1").get_data(as_text=True)
    assert "<img src=x" not in html and "&lt;img src=x" in html


def test_idor_blocked(secure_client):
    secure_register_and_login(secure_client, "alice")
    token = csrf(secure_client, "/")
    secure_client.post("/notes/new", data={"title": "private", "body": "alice secret", "csrf_token": token})
    secure_client.post("/logout", data={"csrf_token": token})

    secure_register_and_login(secure_client, "mallory")
    assert secure_client.get("/notes/1").status_code == 404
    token = csrf(secure_client, "/")
    assert secure_client.post("/notes/1/delete", data={"csrf_token": token}).status_code == 404


def test_command_injection_rejected(secure_client):
    secure_register_and_login(secure_client, "alice")
    token = csrf(secure_client, "/tools")
    html = secure_client.post("/tools", data={"tool": "ping", "host": "127.0.0.1; echo INJECTED",
                                              "csrf_token": token}).get_data(as_text=True)
    assert "<pre>" not in html            # nothing was executed
    assert "does not appear to be an IPv4 or IPv6 address" in html


@pytest.mark.parametrize("expr", ["__import__('os').getcwd()", "open('/etc/passwd').read()",
                                  "().__class__.__bases__", "9**9**9"])
def test_calculator_rejects_code(expr):
    with pytest.raises((ValueError, SyntaxError)):
        secure_module.safe_calculate(expr)


def test_calculator_still_works():
    assert secure_module.safe_calculate("(2 + 3) * 4 - 10 / 5") == 18
    assert secure_module.safe_calculate("-2 ** 3") == -8


@pytest.mark.parametrize("url", ["file:///etc/passwd", "http://127.0.0.1:5000/admin",
                                 "http://169.254.169.254/latest/meta-data/", "http://10.0.0.5/",
                                 "gopher://localhost/", "http://localhost/"])
def test_ssrf_blocked(url):
    with pytest.raises(ValueError):
        secure_module.fetch_preview(url)


def test_insecure_deserialization_gone(secure_client):
    class Exploit:
        def __reduce__(self):
            return (eval, ("{'theme': 'code-ran'}",))

    secure_register_and_login(secure_client, "alice")
    secure_client.set_cookie("prefs", base64.b64encode(pickle.dumps(Exploit())).decode())
    assert "code-ran" not in secure_client.get("/").get_data(as_text=True)


def test_path_traversal_blocked(secure_client):
    secure_register_and_login(secure_client, "alice")
    for name in ["../app.py", "/etc/passwd", "..%2Fapp.py", "....//app.py"]:
        assert secure_client.get("/download", query_string={"name": name}).status_code == 404


def test_upload_restrictions(secure_client, tmp_path):
    secure_register_and_login(secure_client, "alice")
    token = csrf(secure_client, "/files")
    html = secure_client.post("/files", data={"file": (io.BytesIO(b"x"), "evil.py"), "csrf_token": token},
                              content_type="multipart/form-data").get_data(as_text=True)
    assert "File type not allowed." in html

    secure_client.post("/files", data={"file": (io.BytesIO(b"hello"), "../../notes.txt"), "csrf_token": token},
                       content_type="multipart/form-data")
    stored = list((tmp_path / "uploads").iterdir())
    assert len(stored) == 1 and stored[0].name.endswith("_notes.txt")


def test_upload_size_limit(secure_client):
    secure_register_and_login(secure_client, "alice")
    token = csrf(secure_client, "/files")
    big = io.BytesIO(b"A" * (3 * 1024 * 1024))
    resp = secure_client.post("/files", data={"file": (big, "big.txt"), "csrf_token": token},
                              content_type="multipart/form-data")
    assert resp.status_code == 413


def test_admin_cookie_forgery_blocked(secure_client):
    secure_register_and_login(secure_client, "alice")
    secure_client.set_cookie("is_admin", "1")
    assert secure_client.get("/admin").status_code == 403


def test_real_admin_can_open_admin_page_without_hashes(secure_client):
    token = csrf(secure_client)
    secure_client.post("/login", data={"username": "admin", "password": "Very-Long-Admin-Passw0rd",
                                       "csrf_token": token})
    resp = secure_client.get("/admin")
    assert resp.status_code == 200
    assert "scrypt" not in resp.get_data(as_text=True)


def test_open_redirect_blocked(secure_client):
    token = csrf(secure_client, "/register")
    secure_client.post("/register", data={"username": "bob", "password": "Long-Password-1",
                                          "csrf_token": token})
    for target in ["https://evil.example/phish", "//evil.example", "/\\evil.example"]:
        token = csrf(secure_client)
        resp = secure_client.post("/login", query_string={"next": target},
                                  data={"username": "bob", "password": "Long-Password-1", "csrf_token": token})
        assert resp.headers["Location"] == "/"


def test_safe_redirect_kept(secure_client):
    token = csrf(secure_client, "/register")
    secure_client.post("/register", data={"username": "bob", "password": "Long-Password-1",
                                          "csrf_token": token})
    token = csrf(secure_client)
    resp = secure_client.post("/login", query_string={"next": "/files"},
                              data={"username": "bob", "password": "Long-Password-1", "csrf_token": token})
    assert resp.headers["Location"] == "/files"


def test_csrf_required(secure_client):
    resp = secure_client.post("/login", data={"username": "admin", "password": "x"})
    assert resp.status_code == 400
    secure_register_and_login(secure_client, "alice")
    assert secure_client.post("/notes/new", data={"title": "t", "body": "b"}).status_code == 400
    assert secure_client.post("/notes/new", data={"title": "t", "body": "b",
                                                  "csrf_token": "forged"}).status_code == 400


def test_reset_token_not_disclosed(secure_client):
    token = csrf(secure_client, "/reset")
    html = secure_client.post("/reset", data={"username": "admin", "csrf_token": token}).get_data(as_text=True)
    assert "debug" not in html and "If that account exists" in html


def test_no_user_enumeration(secure_client):
    token = csrf(secure_client)
    a = secure_client.post("/login", data={"username": "admin", "password": "bad", "csrf_token": token})
    b = secure_client.post("/login", data={"username": "nobody", "password": "bad", "csrf_token": token})
    assert "Invalid username or password." in a.get_data(as_text=True)
    assert "Invalid username or password." in b.get_data(as_text=True)


def test_brute_force_lockout(secure_client):
    token = csrf(secure_client)
    for _ in range(secure_module.MAX_LOGIN_ATTEMPTS):
        secure_client.post("/login", data={"username": "admin", "password": "bad", "csrf_token": token})
    resp = secure_client.post("/login", data={"username": "admin", "password": "Very-Long-Admin-Passw0rd",
                                              "csrf_token": token})
    assert "Too many failed attempts" in resp.get_data(as_text=True)


def test_no_stack_trace_on_error(secure_client):
    secure_register_and_login(secure_client, "alice")
    resp = secure_client.get("/notes/abc")
    assert resp.status_code == 404
    assert "Traceback" not in resp.get_data(as_text=True)


def test_passwords_hashed_with_strong_kdf(secure_client):
    import sqlite3
    secure_register_and_login(secure_client, "alice")
    db = sqlite3.connect(secure_module.app.config["DATABASE"])
    stored = db.execute("SELECT password FROM users WHERE username = 'alice'").fetchone()[0]
    db.close()
    assert stored.startswith(("scrypt:", "pbkdf2:")) and len(stored) > 60


def test_weak_password_rejected(secure_client):
    token = csrf(secure_client, "/register")
    html = secure_client.post("/register", data={"username": "weak", "password": "123",
                                                 "csrf_token": token}).get_data(as_text=True)
    assert "at least 10 characters" in html


def test_security_headers(secure_client):
    resp = secure_client.get("/login")
    assert "default-src 'self'" in resp.headers["Content-Security-Policy"]
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"


def test_session_cookie_flags(secure_client):
    resp = secure_register_and_login(secure_client, "alice")
    cookie = resp.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie
