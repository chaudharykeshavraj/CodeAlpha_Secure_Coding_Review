import json
import os
import textwrap

from scanner import secure_scan

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def scan_code(tmp_path, code):
    path = tmp_path / "sample.py"
    path.write_text(textwrap.dedent(code))
    return secure_scan.scan_file(str(path))


def rule_ids(findings):
    return {f.rule_id for f in findings}


def test_finds_all_expected_issues_in_vulnerable_app():
    findings = secure_scan.scan([os.path.join(ROOT, "vulnerable_app")])
    expected = {"SCR001", "SCR002", "SCR003", "SCR004", "SCR005", "SCR006", "SCR007", "SCR008",
                "SCR009", "SCR010", "SCR011", "SCR012", "SCR013", "SCR016", "SCR017", "SCR018",
                "SCR019", "SCR022"}
    assert expected <= rule_ids(findings)


def test_secure_app_is_clean():
    assert secure_scan.scan([os.path.join(ROOT, "secure_app")]) == []


def test_sql_injection_variants(tmp_path):
    findings = scan_code(tmp_path, """
        from flask import request
        def view(db):
            name = request.args["name"]
            db.execute("SELECT * FROM t WHERE n = '%s'" % name)
            db.execute(f"DELETE FROM t WHERE n = '{name}'")
            db.execute("UPDATE t SET a = 1 WHERE n = '{}'".format(name))
            db.execute("SELECT * FROM t WHERE n = ?", (name,))
    """)
    sql = [f for f in findings if f.rule_id == "SCR004"]
    assert [f.line for f in sql] == [5, 6, 7]
    assert all(f.confidence == "HIGH" for f in sql)


def test_taint_tracking_sets_confidence(tmp_path):
    findings = scan_code(tmp_path, """
        import subprocess
        from flask import request
        def a():
            subprocess.call("ls -l", shell=True)
        def b():
            cmd = "ping " + request.form["host"]
            subprocess.call(cmd, shell=True)
    """)
    conf = {f.line: f.confidence for f in findings if f.rule_id == "SCR003"}
    assert conf == {5: "LOW", 8: "HIGH"}


def test_sanitised_values_are_not_reported(tmp_path):
    findings = scan_code(tmp_path, """
        from flask import request, redirect, send_file
        from werkzeug.utils import secure_filename
        def view():
            name = secure_filename(request.args["name"])
            nid = int(request.args["id"])
            send_file(name)
            return redirect(f"/notes/{nid}")
    """)
    assert findings == []


def test_secret_and_crypto_rules(tmp_path):
    findings = scan_code(tmp_path, """
        import hashlib, random, yaml, requests, tempfile
        API_KEY = "abcd1234efgh"
        app.config["SECRET_KEY"] = "dev-key"
        hashlib.md5(b"x")
        hashlib.md5(b"x", usedforsecurity=False)
        random.choice("abc")
        yaml.load(data)
        yaml.load(data, Loader=yaml.SafeLoader)
        requests.get("https://x", verify=False)
        tempfile.mktemp()
    """)
    ids = [f.rule_id for f in findings]
    assert ids.count("SCR005") == 2
    assert ids.count("SCR006") == 1
    assert ids.count("SCR014") == 1
    assert {"SCR007", "SCR015", "SCR020"} <= set(ids)


def test_nosec_comment_suppresses(tmp_path):
    findings = scan_code(tmp_path, """
        import hashlib
        hashlib.md5(b"cache-key")  # nosec - not used for security
    """)
    assert findings == []


def test_template_safe_filter(tmp_path):
    tpl = tmp_path / "page.html"
    tpl.write_text("<p>{{ name }}</p>\n<div>{{ body | safe }}</div>\n")
    findings = secure_scan.scan_template(str(tpl))
    assert [(f.rule_id, f.line) for f in findings] == [("SCR010", 2)]


def test_cli_json_and_fail_on(tmp_path, capsys):
    out = tmp_path / "r.json"
    code = secure_scan.main([os.path.join(ROOT, "vulnerable_app"), "-f", "json", "-o", str(out),
                             "--fail-on", "HIGH"])
    assert code == 1
    data = json.loads(out.read_text())
    assert data["total"] == len(data["findings"]) > 0
    assert secure_scan.main([os.path.join(ROOT, "secure_app"), "--fail-on", "LOW"]) == 0
