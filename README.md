# CodeAlpha – Secure Coding Review (Task 3)

A security audit of a Python / Flask web application, done for the CodeAlpha Cyber Security
internship. The project contains:

- **`vulnerable_app/`** – *NoteKeeper*, a small note-taking web app with login, notes, search,
  file sharing, network tools and an admin page. This is the code under review. It has
  **20 security flaws**, including SQL injection, template injection, command injection, `eval`,
  pickle deserialization, IDOR, SSRF, path traversal and CSRF.
- **`reports/SECURITY_REVIEW_REPORT.md`** – the full review report. For every finding it gives
  the code location, CWE / OWASP category, severity, a proof of concept, and the fix.
- **`secure_app/`** – the same application rewritten with every finding fixed. Each fix is
  tagged in the code with its finding ID, e.g. `# [F-05]`.
- **`scanner/secure_scan.py`** – a static analysis tool I wrote for this task. It parses Python
  code into an AST, follows user input (`request.args`, `request.form`, cookies…) through
  variables, and reports 22 kinds of insecure pattern with CWE, OWASP category and a fix.
- **`demo/attack_demo.py`** – runs 16 real attacks against both apps and prints which ones work.
- **`tests/`** – 60 pytest tests: exploit proofs for the vulnerable app, regression tests for
  the secure app, and unit tests for the scanner.

> ⚠️ `vulnerable_app` is insecure **on purpose**. Run it only on your own machine and never
> expose it to a network.

## Results at a glance

| | Vulnerable app | Secure app |
|---|---|---|
| Manual review findings | 20 (6 critical, 8 high, 5 medium, 1 low) | 0 |
| `secure_scan.py` | 24 findings | 0 |
| Bandit | 18 issues | 1 low (reviewed, accepted) |
| Attacks that work (`attack_demo.py`) | 16 / 16 | 0 / 16 |

```
ID    Attack                                            Vulnerable app    Secure app
----------------------------------------------------------------------------------------
F-02  SQL injection - login bypass as admin             EXPLOITED         blocked
F-02  SQL injection - UNION dump of password hashes     EXPLOITED         blocked
F-03  Server-side template injection {{7*7}}            EXPLOITED         blocked
F-03  Stored XSS in a note                              EXPLOITED         blocked
F-05  OS command injection in ping tool                 EXPLOITED         blocked
F-06  Code injection through eval() calculator          EXPLOITED         blocked
F-07  Pickle cookie -> code execution                   EXPLOITED         blocked
F-08  Path traversal - download app.py source           EXPLOITED         blocked
F-09  SSRF / local file read via link preview           EXPLOITED         blocked
F-10  IDOR - read another user's note                   EXPLOITED         blocked
F-11  Forged is_admin cookie -> admin panel             EXPLOITED         blocked
F-12  Open redirect after login                         EXPLOITED         blocked
F-13  Password reset code shown in page                 EXPLOITED         blocked
F-14  Upload a .php web shell                           EXPLOITED         blocked
F-15  Cross-site request forgery (no token)             EXPLOITED         blocked
F-17  Stack trace returned to the browser               EXPLOITED         blocked
----------------------------------------------------------------------------------------
Attacks that worked: vulnerable app 16/16, secure app 0/16
```

## Project structure

```
CodeAlpha_Secure_Coding_Review/
├── vulnerable_app/          # application under review (insecure)
│   ├── app.py
│   └── templates/
├── secure_app/              # fixed version
│   ├── app.py
│   └── templates/
├── scanner/
│   └── secure_scan.py       # custom AST-based static analyser
├── demo/
│   └── attack_demo.py       # side-by-side exploit demo
├── tests/                   # pytest suite (60 tests)
├── reports/
│   ├── SECURITY_REVIEW_REPORT.md      # main deliverable
│   ├── secure_scan_vulnerable_app.md  # scanner output (markdown)
│   ├── secure_scan_vulnerable_app.json
│   ├── secure_scan_secure_app.md
│   ├── bandit_vulnerable_app.txt
│   ├── bandit_secure_app.txt
│   └── attack_demo_output.txt
└── .github/workflows/security.yml     # CI: tests + scanner + bandit
```

## Setup

```bash
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
```

## Usage

### 1. Run the static analyser

```bash
# scan a folder (text report with colours)
./venv/bin/python scanner/secure_scan.py vulnerable_app

# markdown / json reports
./venv/bin/python scanner/secure_scan.py vulnerable_app -f markdown -o report.md
./venv/bin/python scanner/secure_scan.py vulnerable_app -f json -o report.json

# only high and critical, and fail the build if any are found (for CI)
./venv/bin/python scanner/secure_scan.py secure_app --min-severity HIGH --fail-on HIGH

# list all rules
./venv/bin/python scanner/secure_scan.py --list-rules
```

| Option | Meaning |
|---|---|
| `targets` | files or folders to scan (`.py` and Jinja `.html` templates) |
| `-f`, `--format` | `text` (default), `json` or `markdown` |
| `-o`, `--output` | write the report to a file |
| `--min-severity` | hide findings below `LOW` / `MEDIUM` / `HIGH` / `CRITICAL` |
| `--fail-on` | exit code 1 if a finding at this level or above exists |
| `--no-color` | plain text output |
| `--list-rules` | print the rule list |

To suppress a reviewed false positive, add `# nosec` or `# secure-scan: ignore` on that line.

Example output:

```
CRITICAL SCR001 Use of eval()/exec() - code injection
         vulnerable_app/app.py:221   [CWE-95, confidence HIGH]
         > output = str(eval(request.form["expression"]))
         eval() executes a dynamically built expression (user-controlled input reaches this call)
         fix: Never evaluate user input as code. Use ast.literal_eval for literals or write a small parser/whitelist for the operations you actually need.
```

**Rules:**

| Rule | Checks for | CWE |
|---|---|---|
| SCR001 | `eval` / `exec` | CWE-95 |
| SCR002 | `pickle`, `marshal`, `shelve` loading | CWE-502 |
| SCR003 | `shell=True`, `os.system`, `os.popen` | CWE-78 |
| SCR004 | SQL built with `+`, `%`, `.format`, f-strings | CWE-89 |
| SCR005 | hard-coded passwords, keys, tokens | CWE-798 |
| SCR006 | MD5 / SHA1 | CWE-327 |
| SCR007 | `random` module used for values | CWE-330 |
| SCR008 | Flask `debug=True` | CWE-489 |
| SCR009 | `render_template_string` with dynamic template | CWE-1336 |
| SCR010 | `\|safe`, `Markup()`, `autoescape false` | CWE-79 |
| SCR011 | `open` / `send_file` with request data | CWE-22 |
| SCR012 | `requests` / `urlopen` with request data | CWE-918 |
| SCR013 | `redirect()` to request data | CWE-601 |
| SCR014 | `yaml.load` without `SafeLoader` | CWE-502 |
| SCR015 | `verify=False`, unverified SSL context | CWE-295 |
| SCR016 | passwords / tokens in log calls | CWE-532 |
| SCR017 | binding to `0.0.0.0` | CWE-1327 |
| SCR018 | tracebacks produced for responses | CWE-209 |
| SCR019 | saving uploads with the client's file name | CWE-434 |
| SCR020 | `tempfile.mktemp` | CWE-377 |
| SCR021 | `assert` used for access checks | CWE-617 |
| SCR022 | admin / role check based on a cookie | CWE-565 |

### 2. Run Bandit for comparison

```bash
./venv/bin/bandit -r vulnerable_app
./venv/bin/bandit -r secure_app
```

### 3. See the attacks

```bash
./venv/bin/python demo/attack_demo.py
```

The demo runs in memory with Flask's test client and a temporary database. It does not start
a server.

### 4. Run the tests

```bash
./venv/bin/python -m pytest
```

### 5. Run the apps in a browser

```bash
# vulnerable version – http://127.0.0.1:5000  (login: admin / admin@123)
./venv/bin/python vulnerable_app/app.py

# secure version
export NOTEKEEPER_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export NOTEKEEPER_ADMIN_PASSWORD='pick-a-long-password'
./venv/bin/python secure_app/app.py
```

## Main recommendations

1. Use parameterised queries everywhere. Never build SQL from strings.
2. Never pass user input to `eval`, `exec`, `pickle`, `yaml.load` or a shell.
3. Keep Jinja auto-escaping on and templates static. Add a Content-Security-Policy.
4. Check authorisation on the server for every object (owner checks, roles from the database).
5. Use `secrets` for tokens and scrypt / argon2 / bcrypt for passwords.
6. Keep secrets in the environment, not in code. Turn debug off in production.
7. Add CSRF tokens, rate limiting, upload limits and security headers.
8. Run static analysis (Bandit + `secure_scan.py`) and the security tests in CI.

The full explanation of each finding is in
[`reports/SECURITY_REVIEW_REPORT.md`](reports/SECURITY_REVIEW_REPORT.md).

## Disclaimer

This project is for learning. The vulnerable application and the attack payloads must only be
used on systems you own or have written permission to test.
