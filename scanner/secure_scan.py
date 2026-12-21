#!/usr/bin/env python3
"""
secure_scan.py - a small static analyser for Python web applications.

It parses each file into an abstract syntax tree (AST) and walks it looking
for insecure coding patterns: injection sinks, dangerous functions, weak
crypto, hard-coded secrets, insecure framework settings and so on.

A light-weight taint tracker follows values that come from the HTTP request
(request.args, request.form, request.cookies, ...) through local variables,
so a finding can say whether attacker-controlled data reaches a dangerous
call. Findings with tainted input are reported with higher confidence.

Usage:
    python scanner/secure_scan.py vulnerable_app/
    python scanner/secure_scan.py app.py --format json -o report.json
    python scanner/secure_scan.py src/ --format markdown -o report.md --min-severity MEDIUM
"""
import argparse
import ast
import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field

SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SKIP_DIRS = {"venv", ".venv", "env", ".git", "__pycache__", "node_modules", "site-packages", ".tox"}


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    cwe: str
    owasp: str
    fix: str


RULES = {r.id: r for r in [
    Rule("SCR001", "Use of eval()/exec() - code injection", "CRITICAL", "CWE-95",
         "A03:2021 Injection",
         "Never evaluate user input as code. Use ast.literal_eval for literals or write a small "
         "parser/whitelist for the operations you actually need."),
    Rule("SCR002", "Insecure deserialization (pickle/marshal/shelve)", "CRITICAL", "CWE-502",
         "A08:2021 Software and Data Integrity Failures",
         "Do not unpickle data that a user can modify. Use JSON (json.loads) or a signed session "
         "and validate the resulting structure."),
    Rule("SCR003", "OS command execution through a shell", "HIGH", "CWE-78",
         "A03:2021 Injection",
         "Call subprocess.run() with an argument list and shell=False, validate input against a "
         "strict allow-list (e.g. ipaddress.ip_address) and set a timeout."),
    Rule("SCR004", "SQL query built with string formatting", "HIGH", "CWE-89",
         "A03:2021 Injection",
         "Use parameterised queries: cursor.execute('... WHERE id = ?', (value,)). Never build "
         "SQL with +, %, .format() or f-strings."),
    Rule("SCR005", "Hard-coded secret or password", "HIGH", "CWE-798",
         "A07:2021 Identification and Authentication Failures",
         "Load secrets from environment variables or a secrets manager, and rotate any value that "
         "has been committed to version control."),
    Rule("SCR006", "Weak hash algorithm (MD5/SHA1)", "MEDIUM", "CWE-327",
         "A02:2021 Cryptographic Failures",
         "For passwords use a slow salted KDF (scrypt, bcrypt, argon2, PBKDF2 - e.g. "
         "werkzeug.security.generate_password_hash). For integrity use SHA-256 or better."),
    Rule("SCR007", "Non-cryptographic random generator", "MEDIUM", "CWE-330",
         "A02:2021 Cryptographic Failures",
         "Use the secrets module (secrets.token_urlsafe, secrets.randbelow) for tokens, "
         "passwords, OTPs and session identifiers."),
    Rule("SCR008", "Flask debug mode enabled", "HIGH", "CWE-489",
         "A05:2021 Security Misconfiguration",
         "Never run with debug=True outside development: the Werkzeug debugger allows remote "
         "code execution. Read the flag from configuration and default to False."),
    Rule("SCR009", "Server-side template injection / XSS via template string", "HIGH", "CWE-1336",
         "A03:2021 Injection",
         "Keep templates static (render_template with files) and pass user data as context "
         "variables so Jinja2 auto-escapes it."),
    Rule("SCR010", "Auto-escaping disabled (|safe / Markup)", "MEDIUM", "CWE-79",
         "A03:2021 Injection",
         "Remove |safe / Markup() on user-controlled data. If rich text is required, sanitise it "
         "with an allow-list HTML sanitiser such as bleach/nh3."),
    Rule("SCR011", "Path traversal in file access", "HIGH", "CWE-22",
         "A01:2021 Broken Access Control",
         "Use flask.send_from_directory / werkzeug.utils.safe_join, or resolve the real path and "
         "check it is inside the allowed base directory. Sanitise names with secure_filename."),
    Rule("SCR012", "Server-side request forgery (SSRF)", "HIGH", "CWE-918",
         "A10:2021 Server-Side Request Forgery",
         "Allow only http/https, resolve the host and refuse private, loopback and link-local "
         "addresses, disable redirects and set a timeout."),
    Rule("SCR013", "Open redirect", "MEDIUM", "CWE-601",
         "A01:2021 Broken Access Control",
         "Only redirect to relative paths on your own site, or check the target host against an "
         "allow-list."),
    Rule("SCR014", "Unsafe YAML loading", "HIGH", "CWE-502",
         "A08:2021 Software and Data Integrity Failures",
         "Use yaml.safe_load() or pass Loader=yaml.SafeLoader."),
    Rule("SCR015", "TLS certificate verification disabled", "HIGH", "CWE-295",
         "A02:2021 Cryptographic Failures",
         "Remove verify=False. If you need a private CA, pass verify='/path/to/ca.pem'."),
    Rule("SCR016", "Sensitive data written to logs", "MEDIUM", "CWE-532",
         "A09:2021 Security Logging and Monitoring Failures",
         "Never log passwords, tokens or keys. Log the event and the username only."),
    Rule("SCR017", "Server bound to all interfaces", "LOW", "CWE-1327",
         "A05:2021 Security Misconfiguration",
         "Bind to 127.0.0.1 by default and expose the app through a reverse proxy; make the "
         "listen address configurable."),
    Rule("SCR018", "Stack trace / exception details returned to the user", "MEDIUM", "CWE-209",
         "A05:2021 Security Misconfiguration",
         "Log the exception on the server and return a generic error message."),
    Rule("SCR019", "Unsanitised upload filename", "HIGH", "CWE-434",
         "A04:2021 Insecure Design",
         "Pass the name through werkzeug.utils.secure_filename, check the extension against an "
         "allow-list and limit the upload size (MAX_CONTENT_LENGTH)."),
    Rule("SCR020", "Insecure temporary file (mktemp)", "MEDIUM", "CWE-377",
         "A01:2021 Broken Access Control",
         "Use tempfile.mkstemp() or tempfile.NamedTemporaryFile()."),
    Rule("SCR021", "Use of assert for a security check", "LOW", "CWE-617",
         "A04:2021 Insecure Design",
         "assert statements are removed with python -O. Raise an exception or return an error."),
    Rule("SCR022", "Authorisation decision based on a client-side cookie", "HIGH", "CWE-565",
         "A01:2021 Broken Access Control",
         "Store roles on the server (database or signed session) and check them there; never "
         "trust a plain cookie the browser can edit."),
]}

SECRET_NAME = re.compile(r"(secret|passw(or)?d|pwd|token|api[_-]?key|private[_-]?key|credential)", re.I)
SENSITIVE_LOG_NAME = re.compile(r"(passw(or)?d|pwd|secret|token|api[_-]?key)", re.I)
SQL_WORDS = re.compile(r"\b(select|insert|update|delete|replace|create|drop|alter)\b", re.I)
REQUEST_SOURCES = {"args", "form", "values", "cookies", "headers", "json", "data",
                   "files", "get_json", "get_data", "view_args"}
RANDOM_FUNCS = {"random", "randint", "randrange", "choice", "choices", "sample",
                "getrandbits", "shuffle", "uniform"}
SQL_EXEC_FUNCS = {"execute", "executemany", "executescript", "raw", "text"}
SANITIZERS = {"int", "float", "bool", "len", "secure_filename", "safe_join", "escape", "quote",
              "ip_address", "ip_network", "url_for", "abs", "hash_password", "generate_password_hash",
              "check_password_hash", "compare_digest"}
# addresses that mean "listen on every interface" (this is a pattern to detect, not a bind)
ALL_INTERFACES = {"0.0.0.0", "::"}  # nosec B104
HTTP_CLIENT_FUNCS = {"get", "post", "put", "delete", "patch", "head", "request", "urlopen"}


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    confidence: str
    cwe: str
    owasp: str
    file: str
    line: int
    code: str
    message: str
    fix: str = field(repr=False)


def dotted_name(node):
    """Return 'a.b.c' for a Name/Attribute chain, or '' if it is not one."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    if isinstance(node, ast.Call):
        inner = dotted_name(node.func)
        if inner:
            parts.append(inner + "()")
            return ".".join(reversed(parts))
    return ""


def is_string_building(node):
    """True if the expression builds a string dynamically (+, %, .format, f-string)."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


def literal_text(node):
    """Collect the constant string parts of an expression (to look for SQL keywords)."""
    out = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            out.append(sub.value)
    return " ".join(out)


class FunctionTaint:
    """Tracks which local names hold request-controlled data inside one function."""

    def __init__(self):
        self.tainted = set()

    def expr_is_tainted(self, node):
        if node is None:
            return False
        # a value passed through a validator / converter is considered clean
        if isinstance(node, ast.Call):
            func = dotted_name(node.func).split(".")[-1]
            if func in SANITIZERS or func.startswith(("is_safe", "validate", "sanitize", "sanitise")):
                return False
        # x if is_safe(x) else default  -> clean when the test is a validator
        if isinstance(node, ast.IfExp) and isinstance(node.test, ast.Call):
            func = dotted_name(node.test.func).split(".")[-1]
            if func.startswith(("is_safe", "validate", "is_valid", "allowed")):
                return self.expr_is_tainted(node.orelse)
        if isinstance(node, ast.Name):
            return node.id in self.tainted
        if isinstance(node, ast.Attribute):
            name = dotted_name(node)
            if name.startswith("request.") and name.split(".")[1].rstrip("()") in REQUEST_SOURCES:
                return True
        return any(self.expr_is_tainted(child) for child in ast.iter_child_nodes(node))


class Analyzer(ast.NodeVisitor):
    def __init__(self, path, source):
        self.path = path
        self.lines = source.splitlines()
        self.findings = []
        self.taint_stack = [FunctionTaint()]
        self.imports = {}           # alias -> real module/name
        self.route_params = []      # names of URL parameters of the current view

    # ------------------------------------------------------------------ utils
    @property
    def taint(self):
        return self.taint_stack[-1]

    def real_name(self, node):
        name = dotted_name(node)
        if not name:
            return ""
        head, _, rest = name.partition(".")
        head = self.imports.get(head, head)
        return head + ("." + rest if rest else "")

    def add(self, rule_id, node, message, tainted=None):
        rule = RULES[rule_id]
        line = getattr(node, "lineno", 0)
        code = self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""
        if "nosec" in code or "secure-scan: ignore" in code:
            return
        if tainted is None:
            confidence = "MEDIUM"
        else:
            confidence = "HIGH" if tainted else "LOW"
        if tainted:
            message += " (user-controlled input reaches this call)"
        self.findings.append(Finding(rule.id, rule.title, rule.severity, confidence, rule.cwe,
                                     rule.owasp, self.path, line, code, message, rule.fix))

    def any_tainted(self, call):
        args = list(call.args) + [k.value for k in call.keywords]
        return any(self.taint.expr_is_tainted(a) for a in args)

    # ---------------------------------------------------------------- imports
    def visit_Import(self, node):
        for alias in node.names:
            self.imports[alias.asname or alias.name] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        for alias in node.names:
            self.imports[alias.asname or alias.name] = f"{node.module}.{alias.name}"
        self.generic_visit(node)

    # -------------------------------------------------------------- functions
    def _visit_function(self, node):
        taint = FunctionTaint()
        # URL parameters of a Flask/FastAPI view come straight from the client
        is_view = any(isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute)
                      and d.func.attr in {"route", "get", "post", "put", "delete", "patch"}
                      for d in node.decorator_list)
        if is_view:
            taint.tainted.update(a.arg for a in node.args.args)
        self.taint_stack.append(taint)
        self.generic_visit(node)
        self.taint_stack.pop()

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function

    def visit_ExceptHandler(self, node):
        self.generic_visit(node)

    # ------------------------------------------------------------ assignments
    def _mark_targets(self, targets, value):
        tainted = self.taint.expr_is_tainted(value)
        for target in targets:
            for sub in ast.walk(target):
                if isinstance(sub, ast.Name):
                    if tainted:
                        self.taint.tainted.add(sub.id)
                    else:
                        self.taint.tainted.discard(sub.id)

    def _check_secret_assignment(self, target, value, node):
        if not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
            return
        if len(value.value) < 4:
            return
        name = ""
        if isinstance(target, (ast.Name, ast.Attribute)):
            name = dotted_name(target)
        elif isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant):
            name = str(target.slice.value)
        if name and SECRET_NAME.search(name.split(".")[-1]):
            self.add("SCR005", node, f"'{name}' is assigned a literal string value")

    def visit_Assign(self, node):
        for target in node.targets:
            self._check_secret_assignment(target, node.value, node)
        self._mark_targets(node.targets, node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if node.value is not None:
            self._check_secret_assignment(node.target, node.value, node)
            self._mark_targets([node.target], node.value)
        self.generic_visit(node)

    def visit_AugAssign(self, node):
        if self.taint.expr_is_tainted(node.value) and isinstance(node.target, ast.Name):
            self.taint.tainted.add(node.target.id)
        self.generic_visit(node)

    def visit_For(self, node):
        self._mark_targets([node.target], node.iter)
        self.generic_visit(node)

    def visit_Assert(self, node):
        text = ast.unparse(node.test).lower()
        if any(w in text for w in ("admin", "auth", "role", "permission", "user", "logged")):
            self.add("SCR021", node, "assert used to enforce an access check")
        self.generic_visit(node)

    def visit_Compare(self, node):
        # request.cookies.get("is_admin") == "1"  -> trusting a client cookie for authz
        text = ast.unparse(node)
        if "request.cookies" in text and re.search(r"admin|role|is_staff|privilege", text, re.I):
            self.add("SCR022", node, "access decision depends on a cookie value sent by the browser")
        self.generic_visit(node)

    # ------------------------------------------------------------------ calls
    def visit_Call(self, node):
        name = self.real_name(node.func)
        short = name.split(".")[-1] if name else ""
        tainted_args = self.any_tainted(node)

        # SCR001 eval / exec
        if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            self.add("SCR001", node, f"{short}() executes a dynamically built expression", tainted_args)

        # SCR002 insecure deserialization
        if name in {"pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load",
                    "marshal.loads", "marshal.load", "shelve.open", "dill.loads", "jsonpickle.decode"}:
            self.add("SCR002", node, f"{name}() can execute arbitrary code while loading data", tainted_args)

        # SCR003 command execution
        if name.startswith("subprocess.") and short in {"call", "run", "Popen", "check_output", "check_call",
                                                          "getoutput", "getstatusoutput"}:
            shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                        for k in node.keywords)
            if shell or short in {"getoutput", "getstatusoutput"}:
                self.add("SCR003", node, f"{name}() runs the command through /bin/sh", tainted_args)
        if name in {"os.system", "os.popen", "os.popen2", "os.popen3", "commands.getoutput"}:
            self.add("SCR003", node, f"{name}() runs the command through /bin/sh", tainted_args)

        # SCR004 SQL injection
        if short in SQL_EXEC_FUNCS and node.args:
            query = node.args[0]
            query_tainted = self.taint.expr_is_tainted(query)
            if is_string_building(query) and (SQL_WORDS.search(literal_text(query)) or query_tainted):
                self.add("SCR004", node, "the SQL text is built from variables instead of bound parameters",
                         query_tainted)
            elif isinstance(query, ast.Name) and query.id in self.taint.tainted:
                self.add("SCR004", node, f"query string '{query.id}' contains request data", True)

        # SCR006 weak hashes
        if name in {"hashlib.md5", "hashlib.sha1", "Crypto.Hash.MD5.new", "Crypto.Hash.SHA.new"}:
            used_for_security = not any(k.arg == "usedforsecurity" and isinstance(k.value, ast.Constant)
                                        and k.value.value is False for k in node.keywords)
            if used_for_security:
                self.add("SCR006", node, f"{name}() is broken for security purposes")
        if name == "hashlib.new" and node.args and isinstance(node.args[0], ast.Constant) \
                and str(node.args[0].value).lower() in {"md5", "sha1"}:
            self.add("SCR006", node, f"hashlib.new('{node.args[0].value}') is broken for security purposes")

        # SCR007 weak randomness
        if name.startswith("random.") and short in RANDOM_FUNCS:
            self.add("SCR007", node, f"{name}() is predictable (Mersenne Twister)")

        # SCR008 / SCR017 app.run(debug=True, host='0.0.0.0')
        if short == "run" and isinstance(node.func, ast.Attribute):
            for kw in node.keywords:
                if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self.add("SCR008", node, "app.run(debug=True) exposes the interactive debugger")
                if kw.arg == "host" and isinstance(kw.value, ast.Constant) and kw.value.value in ALL_INTERFACES:
                    self.add("SCR017", node, f"server listens on {kw.value.value} (every network interface)")

        # SCR009 template injection
        if short in {"render_template_string", "from_string", "Template"} and node.args:
            tpl = node.args[0]
            if is_string_building(tpl) or self.taint.expr_is_tainted(tpl):
                self.add("SCR009", node, "the template source itself is built from variables",
                         self.taint.expr_is_tainted(tpl))

        # SCR010 Markup() on dynamic data
        if short == "Markup" and node.args and not isinstance(node.args[0], ast.Constant):
            self.add("SCR010", node, "Markup() marks dynamic data as safe HTML", self.any_tainted(node))

        # SCR011 path traversal
        if short in {"send_file", "open", "send_static_file"} and node.args:
            if self.taint.expr_is_tainted(node.args[0]):
                self.add("SCR011", node, f"{short}() opens a path that contains request data", True)

        # SCR012 SSRF
        is_http = (name.startswith(("requests.", "httpx.", "urllib.request.", "urllib3."))
                   and short in HTTP_CLIENT_FUNCS)
        if is_http and node.args and self.taint.expr_is_tainted(node.args[0]):
            self.add("SCR012", node, f"{name}() fetches a URL chosen by the client", True)

        # SCR015 verify=False
        if name.startswith(("requests.", "httpx.")):
            for kw in node.keywords:
                if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    self.add("SCR015", node, "certificate verification is turned off")
        if name == "ssl._create_unverified_context":
            self.add("SCR015", node, "an unverified SSL context is created")

        # SCR013 open redirect
        if short == "redirect" and node.args and self.taint.expr_is_tainted(node.args[0]):
            self.add("SCR013", node, "redirect target is taken from the request", True)

        # SCR014 yaml.load
        if name in {"yaml.load", "yaml.load_all", "yaml.unsafe_load"}:
            safe = any(k.arg == "Loader" and "Safe" in dotted_name(k.value) for k in node.keywords)
            if not safe and name != "yaml.unsafe_load" and len(node.args) > 1:
                safe = "Safe" in dotted_name(node.args[1])
            if not safe:
                self.add("SCR014", node, f"{name}() can construct arbitrary Python objects")

        # SCR016 secrets in logs
        if (name.startswith(("logging.", "log.", "logger.")) or short == "print") and short in {
                "debug", "info", "warning", "error", "critical", "exception", "log", "print"}:
            for arg in node.args[1:] if short != "print" else node.args:
                for sub in ast.walk(arg):
                    if isinstance(sub, ast.Name) and SENSITIVE_LOG_NAME.search(sub.id):
                        self.add("SCR016", node, f"variable '{sub.id}' is written to the log")
                        break

        # SCR018 traceback to the client
        if name in {"traceback.format_exc", "traceback.format_exception", "traceback.print_exc"}:
            self.add("SCR018", node, "a full stack trace is produced; make sure it never reaches the response")

        # SCR019 saving an upload under the client's file name
        if short == "save" and node.args:
            text = ast.unparse(node.args[0])
            if ".filename" in text and "secure_filename" not in text:
                self.add("SCR019", node, "upload is saved using the filename chosen by the client")

        # SCR020 tempfile.mktemp
        if name == "tempfile.mktemp":
            self.add("SCR020", node, "mktemp() is race-prone")

        # flask config secrets: app.config["SECRET_KEY"] = "..." handled in visit_Assign;
        # app.config.update(SECRET_KEY="...")
        if short == "update" and "config" in name:
            for kw in node.keywords:
                if kw.arg and SECRET_NAME.search(kw.arg) and isinstance(kw.value, ast.Constant) \
                        and isinstance(kw.value.value, str):
                    self.add("SCR005", node, f"config '{kw.arg}' is a literal string")

        self.generic_visit(node)

    # ------------------------------------------------------- template strings
    def visit_Constant(self, node):
        if isinstance(node.value, str) and re.search(r"\|\s*safe\b|autoescape\s+false", node.value):
            self.add("SCR010", node, "inline template turns off auto-escaping")


TEMPLATE_SAFE = re.compile(r"\{\{[^}]*\|\s*safe\b[^}]*\}\}|\{%\s*autoescape\s+false\s*%\}")


def scan_template(path):
    findings = []
    rule = RULES["SCR010"]
    with open(path, encoding="utf-8", errors="replace") as fh:
        for lineno, line in enumerate(fh, 1):
            if TEMPLATE_SAFE.search(line):
                findings.append(Finding(rule.id, rule.title, rule.severity, "MEDIUM", rule.cwe, rule.owasp,
                                        path, lineno, line.strip(),
                                        "template output is not HTML-escaped", rule.fix))
    return findings


def scan_file(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        source = fh.read()
    try:
        tree = ast.parse(source, filename=path)
    except SyntaxError as exc:
        print(f"[!] could not parse {path}: {exc}", file=sys.stderr)
        return []
    analyzer = Analyzer(path, source)
    analyzer.visit(tree)
    return analyzer.findings


def iter_files(targets):
    for target in targets:
        if os.path.isfile(target):
            yield target
            continue
        for root, dirs, files in os.walk(target):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for name in sorted(files):
                if name.endswith((".py", ".html", ".jinja", ".jinja2", ".j2")):
                    yield os.path.join(root, name)


def scan(targets):
    findings = []
    for path in iter_files(targets):
        if path.endswith(".py"):
            findings.extend(scan_file(path))
        else:
            findings.extend(scan_template(path))
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.file, f.line))
    return findings


# --------------------------------------------------------------------- output
COLORS = {"CRITICAL": "\033[1;37;41m", "HIGH": "\033[1;31m", "MEDIUM": "\033[1;33m", "LOW": "\033[1;36m"}
RESET = "\033[0m"


def summary(findings):
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] += 1
    return counts


def format_text(findings, color=True):
    out = []
    for f in findings:
        sev = f"{COLORS[f.severity]}{f.severity:<8}{RESET}" if color else f"{f.severity:<8}"
        out.append(f"{sev} {f.rule_id} {f.title}")
        out.append(f"         {f.file}:{f.line}   [{f.cwe}, confidence {f.confidence}]")
        out.append(f"         > {f.code}")
        out.append(f"         {f.message}")
        out.append(f"         fix: {f.fix}")
        out.append("")
    counts = summary(findings)
    out.append(f"Total findings: {len(findings)}  " +
               "  ".join(f"{k}={v}" for k, v in sorted(counts.items(), key=lambda kv: -SEVERITY_ORDER[kv[0]])))
    return "\n".join(out)


def format_markdown(findings, targets):
    counts = summary(findings)
    out = ["# secure_scan report", "",
           f"Scanned: `{'`, `'.join(targets)}`", "",
           "| Severity | Count |", "|---|---|"]
    for sev in sorted(counts, key=lambda s: -SEVERITY_ORDER[s]):
        out.append(f"| {sev} | {counts[sev]} |")
    out += ["", f"**Total: {len(findings)}**", "",
            "| # | Severity | Rule | Location | CWE | Confidence | Detail |",
            "|---|---|---|---|---|---|---|"]
    for i, f in enumerate(findings, 1):
        detail = f.message.replace("|", "\\|")
        out.append(f"| {i} | {f.severity} | {f.rule_id} {f.title} | `{f.file}:{f.line}` | "
                   f"{f.cwe} | {f.confidence} | {detail} |")
    out += ["", "## Remediation guidance", ""]
    for rule_id in sorted({f.rule_id for f in findings}):
        r = RULES[rule_id]
        out.append(f"- **{r.id} – {r.title}** ({r.cwe}, {r.owasp}): {r.fix}")
    return "\n".join(out) + "\n"


def format_json(findings, targets):
    return json.dumps({"targets": targets, "summary": summary(findings), "total": len(findings),
                       "findings": [asdict(f) for f in findings]}, indent=2)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Static security scanner for Python / Flask code.")
    parser.add_argument("targets", nargs="*", default=["."], help="files or directories to scan")
    parser.add_argument("-f", "--format", choices=["text", "json", "markdown"], default="text")
    parser.add_argument("-o", "--output", help="write the report to a file instead of stdout")
    parser.add_argument("--min-severity", choices=list(SEVERITY_ORDER), default="LOW",
                        help="hide findings below this severity")
    parser.add_argument("--fail-on", choices=list(SEVERITY_ORDER), default=None,
                        help="exit with status 1 if a finding of this severity or higher exists (for CI)")
    parser.add_argument("--no-color", action="store_true", help="plain text output")
    parser.add_argument("--list-rules", action="store_true", help="show all rules and exit")
    args = parser.parse_args(argv)

    if args.list_rules:
        for r in RULES.values():
            print(f"{r.id}  {r.severity:<8} {r.cwe:<9} {r.title}")
        return 0

    findings = [f for f in scan(args.targets)
                if SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[args.min_severity]]

    if args.format == "json":
        report = format_json(findings, args.targets)
    elif args.format == "markdown":
        report = format_markdown(findings, args.targets)
    else:
        report = format_text(findings, color=not args.no_color and not args.output and sys.stdout.isatty())

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report if report.endswith("\n") else report + "\n")
        print(f"[+] {len(findings)} findings written to {args.output}")
    else:
        print(report)

    if args.fail_on and any(SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[args.fail_on] for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
