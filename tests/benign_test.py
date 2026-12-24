"""모양으로 오탐을 거르는 규칙: 거를 것은 거르고, 진짜 비밀값·위험 호출은 남기는지"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from analyzer.code import redos, sinks  # noqa: E402
from analyzer.code.benign import fixed_include, html_literal, not_state_change  # noqa: E402
from analyzer.code.templates import SKIP_LINE, scan_template  # noqa: E402


def hits(rel, text):
    return [r["rule"] for r in scan_template("r", rel, Path(rel), text)]


NOT = [
    ("a/keys.go", 'const apiKeyFieldID = "powerDnsApiKey"\n'), ("a/x.go", 'InstallSecretFileName = ".install_secret"\n'),
    ("a/x.go", 'GitHubClientSecretCol = "client_secret"\n'), ("a/x.go", 'privateKeyPath = "csaf-openpgp-private-key.asc"\n'),
    ("a/x.go", 'secretIDLocalPrefix = "secret_id_local/"\n'), ("a/x.go", 'tmplAuthResetPassword = "auth/reset_passwd"\n'),
    ("app/R.php", "<?php\n'password' => 'required|min:8|confirmed',\n"), ("app/U.php", "<?php\n'password' => 'hashed',\n"),
    ("app/P.php", "<?php\n'secret_key' => '[data-test-secret-key]',\n"), ("app/P.php", "<?php\n'password' => '%app.smtp.password%',\n"),
    ("src/c.ts", 'export const SAML_SESSION_KEY_PREFIX = "saml-session:";\n'), ("benchmark/p.js", "login({password: 'benchmark_password'});\n"),
    ("src/s.js", "const searchStorageKey = 'admin.v1.dataBrowser.search'\n"),
    ("src/b.js", 'var _keyStr = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";\n'),
    ("src/r.py", 'RECAPTCHA_PUBLIC_KEY = "6LedRP0SAAAAAOF03Nsv_ny2NzOF_Dthe_Xn269v"\n'),
    ("src/z.ts", '/** Example: [{ "key": "cbf_cywdkexrtqc73f97gd4w6g", "name": "x" }] */\n'),
    ("t/a.html", "<script>\nconst params = new URLSearchParams(window.location.search);\n</script>\n"),
    ("docker-compose.yml", "x:\n  DB_PASSWORD: *db-password\n"), ("docker-compose.yml", "x:\n  ROOT_PASSWORD: \"CHANGE_ME_TOO\"\n"),
]
YES = [
    ("a/x.go", 'jwtSecret := "s3cr3t-signing-value"\n', "secret-literal-go-cs-rb"), ("a/x.go", 'signingKey = "k8Jd92LmQpX7"\n', "secret-literal-go-cs-rb"),
    ("a/x.go", 'secret := []byte("usememos-prod")\n', "secret-literal-go-cs-rb"),
    ("app/c.php", "<?php\n'password' => 'Sup3rS3cret!',\n", "php-config-secret"), ("app/c.php", "<?php\ndefine('AUTH_KEY', 'ab12cd34ef56');\n", "php-config-secret"),
    ("src/a.js", 'const API_KEY_SECRET = process.env.API_KEY_SECRET || "endpoint-proxy-api-key-secret";\n', "js-secret-default"),
    ("src/a.js", 'const DEFAULT_PASSWORD = "123456";\n', "js-secret-default"),
    ("src/a.js", 'clientSecret: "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",\n', "js-secret-default"),
    ("src/a.py", 'service_token = "k23XRwEFKYnaKDk2esbRgEG49sLN6CDV"\n', "sg-secret-60"),
    ("t/a.html", "<script>\nel.innerHTML = location.hash;\n</script>\n", "inline-dom-sink"),
    ("t/a.html", "<script>\nwindow.location.href = location.search.slice(5);\n</script>\n", "inline-dom-sink"),
    ("t/a.html", "<script>\ndocument.write('<b>' + name + '</b>');\n</script>\n", "inline-dom-sink"),
    ("docker-compose.yml", "x:\n  DB_PASSWORD: hunter2222\n", "yml-secret"),
    ("config/config.json", '{\n "username": "root",\n "password": "password"\n}\n', "json-secret"),
]
SECRETS = {"secret-literal-go-cs-rb", "php-config-secret", "js-secret-default", "sg-secret-60", "yml-secret", "inline-dom-sink", "py-secret-literal"}
bad = 0
for rel, t in NOT:
    h = set(hits(rel, t)) & SECRETS
    if h:
        bad += 1
        print("걸러지지 않음", rel, t.strip()[:70], h)
for rel, t, want in YES:
    h = hits(rel, t)
    if want not in h:
        bad += 1
        print("놓침", want, rel, t.strip()[:70], h)

for t, want in (("$global['systemRootPath'] . 'objects/video.php'", True), ("$this->getProjectDir() . '/vendor/autoload.php'", True),
                ("$_GET['root'] . '/x/a.php'", False), ("$module . '/index.php'", False), ("$rootPath . $page . '/a.php'", False),
                ("$configFile", False), ("$this->rootDir . \"/lang/{$l}.php\"", False), ("$basePath . '/' . $name", False)):
    if fixed_include(t) != want:
        bad += 1
        print("fixed_include", t, "기대", want)


for t, want in (("useSWR<Type.ListResult, Error>(url)", False), ("new ArrayList<String>(n)", False), ("s.replace(/</g, '&lt;')", False),
                ("(<Overlay a={1}>x</Overlay>)", False), ("'usage: tool <file>'", False), ("'<b>' + name + '</b>'", True),
                ('f"""\n<!DOCTYPE html><html>{x}"""', True), ("`<svg viewBox=\"0\">${n}</svg>`", True), ('"it\'s <td class=x>" + v', True)):
    if html_literal(t) != want:
        bad += 1
        print("html_literal", t, "기대", want)
for n, recv, code, arg, lang, want in (
        ("acceptsJson", "self", "self::acceptsJson()", "", "php", True), ("Markdown2HTML", "converter", "converter.Markdown2HTML(x)", "x", "go", True),
        ("cancel", "", "defer cancel()", "", "go", True), ("Unlock", "s.l", "defer s.l.Unlock()", "", "go", True), ("Issues", "m", "m.Issues(ctx)", "ctx", "go", True),
        ("IssueStateType", "types", "types.IssueStateType(s)", "s", "go", True), ("confirm", "$this", "$this->confirm('Ready?')", "'Ready?'", "php", True),
        ("cancel", "order", "order.cancel()", "", "java", False), ("cancelGeneration", "p", "p.cancelGeneration(id)", "id", "php", False),
        ("IssueToken", "user", "user.IssueToken(c)", "c", "go", False), ("markAsPaid", "order", "order.markAsPaid()", "", "java", False),
        ("MarkCodeAsUsed", "o", "o.MarkCodeAsUsed(h)", "h", "go", False), ("unlockAccount", "u", "u.unlockAccount(id)", "id", "java", False),
        ("completeOrder", "s", "s.completeOrder(id)", "id", "java", False), ("payOrder", "s", "s.payOrder(id)", "id", "java", False),
        ("issueCoupon", "s", "s.issueCoupon(id)", "id", "java", False), ("publishPost", "s", "s.publishPost(id)", "id", "js", False),
        ("confirm", "order", "order.confirm(id)", "id", "java", False), ("acceptInvite", "s", "s.acceptInvite(t)", "t", "js", False)):
    if not_state_change({"name": n, "recv": recv, "code": code, "args": [{"text": arg}] if arg else []}, lang) != want:
        bad += 1
        print("not_state_change", n, code, "기대", want)


def go(recv):
    c = {"name": "Write", "recv": recv, "kind": "call", "code": f"{recv}.Write([]byte(x))", "args": [{"text": "[]byte(x)"}]}
    return "sg-go-xss-3" in [r["id"] for r in sinks.match_rules(c, "go")]


for recv, want in (("w", True), ("ctx.Resp", True), ("c.Response().Writer", True), ("c.Writer", True), ("hasher", False), ("h", False), ("buf", False),
                   ("batchStdinWriter", False), ("sha", False)):
    if go(recv) != want:
        bad += 1
        print("go Write", recv, "기대", want)
rx = next(r["recv"] for r in sinks._R if r["id"] == "sg-go-xss-3")
mongo = next(r["unless_recv"] for r in sinks._R if r["id"] == "js-mongo-input")
for p in (rx, SKIP_LINE.pattern, mongo):
    k = (redos.analyze(p, "") or {}).get("kind")
    if k != "SAFE":
        bad += 1
        print("ReDoS", k, p)
print("FAIL" if bad else "OK benign", bad)
sys.exit(bool(bad))
