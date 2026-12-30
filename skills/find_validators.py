"""검증·살균 함수 목록 뽑기 — '방어가 있긴 한데 틀린' 결함을 사람이나 AI 가 보게 할 위치를 정한다.

  python skills/find_validators.py <소스 폴더> [--json] [--out validators.json]

왜: 검증 함수의 논리 결함(IPv6 변환 주소를 놓치는 SSRF 차단, 정규화 전 경로 비교, 앞부분만 보는 URL 검사 …)은
'있어야 할 호출이 없다' 가 아니라 '있는 검사가 틀렸다' 라서 패턴 규칙으로 옳고 그름을 가릴 수 없다. 규칙으로 잡으려 들면
멀쩡한 검증 함수에 전부 경고가 붙는다. 대신 할 수 있는 것은 **검증 함수가 어디 있는지를 빠짐없이, 적게** 찾는 일이다.
이 도구는 취약점이라고 말하지 않는다 — "보안 판단을 내리는 함수 N개, 각각 이 지시서로 볼 것" 이라고만 말한다.

찾는 법: 함수 이름을 소문자·밑줄 제거 형태로 바꿔 스킬 섹션의 `신호` 조각과 맞춰 본다 (index.json). 신호는 섹션마다 손으로 고른
이름 조각(checkip, sanitizeurl, resolveclass …)이라 섹션을 늘리면 찾는 범위도 같이 늘어난다. 테스트·예제·벤더 경로는 뺀다.
"""
from __future__ import annotations

import io
import json
import os
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parent.parent)]
import skilllib as L  # noqa: E402
from analyzer.common import in_package  # noqa: E402

EXT = {".go": "go", ".php": "php", ".java": "java", ".kt": "kotlin", ".js": "js", ".ts": "js", ".jsx": "js", ".tsx": "js", ".mjs": "js",
       ".py": "py", ".rb": "rb", ".cs": "cs", ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".hpp": "c", ".cxx": "c", ".hh": "c", ".hxx": "c"}
SKIP_DIR = {"node_modules", "vendor", ".git", "dist", "build", "target", "__pycache__", "__macosx", "third_party", "thirdparty", "testdata",
            "test", "tests", "__tests__", "spec", "examples", "example", "docs", "fixtures", "mocks", "e2e", "bench", "benchmarks"}


def into(root, d: str, dirs: list) -> list:
    """들어가 볼 폴더들. 자바 패키지의 안쪽에서는 test · spec · vendor 도 폴더 뜻이 아니라 업무 이름이다"""
    own = in_package(os.path.relpath(d, root))
    return [x for x in dirs if not x.startswith(".") and (own or x.lower() not in SKIP_DIR)]


CONTROL = ("if", "for", "while", "switch", "return", "catch", "else", "new", "throw", "do", "try", "foreach", "elseif", "await",
           "function", "case", "typeof", "sizeof", "super", "this")
MAX_BYTES = 1_500_000


def _ident_before(line: str, pos: int) -> str:
    e = pos
    while e > 0 and line[e - 1] in " \t":
        e -= 1
    b = e
    while b > 0 and (line[b - 1].isalnum() or line[b - 1] in "_$") and line[b - 1].isascii():
        b -= 1
    return line[b:e]


def def_name(line: str, lang: str) -> str:
    """한 줄이 함수 정의로 보이면 그 이름 (아니면 빈 문자열). 문자열 로직만 쓴다."""
    st = line.strip()
    if not st or st[0] in "/*#" or "(" not in st:
        return ""
    if lang == "py":
        if st.startswith(("def ", "async def ")):
            return _ident_before(st, st.find("("))
        return ""
    if lang == "go":
        if not st.startswith("func "):
            return ""
        p = st.find("(")
        if p == 5 or st[5:p].strip() == "":               # 수신자가 있는 메서드: func (r *T) Name(
            q = st.find(")", p)
            p = st.find("(", q) if q != -1 else -1
        return _ident_before(st, p) if p > 0 else ""
    if lang == "rb":
        if st.startswith("def "):
            return st[4:].split("(")[0].split()[0].replace("self.", "").rstrip("?!")
        return ""
    if lang == "php" or (lang == "js" and "function " in st):
        f = st.find("function ")
        if f != -1:
            p = st.find("(", f)
            nm = _ident_before(st, p) if p != -1 else ""
            if nm and nm != "function":
                return nm
        if lang == "php":
            return ""
    if lang == "kotlin":
        f = st.find("fun ")
        if f == -1:
            return ""
        nm = _ident_before(st, st.find("(", f))
        return nm.split(".")[-1]
    # java · cs · c/c++ · js 메서드: '… 이름(…) {' 꼴이고 제어문·호출문이 아님
    if not st.endswith("{") and not (lang == "c" and st.endswith(")")) and not st.endswith("=> {"):
        return ""
    if st.endswith(";") or st.startswith(("}", ")")):
        return ""
    p = st.find("(")
    head = st[:p]
    nm = _ident_before(st, p)
    if not nm or nm in CONTROL or head.split(" ")[0] in CONTROL:
        if lang == "js" and "=" in head:                  # const name = (…) => {
            lhs = head.split("=")[0].split()
            return lhs[-1] if lhs and lhs[-1].replace("_", "a").replace("$", "a").isalnum() else ""
        return ""
    if "=" in head or "." in head.split()[-1] or head.rstrip().endswith(("&&", "||", ",", "!")):
        if lang == "js" and "=" in head and "=>" in st:
            lhs = head.split("=")[0].split()
            return lhs[-1] if lhs else ""
        return ""
    if lang in ("java", "cs", "c") and len(head.split()) < 2:   # 반환형 없이 이름만 → 호출문
        return ""
    return nm


# 이름 격자: 섹션의 `신호`(통째 이름 조각)에 없는 보안 판단·변환 함수를 "동사 × 대상" 으로 잡는다.
# 판단 동사나 변환 동사로 시작하고, 이름에 아래 대상 낱말이 들어 있을 때만 — 동사만 보거나 대상만 보면 일반 함수가 쏟아진다.
DECIDE = ("is", "has", "can", "should", "must", "check", "verify", "validate", "assert", "ensure", "require", "allow", "deny", "permit",
          "authorize", "authenticate", "match", "compare", "equal", "constanttime", "timingsafe")
TRANSFORM = ("sanitize", "sanitise", "escape", "unescape", "quote", "unquote", "strip", "clean", "purify", "filter", "encode", "decode",
             "normalize", "normalise", "canonicalize", "canonical", "without", "unentity", "resolve", "join", "expand", "parse", "extract")
OBJECT = (
    (("linklocal", "loopback", "privateip", "privateaddr", "internalip", "localaddr", "localhost", "reservedip", "publicip", "ipaddress",
      "sourceaddr", "cgnat", "allowedip", "blockedip"), "ssrf.ip-encoding"),
    (("securetransport", "safeurl", "allowedurl", "trustedurl", "validurl", "urlallowed", "redirecturl", "redirecturi", "returnurl", "callbackurl",
      "samesite", "sameorigin", "allowedhost", "trustedhost", "validhost", "hostallowed", "apipath", "location"), "ssrf.url-parse-diff"),
    (("base", "redirect", "nexturl", "returnto"), "redirect.local-check"),
    (("path", "filename", "filepath", "dirname", "subpath", "insidedir", "withinroot", "sessionid", "objectkey", "copysource", "archive",
      "symlink", "entryname"), "path.traversal"),
    (("delegation", "expir", "expiry", "notbefore", "audience", "issuer", "nonce", "credential", "apikey", "bearer", "passcode", "otp",
      "signature", "hmac", "digest", "checksum", "webhook", "jwt", "token", "assertion"), "authn.token-verify"),
    (("allowlist", "whitelist", "allowed", "permission", "access", "scope", "tenant", "owner", "membership", "role", "privilege", "admin",
      "project", "organization", "readonly", "readtier", "writetier"), "authz.missing-check"),
    (("html", "attr", "attribute", "tag", "script", "entity", "entities", "markup", "css", "style", "svg", "xml", "jsonscript"), "xss.sanitizer-bypass"),
    (("sql", "identifier", "column", "tablename", "orderby", "sortfield", "like", "buffer", "literal", "statement", "stmt", "selectonly",
      "multiquery"), "sqli.escape-insufficient"),
    (("command", "shellarg", "arg", "argv", "shell", "cmd"), "cmdi.argument"),
    (("class", "classname", "typename", "subtype", "basetype", "deserializ", "unmarshal", "converter"), "deser.allowlist"),
    (("origin", "referer", "referrer", "csrf", "cors"), "config.cors"),
    (("response", "redirect", "serializ"), "validation.type-confusion"),
)
BARE = {"escape": "sqli.escape-insufficient", "quote": "cmdi.argument", "sanitize": "validation.check-use-mismatch", "unentity": "xxe.partial-hardening",
        "unescape": "validation.check-use-mismatch", "unmarshal": "deser.native", "readobject": "deser.native", "readresolve": "deser.native",
        "canconvert": "deser.allowlist", "hydrate": "logic.prototype-pollution", "deepcopy": "logic.prototype-pollution",
        "deepmerge": "logic.prototype-pollution", "setobjectkeypath": "logic.prototype-pollution", "purify": "xss.sanitizer-bypass", "clean": "xss.sanitizer-bypass"}
AUTH_NAME = ("authmiddleware", "authenticationmiddleware", "authguard", "requireauth", "requirelogin", "getauthenticationtoken",
             "getauthenticationservice", "authenticateuser", "authenticaterequest", "webhookpayload", "verifywebhook", "loginwithtoken",
             "isauthenticated", "currentuser")


def grid_sections(norm: str) -> dict:
    """이름(소문자·밑줄 없음) → {섹션: 근거}. 격자에 안 걸리면 빈 사전."""
    if norm in BARE:
        return {BARE[norm]: norm}
    for a in AUTH_NAME:
        if a in norm:
            return {"authn.token-verify": a, "authz.missing-check": a}
    if "key" in norm and any(k in norm for k in ("cache", "hash", "memo", "options")) and len(norm) > 8:
        return {"validation.check-use-mismatch": "캐시·해시 키를 만드는 함수"}       # 키가 서로 다른 입력을 같게 보면 검사가 통째로 건너뛰어진다
    if norm.startswith("fasthash") or any(k in norm for k in ("withpathprefix", "bypathprefix", "withprefix", "byprefix")):
        return {"validation.prefix-suffix": "접두어·해시로 대상을 고르는 함수"}
    verb = next((v for v in DECIDE + TRANSFORM if norm.startswith(v) and len(norm) > len(v) + 2), "")
    if not verb:
        return {}
    rest = norm[len(verb):]
    out = {}
    for words, sid in OBJECT:
        w = next((x for x in words if x in rest), "")
        if w:
            out[sid] = verb + "+" + w
    return out


def sections_of(name: str, idx: dict) -> dict:
    """함수 이름 → {점검 항목: 맞은 낱말}. 이름에 가장 길게 맞은 것이 앞에 온다: isBlockedIp 는 '막는다' 보다 '막힌 IP' 다"""
    norm, secs = name.lower().replace("_", ""), {}
    if len(name) < 5 and norm not in BARE:
        return {}
    for k, sids in idx["inv"]["signal"].items():
        if k in norm:
            for sid in sids:
                if len(k) > len(secs.get(sid, "")):
                    secs[sid] = k
    secs = secs or {sid: why for sid, why in grid_sections(norm).items() if sid in idx["sections"]}
    return dict(sorted(secs.items(), key=lambda x: (-len(x[1]), x[0])))


def scan(root: Path, idx: dict) -> list:
    out = []
    for d, dirs, files in L.walk(root):
        dirs[:] = into(root, d, dirs)
        for f in files:
            lang = EXT.get(os.path.splitext(f)[1].lower())
            low = f.lower()
            if not lang or low.endswith((".min.js", ".d.ts", "_test.go", ".test.js", ".test.ts", ".spec.ts", ".spec.js")) or \
                    low.startswith("test_") or low.endswith(("test.java", "tests.java", "test.php", "test.kt")):
                continue
            p = os.path.join(d, f)
            try:
                if os.path.getsize(p) > MAX_BYTES:
                    continue
                text = L.read_source(p)
            except OSError:
                continue
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            for no, line in enumerate(text.split("\n"), 1):
                if len(line) > 400:
                    continue
                nm = def_name(line, lang)
                if secs := sections_of(nm, idx) if nm else {}:
                    out.append({"file": rel, "line": no, "name": nm, "lang": lang, "skills": list(secs),
                                "matched": sorted(set(secs.values()))})
    return out


def main() -> int:
    a = sys.argv[1:]
    if not a or a[0].startswith("-"):
        print(__doc__)
        return 0
    idx = L.load()
    rows = scan(Path(a[0]), idx)
    if "--out" in a:
        io.open(a[a.index("--out") + 1], "w", encoding="utf-8", newline="\n").write(json.dumps(rows, ensure_ascii=False, indent=1))
    if "--json" in a:
        print(json.dumps(rows, ensure_ascii=False, indent=1))
    else:
        for r in rows:
            print(f"{r['file']}:{r['line']}  {r['name']}  → {', '.join(r['skills'])}")
        print(f"\n검증·살균 함수 {len(rows)}개 (취약점이 아니라 '볼 곳' 목록)")
    return 0


if __name__ == "__main__":
    for _st in (sys.stdout, sys.stderr):                   # 콘솔이 cp949 여도 깨지지 않게
        if hasattr(_st, "reconfigure"):
            _st.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
