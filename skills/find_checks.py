"""줄 모양으로 잡는 보안 판단·설정 자리 — 호출 인자만 봐서는 안 잡히는 유형을 위한 좁은 규칙들.

find_sinks.scan_text 가 불러 쓴다. 각 규칙은 "이 줄이 보안 판단을 내리거나 방어를 끄는 자리" 라는 한 가지 모양만 본다.
취약하다고 말하지 않는다 — 검토자가 볼 자리를 정할 뿐이다. 정규식 없이 문자열 비교만 쓴다.
"""
from __future__ import annotations

SKILLS = {
    "IPCHK": ["ssrf.ip-encoding", "ssrf.dns-rebinding"],
    "PREFIX": ["validation.prefix-suffix", "path.traversal"],
    "LIST": ["validation.incomplete-denylist", "deser.allowlist"],
    "ESC": ["xss.wrong-context", "sqli.escape-insufficient"],
    "ESCOFF": ["xss.raw-output", "xss.wrong-context"],
    "LISTEN": ["authz.missing-check", "config.cors"],
    "ARGV": ["cmdi.argument"],
    "XMLCFG": ["xxe.partial-hardening"],
    "ROUTE": ["authz.missing-check"],
    "LOOKUP": ["validation.type-confusion", "code.reflection"],
    "QCONCAT": ["sqli.concat", "sqli.nosql-operator"],
    "CFGFILE": ["path.symlink", "cmdi.env-and-path"],
}
CFG_JOIN = (" / ", "join(", "joinpath(", "resolve(")
CFG_END = (".toml", ".ini", ".cfg", ".conf", ".env")
CFG_DOT = ("env", "rc", "config", "conf", "toml", "yaml", "yml", "ini", "json", "settings", "netrc", "credentials")
CFG_NOT = (".venv", ".json", ".jsonl", ".ndjson", ".yml", ".yaml", ".toml", ".ini", ".conf", ".cfg", ".env.example")
CFG_CONST = ("ENV_FILE", "ENVFILE", "CONFIG_FILE", "CONFIG_NAME", "CONFIGFILE", "RC_FILE", "SETTINGS_FILE", "DOTENV")
CFG_HOME = ("home", "expanduser", "appdata", "xdg", "userconfig", "user_config", "__dirname", "__file__", "tmp", "temp", "import.meta", "site_packages",
            "os.environ", "process.env", "getenv", "print", "log", "glob", "ignore", "exclude", "watch", "test")


def _cfg_name(st: str) -> str:
    """줄에서 설정 파일 이름을 찾는다: 따옴표 안의 점 파일(`.env`, `.npmrc`)·설정 확장자, 또는 이름으로 드러나는 상수."""
    for q in ('"', "'"):
        p = st.find(q)
        while p != -1:
            e = st.find(q, p + 1)
            if e == -1:
                break
            lit = st[p + 1:e]
            if 3 < len(lit) < 40 and lit.lower() not in CFG_NOT and "/" not in lit and " " not in lit and "*" not in lit and                     ((lit[0] == "." and lit[1:2].isalpha() and any(k in lit.lower() for k in CFG_DOT)) or lit.lower().endswith(CFG_END)):
                return lit
            p = st.find(q, e + 1)
    up = st.upper()
    return next((c for c in CFG_CONST if c in st and c in up), "")

IP_CALL = (".isloopback()", ".isprivate()", ".islinklocalunicast()", ".is_private", ".is_loopback", ".is_link_local", "isprivate(", "isloopback(",
           ".issitelocaladdress()", ".isloopbackaddress()", ".isanylocaladdress()", "ipaddress.ip_address(", "net.parseip(")
PFX_CALL = ("hasprefix(", "hassuffix(", ".startswith(", ".endswith(", "str_starts_with(", "str_ends_with(", "strpos(", "stripos(")
PFX_OBJ = ("path", "url", "uri", "file", "host", "origin", "redirect", "://", "referer", "domain")
PFX_ACT = ("throw", "raise", "deny", "reject", "forbidden", "403", "401", "abort", "not allowed", "notallowed", "unauthorized",
           "return false", "return err", "return nil, err", "errors.new", "adminrights", "userrights", "permission")
LIST_NAME = ("unsafe", "denylist", "deny_list", "blocklist", "block_list", "blacklist", "whitelist", "allowlist", "allow_list", "forbidden",
             "dangerous", "sensitive", "write_commands", "read_commands", "allowed", "banned", "disallowed", "trusted", "safe_", "protected")
LIST_OPEN = ("new set(", "set.of(", "list.of(", "arrays.aslist(", "frozenset(", "set(", "map[", "array(", "[", "{", "new hashset", "immutableset")
LISTEN = (".listen(", "listenandserve(", "uvicorn.run(", "app.run(", "http.createserver(", "serve_forever(", "net.listen(")
LOCAL = ("127.0.0.1", "localhost", "::1", "unix", ".sock")
XML_CFG = ("access_external_", "setfeature(", "setexpandentityreferences(", "xinclude", "disallow-doctype-decl", "resolve_entities",
           "load_dtd", "libxml_noent", "setxincludeaware(")
ROUTE_CALL = (".handle(", ".handlefunc(", ".get(", ".post(", ".put(", ".delete(", ".patch(", ".methods(")
COMMENT = ("//", "#", "*", "/*", "<!--", "--", '"""', "'''")


def _ident_left(s: str) -> str:
    j = len(s)
    while j > 0 and (s[j - 1].isalnum() or s[j - 1] in "_$"):
        j -= 1
    return s[j:]


def _routes(lines: list) -> list:
    """같은 파일의 라우트 등록 줄 가운데, 대부분이 쓰는 감싸는 함수를 쓰지 않는 줄."""
    rows = []
    for n, raw in enumerate(lines, 1):
        low = raw.lower()
        st = raw.strip()
        if st.startswith(COMMENT) or len(raw) > 300:
            continue
        hit = next((c for c in ROUTE_CALL if c in low), "")
        if not hit:
            continue
        p = low.find(hit) + len(hit)
        arg = raw[p:].lstrip()
        if arg[:2] not in ('"/', "'/", "`/"):
            continue
        rest = raw[p:]
        names, k = set(), 0
        while True:
            o = rest.find("(", k)
            if o == -1:
                break
            nm = _ident_left(rest[:o])
            if len(nm) > 3 and nm.lower() not in ("methods", "handle", "handlefunc", "function", "async"):
                names.add(nm)
            k = o + 1
        rows.append((n, names, st))
    if len(rows) < 5:
        return []
    count = {}
    for _, names, _ in rows:
        for nm in sorted(names):
            count[nm] = count.get(nm, 0) + 1
    out = []
    for nm, c in count.items():
        if c >= 4 and c >= 0.6 * len(rows) and c < len(rows):
            for n, names, st in rows:
                if nm not in names:
                    out.append((n, "ROUTE", "다른 라우트는 `" + nm + "` 로 감싸는데 이 라우트는 아님", st[:80]))
    return out[:8]


def scan_lines(text: str, lang: str) -> list:
    """[(줄, 분류, 꼴, 조각)]"""
    lines = text.split("\n")
    if len(lines) > 12000:
        return []
    out = []
    last_xml = -99
    for n, raw in enumerate(lines, 1):
        if len(raw) > 400 or len(raw) < 8:
            continue
        st = raw.strip()
        if st.startswith(COMMENT):
            continue
        low = st.lower()
        ns = low.replace(" ", "")
        if any(j in st for j in CFG_JOIN) and not any(h in low for h in CFG_HOME):
            cn = _cfg_name(st)
            if cn:
                out.append((n, "CFGFILE", "넘겨받은 폴더에서 설정 파일을 읽음", cn))
                continue
        if ("if" in low or "return" in low or "&&" in low or "||" in low or " and " in low or " or " in low) and any(c in ns for c in IP_CALL[:11]):
            out.append((n, "IPCHK", "주소 종류로 판단", st[:80]))
            continue
        if (low.startswith(("if", "} else if", "elif", "else if")) or " if " in low) and any(c in ns for c in PFX_CALL) and \
                any(o in low for o in PFX_OBJ):
            nxt = " ".join(x.lower() for x in lines[n - 1:n + 3])
            if any(a in nxt for a in PFX_ACT):
                out.append((n, "PREFIX", "앞·뒷부분 비교로 판단", st[:80]))
                continue
        eq = st.find("=")
        if 0 < eq < 80 and st[eq:eq + 2] not in ("==", "=>") and st[eq - 1] not in "!<>+-*/|&.":
            lhs = st[:eq].replace(":", " ").split()
            nm = next((w for w in reversed(lhs) if w.replace("_", "a").replace("$", "a").replace(".", "a").isalnum()), "") if lhs else ""
            rhs = st[eq + 1:].strip().lower()
            if nm and any(k in nm.lower() for k in LIST_NAME) and rhs.startswith(LIST_OPEN) and not rhs.startswith(("{}", "[]", "set()")) and \
                    len(rhs) > 6 and "(" not in st[:eq]:
                out.append((n, "LIST", "허용·차단 목록 정의", nm))
                continue
        if ".add(" in st or ".push(" in st:
            o = st.find(".add(") if ".add(" in st else st.find(".push(")
            nm = _ident_left(st[:o])
            if nm and nm.upper() == nm and any(k in nm.lower() for k in LIST_NAME) and not any(x[1] == "LIST" and x[3] == nm for x in out[-40:]):
                out.append((n, "LIST", "허용·차단 목록 정의", nm))
                continue
        if any(k in ns for k in ("='.$", '=".$', "='+", '="+', "=`+")) and any(k in low for k in ("where", "query", "filter", "sql", "cond", "criteria")) \
                and not any(k in low for k in ("<", "?", "&", "http", "href", "src=", "select ", " from ", "console.", "log(", "print", "error", "message")):
            out.append((n, "QCONCAT", "조건식에 값을 이어 붙임", st[:80]))
            continue
        lk = st.find("[")
        if lk > 0 and "=" in st[:lk] and st.rstrip().endswith(("]", "];", "]]", ")]", ")];")) and st.count("[") == 1:
            lhs = st[:st.find("=")].split()
            var = lhs[-1] if lhs else ""
            key = st[lk + 1:st.rfind("]")]
            if len(var) > 2 and var.replace("_", "a").isalnum() and key and not key.strip("'\"` ").isdigit() and key[:1] not in "'\"`" and \
                    ("." in key or "(" in key or key.lower().endswith(("name", "type", "key", "kind", "method", "action", "cmd", "command"))):
                nxt = " ".join(lines[n:n + 7])
                if (var + "(") in nxt and ("function " + var) not in nxt:
                    out.append((n, "LOOKUP", "밖에서 온 이름으로 함수를 찾아 호출", key[:40]))
                    continue
        if ".push(" in st and "${" in st and "segment" in low and "encode" not in low:
            out.append((n, "ESCOFF", "주소 조각에 값을 그대로 넣음", st[:80]))
            continue
        if ".replace(" in st and sum(1 for ch in ('"', "'", "<", ">", "\\\\") if ch in st[st.find(".replace("):st.find(".replace(") + 40]) >= 3 \
                and "/" in st[st.find(".replace("):st.find(".replace(") + 14]:
            out.append((n, "ESC", "직접 만든 이스케이프", st[:80]))
            continue
        if low.count(".replace(") >= 3 or low.count("str_replace(") >= 3 or low.count(".replaceall(") >= 3:
            out.append((n, "ESC", "직접 만든 이스케이프", st[:80]))
            continue
        if "escape" in low and "(" in st and any(k in ns for k in ("=false", ":false", "=>false")) and "function" not in low and \
                not low.startswith(("def ", "func ", "public ", "private ", "protected ", "var ", "let ", "const ", "$this->", "this.", "self.")):
            out.append((n, "ESCOFF", "이스케이프를 끄고 호출", st[:80]))
            continue
        if "callback" in low and any(k in ns for k in ("%s(%s", "+'('", '+"("', "}(${", "}({", "{callback}(", "+'(%s", "f'{callback")):
            out.append((n, "ESCOFF", "콜백 이름으로 스크립트 만들기", st[:80]))
            continue
        ce = st.find("createElement(")
        if ce != -1:
            a = st[ce + 14:].lstrip()
            if a[:1] not in ("'", '"', "`", ")", "") and a[:1].isalpha() and not a.split(")")[0].isupper() and \
                    a.split(")")[0].split(",")[0].strip().lower() not in ("tag", "tagname", "type", "name", "nodename", "el", "element"):
                out.append((n, "ESCOFF", "태그 이름이 변수", a.split(")")[0][:40]))
                continue
        if any(c in ns for c in LISTEN) and not any(k in low for k in LOCAL) and "(" in st:
            out.append((n, "LISTEN", "서버를 여는 자리", st[:80]))
            continue
        if any(c in ns for c in XML_CFG):
            if n - last_xml > 25:
                out.append((n, "XMLCFG", "XML 파서 보호 설정", st[:80]))
            last_xml = n
            continue
        for opener in (".extend([", ".push(", ".append(", "append(", ".add("):
            o = st.find(opener)
            if o == -1:
                continue
            body = st[o + len(opener):]
            q = -1
            for mark in ('"--', "'--", '"-', "'-"):
                q = body.find(mark)
                if q != -1:
                    break
            if q == -1:
                continue
            end = body.find(body[q], q + 1)
            after = body[end + 1:].lstrip() if end != -1 else ""
            if after[:1] == "," and after[1:].lstrip()[:1] not in ("'", '"', "`", "") and after[1:].lstrip()[:1].isalpha():
                val = after[1:].lstrip().split(")")[0].split("]")[0].strip()
                if val.lower() not in ("true", "false", "none", "null") and not val.isupper() and not val.replace("_", "").isdigit() and \
                        not val.startswith(("str(int(", "int(", "String(Number(")):
                    out.append((n, "ARGV", "옵션 뒤에 값을 넣기", val[:40]))
                    break
    out += _routes(lines)
    return out
