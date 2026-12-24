"""있지만 뚫리는 검사 · 빠지기 쉬운 문. 파일의 글자만 보고 찾는다 (호출 관계가 필요 없는 형태만).

기준: 저장소·제품 이름이 아니라 API 의 뜻으로만 판단한다. 정규식을 쓰지 않는다.
scan(lang, lines) → [(줄, 규칙, 유형, 심각도, 설명)]
"""
from __future__ import annotations

_COMMENT = ("//", "#", "*", "/*", "<!--")
_LOOP = ("http://localhost", "http://127.0.0.1", "http://[::1]", "ws://localhost", "ws://127.0.0.1")
_TRANSITION = ("64:ff9b", "0xff, 0x9b", "0xff,0x9b", "nat64", "6to4", "teredo", "2002:")
_SECRET = ("secret", "signingkey", "signing_key", "webhooktoken", "webhook_token", "webhookkey", "webhook_key")
_ORIGIN_CHECK = ("dnsrebinding", "allowedhosts", "allowed_hosts", "allowedorigins", "allowed_origins", "headers.host", "headers.origin",
                 "headers['origin']", "headers['host']", 'headers["origin"]', 'headers["host"]', "hostheadervalidation", "authorization", "requireauth",
                 "requirebearerauth", "x-api-key", "createmcpexpressapp", "timingsafeequal")


def _code(l: str) -> bool:
    s = l.strip()
    return bool(s) and not s.startswith(_COMMENT)


def _call_args(l: str, at: int) -> str:
    """l[at] 의 여는 괄호부터 짝이 맞는 닫는 괄호까지"""
    d = 0
    for i in range(at, len(l)):
        if l[i] == "(":
            d += 1
        elif l[i] == ")":
            d -= 1
            if d == 0:
                return l[at + 1:i]
    return l[at + 1:]


def _php(lines, low, out):
    for i, l in enumerate(lines):
        if not _code(l):
            continue
        p = l.find("preg_match(")
        if p >= 0:
            a = _call_args(l, p + 10)
            tail = l[p + 10 + len(a) + 2:].strip()
            # 빈 문자열에 대 보는 것은 패턴이 올바른지 보는 관용구다. `!= false` 는 0 도 거르므로 맞는 비교다
            if tail.startswith("!== false") and not a.rstrip().endswith(("''", '""')):
                out.append((i + 1, "php-preg-match-not-false", "TRUST", "high",
                            "preg_match() 는 맞지 않으면 0, 오류일 때만 false 를 준다 — `!== false` 로 견주면 어떤 값이든 통과한다. `=== 1` 로 견줘야 한다 (CWE-697)"))
        p = l.find("strpos(")
        if p >= 0 and "phar://" in l and "stripos(" not in l and "strtolower(" not in l and "=== 0" in l:
            out.append((i + 1, "php-phar-case-sensitive", "DESER", "medium",
                        "`phar://` 를 대소문자를 구분해 막는다 — PHP 스트림 이름은 구분하지 않으므로 `PHAR://` 로 넘어간다 (CWE-178/502)"))


def _prefix(lines, out):
    last = -9
    for i, l in enumerate(lines):
        if not _code(l) or i - last < 6:                     # 나란히 적은 같은 검사는 한 번만
            continue
        for fn in ("startswith(", "startsWith(", "HasPrefix("):
            p = l.find(fn)
            if p < 0:
                continue
            a = _call_args(l, p + len(fn) - 1)
            if a.count("(") > a.count(")"):
                a += " ".join(lines[i + 1:i + 5])
            elif not a.strip():
                a = " ".join(lines[i + 1:i + 5])
            for q in "\"'`":
                bad = [x for x in _LOOP if any(q + x + t + q in a for t in ("", ":"))]
                if bad:
                    last = i
                    out.append((i + 1, "loopback-url-prefix", "REDIRECT", "medium",
                                f"주소가 `{bad[0]}` 로 시작하는지만 본다 — `http://localhost:x@evil.com`, `http://localhost.evil.com` 도 통과한다. "
                                "주소를 나눠 호스트를 견줘야 한다 (CWE-601/918/319)"))
                    break
            else:
                continue
            break


def _ip_guard(lang, lines, low, out):
    if any(t in low for t in _TRANSITION):
        return
    if lang == "go":
        keys = (".IsLoopback()", ".IsPrivate()", ".IsLinkLocalUnicast()", ".IsUnspecified()")
    elif lang in ("java", "kotlin"):
        keys = (".isLoopbackAddress()", ".isSiteLocalAddress()", ".isLinkLocalAddress()", ".isAnyLocalAddress()")
    else:
        return
    hits = [(i, k) for i, l in enumerate(lines) if _code(l) for k in keys if k in l]
    for i, _k in hits:
        near = {k for j, k in hits if 0 <= j - i <= 12}
        if len(near) >= 3 and keys[1] in near:
            out.append((i + 1, "ip-guard-no-transition", "SSRF", "medium",
                        "내부 주소를 막는 검사가 IPv6 변환 주소(NAT64 `64:ff9b::a9fe:a9fe`, 6to4 `2002::/16`, Teredo)를 풀어 보지 않는다 — "
                        "변환이 되는 망에서는 메타데이터·내부 주소에 닿는다 (CWE-918)"))
            return


def _unset_secret(lines, out):
    """비밀값이 없으면 검증을 건너뛰고 본문을 그대로 돌려주거나 통과시킨다"""
    for i, l in enumerate(lines):
        s = l.strip()
        if not s.startswith(("if (!", "if(!", "if not ", "if (empty(", "if (is_null(")):
            continue
        c = s.lower()
        if not any(w in c for w in _SECRET) or " && " in c or " and " in c:
            continue
        nxt = [x.strip() for x in ([s.split(")", 1)[-1]] if s.endswith(";") else []) + lines[i + 1:i + 6] if x.strip()]
        for x in nxt:
            if x.startswith(("}", "throw", "raise", "abort", "die", "exit")) or "return false" in x.lower() or "return null" in x.lower() or "return none" in x.lower():
                break
            y = x.lower().replace(" ", "")
            if x.startswith("return") and (y.rstrip(";") in ("returntrue", "returnnext()") or
                                           any(t in y for t in ("json_decode(", "json.parse(", "json.loads(", "request.json", "awaitreq.json", "next($request)"))):
                out.append((i + 1, "unset-secret-skips-verify", "TRUST", "high",
                            "서명 비밀값이 설정되지 않았으면 검증 없이 요청을 받아들인다 — 설정을 빠뜨린 서버에 누구나 위조한 알림을 보낼 수 있다 (CWE-636/347)"))
                break
            if x.startswith("return"):
                break


def _mcp_http(lines, low, out):
    if "streamablehttpservertransport(" not in low and "sseservertransport(" not in low or ".listen(" not in low:
        return
    if any(t in low for t in _ORIGIN_CHECK):
        return
    for i, l in enumerate(lines):
        if ".listen(" in l and _code(l):
            out.append((i + 1, "mcp-http-no-origin-check", "AUTH", "high",
                        "MCP 서버를 HTTP 로 열면서 인증도, Host·Origin 확인도 보이지 않는다 — 같은 망의 누구나, 또는 DNS 재바인딩으로 사용자가 연 웹 페이지가 "
                        "도구를 부를 수 있다 (CWE-306/346)"))
            return


def _raw_markdown(lines, low, out):
    """마크다운 속 HTML 을 정화 없이 그대로 그린다"""
    if "rehyperaw" in low and "sanitize" not in low and "dompurify" not in low:
        for i, l in enumerate(lines):
            if "rehypeRaw" in l and _code(l) and "import" not in l and "require(" not in l:
                out.append((i + 1, "markdown-raw-html", "XSS", "high",
                            "마크다운에 섞인 HTML 을 정화 없이 그대로 그린다 (rehype-raw 뒤에 rehype-sanitize 가 없다) — 남이 쓴 글이나 모델 답변이면 스크립트가 실행된다 (CWE-79)"))
                break
    if "mermaid" in low:
        for i, l in enumerate(lines):
            s = l.replace(" ", "").replace('"', "'")
            if "securityLevel:'loose'" in s and _code(l):
                out.append((i + 1, "mermaid-loose", "XSS", "medium",
                            "Mermaid 를 `securityLevel: 'loose'` 로 쓴다 — 도표 글에 넣은 HTML·클릭 동작이 그대로 실행된다. `strict` 로 둬야 한다 (CWE-79)"))
                break


def _py_import(lines, low, out):
    if "import_module(" not in low:
        return
    for i, l in enumerate(lines):
        p = l.find("import_module(")
        if p < 0 or not _code(l):
            continue
        a = _call_args(l, p + 13).split(",")[0].strip()
        if not a or a[0] in "\"'" or a.startswith(("f\"", "f'", "__name__", "__package__")):
            continue
        v = a.split(".")[0].split("[")[0]
        before = "\n".join(lines[max(0, i - 8):i])
        frm = [x.strip() for x in lines[max(0, i - 8):i] if v in x.split("=")[0] and "=" in x]
        after = "\n".join(lines[i:i + 6])
        if "getattr(" not in after:
            continue
        src = frm[-1].split("=", 1)[1] if frm else a
        # 이름이 자료(사전 항목·객체 속성)에서 온다
        if ("[" in src and any(q in src for q in ("[\"", "['")) or ".rsplit(" in src and "." in src.split(".rsplit(")[0]) and "self." not in src and "settings" not in src.lower() \
                and "environ" not in src and "allow" not in before.lower() and "regist" not in before.lower():
            out.append((i + 1, "py-import-from-data", "REFLECT", "high",
                        f"자료에 적힌 이름(`{src.strip()[:60]}`)으로 모듈을 불러 그 안의 것을 꺼낸다 — 자료를 바꿀 수 있으면 임의 코드 실행 (CWE-470/502). 허용 목록과 견줘야 한다"))


def _shell_escape(lines, low, out):
    if not any(w in low for w in ("child_process", "runshellcommand", "execsync(", "spawnsync(", "shell")):
        return
    for i, l in enumerate(lines):
        if not _code(l):
            continue
        s = l.replace(" ", "")
        if ("replace(/\"/g,'\\\\\"')" in s or "replaceAll('\"',String.raw`\\\"`)" in s or "replaceAll('\"','\\\\\"')" in s) and "$" not in s.split("replace")[1]:
            near = "\n".join(lines[max(0, i - 4):i + 5]).lower()
            if ("shell" in near or "escape" in near or "quote" in near or "arg" in near or "cmd" in near) and "`/" not in near and "\\$" not in near and "json" not in near and "html" not in near:
                out.append((i + 1, "shell-escape-dquote-only", "CMDI", "high",
                            "셸 인자를 큰따옴표만 바꿔 감싼다 — 큰따옴표 안에서도 `$(…)` 와 백틱은 실행된다 (CWE-78). 작은따옴표로 감싸거나 인자 배열로 넘겨야 한다"))


def _go_kubeconfig(lines, low, out):
    if "restconfigfromkubeconfig(" not in low or "execprovider" in low:
        return
    for i, l in enumerate(lines):
        if "RESTConfigFromKubeConfig(" in l and _code(l):
            out.append((i + 1, "kubeconfig-exec-provider", "CMDI", "medium",
                        "밖에서 받은 kubeconfig 를 그대로 쓴다 — `exec` 항목이 있으면 이 서버에서 명령이 실행된다. ExecProvider·AuthProvider 를 비워야 한다 (CWE-78)"))


def _link_next(lang, lines, low, out):
    """응답의 Link 머리글에 적힌 다음 쪽 주소를 그대로 따라간다"""
    if "\"link\"" not in low and "'link'" not in low and ".links" not in low or "next" not in low:
        return
    if any(w in low for w in ("sameorigin", "same_origin", "hostname", ".host ", ".host)", "netloc", ".origin")):
        return
    for i, l in enumerate(lines):
        s = l.replace(" ", "").replace("'", '"')
        if _code(l) and any(t in s for t in ('Header.Get("Link")', 'headers.get("Link"', 'headers.get("link"', 'headers["link"]', 'headers["Link"]', '.links.get("next"', '.links["next"]')):
            out.append((i + 1, "link-header-follow", "SSRF", "medium",
                        "응답의 Link 머리글에 적힌 다음 쪽 주소를 같은 서버인지 보지 않고 따라간다 — 상대 서버가 내부 주소나 다른 곳으로 보낼 수 있고, 인증 머리글도 함께 나간다 (CWE-918/200)"))
            return


def scan(lang: str, lines: list) -> list:
    out: list = []
    low = "\n".join(lines).lower()
    if lang == "php":
        _php(lines, low, out)
    if lang in ("python", "javascript", "typescript", "java", "kotlin", "go", "js"):
        _prefix(lines, out)
        _ip_guard(lang, lines, low, out)
    if lang in ("python", "js", "javascript", "typescript", "php"):
        _unset_secret(lines, out)
    if lang in ("js", "javascript", "typescript"):
        _mcp_http(lines, low, out)
        _raw_markdown(lines, low, out)
        _shell_escape(lines, low, out)
    if lang == "python":
        _py_import(lines, low, out)
    if lang == "go":
        _go_kubeconfig(lines, low, out)
    if lang in ("go", "python", "js", "javascript", "typescript"):
        _link_next(lang, lines, low, out)
    return out
