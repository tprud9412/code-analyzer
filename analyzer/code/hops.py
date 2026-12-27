"""확인한 주소에서 옮겨 간 곳은 다시 보지 않는다 (guards 의 hop).

  if (await isPrivate(u.hostname)) throw …;  await axios.get(u.href)          확인을 지난 서버가 `302 Location: http://169.254.169.254/` 로 답하면 axios 가 그리로 간다
  validate_url(url);  requests.get(url)                                        requests 는 옮겨 가라는 답을 기본으로 따라간다
  validate(base);  while …: url = resp.headers["Link"] …; session.get(url)     다음 쪽의 주소를 상대가 알려 주는데 그것은 확인하지 않는다

확인하는 부르기(안쪽 주소를 가리는 함수와 그것을 부르는 함수, 이름이 '믿는 주소' 를 말하는 부르기)와 요청을 보내는 부르기가 같은 값을 쓰는지 잇고,
보내는 도구가 옮겨 가라는 답을 저절로 따라가는지 본다. 끄는 설정 · 옮겨 갈 때마다 다시 보는 장치 · 연결하는 순간 주소를 보는 장치가 있으면 적지 않는다.
도구마다의 기본값은 아는 대로 적은 것이다. 정규식을 쓰지 않는다."""
from __future__ import annotations

from collections import deque
from typing import NamedTuple

from . import sinks as S
from .abuse import _screen_file, words_of
from .conds import Call
from .reqread import family
from .rulebase import _short

_VERBS = frozenset(("get", "post", "put", "delete", "patch", "head", "options", "request"))
_ABOUT = frozenset(("url", "urls", "uri", "uris", "host", "hostname", "link", "href", "domain", "address", "addr", "ip", "endpoint", "webhook", "target", "destination"))
_JUDGE = frozenset(("safe", "safety", "unsafe", "trusted", "private", "allowed", "allow", "allowlist", "allowlisted", "whitelist", "whitelisted", "blocked", "blacklist", "blacklisted", "blocklist", "denylist", "loopback", "forbidden", "permitted", "ssrf"))
_NOTHERE = frozenset(("get", "set", "add", "remove", "delete", "list", "load", "save", "update", "create", "build", "make", "format", "encode", "to", "log", "print", "render", "find", "fetch", "generate", "default", "signed", "presigned", "redirect", "return",
                      "origin", "origins", "cors", "client", "remote", "peer", "user", "proxy", "email", "mail"))
_BOX = frozenset(("req", "request", "params", "param", "config", "conf", "cfg", "options", "opts", "option", "settings", "ctx", "context", "event", "data", "body", "args", "kwargs", "input", "props", "state", "query", "payload", "session", "client", "app",
                  "env", "result", "res", "response", "resp"))          # 여러 값을 담는 것: 이것이 같다고 같은 주소는 아니다
# 옮겨 갈 때마다 · 연결하는 순간 다시 보는 장치. 하나라도 있으면 적지 않는다
_AGAIN = ("beforeredirect", "on_redirect", "onredirect", "httpredirecthandler", "redirect_request", "checkredirect", "setredirectstrategy", "getredirect(", "event_hooks", "httpadapter", ".mount(", "tcpconnector(resolver", "resolver=", "connector=", "lookup:",
          "createconnection", "dialcontext", "control:func", ".control=", "dispatcher:", "socket_options", "ssrf-req-filter", "ssrfreqfilter", "requestfilteringagent", "request-filtering-agent", "useagent(", "ssrffilter", "ssrf_filter", "advocate.",
          "noprivatenetworkhttpclient", "wp_safe_remote", "getpeername", "safecurl", "connectcallback", ".dns(", "setdnsresolver", "setrequestinterception", "page.route(", "context.route(", "smokescreen", "safehttp", "is_redirect", "isredirect", "max_hops", "maxhops",
          "follow_redirect_chain", "redirect_count", "redirectcount", "redirects_left")


# 상대가 알려 주는 다음 주소: resp.headers["Location"] · res.headers.location · resp.links["next"]["url"] · data["next"]
_TOLD = ("location", "links", "link", "next")
_CHECKS = frozenset(("validate", "validated", "valid", "check", "checked", "assert", "ensure", "verify", "allow", "allowed", "safe", "guard", "block", "blocked", "private", "same", "permitted", "trusted", "reject", "enforce", "sanitize", "ssrf", "internal", "public"))


_FINDS = ("dns.lookup", "dns.resolve", ".lookup(", "resolve4", "resolve6", "getaddrinfo", "gethostby", "getbyname", "getallbyname", "lookupip", "lookuphost", "lookupnetip", "dns_get_record", "gethostaddress", "gethostentry", "resolv.getaddress")          # 이름을 주소로 푸는 부르기


class Site(NamedTuple):
    """요청을 보내는 부르기 하나"""
    fid: str
    line: int
    url: str
    tool: str
    names: frozenset


def fixed(s: str) -> bool:
    """요청할 서버가 글에 적혀 있는가: f"https://r.jina.ai/{url}" · 'https://api.example.com/' + path"""
    s = s.strip().lstrip("fFrRbB$@(")
    if s[:1] not in "\"'`" or not s:
        return False
    lit = s[1:]
    for w in ("{", "${", s[0]):
        lit = lit.split(w)[0]
    if s[0] == '"' and "$" in lit:                           # PHP: "https://x/$path"
        lit = lit.split("$")[0]
    host = lit.partition("://")[2]
    return "/" in host or "?" in host or "." in host and lit.endswith((host,)) and len(host) > 3


def paths(s: str) -> set:
    """식에 나오는 값의 이름들: requests.get(f"{base}/x", params['file']) → {base, params.file}. 부르는 함수의 이름은 뺀다"""
    out, i, n, cur = set(), 0, len(s), []
    quote, deep = "", []
    while i < n:
        c = s[i]
        if quote:                                            # 글 안: 끼워 넣은 자리만 읽는다
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = ""
            elif c == "{" and (quote == "`" or deep and deep[-1] == "f"):
                j = s.find("}", i)
                if j > 0:
                    out |= paths(s[i + 1:j])
                    i = j
            elif c == "$" and quote == '"' and s[i + 1:i + 2].isalpha():
                j = i + 1
                while j < n and (s[j].isalnum() or s[j] == "_"):
                    j += 1
                out.add(s[i + 1:j])
                i = j - 1
            i += 1
            if not quote and deep:
                deep.pop()
            continue
        if c in "\"'`":
            quote = c
            deep.append("f" if i and s[i - 1] in "fF" and not s[i - 2:i - 1].isalnum() else "")
            i += 1
            continue
        if c.isalpha() or c in "_$@":
            j = i
            cur = []
            while True:
                k = j
                while k < n and (s[k].isalnum() or s[k] in "_$@"):
                    k += 1
                cur.append(s[j:k].strip("$@"))
                rest = s[k:k + 3]
                if rest[:2] in ("->", "::", "?.", "&.") and s[k + 2:k + 3] and (s[k + 2].isalpha() or s[k + 2] in "_$"):
                    j = k + 2
                    continue
                if rest[:3] == "?->" and s[k + 3:k + 4].isalpha():
                    j = k + 3
                    continue
                if rest[:1] == "." and s[k + 1:k + 2] and (s[k + 1].isalpha() or s[k + 1] in "_$"):
                    j = k + 1
                    continue
                if rest[:1] == "[" and s[k + 1:k + 2] in ("'", '"', ":"):
                    e = s.find("]", k)
                    if 0 < e - k < 60:
                        cur.append(s[k + 1:e].strip("'\": "))
                        if s[e + 1:e + 2] == "." and s[e + 2:e + 3].isalpha():
                            j = e + 2
                            continue
                        k = e + 1
                break
            if s[k:].lstrip()[:1] == "(":                    # 부르기: 받는 쪽만 값이다
                cur = cur[:-1]
            if s[max(0, i - 1):i] == "." and s[max(0, i - 3):i] != "..." or s[max(0, i - 2):i] in ("->", "::", "?.", "&."):          # urlparse(url).hostname 의 hostname 은 앞의 것에서 꺼낸 칸이다
                cur = []
            if cur and cur[0] and cur[0].lower() not in _WORDS and s[k:k + 1] != "=" or cur and s[k:k + 2] == "==":
                out.add(".".join(cur))
            i = max(k, i + 1)
            continue
        i += 1
    return {x for x in out if x and x.lower() not in ("self", "this") and x.split(".")[0].lower() not in _WORDS}


def lead(s: str) -> set:
    """주소를 이루는 식에서 **어느 서버인지를 정하는** 값의 이름들: f"{base}/x?u={u}" → base · base + '?c=' + c → base · add_query(url, {"page": n}) → url · urljoin(url, to) → 둘 다"""
    t = s.strip()
    body = t.lstrip("fFrRbB$@(")
    if body[:1] and body[0] in "\"'`":
        i = body.find("{")
        if i >= 0 and body.find("}", i) > 0 and (body[0] == "`" or t[:1] in "fFrR$" or "$" in body[i - 1:i + 2]):
            return paths(body[i + 1:body.find("}", i)])
        j = body.find("$") if body[0] == '"' else -1
        k = j + 1
        while j >= 0 and k < len(body) and (body[k].isalnum() or body[k] == "_"):
            k += 1
        got = {body[j + 1:k]} if j >= 0 and k > j + 1 else set()
        rest = body[1:].partition(body[0])[2].lstrip()
        return got or (lead(rest[1:]) if rest[:1] in ("+", ".") and body[1:2] in (body[0], "") else set())
    if t[:1] == "{":                                         # axios({ url: x, method: 'GET' })
        i = next((i for w in ("url:", "url :", "uri:", "'url':", '"url":') if (i := t.find(w)) >= 0), -1)
        return lead(t[i:].partition(":")[2].split(",")[0].rstrip("} ")) if i >= 0 else paths(t)
    deep, quote, both = 0, "", False
    for i, c in enumerate(t):
        if quote:
            quote = "" if c == quote and t[i - 1] != "\\" else quote
        elif c in "\"'`":
            quote = c
        elif c in "([{":
            if c == "(" and not deep:
                j = i
                while j and (t[j - 1].isalnum() or t[j - 1] == "_"):
                    j -= 1
                both = bool(words_of(t[j:i]) & {"join", "urljoin", "resolve", "absolute", "url", "uri", "combine"})
            deep += 1
        elif c in ")]}":
            deep -= 1
        elif c == "," and deep == 1 and not both or c == "+" and not deep:
            return paths(t[:i])
    return paths(t)


_WORDS = frozenset(("new", "await", "async", "return", "if", "not", "and", "or", "in", "is", "none", "null", "nil", "true", "false", "undefined", "f", "str", "string", "url", "uri", "urllib", "urlparse", "requests", "axios", "http", "https", "fetch",
                    "encodeuricomponent", "lambda", "typeof", "instanceof", "function", "else", "for", "let", "const", "var", "final", "as", "array", "object", "json", "math", "process", "console")) - {"url", "uri"}
# 공용 클라이언트를 만드는 함수에 적힌 말 → 그것이 끄는 도구: (말, 함께 있어야 하는 말, 도구들). 라이브러리의 함수를 바로 부르는 것에는 걸리지 않는다
_REPO = (("checkredirect", "", ("net/http",)), ("dialcontext", "", ("net/http",)), ("control: func", "", ("net/http",)), ("setinstancefollowredirects(false", "prepareconnection", ("RestTemplate",)), ("disableredirecthandling", "", ("Apache HttpClient", "RestTemplate")),
         ("setredirectsenabled(false", "", ("Apache HttpClient", "RestTemplate")), ("followredirects(false", "okhttp", ("OkHttp", "RestTemplate")), ("maxredirects", "create", ("axios",)), ("followredirect", "extend", ("got",)), ("max_redirects", "session", ("requests", "aiohttp")),
         ("httpadapter", "", ("requests",)), ("allowautoredirect", "", ("HttpClient",)), ("allow_redirects", "client", ("Guzzle",)))


class Hops:
    def __init__(self, guards):
        self.G, self.g = guards, guards.g
        self.shut, self.kind, self._files = {}, {}, {}       # 레포 → 그 레포에 적힌 끄는 말 · 이름 → 확인하는 부르기인가
        self.sites, self.lent, self._puts, self._kin, self._goes, self._far = {}, {}, {}, {}, {}, {}
        self.done, self.told, self.hand = set(), set(), []   # 이미 본 것 · 이미 적은 자리 · 옮겨 갈 곳을 손으로 따라가는 듯한 함수
        self.guards = {}                                     # 주소를 확인하기만 하는 함수 → 그 안에서 확인하는 자리

    # ------------------------------------------------------------------ 함수마다
    def note(self, fn: dict, low: str) -> None:
        for w, more, tools in _REPO:
            if w in low and more in low:
                self.shut.setdefault(fn["repo"], set()).update(tools)
        if "location" in low and ("header" in low or "redirect" in low) or "next" in low and ("link" in low or "url" in low) and ("while" in low or "for" in low):
            self.hand.append(fn["id"])

    # ------------------------------------------------------------------ 도구마다: 옮겨 가라는 답을 저절로 따라가는가
    def _text(self, fn: dict) -> str:
        """파일 전체의 글 (작은 글자, 빈칸 없이)"""
        k = (fn["repo"], fn["file"])
        if k not in self._files:
            if len(self._files) > 300:
                self._files.clear()
            self._files[k] = "".join("".join(self.G.L.src.lines(*k) or ()).lower().split())
        return self._files[k]

    def client(self, fn: dict, c, own: str) -> tuple:
        """부르기 → (도구 이름, 주소를 적은 식). 옮겨 가라는 답을 따라가지 않거나 모르는 것이면 빈 짝"""
        fam, name, recv, args = family(fn["lang"]), c.name, c.recv, c.args
        low, r = name.lower(), recv.lower().replace(" ", "")
        last = r.rpartition(".")[2].strip("_")
        no = ("", "")
        if fam == "python" and r and "importrequestsas" + r in self._text(fn):          # import requests as req_lib
            r = "requests"
        if not args and low not in ("openconnection", "openstream"):
            return no
        file, call = self._text(fn), "".join(" ".join(args).lower().split())
        first = args[0] if args else ""

        def named(*ks):
            """이름 붙인 인자나 첫 인자 (request 는 두 번째)"""
            for a in args:
                k, eq, v = a.partition("=")
                if eq and k.strip() in ks and not v.startswith("="):
                    return v.strip()
            return args[1] if low in ("request", "stream") and len(args) > 1 and "=" not in args[0] and len(args[0]) < 24 else first
        if fam == "python":
            if low in ("urlopen", "urlretrieve"):
                return no if "httpredirecthandler" in file or "build_opener" in file else ("urllib", first)
            if low not in _VERBS and low != "stream" or not r:
                return no
            lib = "requests" if r == "requests" else "httpx" if r == "httpx" else "aiohttp" if r == "aiohttp" else ""
            if not lib and (last in ("session", "sess", "s", "client", "http", "http_client", "httpclient") or last.endswith(("session", "client"))):
                has = [x for x, w in (("aiohttp", "clientsession("), ("requests", "requests.session("), ("httpx", "httpx.asyncclient("), ("httpx", "httpx.client(")) if w in own] or [
                    x for x in ("requests", "aiohttp", "httpx") if "import" + x in file or "from" + x in file]
                lib = has[0] if len(set(has)) == 1 else ""
            if lib == "httpx":
                return ("httpx (follow_redirects=True)", named("url")) if "follow_redirects=true" in call or "follow_redirects=true" in own or r != "httpx" and "follow_redirects=true" in file else no
            if not lib or "allow_redirects=" in call and "allow_redirects=true" not in call or "allow_redirects=false" in own:
                return no
            return lib, named("url")
        if fam == "js":
            if low == "fetch" and r in ("", "globalthis", "window", "undici", "self", "global"):
                return no if "redirect:" in own and "redirect:'follow'" not in own and 'redirect:"follow"' not in own else ("fetch", first)
            if low == "axios" and not r or low in _VERBS and (r == "axios" or last in ("http", "client", "instance", "api", "httpclient") and "axios" in file and "maxredirects" not in file):
                if "maxredirects" in own or low in ("axios", "request") and first.lstrip().startswith("{") and "url" not in first:
                    return no
                return "axios", first
            if (low == "got" and not r or r == "got" and low in _VERBS | {"stream"}) and "followredirect" not in own:
                return "got", first
            if low == "goto" and last in ("page", "tab", "frame"):
                return "브라우저(page.goto)", first
            if low in ("request", "get") and (r == "request" or low == "request" and not r) and ("require('request')" in file or 'require("request")' in file or "from'request'" in file) and "followredirect" not in own:
                return "request", first
            return no
        if fam == "go":
            if r == "http" and name in ("Get", "Head", "Post", "PostForm"):
                return "net/http", first
            if r == "http" and name in ("NewRequest", "NewRequestWithContext") and ".do(" in own:
                return "net/http", args[1 if name == "NewRequest" else 2] if len(args) > 2 else ""
            if name in ("Get", "Head", "Post") and (last.endswith("client")) and '"net/http"' in file:
                return "net/http", first
            return no
        if fam in ("java", "kotlin"):
            if low in ("openconnection", "openstream") and ("url" in r or "uri" in r or "url" + r + "=" in own or "url" + r + "," in own or "url" + r + ")" in own):
                return no if "setinstancefollowredirects(false)" in own or "setfollowredirects(false)" in file else ("HttpURLConnection", recv)
            if low == "connect" and r == "jsoup":
                return no if "followredirects(false)" in own else ("Jsoup", first)
            if name in ("getForObject", "getForEntity", "exchange", "headForHeaders") and ("template" in r or "resttemplate" + last in file):
                return "RestTemplate", first
            if recv == "new" and name in ("HttpGet", "HttpHead") and "apache" in file:
                return no if "disableredirecthandling" in file or "setredirectsenabled(false)" in file else ("Apache HttpClient", first)
            if low == "url" and "builder" in r and "okhttp" in file and "newcall(" in own:
                return no if "followredirects(false)" in file else ("OkHttp", first)
            return no
        if fam == "php":
            if not r and low in ("file_get_contents", "fopen", "readfile", "get_headers", "getimagesize", "simplexml_load_file", "copy") or low == "copy" and "filesystem" in r:
                return no if "follow_location" in own else (name, first)
            if low == "curl_init" and args or low == "curl_setopt" and len(args) > 2 and "curlopt_url" in args[1].lower():
                on = any(f"curlopt_followlocation{x}" in own for x in (",true", ",1", "=>true", "=>1"))
                return ("cURL (CURLOPT_FOLLOWLOCATION)", first if low == "curl_init" else args[2]) if on else no
            if not r and low in ("wp_remote_get", "wp_remote_post", "wp_remote_head", "wp_remote_request"):
                return no if "'redirection'" in own else (name, first)
            if low in _VERBS and r == "http" and "facades\\http" in file:
                return no if "withoutredirecting" in own or "allow_redirects" in own else ("Http", first)
            if low in _VERBS and ("client" in r or "guzzle" in r or "http" in r) and "guzzle" in file:
                return no if "allow_redirects" in file else ("Guzzle", named("uri"))
            return no
        if fam == "ruby":
            if low == "open" and r in ("uri", "") and ("open-uri" in file or r == "uri"):
                return no if "redirect:false" in own else ("open-uri", first)
            if low in _VERBS and r in ("httparty", "restclient"):
                return no if "follow_redirects:false" in own or "max_redirects:0" in own else (recv, first)
            return no
        if fam == "csharp":
            if name in ("GetAsync", "GetStringAsync", "GetByteArrayAsync", "GetStreamAsync", "PostAsync") and ("client" in r or "http" in r):
                return no if "allowautoredirect=false" in file else ("HttpClient", first)
            return no
        return no

    # ------------------------------------------------------------------ 값의 이름을 거슬러 올라가기
    def _written(self, fid: str) -> tuple:
        """함수 → (이름 → [(줄, 넣은 식)], 인자 이름들)"""
        if fid not in self._puts:
            fn, puts = self.g.funcs[fid], {}
            b, sent = self.G.reader.of(fn), {s.line for s in self.here(fid)}
            for names, box in b.turns if b is not None else ():          # for x in socket.getaddrinfo(host, None): x 는 host 에서 왔다
                for x in names:
                    puts.setdefault(x.lstrip("$"), []).append((b.line(box), b.t(box)))
            for p in b.puts if b is not None else ():
                if p.pair or fixed(p.value) or p.line in sent:          # 요청의 답은 주소에서 온 값이 아니다
                    continue
                to = p.to.strip()
                if to[:1] in "{[(" or "," in to and len(to) < 200:          # const { url } = req.body · ok, msg = check(url)
                    plain = p.value.strip()
                    whole = to[:1] == "{" and all(c.isalnum() or c in "_$." for c in plain)
                    for x in paths(to.strip("{}[]() ").replace(":", " ")):
                        puts.setdefault(x, []).append((p.line, f"{plain}.{x}" if whole else p.value))
                    continue
                for x in paths(to.split(":")[0]) if len(to) < 120 else ():
                    puts.setdefault(x, []).append((p.line, p.value))
            own = [p.lstrip("$*&.").split("=")[0].split(":")[0].strip().strip("{}[] ") for p in fn.get("params") or ()]
            self._puts[fid] = (puts, own)
        return self._puts[fid]

    def back(self, fid: str, names: set, line: int) -> set:
        """이 줄까지 이 이름들에 담긴 값이 어느 이름들에서 왔는가 (자기도 넣는다)"""
        puts, own = self._written(fid)
        out, dq = set(), deque(sorted(names))
        while dq and len(out) < 40:
            x = dq.popleft()
            if x in out:
                continue
            out.add(x)
            got = [v for no, v in puts.get(x, ()) if no <= line]
            for v in got[-3:]:
                dq.extend(sorted(lead(v)))
            if not got and "." in x:
                head = x.rpartition(".")[0]
                if head in puts or head in own:              # parsed.hostname → parsed
                    dq.append(head)
        return out

    def _folks(self, fid: str) -> tuple:
        """(이 함수를 감싼 함수, 이 함수 안의 이름 없는 함수들)"""
        if fid not in self._kin:
            fn = self.g.funcs[fid]
            a, z = fn["line"], fn.get("end_line") or fn["line"]
            up, inner = None, []
            for x in self.G.inner._in_file(fn["repo"], fn["file"]):
                p, q = x["line"], x.get("end_line") or x["line"]
                if x["id"] == fid or x["kind"] == "file":
                    continue
                if p <= a and z <= q and (p, q) != (a, z) and (up is None or q - p < up[0]):
                    up = (q - p, x["id"])
                elif a <= p and q <= z and x["name"].startswith("<") and fn["kind"] != "file":
                    inner.append(x["id"])
            self._kin[fid] = (up[1] if up and fn["name"].startswith("<callback") or up and fn["name"].startswith("<anon") else None, inner)
        return self._kin[fid]

    # ------------------------------------------------------------------ 요청을 보내는 자리
    def _calls(self, fid: str) -> list:
        return self.g._calls_by_caller.get(fid, ())

    def here(self, fid: str) -> list:
        """이 함수가 바로 보내는 요청들"""
        if fid not in self.sites:
            fn, out = self.g.funcs[fid], []
            own = "".join(self.G.text(fid).split())
            ours = {id(self.g.calls[e["call_idx"]]) for e in self.g.fwd.get(fid, []) if e["type"] == "call" and e.get("call_idx") is not None and e.get("confidence") != "low" and e.get("how") != "name_unique" and e["dst"] in self.g.funcs}
            for c in self._calls(fid):
                if id(c) in ours:                      # 이 저장소의 함수다 (안에서 주소를 확인하는 urlopen). 이름만 같은 것(클라우드플레어 워커의 fetch)은 아니다
                    continue
                tool, url = self.client(fn, Call(c["name"], c["recv"] or "", [a["text"] for a in c["args"]], c["line"], None, None), own)
                if tool and url and not fixed(url) and (names := lead(url)):
                    out.append(Site(fid, c["line"], url, tool, frozenset(names)))
            if out and (any(w in own for w in _AGAIN) or any(w in self._text(fn) for w in _AGAIN[:14])):
                out = []
            if out and (shut := self.shut.get(fn["repo"])):  # 따로 만들어 둔 클라이언트: 끄는 말이 레포에 있으면 이것에 걸리는지 모른다
                out = [s for s in out if s.tool not in shut or self._static(s)]
            self.sites[fid] = out
        return self.sites[fid]

    def _static(self, s: Site) -> bool:
        """미리 만든 클라이언트가 아니라 라이브러리의 함수를 바로 부르는가: requests.get · axios.get · http.Get"""
        file = self._text(self.g.funcs[s.fid])
        return any(c["line"] == s.line and c["name"].lower() != "newrequest" and ((r := (c["recv"] or "").lower()) in ("requests", "axios", "http", "") or "importrequestsas" + r in file) for c in self._calls(s.fid))

    def _args(self, e: dict, dst: str) -> list:
        """부르기 하나 → [(받는 함수의 인자 이름, 넘긴 식)]"""
        i = e.get("call_idx")
        if i is None or i >= len(self.g.calls):
            return []
        own = self._written(dst)[1]
        if own and own[0] in ("self", "cls", "this"):
            own = own[1:]
        out = []
        for k, a in enumerate(self.g.calls[i]["args"]):
            t = a["text"]
            name, eq, v = t.partition("=")
            if eq and name.strip() in own and not v.startswith("="):
                out.append((name.strip(), v))
            elif k < len(own):
                out.append((own[k], t))
        return out

    def inside(self, fid: str, param: str, depth: int = 0) -> list:
        """이 함수의 인자가 주소로 쓰이는 요청들 (부르는 함수 속까지)"""
        k = (fid, param)
        if k in self.lent:
            return self.lent[k]
        self.lent[k] = []
        out = [s for s in self.here(fid) if param in self.back(fid, set(s.names), s.line)]
        if not out and depth < 2:
            for e in self.g.fwd.get(fid, [])[:60]:
                if e["type"] == "call" and e["dst"] in self.g.funcs and e["dst"] != fid:
                    for p, t in self._args(e, e["dst"]):
                        if param in self.back(fid, lead(t), e["line"]):
                            out += self.inside(e["dst"], p, depth + 1)
        self.lent[k] = out[:4]
        return self.lent[k]

    # ------------------------------------------------------------------ 확인하는 자리에서 보내는 자리로
    def _judging(self, name: str, recv: str) -> bool:
        k = (name, recv.rpartition(".")[2][-40:])
        if k not in self.kind:
            w = words_of(name)
            more = words_of(k[1].rpartition("::")[2])
            self.kind[k] = "ssrf" in w or bool(w & _JUDGE and (w | more) & _ABOUT and not w & _NOTHERE)
        return self.kind[k]

    def last(self) -> None:
        g, marks = self.g, []
        walls = self.G.inner.walls
        for w, no in walls.items():
            for e in g.rev.get(w, [])[:200]:
                if e["type"] == "call" and e["src"] in g.funcs and e["src"] not in walls and e.get("call_idx") is not None:
                    marks.append((e["src"], g.calls[e["call_idx"]], w))
            self.guards[w] = None
            marks.append((w, no, w))
        for c in g.calls:
            if c["caller"] in g.funcs and c["args"] and self._judging(c["name"], c["recv"] or ""):
                marks.append((c["caller"], c, ""))
        # 가리는 함수 자신을 먼저, 그다음 요청에 가까운 줄부터: 바로 앞의 확인이 근거로 적힌다
        for fid, c, strong in sorted(marks, key=lambda m: (not m[2], not isinstance(m[1], int), -(m[1] if isinstance(m[1], int) else m[1]["line"]))):
            fn = g.funcs[fid]
            if self.G.skip(fn) or _screen_file(fn["file"]):
                continue
            if isinstance(c, int):                           # 이 함수가 곧 주소를 가리는 함수다. 이름 없는 함수면 그것을 감싼 함수로 본다: all.some((x) => inside(x))
                while (up := self._folks(fid)[0]) is not None:
                    fid = up
                fn = g.funcs[fid]
                line = (self.G.L.src.lines(fn["repo"], fn["file"]) or [""] * c)[c - 1]
                self._from(fid, c, paths(line) | (set(self._written(fid)[1]) if c == fn["line"] else set()), strong, 0, (fn["file"], c, fn["name"]))
                continue
            self._from(fid, c["line"], {x for a in c["args"] for x in paths(a["text"])}, strong, 0, (fn["file"], c["line"], c["name"]))
        self.by_hand()

    def _up(self, fid: str, param: str, strong: str, depth: int) -> None:
        for e in self.g.rev.get(fid, [])[:80]:
            if e["type"] == "call" and e["src"] in self.g.funcs and e["src"] != fid and not self.G.skip(self.g.funcs[e["src"]]):
                for p, t in self._args(e, fid):
                    if p == param and (names := paths(t)):
                        self._from(e["src"], e["line"], names, strong, depth + 1, (self.g.funcs[e["src"]]["file"], e["line"], self.g.funcs[fid]["name"]))

    def _from(self, fid: str, line: int, names: set, strong: str, depth: int, at: tuple) -> None:
        """fid 의 이 줄에서 이 이름들을 확인했다: 뒤에서 같은 값으로 요청을 보내는가. strong 은 안쪽 주소를 가리는 함수 (이름으로만 안 것이면 빈 글)"""
        if (fid, line, bool(strong)) in self.done or not names:
            return
        self.done.add((fid, line, bool(strong)))
        base = self.back(fid, names, line)
        same = lambda ns, no: {x for x in self.back(fid, ns, no) & base if x.split(".")[-1].lower() not in _BOX and not x.isupper()}
        hits = [(s, fid) for s in self.here(fid) if s.line >= line and same(set(s.names), s.line)]
        hits += [(s, fid) for f in self._folks(fid)[1] for s in self.here(f) if s.line >= line and same(self.back(f, set(s.names), s.line), s.line)]          # await retry(() => fetch(url))
        if not hits:
            for e in self.g.fwd.get(fid, [])[:80]:
                if e["type"] == "call" and e["line"] >= line and e["dst"] in self.g.funcs and e["dst"] != fid:
                    for p, t in self._args(e, e["dst"]):
                        if same(lead(t), e["line"]):
                            hits += [(s, fid) for s in self.inside(e["dst"], p)]
        if hits:
            self._tell(sorted({h[0]: h for h in hits}.values(), key=lambda h: (h[0].fid != fid, h[0].line)), strong, at)
        elif strong and depth < 3 and not self._sends(fid):          # 스스로 받아 오는 함수(crawl(url))를 부른 것은 주소를 확인한 것이 아니다
            for p in self._written(fid)[1]:
                if p in base:
                    self.guards[fid] = None
                    self._up(fid, p, strong, depth)

    def _out(self, fid: str) -> set:
        """이 함수가 밖으로 요청을 보내는 부르기들 {(줄, 이름)}: 옮겨 가라는 답을 따라가지 않는 것도 넣는다"""
        if fid not in self._goes:
            self._goes[fid] = {(c["line"], c["name"]) for c in self._calls(fid) if any(r["cat"] == "SSRF" for r in S.match_rules(c, self.g.funcs[fid]["lang"]))}
        return self._goes[fid]

    def _sends(self, fid: str) -> bool:
        """이 함수나 그것이 부르는 함수(세 단계)가 밖으로 요청을 보내는가"""
        if fid not in self._far:
            seen, dq, got = {fid}, deque([(fid, 0)]), False
            while dq and not got:
                f, d = dq.popleft()
                got = bool(self._out(f))
                for e in self.g.fwd.get(f, [])[:60] if d < 3 and len(seen) < 120 else ():
                    if e["type"] == "call" and e["dst"] in self.g.funcs and e["dst"] not in seen and e.get("confidence") != "low" and e.get("how") != "name_unique":
                        seen.add(e["dst"])
                        dq.append((e["dst"], d + 1))
            self._far[fid] = got
        return self._far[fid]

    # ------------------------------------------------------------------ 옮겨 갈 곳을 손으로 따라가는 자리
    def by_hand(self) -> None:
        """while …: r = get(url, allow_redirects=False); url = r.headers["Location"]: 처음 주소만 확인하고 상대가 알려 준 다음 주소는 확인하지 않는다"""
        g, held = self.g, {}                                 # 확인하는 함수를 부르는 함수 → 그 자리
        users = [(e["src"], w, e["line"]) for w in self.guards for e in g.rev.get(w, [])[:200] if e["type"] == "call" and e["src"] in g.funcs]
        for f, w, no in sorted(users, key=lambda u: u[0] in self.guards):
            held.setdefault(f, (g.funcs[f]["file"], no, g.funcs[w]["name"]))
        files = {}
        for f, at in held.items():
            files.setdefault((g.funcs[f]["repo"], at[0]), at)
        for fid in self.hand if held else ():
            fn = g.funcs[fid]
            at = files.get((fn["repo"], fn["file"])) or next((held[f] for f in self.G.inner._ups(fid, 2) if f in held), None)
            if at is None or (b := self.G.reader.of(fn)) is None:
                continue
            sends = self._out(fid)
            again = {e["line"] for e in g.fwd.get(fid, []) if e["type"] == "call" and e["dst"] in self.guards} if sends else ()
            for c in b.calls if sends else ():
                if (c.line, c.name) in sends and (got := self._told_by(b, c, again)):
                    self._row(fid, c.line, got, at)
                    break

    @staticmethod
    def _loop(n):
        while n is not None and n.type not in ("while_statement", "for_statement", "do_statement", "for_in_statement", "enhanced_for_statement", "foreach_statement", "while", "until", "for", "loop_expression", "while_modifier"):
            n = n.parent
        return n

    def _told_by(self, b, c, again: set) -> int:
        """이 요청의 주소가 앞선 답이 알려 준 것인가 → 그 주소를 넣는 줄 (다시 확인하면 0)"""
        url = next((a.partition("=")[2] for a in c.args if a.partition("=")[0].strip() in ("url", "uri") and "=" in a), c.args[1] if c.name.lower() in ("request", "stream") and len(c.args) > 1 else c.args[0] if c.args else "")
        loop = self._loop(c.node)
        a, z = (b.line(loop), loop.end_point[0] + 1) if loop is not None else (0, c.line)
        puts = [p for p in b.puts if not p.pair and a <= p.line <= z]
        into = lambda x: [p for p in puts if x in paths(p.to) or p.to.strip() == x]
        out = self._out(b.fn["id"])
        ends = {no: max(k.node.end_point[0] + 1 for k in b.calls if (k.line, k.name) in out and k.line == no) for no, _n in out if a <= no <= z}
        head = lambda x: x.split(".")[0]
        answers = {head(x) for p in puts if any(p.line <= no <= p.node.end_point[0] + 1 for no in ends) for x in paths(p.to)}
        for no, end in ends.items():                         # with … as resp:
            tail = b.t(b.node).split("\n")[end - b.line(b.node)].rpartition(" as ")
            if tail[1]:
                answers.add(tail[2].split(":")[0].strip())

        def answered(v, depth=0) -> bool:
            """이 값이 앞선 요청의 답에서 온 것인가"""
            return "header" in v.lower() or any(head(x) in answers or depth < 3 and any(p.value != v and answered(p.value, depth + 1) for p in into(x) or into(head(x))) for x in paths(v))
        names, dq, line = set(), deque(sorted(lead(url))), 0
        while dq and len(names) < 20 and not line:
            x = dq.popleft()
            names.add(x)
            for p in into(x):
                low = p.value.lower()
                if (any(f"{q}{w}{q}" in low for w in _TOLD for q in "'\"") or any(f".{w}" in low for w in _TOLD) or words_of(p.value.split("(")[0]) & {"next", "location"}) and answered(p.value):
                    line = p.line
                dq.extend(v for v in sorted(lead(p.value)) if v not in names)
        if not line or any(a <= no <= z for no in again if loop is not None or no > line):
            return 0
        for k in b.calls:                                    # 그 사이에 다시 확인하는가
            if a <= k.line <= z and k.node.id != c.node.id and (words_of(k.name) & _CHECKS or k.name.lower() in ("startswith", "hasprefix", "starts_with")) and {x.split(".")[0] for v in (*k.args, k.recv) for x in paths(v)} & {x.split(".")[0] for x in names | {p.to for p in puts if p.line == line}}:
                return 0
        if any(a <= k.line <= z and any(w in (k.left + " " + k.right).lower() for w in ("host", "netloc", "origin", "scheme")) for k in b.cmps):
            return 0
        return line

    def _row(self, fid: str, line: int, put: int, at: tuple) -> None:
        G, fn = self.G, self.g.funcs[fid]
        if (fid, line) in self.told:
            return
        self.told.add((fid, line))
        code = lambda f, no: _short((G.L.src.lines(fn["repo"], f) or [""] * no)[no - 1].strip(), 160)
        G.add("hop", fid, line, "P2", 8, "상대가 알려 준 다음 주소는 확인하지 않는다",
              [f"처음 주소는 `{at[2]}` 로 확인하는데, 답에 적힌 다음 주소(옮겨 갈 곳 · 다음 쪽)는 확인하지 않고 다시 요청한다", "막는 것은 안쪽 주소다: 바깥의 자기 서버를 적고 그 서버가 다음 주소로 안쪽 주소를 알려 주면 된다"],
              [("sink", "요청을 보내는 자리", "", line, code(fn["file"], line)), ("place", "상대가 알려 준 주소를 넣는 자리", "", put, code(fn["file"], put)), ("condition", "처음 주소를 확인하는 자리", at[0], at[1], code(at[0], at[1]))],
              ["다음 주소를 요청하기 전에 다시 확인하는 자리가 있는가? (연결하는 순간 막는 장치 포함)", "처음 주소를 누가 정하는가: 로그인하지 않은 사람, 일반 사용자, 관리자?", "받아 온 내용이나 오류가 요청한 쪽에 보이는가?"],
              "자기 서버의 주소를 적고, 그 서버의 답에 다음 주소로 `http://169.254.169.254/latest/meta-data/` 를 적어 준다")

    def _twice(self, wall: str) -> bool:
        """확인할 때 이름을 주소로 풀어 보는가: 보낼 때 또 풀므로 그 사이에 바뀔 수 있다"""
        near = [wall, self._folks(wall)[0], *[e["src"] for e in self.g.rev.get(wall, [])[:6] if e["type"] == "call"]]
        return any(w in self.G.text(f) for f in near if f in self.g.funcs for w in _FINDS)

    def _tell(self, hits: list, strong: str, at: tuple) -> None:
        G, g = self.G, self.g
        hits = [h for h in hits if (h[0].fid, h[0].line) not in self.told]
        if not hits:
            return
        self.told |= {(h[0].fid, h[0].line) for h in hits}
        s, via = hits[0]
        fn, file, line = g.funcs[s.fid], at[0], at[1]
        code = lambda f, no: _short((G.L.src.lines(fn["repo"], f) or [""] * no)[no - 1].strip(), 160)
        G.add("hop", s.fid, s.line, "P2" if strong else "P3", 8 if strong else 4, f"확인한 주소에서 옮겨 간 곳은 다시 확인하지 않는다: `{s.tool}`",
              [f"`{at[2]}` 로 주소를 한 번 확인한 뒤 `{s.tool}` 가 요청을 보낸다. 상대가 다른 주소로 옮겨 가라고 답하면(302) 저절로 따라가고, 옮겨 간 주소는 확인하지 않는다",
               "막는 것은 안쪽 주소다: 바깥의 자기 서버를 적고 그 서버가 안쪽 주소로 옮겨 가라고 답하면 된다" if strong else "믿는 주소인지 보는 확인이다: 그 주소에 다른 곳으로 보내 주는 화면(열린 이동)이 있으면 지나간다"]
              + (["확인할 때 이름을 한 번 풀고 보낼 때 또 푼다: 그 사이에 가리키는 곳을 바꾸는 이름(DNS 되묶기)으로도 지나간다"] if strong and self._twice(strong) else []),
              [("sink", "요청을 보내는 자리", "", s.line, code(fn["file"], s.line)), ("condition", "주소를 확인하는 자리", file, line, code(file, line))]
              + [("place", "같은 확인 뒤에 보내는 다른 자리", g.funcs[x.fid]["file"], x.line, code(g.funcs[x.fid]["file"], x.line)) for x, _v in hits[1:6]],
              ["옮겨 가라는 답을 따라가지 않게 하거나 옮겨 갈 때마다 다시 확인하는 설정이 다른 곳(공용 클라이언트)에 있는가?", "주소를 누가 정하는가: 로그인하지 않은 사람, 일반 사용자, 관리자?", "받아 온 내용이나 오류가 요청한 쪽에 보이는가?"],
              "확인을 지나는 자기 서버의 주소를 적고, 그 서버가 `302 Location: http://169.254.169.254/latest/meta-data/` 로 답하게 한다", via if via != s.fid else "")
