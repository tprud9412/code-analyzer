"""서버가 안쪽 주소로 요청을 보내지 못하게 막는 확인에 빠진 대역이 있는가 (SSRF 를 막는 확인을 지나가는 주소).

  addr.isSiteLocalAddress() || addr.isLoopbackAddress()                     169.254.169.254 (클라우드 서버의 열쇠를 내주는 주소)가 빠졌다
  BLOCKED = [ip_network("127.0.0.0/8"), ip_network("169.254.0.0/16")]       ::ffff:127.0.0.1 처럼 IPv6 로 감싸 적으면 지나간다
  host.startsWith("10.") || host.startsWith("192.168.")                    172.16.0.0/12 가 빠졌고, 이름은 풀어 보지 않는다
  a === 172 && b === 16                                                    172.17 ~ 172.31 이 빠졌다

막는 근거(대역 · 주소 · 앞머리 · 정규식 · 언어가 주는 물음 · 마디 견주기)를 파일마다 모으고, 서로 부르거나 같은 파일에 있는 것은 하나의 확인으로 본다.
그 확인에 안쪽 주소를 하나씩 넣어 보아 어느 것에도 걸리지 않는 것을 적는다. 읽지 못한 글에 그 대역이 적혀 있으면 막는 것으로 친다.
믿는 프록시 목록 · 허용 목록 · 요청한 쪽의 주소를 보는 자리는 보지 않는다."""
from __future__ import annotations

import ipaddress as IP
from collections import deque
from typing import NamedTuple

from . import sinks as S
from .abuse import words_of
from .address import _rx
from .anon import _BINARY, _BLOCKS, _CALL, _CASE, _IF, _INDEX, _LAMBDA, _MEMBER, _NAME, _NEW, _NUMBER, _RETURN, _STRING, _TRY
from .conds import _in, _PAIR, _PUTS, Body
from .reqread import family
from .rulebase import _short


class At(NamedTuple):
    """막는 근거 하나"""
    kind: str                                                # net 대역 · ip 주소 하나 · pre 앞머리 · rx 정규식 · says 어떤 갈래를 막는다고 아는 것 · oct 마디 견주기
    data: object
    line: int
    file: str


# 갈래 → 넣어 볼 주소들. 하나라도 걸리지 않으면 그 갈래는 뚫린 것이다
TRY = {"meta": ("169.254.169.254",), "loop": ("127.0.0.1",), "loops": ("127.0.0.2", "127.8.9.1"), "ten": ("10.1.2.3",), "mid": ("172.16.5.6",), "mids": ("172.20.0.1", "172.31.255.1"), "home": ("192.168.1.5",),
       "zero": ("0.0.0.0",), "cgn": ("100.100.100.200", "100.64.0.9"), "loop6": ("::1",), "ula": ("fd00:ec2::254", "fd12:3456::1"), "link6": ("fe80::1",),
       "mapped": ("::ffff:169.254.169.254", "::ffff:127.0.0.1"), "wrap": ("64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1", "::a9fe:a9fe")}
_OUTSIDE = ("8.8.8.8", "93.184.216.34", "151.101.1.69", "2606:4700:4700::1111", "2a00:1450:4001:81b::200e")          # 이것까지 걸리면 안쪽 주소를 가리는 근거가 아니다 (주소의 꼴을 보는 정규식)
_PRIVATE = frozenset(("ten", "mid", "mids", "home"))
_SIX = frozenset(("loop6", "ula", "link6", "mapped", "wrap"))
_ALL = frozenset(TRY)
# 갈래 → (무게, 보기로 드는 주소, 풀이)
TELL = {
    "meta": (10, "169.254.169.254", "클라우드(AWS · GCP · 애저)에서 그 서버의 임시 열쇠를 내주는 주소다"),
    "loop": (10, "127.0.0.1", "그 서버 자신이다"),
    "ten": (9, "10.0.0.1", "사설 대역 10.0.0.0/8 이 통째로 빠졌다"),
    "mid": (9, "172.16.0.1", "사설 대역 172.16.0.0/12 가 통째로 빠졌다"),
    "home": (9, "192.168.0.1", "사설 대역 192.168.0.0/16 이 통째로 빠졌다"),
    "mids": (8, "172.20.0.1", "사설 대역은 172.16 부터 172.31 까지인데 일부만 막는다"),
    "name": (8, "http://공격자가-만든-도메인/", "이름을 주소로 풀어 보지 않는다. 자기 도메인이 127.0.0.1 이나 169.254.169.254 를 가리키게 해 두면 지나간다"),
    "zero": (8, "0.0.0.0", "리눅스에서는 그 서버 자신으로 이어진다"),
    "loop6": (8, "[::1]", "IPv6 로 적은 그 서버 자신이다"),
    "mapped": (8, "[::ffff:169.254.169.254]", "IPv4 주소를 IPv6 로 감싸 적은 꼴이다. 운영체제는 안쪽의 IPv4 주소로 잇는다"),
    "loops": (7, "127.0.0.2", "127 로 시작하는 주소는 모두 그 서버 자신인데 127.0.0.1 만 막는다"),
    "ula": (5, "[fd00:ec2::254]", "IPv6 의 사설 대역(fc00::/7)이다. AWS 의 열쇠를 내주는 IPv6 주소도 여기에 있다"),
    "cgn": (4, "100.100.100.200", "100.64.0.0/10 은 통신사 · 쿠버네티스 · VPN 의 안쪽 대역이고, 알리바바 클라우드의 열쇠를 내주는 주소도 여기에 있다"),
    "link6": (3, "[fe80::1]", "IPv6 의 같은 망 안 주소다"),
    "wrap": (2, "[64:ff9b::a9fe:a9fe]", "IPv4 주소를 NAT64 · 6to4 로 감싼 꼴이다. 그런 변환기가 있는 망에서만 통한다"),
}
# 언어가 주는 물음 → 막는 갈래
_LOOP, _LINK = {"loop", "loops", "loop6"}, {"meta", "link6"}
_ASK = {
    "python": {"isprivate": _ALL - {"cgn", "wrap"}, "isglobal": _ALL - {"wrap"}, "isloopback": _LOOP, "islinklocal": _LINK, "isunspecified": {"zero"}, "isreserved": {"mapped", "wrap"}, "ipv4mapped": {"mapped"}, "sixtofour": {"wrap"}, "teredo": set()},
    "go": {"isprivate": _PRIVATE | {"ula"}, "isloopback": _LOOP, "islinklocalunicast": _LINK, "isunspecified": {"zero"}, "isglobalunicast": _LOOP | _LINK | {"zero"}},
    "java": {"issitelocaladdress": _PRIVATE, "isloopbackaddress": _LOOP, "islinklocaladdress": _LINK, "isanylocaladdress": {"zero"}},
    "csharp": {"isloopback": _LOOP, "isipv6linklocal": {"link6"}, "isipv6uniquelocal": {"ula"}, "isipv4mappedtoipv6": {"mapped"}, "maptoipv4": {"mapped"}},
    "ruby": {"private": _PRIVATE | {"ula"}, "loopback": _LOOP, "linklocal": _LINK},
}
_RANGES = {"private": _PRIVATE, "loopback": _LOOP, "linkLocal": _LINK, "uniqueLocal": {"ula"}, "unspecified": {"zero"}, "carrierGradeNat": {"cgn"}, "ipv4Mapped": {"mapped"}, "6to4": {"wrap"}, "rfc6052": {"wrap"}, "unicast": _ALL}          # ipaddr.js
# 막는 일을 맡아 주는 라이브러리 · 함수: 무엇을 막는지 우리가 읽지 않는다
_LIBS = ("ssrf-req-filter", "ssrfreqfilter", "request-filtering-agent", "requestfilteringagent", "useagent(", "is-private-ip", "private-ip", "privateip(", "ssrf-agent", "dssrf", "advocate.", "ssrf_filter", "ssrffilter", "safeurl.", "safehttp",
         "wp_http_validate_url", "wp_safe_remote", "noprivatenetworkhttpclient", "ipaddressmatcher", "isprivateip(ip)?", "iputils::", "safecurl", "ipaddr.process(", "smokescreen")
_JSLIBS = ("ip.isprivate(", "ip.ispublic(")                  # npm 의 ip. Go 에서는 변수 이름이 ip 인 것이다
_FILLS = frozenset(("addsubnet", "addaddress", "addrange", "push", "add", "append", "insert", "unshift", "concat"))
_KNOWS = {"python": ("ipaddress", "netaddr"), "go": ("net.", "netip"), "java": ("inetaddress",), "csharp": ("ipaddress",), "ruby": ("ipaddr", "resolv")}          # 주소를 다루는 파일에서만 언어의 물음으로 읽는다 (function.is_global 은 주소가 아니다)
_STARTS = frozenset(("startswith", "hasprefix", "starts_with", "start_with?", "str_starts_with", "strncmp", "strpos", "indexof", "beginswith", "stripos", "strncasecmp"))
_TOKENS = {                                                  # 읽지 못한 글에 이런 말이 있으면 그 갈래는 막는 것으로 친다
    "meta": ("169.254", "169\\.254", "linklocal", "link_local", "a9fe"), "loop": ("127.", "127\\.", "loopback"), "loops": ("127\\.", "127.0.0.0", "127.*", "loopback", "0x7f"), "ten": ("10.0.0.0", "^10", "10\\.", "\"10.", "'10."),
    "mid": ("172.", "172\\."), "mids": ("172\\.(", "172\\.[", "172.31", "172.16.0.0"), "home": ("192.168", "192\\.168"), "zero": ("0.0.0.0", "0\\.0\\.0\\.0", "unspecified", "anylocal", "isany"), "cgn": ("100.64", "100\\.", "cgnat", "carrier", "0x6440", "100.100"),
    "loop6": ("::1", "0:0:0:0:0:0:0:1", "loopback"), "ula": ("fc00", "fd00", "f[cd]", "[cd]", "0xfc", "0xfd", "uniquelocal", "unique_local", "\"fd", "'fd"), "link6": ("fe80", "fe[89", "0xfe80", "linklocal", "link_local"),
    "mapped": ("::ffff", "mapped", "to4", "toipv4", "to_ipv4", "maptoipv4", "unmap", "f{4}", "embedded", "tov4", "0xffff)", "0xffff ", "0xffff;", "0xffff,", "0xffff:"), "wrap": ("64:ff9b", "nat64", "6to4", "sixtofour", "2002:", "teredo", "embedded", "0x64", "0x2002")}
_HINTS = (("127.", "loopback", "0x7f", "localhost", "=== 127", "== 127"), ("192.168", "192\\.168", "172.16", "172\\.", "10.0.0.0", "isprivate", "is_private", "private?", "sitelocal", "priv_range", "is_global", "0xc0a8", "0xac10"),
          ("169.254", "169\\.254", "linklocal", "link_local", "link-local", "res_range", "metadata.google", "is_global", "=== 169", "== 169", "0xa9fe"))
_LISTS = ("block", "deny", "denied", "private", "reserved", "blacklist", "internal", "network", "range", "cidr", "subnet", "restrict", "forbid", "metadata", "loopback", "disallow", "banned", "unsafe")
_TRUST = frozenset(("trusted", "trust", "allow", "allowed", "allows", "allowlist", "whitelist", "whitelisted", "permitted", "permit", "proxies", "origin", "origins", "cors", "exempt", "bypass", "noproxy", "safelist", "accepted"))
_NEVER = frozenset(("block", "blocked", "deny", "denied", "blacklist", "blocklist", "denylist", "disallowed", "forbidden", "private", "reserved", "internal"))
_RESOLVE = ("dns.", "dns/promises", "lookup(", "lookup:", "lookupip", "lookuphost", "lookupnetip", "lookupaddr", "resolve4", "resolve6", "getaddrinfo", "gethostby", "getbyname", "getallbyname", "dialcontext", "control: func", ".control =",
            "dns_get_record", "resolv.", "resolv::", "getaddress", "gethostaddress", "gethostentry", "connectcallback", "dnsresolver", "toinetsocketaddress", "inetaddress")          # resolvedUrl · 'Cache-Control:' 은 이름을 푸는 것이 아니다
_ALLOW = ("allowlist", "allow_list", "whitelist", "white_list", "allowed_hosts", "alloweddomains", "allowed_domains", "allowedhosts", "alloworigins", "allowedurls", "allowed_urls")
_ONLY4 = ("gethostbyname", "resolve4", "family: 4", "family:4", "inet4address", "tcp4", "\"ip4\"", "getaddrinfo(host, none, socket.af_inet)")
_ASKER = ("remote_addr", "remoteaddr", "x-forwarded-for", "x_forwarded_for", "clientip", "client_ip", "getclientip", "req.ip", "request.ip", "x-real-ip", "remoteip", "remote_ip", "sourceip", "peeraddr", "peername", "request.client", "userip", "user_ip",
          "visitorip", "ctx.ip")
_ABOUT = frozenset(("url", "urls", "uri", "webhook", "webhooks", "callback", "href", "link", "fetch", "download", "upstream", "crawl", "scrape", "import", "ssrf", "destination", "redirect"))
_SEND = ("urlopen", "requests.", "httpx.", "aiohttp", "fetch(", "axios", "got(", "undici", "http.get(", "https.get(", "https.request(", "http.request(", "http.newrequest", "client.do(", "httpclient", "resttemplate", "webclient", "okhttp", "curl_exec",
         "file_get_contents(", "guzzle", "net::http", "faraday", "httparty", "openconnection(", "openstream(", "jsoup.connect", "getasync(", "sendasync(", "webrequest", "page.goto(", "urllib3")
_RAW = frozenset(("go-net-dial", "js-net-connect", "java-socket-addr", "php-fsock"))          # 날것의 소켓: P2P 노드 · 데이터베이스가 서로 잇는 것이지 주소(URL)로 요청하는 것이 아니다
_GUARDS = frozenset(("blocked", "block", "private", "internal", "safe", "unsafe", "allowed", "allow", "public", "forbidden", "denied", "deny", "restricted", "local", "reserved", "loopback", "disallowed", "external", "validate", "valid", "check", "assert",
                     "ensure", "guard", "verify", "reject", "ssrf", "inside", "outside", "routable", "global", "trusted"))
_MASKS = {"255.0.0.0": 8, "255.240.0.0": 12, "255.255.0.0": 16, "255.255.255.0": 24, "255.192.0.0": 10, "255.255.255.255": 32}
_FIRSTS = frozenset((0, 10, 100, 127, 169, 172, 192, 198, 203, 224, 240, 255, 0xfc, 0xfd, 0xfe, 0xff))
_OF_FIRST = {0: {"zero"}, 10: {"ten"}, 100: {"cgn"}, 127: {"loop", "loops"}, 169: {"meta"}, 172: {"mid", "mids"}, 192: {"home"}}


def _ip(s: str):
    try:
        return IP.ip_address(s)
    except ValueError:
        return None


def _net(s: str):
    try:
        return IP.ip_network(s, strict=False)
    except ValueError:
        return None


def _int(s: str):
    s = s.strip().strip("()").replace("_", "").rstrip("LlUuNn") if not s.strip().lower().startswith("0x") else s.strip().replace("_", "").rstrip("LlUuNn")
    try:
        return int(s, 0) if s and (s[0].isdigit()) and (len(s) == 1 or s[0] != "0" or s[1] in "xX") else None
    except ValueError:
        return None


def _forms(a: str) -> list:
    """주소를 글로 적은 꼴들: 줄인 것 · 괄호로 싼 것 · 다 펼친 것 · IPv4 를 품은 것"""
    x = IP.ip_address(a)
    if x.version == 4:
        return [a]
    out = [a, x.exploded, ":".join(f"{int(p, 16):x}" for p in x.exploded.split(":"))]
    if x.ipv4_mapped is not None:
        h = x.exploded.split(":")
        out.append(f"::ffff:{int(h[6], 16):x}:{int(h[7], 16):x}")
    return out + [f"[{s}]" for s in out]


FORMS = {a: (IP.ip_address(a), _forms(a)) for lst in (*TRY.values(), _OUTSIDE) for a in lst}


def _on(n: int, op: str, v: int) -> bool:
    return n == v if op in ("==", "===", "is", "eq") else n != v if op in ("!=", "!==") else n < v if op == "<" else n <= v if op == "<=" else n > v if op == ">" else n >= v


def hit(at: At, a: str) -> bool:
    """이 근거에 그 주소가 걸리는가"""
    ip, forms = FORMS[a]
    k, d = at.kind, at.data
    if k == "net":
        return ip in d
    if k == "ip":
        return ip == d
    if k == "span":
        return ip.version == d[0].version and d[0] <= ip <= d[1]
    if k == "pre":
        return any(f.startswith(d) for f in forms)
    if k == "rx":
        return any(d.search(f) for f in forms)
    if k == "oct":
        size, tests = d
        if size == "u32":
            vals = [int(ip)] if ip.version == 4 else None
        elif size == "six":
            vals = [int(p, 16) for p in ip.exploded.split(":")] if ip.version == 6 else None
        else:
            vals = list(ip.packed) if ip.version == (6 if size == "byte6" else 4) else None
        if vals is None:
            return False
        for slot, peel, op, v in tests:
            if slot >= len(vals):
                return False
            n = vals[slot]
            for how, by in peel:
                n = n & by if how == "&" else n >> by
            if not _on(n, op, v):
                return False
        return True
    return False


def holds(ats: list, cls: str) -> bool:
    return any(at.kind == "says" and cls in at.data for at in ats) or all(any(hit(at, a) for at in ats) for a in TRY[cls])


def _has(low: str, w: str) -> bool:
    """글에 그 말이 있는가. 숫자로 시작하는 말은 주소의 처음이어야 한다 (10.0.0.0 안의 0.0.0.0 은 아니다)"""
    i = low.find(w)
    while i >= 0:
        if not w[0].isdigit() or not low[max(0, i - 1):i].isdigit() and not (low[max(0, i - 1):i] == "." and low[max(0, i - 2):i - 1].isdigit()):
            return True
        i = low.find(w, i + 1)
    return False


def _tokens(low: str) -> set:
    return {c for c, ws in _TOKENS.items() if any(_has(low, w) for w in ws)}


class Inner:
    def __init__(self, guards):
        self.G, self.g = guards, guards.g
        self.files, self.maybe, self._fns = {}, {}, None
        self.walls = {}                                      # 안쪽 주소를 가려 막는 함수 → 가리는 줄 (hops 가 읽는다)

    # ------------------------------------------------------------------ 함수마다: 볼 파일을 고른다
    def note(self, fid: str, fn: dict, low: str) -> None:
        k = (fn["repo"], fn["file"])
        if k not in self.files:
            text = "\n".join(self.G.L.src.lines(*k) or ()).lower()
            deep = "172" in text and "168" in text and "192" in text
            seen = [any(w in text for w in ws) or i == 1 and deep for i, ws in enumerate(_HINTS)]
            self.files[k] = fn if sum(seen) > 1 or "ipaddr" in text and ".range()" in text or seen[1] and ("ssrf" in text or any(w in text for w in _SEND)) else None
        if any(w in low for w in _LISTS):
            self.maybe.setdefault(fn["repo"], []).append(fid)

    def last(self) -> None:
        by, loose = {}, []                                   # 함수 → 근거들 · 함수 밖에 적어 둔 목록 [(레포, 이름, 근거들)]
        for (repo, file), fn in self.files.items():
            if fn is None:
                continue
            own, lists = self._scan(fn)
            for f, ats in own.items():
                by.setdefault(f, []).extend(ats)
            loose += [(repo, name, ats, file) for name, ats in lists.items()]
        for repo, name, ats, file in loose:
            low, used = name.lower(), False
            for f in self.maybe.get(repo, ()) if len(low) > 3 else ():
                if low in self.G.text(f) and self._uses(f, low):
                    by.setdefault(f, []).extend(ats)
                    used = True
            if not used and (f := self._any_fn(repo, file)):          # 설정 클래스에 적어 둔 것: 쓰는 자리를 잇지 못했으면 그 파일의 함수에 붙인다
                by.setdefault(f, []).extend(ats)
        for group in self._groups(by):
            self._judge(group, [a for f in group for a in by[f]], by)

    def _uses(self, fid: str, low: str) -> bool:
        t, i = self.G.text(fid), -1
        while (i := t.find(low, i + 1)) >= 0:
            if not (t[i - 1:i].isalnum() or t[i - 1:i] == "_") and not (t[i + len(low):][:1].isalnum() or t[i + len(low):][:1] == "_"):
                return True
        return False

    def _in_file(self, repo: str, file: str) -> list:
        """이 파일의 함수들 (한 줄짜리도 넣는다)"""
        if self._fns is None:
            self._fns = {}
            for x in self.g.funcs.values():
                self._fns.setdefault((x["repo"], x["file"]), []).append(x)
        return self._fns.get((repo, file), [])

    def _any_fn(self, repo: str, file: str) -> str:
        fs = self._in_file(repo, file)
        return next((x["id"] for x in fs if x["kind"] != "file"), next((x["id"] for x in fs), ""))

    def _groups(self, by: dict) -> list:
        """서로 부르거나, 같은 함수가 부르거나, 같은 파일에 있는 것을 한 묶음으로"""
        boss, seen = {f: f for f in by}, {}

        def top(x):
            while boss[x] != x:
                boss[x] = boss[boss[x]]
                x = boss[x]
            return x
        for f in by:
            fn = self.g.funcs[f]
            for k in [("file", fn["repo"], fn["file"]), *(("file", fn["repo"], a.file) for a in by[f]), *self._ups(f, 2)]:
                if k in seen:
                    boss[top(f)] = top(seen[k])
                else:
                    seen[k] = f
        out = {}
        for f in by:
            out.setdefault(top(f), []).append(f)
        return list(out.values())

    def _ups(self, fid: str, most: int) -> list:
        out, dq = [fid], deque([(fid, 0)])
        while dq and len(out) < 60:
            cur, d = dq.popleft()
            for e in self.g.rev.get(cur, [])[:20] if d < most else ():
                if e["type"] == "call" and e["src"] not in out and e["src"] in self.g.funcs and not self.G.skip(self.g.funcs[e["src"]]):
                    out.append(e["src"])
                    dq.append((e["src"], d + 1))
        return out

    # ------------------------------------------------------------------ 파일 하나에서 근거 모으기
    def _scan(self, fn: dict) -> tuple:
        got = self.G.reader._tree(fn)
        if not got:
            return {}, {}
        tree, src = got[0], got[1]
        b = Body({**fn, "kind": "file"}, tree.root_node, src)
        fam, file = b.fam, fn["file"]
        text = src.decode("utf-8", "replace").lower()
        asks = _ASK.get(fam, {}) if any(w in text for w in _KNOWS.get(fam, ())) else {}
        spans = sorted(((x["line"], x["end_line"], x["id"]) for x in self._in_file(fn["repo"], file) if x["kind"] != "file"), key=lambda s: s[1] - s[0])
        own, lists, ips = {}, {}, []

        def put(kind, data, n):
            at = At(kind, data, b.line(n), file)
            if kind != "says" and (any(hit(at, a) for a in _OUTSIDE) or not any(hit(at, a) for lst in TRY.values() for a in lst)):
                return
            f = next((x for a, z, x in spans if a <= at.line <= z), "")
            if f:
                w = words_of(self.g.funcs[f]["name"])
                if not (w & {"trusted", "trust"}):
                    own.setdefault(f, []).append(at)
                return
            name = self._named(b, n)
            w = words_of(name)
            if name and (not w & _TRUST or w & _NEVER):
                lists.setdefault(name, []).append(at)

        stack = [tree.root_node]
        while stack:
            n = stack.pop()
            t = n.type
            if "comment" in t or t.startswith(("import", "package")):
                continue
            if t in _STRING or t in ("regex", "regex_literal", "heredoc_body", "nowdoc_body", "string_content") and n.parent is not None and n.parent.type not in _STRING:
                if t == "string" and fam == "python" and n.parent is not None and n.parent.type == "expression_statement":
                    continue                                 # 함수 설명글
                self._string(b, n, t, put, ips)
                if t not in ("template_string", "encapsed_string", "interpolated_string_expression"):
                    continue
            elif t in _CALL or t in _NEW:
                self._call(b, n, fam, asks, put)
            elif t in _MEMBER and fam == "python":
                last = b.t(n).rpartition(".")[2].lower().replace("_", "")
                if last in asks and not (n.parent is not None and n.parent.type in _CALL and n.parent.child_by_field_name("function") is not None and n.parent.child_by_field_name("function").id == n.id):
                    put("says", asks[last], n)
            elif t in _MEMBER and fam == "csharp":
                last = b.t(n).rpartition(".")[2].lower()
                if last in asks:
                    put("says", asks[last], n)
            elif t in _BINARY and not self._joined(b, n):
                self._numbers(b, n, put)
            elif t in _CASE and n.named_children and (v := _int(b.t(n.named_children[0]))) in _OF_FIRST and "172" in b.t(n.parent):
                put("says", _OF_FIRST[v], n)
            stack.extend(reversed(n.named_children))
        for (x, n), (y, m) in zip(ips, ips[1:]):             # ['10.0.0.0', '10.255.255.255']: 처음과 끝
            if x.version == y.version and y > x and str(y).endswith((".255", "ffff")) and str(x).endswith((".0", "::")) and b.line(m) - b.line(n) <= 2:
                put("span", (x, y), n)
        return own, lists

    @staticmethod
    def _named(b: Body, n) -> str:
        """함수 밖의 값이 담긴 이름: const BLOCKED = […] · private static final List<String> BLOCKED = …"""
        got = ""
        while n is not None and n.parent is not None:
            p = n.parent
            if p.type in _CALL and not got:                  # deny.addSubnet('10.0.0.0', 8) · BLOCKED.append(…)
                name, recv, _args, _ = b.run._parts(p)
                if recv is not None and name.rpartition(".")[2].lower() in _FILLS:
                    got = b.t(recv).rsplit(".", 1)[-1]
            if p.type in _PUTS or p.type in _PAIR or p.type in ("field_declaration", "const_element", "property_element", "const_spec", "var_spec", "field_definition", "public_field_definition", "property_declaration", "variable_declaration"):
                f = p.child_by_field_name
                x = f("name") or f("left") or f("key") or f("property") or next((c for c in p.named_children if c.type in _NAME or c.type == "property_name"), None)
                if x is not None and not _in(n, x):
                    got = b.t(x).strip("\"'` ").lstrip("$@").rsplit(".", 1)[-1] or got
            n = p
        return got

    # ---- 글자
    def _string(self, b: Body, n, t: str, put, ips: list) -> None:
        raw = b.t(n)
        if len(raw) > 400:
            return
        if t in ("regex", "regex_literal"):
            i = raw.rfind("/")
            return self._regex(b, raw[1:i] if i > 0 else raw, n, put)
        s = raw.strip()
        while s[:1].isalpha() and s[1:2] in "\"'`":          # r"…" · b'…' · f"…"
            s = s[1:]
        s = s.strip("\"'`@ ").strip()
        low = s.lower()
        if not low or low[0] == "/" and "\\" not in low:
            return
        if "/" in low and len(low) < 50 and (net := _net(low.strip("[]"))) is not None:
            return put("net", net, n)
        if "." in low or ":" in low:
            if (ip := _ip(low.strip("[]"))) is not None:
                bits = self._bits(b, n)
                if bits is not None and (net := _net(f"{ip}/{bits}")) is not None:
                    return put("net", net, n)
                ips.append((ip, n))
                return put("ip", ip, n)
        starts = self._begins(b, n)
        plain = low.replace("*", "").rstrip(".") + ("." if low.endswith((".", "*")) and low.replace("*", "")[-1:] == "." else "")
        if plain and all(c.isdigit() or c == "." for c in plain) and (starts or "." in plain and low.count(".") < 4 and plain.split(".")[0] in ("10", "127", "169", "172", "192", "100", "0")) and plain.count(".") < 4:
            return put("pre", plain, n)
        hexy = low.lstrip("[")
        if hexy and all(c in "0123456789abcdef:.*" for c in hexy) and (starts and hexy[0] in "f:26" or ":" in hexy and hexy[:2] in ("fc", "fd", "fe", "::")):
            return put("pre", low.rstrip("*"), n)
        if "\\" in s or s[:1] in "^#~(" or "[.]" in s or "\\." in s:
            return self._regex(b, s, n, put)
        if "169.254" in low or "::ffff" in low:              # 글 가운데에 적힌 것
            put("says", _tokens(low) & {"meta", "mapped"}, n)

    def _regex(self, b: Body, p: str, n, put) -> None:
        low = p.lower()
        if not any(x in low for x in ("10", "127", "169", "172", "192", "f[cd]", "fc", "fd", "fe", "::", "0\\.0", "^0", "(0", "|0", "local")):
            return
        p = p.replace("\\\\", "\\") if "\\\\" in p else p    # 자바 · C# 의 글자로 적은 정규식
        if (rx := _rx("(?i)" + p if p[:1] not in "#~@!%/" else p)) is not None:
            return put("rx", rx, n)
        put("says", _tokens(low), n)

    @staticmethod
    def _begins(b: Body, n) -> bool:
        """이 글로 시작하는지 묻는 자리인가: s.startsWith('10.') · s.startswith(('10.', '127.')) · strpos($ip, '10.') === 0"""
        for _ in range(5):
            n = n.parent
            if n is None:
                return False
            if n.type in _CALL:
                return b.run._parts(n)[0].lower().rpartition(".")[2] in _STARTS
        return False

    @staticmethod
    def _bits(b: Body, n):
        """바로 뒤에 적은 앞자리 수: addSubnet('10.0.0.0', 8) · {ip: '10.0.0.0', mask: 8} · ('10.0.0.0', '255.0.0.0') · [toInt('10.0.0.0'), 8]"""
        while n.parent is not None and n.next_named_sibling is None and n.parent.type in (
                "argument", "pair", "array_element_initializer", "keyed_element", "literal_element", "call", "call_expression", "arguments", "argument_list", "function_call_expression", "method_invocation", "invocation_expression"):
            n = n.parent
        x = n.next_named_sibling if n.parent is None or n.parent.type not in _PAIR else n.parent.next_named_sibling
        if x is None:
            return None
        s = b.t(x)
        if x.type in _PAIR or x.type in ("argument", "keyed_element", "array_element_initializer"):
            s = b.t(x.named_children[-1])
        s = s.strip("\"'` ")
        if s in _MASKS:
            return _MASKS[s]
        if "CIDRMask(" in s:
            s = s.partition("CIDRMask(")[2].split(",")[0]
        v = _int(s)
        return v if v is not None and 0 < v <= 128 else None

    # ---- 언어가 주는 물음
    def _call(self, b: Body, n, fam: str, ask: dict, put) -> None:
        name, recv, args, _ = b.run._parts(n) if n.type in _CALL else (b.t(n.child_by_field_name("constructor") or n.child_by_field_name("type")), None, [], None)
        flat = name.rpartition(".")[2].lower().replace("_", "").rstrip("?")
        if flat in ask and (recv is not None and (not args or b.t(recv).rpartition(".")[2] == "IPAddress")):
            return put("says", ask[flat], n)
        if fam == "php" and flat == "filtervar":
            said, got = b.t(n), set()
            if "NO_PRIV_RANGE" in said:
                got |= _PRIVATE | {"ula"}
            if "NO_RES_RANGE" in said:
                got |= _LOOP | _LINK | {"zero", "mapped"}
            if "GLOBAL_RANGE" in said:
                got |= _ALL - {"wrap"}
            return put("says", got, n) if got else None
        if fam == "go" and flat in ("ipv4", "addrfrom4") and len(args) > 1:                    # net.IPv4(10, 0, 0, 0)
            v = [_int(b.t(a)) for a in args[:4]]
            if None not in v and len(v) == 4 and max(v) < 256:
                ip = IP.ip_address(".".join(map(str, v)))
                bits = self._bits(b, n)
                return put("net", _net(f"{ip}/{bits}"), n) if bits else put("ip", ip, n)
        if fam == "js" and flat == "range" and recv is not None and not args:                  # ipaddr.parse(x).range() !== 'unicast'
            root = n
            for _ in range(12):
                if root.parent is None or root.parent.type in ("program", "class_body"):
                    break
                root = root.parent
            said, got = b.t(root), set()
            for w, c in _RANGES.items():
                if f"'{w}'" in said or f'"{w}"' in said:
                    got |= c
            put("says", got or set(_ALL), n)
        return None

    # ---- 마디를 수로 견주기
    @staticmethod
    def _joined(b: Body, n) -> bool:
        """'그리고' 로 이은 것의 한 조각인가 (맨 바깥에서 한 번만 본다)"""
        p = n.parent
        while p is not None and p.type == "parenthesized_expression":
            p = p.parent
        return p is not None and p.type in _BINARY and b.two(p)[1] in ("&&", "and", "&", ">>", ">>>")

    def _numbers(self, b: Body, n, put) -> None:
        tests, st = [], [n]
        while st:
            x = st.pop()
            while x.type == "parenthesized_expression" and x.named_child_count == 1:
                x = x.named_children[0]
            if x.type not in _BINARY:
                continue
            l, op, r = b.two(x)
            if op in ("&&", "and"):
                st += [r, l]
                continue
            tests += self._tests(b, x)
        ones = [t for t in tests if t[2] in ("==", "===", "in")]
        if not ones and not any(v > 0xffff for *_x, vs in tests for v in vs) or not tests:
            return
        top = max(v for *_x, vs in tests for v in vs)
        shift = any(how == ">" and by >= 16 for _e, peel, _o, _v in tests for how, by in peel)
        size = "u32" if top > 0xffff or shift else "six" if top > 255 or any(by > 255 for _e, peel, _o, _v in tests for how, by in peel if how == "&") else "byte"
        if size == "six" and top == 0xffff:
            return put("says", {"mapped"}, n)
        if size == "byte" and "0xf" in b.t(n).lower() and any(v in (0xfc, 0xfd, 0xfe) for *_x, vs in ones for v in vs):
            size = "byte6"
        if size == "u32" and any(o in ("==", "===") and vs == [0] for _e, _p, o, vs in tests):          # (codePoint & 0xFFFFFF80) == 0 은 글자를 바이트로 바꾸는 코드다
            return
        first = next((e for e, p, o, vs in tests if o in ("==", "===", "in") and set(vs) & _FIRSTS and (size == "byte6" or not p)), None) if size.startswith("byte") else None
        if first is None and size.startswith("byte"):
            return
        order = [first] if first else []
        for e, *_x in tests:
            if e not in order:
                order.append(e)
        rows = [[]]
        for e, peel, o, vs in tests:
            slot = 0 if size == "u32" else order.index(e)
            if size == "six" and (i := self._index(e)) is not None:
                slot = i
            rows = [row + [(slot, peel, "==" if o == "in" else o, v)] for row in rows for v in (vs if o == "in" else vs[:1])][:40]
        for row in rows:
            put("oct", (size, row), n)

    @staticmethod
    def _index(e: str):
        i = e.rfind("[")
        return _int(e[i + 1:e.find("]", i)]) if i >= 0 else None

    def _tests(self, b: Body, x) -> list:
        """견주기 하나 → [(무엇, 벗긴 것, 연산자, [수])]. 16 <= b <= 31 은 둘이다"""
        kids = x.named_children
        if x.type == "comparison_operator" and len(kids) == 3:
            ops = [" ".join(b.src[p.end_byte:q.start_byte].decode("utf-8", "replace").split()) for p, q in zip(kids, kids[1:])]
            mid = self._peel(b, kids[1])
            lo, hi = _int(b.t(kids[0])), _int(b.t(kids[2]))
            turn = {"<": ">", "<=": ">=", ">": "<", ">=": "<="}
            return [(*mid, turn[ops[0]], [lo]), (*mid, ops[1], [hi])] if mid and lo is not None and hi is not None and ops[0] in turn and ops[1] in turn else []
        l, op, r = b.two(x)
        if l is None:
            return []
        if op == "in" or op == "not in":
            said = b.t(r)
            if said.startswith("range(") and (ab := [_int(v) for v in said[6:].rstrip(")").split(",")]) and len(ab) == 2 and None not in ab and (e := self._peel(b, l)):
                return [(*e, ">=", [ab[0]]), (*e, "<", [ab[1]])]
            vs = [_int(b.t(c)) for c in r.named_children]
            return [(*e, "in", vs)] if vs and None not in vs and (e := self._peel(b, l)) else []
        turn = {"<": ">", "<=": ">=", ">": "<", ">=": "<="}
        if op not in ("==", "===", "<", "<=", ">", ">=", "!=", "!=="):
            return []
        v, w = _int(b.t(r)), _int(b.t(l))
        if v is None and w is not None:
            l, v, op = r, w, turn.get(op, op)
        return [(*e, op, [v])] if v is not None and (e := self._peel(b, l)) else []

    def _peel(self, b: Body, n) -> tuple | None:
        """(first & 0xffc0) · ip >>> 24 → (무엇, [벗긴 것])"""
        peel = []
        while True:
            while n.type == "parenthesized_expression" and n.named_child_count == 1:
                n = n.named_children[0]
            if n.type not in _BINARY:
                break
            l, op, r = b.two(n)
            v = _int(b.t(r)) if r is not None else None
            if op not in ("&", ">>", ">>>") or v is None:
                return None
            if v == 0 and op != "&":                         # n >>> 0 은 부호를 없애는 것뿐이다
                n = l
                continue
            peel.append(("&" if op == "&" else ">", v))
            n = l
        s = b.t(n)
        return (s, tuple(reversed(peel))) if s and len(s) < 80 and n.type not in _NUMBER and "length" not in s.lower() and "len(" not in s else None

    # ------------------------------------------------------------------ 한 묶음을 보고 말하기
    def _judge(self, group: list, ats: list, by: dict) -> None:
        g, G = self.g, self.G
        got = {c for c in TRY if holds(ats, c)}
        kinds = [bool(got & {"loop", "loops", "loop6"}), bool(got & _PRIVATE), "meta" in got]
        said = {w for f in group for w in (words_of(g.funcs[f]["name"]) if g.funcs[f]["name"][:1] != "<" else set()) | {x for p in g.funcs[f].get("params") or () for x in words_of(str(p))}}
        if sum(kinds) < 2 and not (len(got & _PRIVATE) > 2 and said & _ABOUT):          # 사설 대역만 보는 것은 이름이 주소(URL)를 말할 때만
            return
        near = self._near(group)
        fam = family(g.funcs[group[0]]["lang"])
        code = "\n".join(b.code().lower() for f in near[:40] if (b := G.reader.of(g.funcs[f])) is not None)
        whole = "\n".join("\n".join(G.L.src.lines(r, f) or ()) for r, f in {(g.funcs[x]["repo"], a.file) for x in group for a in by[x]}).lower()
        lib = any(w in code or w in whole for w in (*_LIBS, *(_JSLIBS if fam == "js" else ())))
        named = "ssrf" in whole or "server-side request" in whole
        if not (named or any(self._stops(f, by[f]) for f in group)) or self._asker(group):
            return
        if not (named or said & _ABOUT or any(w in code for w in _SEND) or "dialcontext" in code and "http." in code or self._sends(near)):
            return
        for f in group:
            mine = [a.line for a in by[f] if a.file == g.funcs[f]["file"] and g.funcs[f]["line"] <= a.line <= (g.funcs[f].get("end_line") or 0)]
            if g.funcs[f]["kind"] != "file":
                self.walls[f] = min(mine, default=g.funcs[f]["line"])
        if lib:                                              # 무엇을 막는지는 라이브러리가 정한다
            return
        gaps = [c for c in TELL if c != "name" and c not in got]
        if not kinds[1]:                                     # 사설 대역을 하나도 막지 않으면 일부러 열어 둔 것이다
            gaps = [c for c in gaps if c not in _PRIVATE and c not in ("ula", "cgn")]
        shown = _tokens(code) | _tokens("\n".join(self._bare(whole)))
        text = not any(a.kind == "says" for a in ats)        # 언어가 주는 물음을 쓰지 않는다
        if any(w in code for w in _ONLY4) and "getaddrinfo" not in code or any(isinstance(a.data, tuple) and a.kind == "oct" and a.data[0] == "u32" for a in ats):
            gaps = [c for c in gaps if c not in _SIX]
        if fam in ("java", "ruby", "kotlin") and any(w in code for w in ("inetaddress", "ipaddr")) or fam == "go" and "netip." not in code + whole or "blocklist(" in whole:
            gaps = [c for c in gaps if c != "mapped"]
        if fam == "go" and "mapped" in gaps and all(any(a.kind == "says" and c in a.data for a in ats) for c in ("meta", "loop")) and all(self._go_new(g.funcs[f]["repo"], g.funcs[f]["file"]) for f in group):
            gaps.remove("mapped")
        if fam == "php" and "filter_var" in code:
            gaps = [c for c in gaps if c != "mapped"]
        gaps = [c for c in gaps if c not in shown or c in ("ten", "mid", "mids", "home", "loops", "ula", "meta", "loop", "loop6") and self._read_all(ats, c)]
        for a, z in (("loop", "loops"), ("mid", "mids")):
            if a in gaps and z in gaps:
                gaps.remove(z)
        if text and not any(w in code for w in _RESOLVE) and not self._resolves(near) and not self._listed(code + "\n" + whole):
            gaps.append("name")
        wide = {f: sum(holds(by[f], c) for c in TRY) for f in group}          # 가장 많이 막는 함수가 곧 그 확인이다 (같은 묶음의 허용 목록은 아니다)
        if gaps and not any(self._only(f, by[f]) for f in group if wide[f] == max(wide.values())):
            self._tell(group, ats, by, got, sorted(gaps, key=lambda c: -TELL[c][0]), fam)

    def _go_new(self, repo: str, file: str) -> bool:
        """netip.Addr 의 물음(IsLoopback …)이 IPv6 로 감싼 IPv4 주소도 알아보는 판인가: Go 1.21.11 · 1.22.4 부터다 (CVE-2024-24790)"""
        d = file.replace("\\", "/")
        while d:
            d = d.rpartition("/")[0]
            for l in self.G.L.src.lines(repo, f"{d}/go.mod" if d else "go.mod"):
                w = l.split()
                if len(w) > 1 and w[0] in ("go", "toolchain"):
                    v = [_int(x) for x in w[1].removeprefix("go").split(".")[:3]]
                    if None not in v and ((1, 21, 11) <= tuple(v) < (1, 22) or tuple(v) >= (1, 22, 4)):
                        return True
            if self.G.L.src.lines(repo, f"{d}/go.mod" if d else "go.mod"):
                return False
        return False

    def _only(self, fid: str, ats: list) -> bool:
        """정한 것만 지나가는 확인인가: 안쪽 주소일 때의 답이 맨 끝의 답과 같다. 아마존 주소 목록에 있을 때만 참이라고 하는 함수에는 빠진 대역이 있을 수 없다"""
        g, lines, chain = self.g, {fid: {a.line for a in ats if a.file == self.g.funcs[fid]["file"]}}, {fid}
        for u in self._ups(fid, 2)[:12]:
            fn = g.funcs[u]
            chain.add(u)
            own = lines.get(u) or {e["line"] for e in g.fwd.get(u, []) if e["type"] == "call" and e["dst"] in chain and e["dst"] != u}
            if fn["kind"] == "file" or not own or (b := self.G.reader.of(fn)) is None:
                continue
            body = b.node.child_by_field_name("body") or b.node
            kids = [n for n in body.named_children if "comment" not in n.type]
            while len(kids) == 1 and (kids[0].type in _BLOCKS or kids[0].type == "statement_list"):
                kids = [n for n in kids[0].named_children if "comment" not in n.type]
            if len(kids) < 2 or not (last := self._says(b, kids[-1])):
                continue
            stack = [body]
            while stack:
                n = stack.pop()
                if n.type in _IF and n.id != kids[-1].id:
                    cond, yes, _no = b.split(n)
                    if cond is not None and yes is not None and any(cond.start_point[0] < no <= cond.end_point[0] + 1 for no in own) and b.leaves(yes) and self._says(b, yes) == last:
                        return True
                stack.extend(x for x in n.named_children if any(x.start_point[0] < no <= x.end_point[0] + 1 for no in own))
        return False

    def _says(self, b: Body, n) -> str:
        """이 갈래의 마지막 문장이 내는 답: true · false · nil · bad(오류로 떠난다) · 빈 글(모른다)"""
        while n is not None and (n.type in _BLOCKS or n.type in _TRY or n.type == "statement_list"):
            n = (n.child_by_field_name("body") or next((c for c in n.named_children if c.type in _BLOCKS), None)) if n.type in _TRY else next((c for c in reversed(n.named_children) if "comment" not in c.type), None)
        if n is None:
            return ""
        if n.type not in _RETURN:
            return "bad" if n.type not in _IF and b.leaves(n) in ("throw", "stop") else ""
        said = b.t(n).strip().rstrip(";").removeprefix("return").strip().strip("()").partition(",")[0].strip().lower()
        return said if said in ("true", "false") else "nil" if said in ("nil", "null", "none", "undefined") else "bad" if any(w in said for w in ("err", "exception", "fail", "invalid", "reject")) else ""

    def _resolves(self, near: list) -> bool:
        """둘레에서 이름을 주소로 푸는 듯한 함수를 부르는가: resolveHost(h) · assertHostnameResolvesSafe(h)"""
        return any(w & {"resolve", "resolves", "resolved", "lookup", "dns"} and w & {"host", "hosts", "hostname", "ip", "ips", "address", "addresses", "addr", "addrs", "dns", "domain"} for f in near for c in self.G.hops._calls(f) if (w := words_of(c["name"])))

    @staticmethod
    def _listed(low: str) -> bool:
        """정한 서버로만 보내는가. 목록이 비어 있으면 보지 않는 것(allowed.length > 0 && !allowed.includes(h))은 막는 것으로 치지 않는다"""
        names, i = set(), 0
        while i < len(low):
            j = i
            while j < len(low) and (low[j].isalnum() or low[j] == "_"):
                j += 1
            if j > i and any(w in low[i:j] for w in _ALLOW):
                names.add(low[i:j])
            i = j + 1
        flat = "".join(low.split())
        loose = lambda n: any(w in flat for w in (f"{n}.length>0", f"{n}.length&&", f"{n}.length)", f"{n}.length?", f"{n}.length===0||", f"{n}.length==0||", f"!{n}.length||", f"if{n}and", f"if{n}:", f"({n}&&", f"{n}.size>0", f"{n}.size&&", f"len({n})>0",
                                                 f"len({n})!=0", f"len({n})==0", f"not{n}or", f"ifnot{n}:", f"!{n}||", f"!{n}.isempty()", f"{n}.isempty()||", f"{n}.any?", f"{n}.present?", f"count(${n})>0", f"!empty(${n})", f"empty(${n})||", f"${n}&&"))
        return bool(names) and not any(loose(n) for n in names)

    @staticmethod
    def _bare(text: str) -> list:
        return [l for l in text.split("\n") if not l.lstrip().startswith(("//", "#", "*", "/*", "--"))]

    @staticmethod
    def _read_all(ats: list, cls: str) -> bool:
        """그 갈래를 적은 글을 모두 읽었는가 (읽고도 걸리지 않으니 정말 빠진 것이다)"""
        return not any(at.kind == "says" and cls in at.data for at in ats)

    def _near(self, group: list) -> list:
        """이 확인을 부르는 쪽 세 단계와, 거기서 부르는 것 세 단계"""
        g, out = self.g, {}
        for f in group:
            for u in self._ups(f, 3):
                out.setdefault(u)
        dq = deque((f, 0) for f in list(out))
        while dq and len(out) < 160:
            cur, d = dq.popleft()
            for e in g.fwd.get(cur, [])[:40] if d < 3 else ():
                if e["type"] == "call" and e["dst"] not in out and e["dst"] in g.funcs and e.get("confidence") != "low":
                    out[e["dst"]] = None
                    dq.append((e["dst"], d + 1))
        return list(out)

    def _sends(self, near: list) -> bool:
        """둘레에서 밖으로 요청을 보내는가"""
        return any(r["cat"] == "SSRF" and r["id"] not in _RAW for f in near for c in self.G.hops._calls(f) for r in S.match_rules(c, self.g.funcs[f]["lang"]))

    def _stops(self, fid: str, ats: list) -> bool:
        """막는 확인인가: 참 · 거짓을 돌려주거나, 걸리면 거절하고 떠난다. 주소의 갈래에 따라 다른 일을 하는 것(공인 주소일 때만 공유기에 문을 연다 · 가까운 순서로 점수를 매긴다)은 아니다"""
        fn = self.g.funcs[fid]
        own = [a.line for a in ats if a.file == fn["file"] and fn["line"] <= a.line <= (fn.get("end_line") or 0)]
        if not own or fn["kind"] == "file" or words_of(fn["name"]) & _GUARDS or (b := self.G.reader.of(fn)) is None:
            return True
        if b.node.type in _LAMBDA and (body := b.node.child_by_field_name("body")) is not None and "block" not in body.type:          # (x) => ipaddr.parse(x).range() !== 'unicast'
            return True
        over = lambda n: any(n.start_point[0] < no <= n.end_point[0] + 1 for no in own)
        stack = [b.node]
        while stack:
            n = stack.pop()
            t = n.type
            if n is not b.node and not over(n):
                continue
            if t in _RETURN or t in _PUTS or t in _LAMBDA and n is not b.node:
                return True
            if t in _CASE and any(w in b.t(n).lower() for w in ("true", "false", "throw", "raise", "err", "panic", "none", "null", "nil")):
                return True
            if t in _IF:
                cond, yes, no = b.split(n)
                if cond is not None and over(cond) and any(x is not None and (b.leaves(x) == "skip" or b.leaves(x) and self.G.kind(b, x) == "reject") for x in (yes, *no)):
                    return True
            stack.extend(n.named_children)
        return False

    def _asker(self, group: list) -> bool:
        """요청한 쪽의 주소를 넘겨받는 확인인가"""
        g, seen, bad = self.g, 0, 0
        for f in group:
            own = self.G.text(f)
            if any(w in own for w in _ASKER):
                return True
            for e in g.rev.get(f, [])[:30]:
                if e["type"] != "call" or e["src"] not in g.funcs:
                    continue
                ls = self.G.L.src.lines(g.funcs[e["src"]]["repo"], g.funcs[e["src"]]["file"]) or []
                near = "\n".join(ls[max(0, (e.get("line") or 1) - 4):(e.get("line") or 1) + 1]).lower()
                seen += 1
                bad += any(w in near for w in _ASKER)
        return bad > 0 and bad * 2 >= seen

    def _tell(self, group: list, ats: list, by: dict, got: set, gaps: list, fam: str) -> None:
        G, g = self.G, self.g
        fid = max(group, key=lambda f: (len({c for c in TRY if holds(by[f], c)}), g.funcs[f]["kind"] != "file", -g.funcs[f]["line"]))
        fn = g.funcs[fid]
        mine = [a for a in by[fid] if a.file == fn["file"] and fn["line"] <= a.line <= (fn.get("end_line") or 10 ** 9)]
        line = mine[0].line if mine else fn["line"]
        top = TELL[gaps[0]][0]
        names = {"ten": "10.0.0.0/8", "mid": "172.16.0.0/12", "home": "192.168.0.0/16", "loops": "127.0.0.0/8", "meta": "169.254.169.254", "zero": "0.0.0.0", "loop6": "::1", "ula": "fc00::/7", "cgn": "100.64.0.0/10", "mapped": "::ffff:0:0/96"}
        via, held = "", {f: [a for a in ats if a.file == f] for f in {a.file for a in ats}}
        most = max(sorted(held), key=lambda f: (sum(holds(held[f], c) for c in TRY), f == fn["file"]))
        home = next((x for x in self._in_file(fn["repo"], most) if x["kind"] == "file"), None) if most != fn["file"] and not mine else None
        if home:                                             # 막을 대역은 다른 파일의 목록에 적혀 있다: 고칠 곳은 그 목록이다
            via, fid, fn, line = fid, home["id"], home, min(a.line for a in held[most])
        lines = [(a.file, a.line) for a in ats]
        files = list(dict.fromkeys(f for f, _l in lines if f != fn["file"]))
        ev = [("sink", "안쪽 주소를 막는 자리", "", line, _short((G.L.src.lines(fn["repo"], fn["file"]) or [""])[line - 1].strip(), 160))]
        for f in files[:2]:
            no = min(l for x, l in lines if x == f)
            ev.append(("place", "막을 대역을 적어 둔 곳", f, no, _short((G.L.src.lines(fn["repo"], f) or [""] * no)[no - 1].strip(), 160)))
        if via:
            u = g.funcs[via]
            ev.append(("place", "그 목록을 쓰는 곳", u["file"], u["line"], _short((G.L.src.lines(u["repo"], u["file"]) or [""] * u["line"])[u["line"] - 1].strip(), 160)))
        row = G.add("inner", fid, line, "P2" if top >= 7 else "P3", 9 if top >= 9 else 8 if top >= 7 else 4 if top > 2 else 1, "안쪽 주소를 막는 확인을 지나가는 주소가 있다: " + " · ".join(TELL[c][1] for c in gaps[:3]),
              [f"`{TELL[c][1]}` 이(가) 지나간다: {TELL[c][2]}" for c in gaps[:6]]
              + [f"막는 것은 {' · '.join(names[c] for c in names if c in got) or '이름과 주소 몇 개'} 이다"], ev,
              ["이 확인을 거친 주소로 서버가 정말 요청을 보내는가? 보낸 결과가 요청한 쪽에 보이는가?", "빠진 대역을 다른 곳(이름을 푼 뒤 · 연결하는 순간 · 방화벽)에서 막는가?", "주소를 누가 정하는가: 로그인하지 않은 사람, 일반 사용자, 관리자?"],
              f"주소 자리에 `http://{TELL[gaps[0]][1].removeprefix('http://').rstrip('/')}/` 를 적어 보낸다", via)
        if row:
            row["facts"]["gaps"] = gaps
