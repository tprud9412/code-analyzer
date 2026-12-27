"""있지만 지나갈 수 있는 확인.

막는 코드는 있는데, 보내는 쪽이 적는 값으로 가리거나 · 빠진 경우를 통과로 치거나 · 기본으로 꺼져 있어서 그냥 지나간다.

  near     이 컴퓨터에서 온 요청인지를 Host 머리글로 가린다                 Host: localhost 로 보낸다
  addr     허용한 주소에서 온 요청인지를 보내는 쪽이 적는 머리글로 가린다       X-Forwarded-For: 10.0.0.1 로 보낸다
  lost     확인할 값을 알아내지 못하면 확인하지 않고 지나간다                 알아보지 못하는 모양으로 보낸다
  off      명령 · 코드를 돌리기 전의 검사가 기본으로 꺼져 있다
  shell    허용한 명령에 다른 명령을 돌릴 수 있는 프로그램이 들어 있다          find . -exec sh -c …
  opts     다른 명령을 돌릴 수 있는 프로그램의 옵션을 차단 목록으로 막는다        git -c core.fsmonitor=…
  state    지워진 계정은 막는데 정지된 계정은 막지 않는다
  guest    로그인했을 때만 주인인지 본다                              로그인하지 않고 보낸다
  seize    요청이 보낸 세션 번호로 열려 있는 세션을 이어받는다 (누구의 것인지 보지 않는다)
  fetch    받아 온 실행 파일이 배포한 그대로인지(해시 · 서명) 보지 않고 실행 권한을 준다
  edge     정한 폴더 안인지를 경로의 앞글자만으로 가린다                  /data/app 이면 /data/app-old/… 도 지나간다
  omit     요청에 열쇠 · 암호 · CSRF 토큰이 있을 때만 맞는지 본다          그 값을 아예 빼고 보낸다
  quota    요청 횟수를 셀지, 누구로 셀지를 요청의 값으로 정한다 (limits.py)   그 값을 빼거나 바꿔 가며 끝없이 보낸다
  aud      받은 토큰이 우리 앱에 준 것인지 보지 않는다 (issued.py)          다른 앱에 로그인한 사람의 토큰을 보낸다
  inner    서버가 안쪽 주소로 요청하지 못하게 막는데 빠진 대역이 있다 (inner.py)   169.254.169.254 · [::ffff:127.0.0.1] 을 적어 보낸다
  hop      주소를 확인한 뒤 옮겨 가라는 답을 저절로 따라간다 (hops.py)       확인을 지나는 서버가 안쪽 주소로 옮겨 가라고 답한다

정규식을 쓰지 않는다."""
from __future__ import annotations

from .abuse import _screen_file, words_of
from .anon import _BINARY, _CALL, _IF, _LAMBDA, _LOOP as _LOOP_NODES, _NOT, _RETURN, _THROWS, _TRY
from .conds import Body, Cmp, Need, _in, _STOPS, literal, terms
from .keys import attached
from .logic import principal_at
from .hops import Hops
from .inner import Inner
from .issued import Issued
from .limits import Limits
from .prefixes import Prefixes
from .proofs import about_content, proofs_of
from .rulebase import Base, _short, _ws

_LOOP = ("localhost", "127.0.0.1", "::1", "127.0.0.")
_HOSTS = frozenset(("host", "hostname", "gethost", "get_host", "getservername", "gethttphost", "http_host", "servername"))
_REQ = frozenset(("req", "request", "httprequest", "servletrequest", "httpservletrequest", "nexturl", "httpcontext", "headers"))
_NOTREQ = frozenset(("config", "conf", "cfg", "options", "opts", "settings", "env", "axios", "window", "document", "location", "server", "client", "proxy", "upstream", "target"))
_HAS = frozenset(("includes", "has", "contains", "startswith", "hasprefix", "in_array", "endswith", "hassuffix", "equals", "equalsignorecase", "containskey", "include?", "start_with?", "end_with?", "str_starts_with", "str_contains",
                  "some", "indexof", "equalfold", "containsvalue"))
_IPHEAD = ("x-forwarded-for", "x_forwarded_for", "x-real-ip", "x_real_ip", "http_client_ip", "x-client-ip", "true-client-ip", "cf-connecting-ip", "x-cluster-client-ip", "x-originating-ip", "x-remote-ip", "xforwardedfor")
_LISTY = frozenset(("allow", "allowed", "allows", "allowlist", "whitelist", "whitelisted", "trusted", "trust", "permitted", "permit", "internal", "private", "cidr", "cidrs", "subnet", "subnets", "ipnet", "allowedips", "whitelistips"))
_BANNY = frozenset(("block", "blocked", "ban", "banned", "blacklist", "blacklisted", "blocklist", "deny", "denied", "denylist", "rate", "limit", "limiter", "attempt", "attempts"))
_WITHIN = frozenset(("contains", "match", "matches", "includes", "in_array", "has", "inrange", "isinrange", "ipinrange", "isipinrange", "ip_in_network", "checkip", "is_ip_allowed", "isipallowed", "isallowed", "containsip", "insubnet",
                     "ismatch", "include?", "some", "any", "equal", "equals", "startswith", "hasprefix"))
_GUARD = frozenset(("assert", "check", "checks", "verify", "validate", "ensure", "require", "requires", "enforce", "authorize", "authorise", "authorized", "guard", "protect", "restrict", "allow", "allowed", "permit", "permitted", "can",
                    "access", "accessible", "permission", "permissions", "acl", "policy", "authenticate", "authenticated", "isallowed", "forbid", "deny"))
_ACC = frozenset(("token", "tokens", "secret", "auth", "authorization", "authorize", "authorized", "permission", "permissions", "permitted", "role", "roles", "scope", "scopes", "allow", "allowed", "allowlist", "whitelist", "deny", "denied",
                  "forbidden", "owner", "owners", "tenant", "access", "acl", "policy", "policies", "signature", "credential", "credentials", "apikey", "blocked", "blocklist", "blacklist", "denylist", "restricted", "trusted", "privilege",
                  "privileges", "unauthorized", "entitlement", "grant", "grants"))
_SECRETY = frozenset(("token", "secret", "signature", "password", "passwd", "hash", "credential", "digest", "hmac", "apikey", "passcode", "passphrase", "authtoken", "accesskey"))
_PLAIN = frozenset(("limit", "limits", "quota", "max", "min", "timeout", "ttl", "count", "cache", "cached", "locale", "lang", "language", "format", "style", "theme", "label", "title", "icon", "color", "size", "length", "retry", "delay",
                    "interval", "schema", "version", "translation", "message", "template", "rate"))
_FETCH = frozenset(("findone", "findbyid", "findfirst", "findunique", "fetchone", "query", "queryrow", "select", "execute", "scalar", "scalars", "findall", "findmany", "getone", "loadbyid", "firstorfail"))
_STORE = frozenset(("repository", "repo", "dao", "mapper", "model", "models", "db", "database", "prisma", "collection", "objects", "em", "entitymanager", "orm", "knex", "query", "querybuilder", "conn", "connection", "cursor"))
_RUNY = frozenset(("command", "commands", "cmd", "cmds", "exec", "execute", "executable", "executables", "code", "script", "shell", "sandbox", "security", "sql", "tool", "tools", "path", "url", "permission", "access"))
_CMDS = frozenset(("command", "commands", "cmd", "cmds", "executable", "executables", "binary", "binaries", "program", "programs", "bins", "shell", "utilities", "executors"))
_ALLOW = frozenset(("allow", "allowed", "allowlist", "whitelist", "whitelisted", "safe", "permitted", "approved", "trusted", "readonly"))
_LANGS = "안에 적은 코드를 돌린다"
_ARGS = "뒤에 적은 다른 명령을 돌린다"
_RUNS = {
    **dict.fromkeys(("sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "powershell", "pwsh", "cmd", "cmd.exe", "powershell.exe", "busybox"), "셸이다: 무엇이든 돌린다"),
    **dict.fromkeys(("python", "python2", "python3", "node", "nodejs", "perl", "ruby", "php", "lua", "deno", "bun", "osascript", "tclsh", "rscript", "irb", "jshell", "groovy"), _LANGS),
    **dict.fromkeys(("env", "xargs", "nohup", "timeout", "nice", "watch", "sudo", "su", "strace", "setsid", "parallel", "entr", "doas", "stdbuf", "time", "ssh", "chroot", "unshare"), _ARGS),
    "find": "`-exec` 로 다른 명령을 돌린다", "awk": "`system()` 으로 명령을 돌린다", "gawk": "`system()` 으로 명령을 돌린다", "sed": "`e` 명령으로 셸을 돌리고 파일을 고친다", "git": "`-c alias.x='!명령'` · `-c core.fsmonitor=명령` 으로 명령을 돌린다",
    "tar": "`--to-command` · `--checkpoint-action=exec` 로 명령을 돌린다", "vim": "`:!명령` 을 돌린다", "vi": "`:!명령` 을 돌린다", "less": "`!명령` 을 돌린다", "man": "`-P 명령` 을 돌린다", "rsync": "`-e 명령` 을 돌린다", "zip": "`-TT 명령` 을 돌린다",
    "make": "Makefile 의 명령을 돌린다", "npm": "꾸러미의 스크립트를 돌린다", "npx": "꾸러미를 받아 돌린다", "pnpm": "꾸러미의 스크립트를 돌린다", "yarn": "꾸러미의 스크립트를 돌린다", "pip": "받은 꾸러미의 설치 코드를 돌린다", "pip3": "받은 꾸러미의 설치 코드를 돌린다",
    "uv": "꾸러미를 받아 돌린다", "uvx": "꾸러미를 받아 돌린다", "pipx": "꾸러미를 받아 돌린다", "cargo": "빌드 스크립트를 돌린다", "docker": "호스트 폴더를 붙인 컨테이너를 돌린다", "podman": "호스트 폴더를 붙인 컨테이너를 돌린다", "kubectl": "`exec` · 플러그인으로 명령을 돌린다",
}
_TRICKY = ("git", "find", "tar", "awk", "gawk", "sed", "rsync", "ssh", "zip", "vim", "less", "man", "docker", "kubectl", "npm", "curl", "wget", "xargs", "env")
_HARD = ("셸이다: 무엇이든 돌린다", _LANGS, _ARGS)
_USERY = frozenset(("user", "account", "member", "usr", "principal", "customer", "owner", "dbuser", "profile", "actor", "identity"))
_GONE = frozenset(("deleted", "removed", "archived", "isdeleted", "deletedat"))
_HELD = frozenset(("status", "active", "isactive", "inactive", "disabled", "isdisabled", "enabled", "isenabled", "suspended", "issuspended", "banned", "isbanned", "blocked", "isblocked", "locked", "islocked", "frozen", "deactivated", "dormant"))
_DOOR = frozenset(("authorize", "authorized", "isauthorized", "authenticate", "authenticated", "auth", "login", "signin", "token", "tokens", "session", "sessions", "apikey", "verify", "bearer", "jwt", "oauth", "sso", "credential", "credentials"))
_AGAIN = frozenset(("restore", "resume", "reconnect", "reattach", "rejoin", "recover", "takeover", "reestablish"))
_SEAT = frozenset(("session", "sessions", "connection", "conversation", "socket", "websocket", "client", "room", "thread", "chat"))
_WHO = frozenset(("user", "users", "owner", "principal", "account", "uid", "userid", "ownerid", "identifier", "token", "secret", "signature", "authorize", "permission", "tenant", "member", "email", "username", "authenticated"))


# guest: 로그인했는지를 묻는 말 · 손님인지를 묻는 말 · 자료의 주인을 적는 칸
_SIGNED = frozenset(("is_authenticated", "isauthenticated", "isloggedin", "is_logged_in", "islogged", "loggedin", "logged_in", "logged_in?", "is_user_logged_in", "user_signed_in?", "signed_in?", "signedin", "issignedin"))
_GUEST = frozenset(("is_anonymous", "isanonymous", "isguest", "is_guest", "guest"))
_NOGO = ("401", "403", "forbid", "unauthor", "denied", "accessdeny", "notallowed", "not_allowed", "nopermission")
_SORRY = ("404", "notfound", "not_found", "redirect", "error", "invalid", "fail")
_HOLD = frozenset(("context", "session", "ctx", "locals", "identity"))
_PERSON = frozenset(("user", "customer", "member", "account", "employee"))
_OWNER = frozenset(("user", "users", "owner", "owners", "author", "customer", "member", "members", "account", "creator", "createdby", "created_by", "uid", "seller", "buyer", "tenant", "sender", "employee", "patient", "student",
                    "writer", "participants", "organization", "recipient"))


def _flat(s: str) -> str:
    return "".join(s.lower().split())


def _links(s: str) -> list:
    """점으로 이은 이름들: request.url.hostname → [request, url, hostname]. 빈 괄호는 이름에 붙은 것으로 본다"""
    s = s.lower().replace("()", "").replace("?.", ".").replace("->", ".").replace("::", ".").replace("!.", ".")
    out, cur = [], ""
    for ch in s + " ":
        if ch.isalnum() or ch in "_.$":
            cur += ch
        elif cur:
            out.append([x.strip("$") for x in cur.strip(".").split(".") if x.strip("$")])
            cur = ""
    return [x for x in out if x]


def _idents(s: str) -> set:
    return {c[0] for c in _links(s)}


def _strings(s: str) -> list:
    """따옴표로 묶은 글들"""
    out, i = [], 0
    while i < len(s):
        if s[i] in "\"'`":
            z = s.find(s[i], i + 1)
            if z < 0:
                break
            out.append(s[i + 1:z])
            i = z
        i += 1
    return out


def hosty(s: str, fam: str) -> bool:
    """요청의 Host 머리글에서 온 값인가"""
    low = _flat(s)
    if "location." in low and ("window" in low or low.startswith("location.")):
        return False
    if "http_host" in low or "x-forwarded-host" in low or "x_forwarded_host" in low or "_server['server_name']" in low or '_server["server_name"]' in low:
        return True
    for q in "\"'`":
        if any(k + q + "host" + q in low for k in ("headers.get(", "header.get(", "headers[", "header(", "getheader(", "req.get(", "request.get(")):
            return True
    if ("url(req" in low or "request.url)" in low or "req.url)" in low) and any(k in low for k in (").host", ").hostname", ").netloc")):
        return True
    for c in _links(s):
        if len(c) < 2 or c[-1] not in _HOSTS or set(c[:-1]) & _NOTREQ:
            continue
        if set(c[:-1]) & _REQ or fam == "go" and c[0] in ("r", "c") and len(c) == 2 and (c[0] == "r" or c[1] == "hostname") or fam == "js" and c[0] == "ctx" and len(c) == 2:
            return True
    return False


# 앞글자를 견주는 말 · 경로를 정리하는 말 · 어긋나면 멈추는 말
_HEADS = ("startswith", "start_with?", "hasprefix", "starts_with", "strpos(", "strncmp(", "indexof(", "commonprefix(", "substr(", ".slice(0", ".substring(0")
_TIDY = ("realpath", "abspath", "normpath", ".resolve(", "normalize", "canonical", "filepath.", "path.clean(", "path.join(", "expand_path", "absolute_path", "cleanpath", "getfullpath", "standardiz", "resolvingsymlinks")
_SURE = frozenset(("require", "check", "checkargument", "checkstate", "istrue", "assert", "invariant", "ensure", "precondition", "asserttrue", "ok"))
# 밖에서 받아 오는 말 · 받은 것이 그대로인지 보는 말
_GETS = ("urlopen(", "urlretrieve(", "requests.get(", "httpx.get(", "httpx.stream(", "session.get(", "wget", "curl ", "curl_exec(", "https.get", "http.get", "fetch(", "axios", "got(", "got.stream(", "client.do(", "client.get(",
         "download(", "openstream(", "downloadfile", "download_file", "getstreamasync(", "getbytearrayasync(", "urlsession")
_SAME = ("sha256", "sha512", "sha1", "sha-256", "sha-512", "checksum", "hashlib", "createhash", "messagedigest", "gpg", "cosign", "sigstore", "minisign", "integrity", "attestation", "hexdigest", "codesign", "authenticode")
_XMODE = ("0o755", "0755", "0o775", "0775", "0o777", "0777", "0o555", "0555", "0o751", "0o711", "+x", "s_ixusr", "s_iexec", "s_irwxu", "setexecutable(true", "755,", "'755'", '"755"')


def _ours(file: str) -> bool:
    """개발자가 제 컴퓨터에서 돌리는 도구가 아닌가 (dev/generate_protos.py)"""
    return not {"dev", "hack", "ci", ".ci", ".github", ".circleci", "release", "devtools"} & set(file.lower().split("/")[:-1])


class Guards(Base):
    CAT = "GUARD"
    CWE = {"guest": 863, "near": 290, "addr": 348, "lost": 636, "off": 1188, "shell": 183, "opts": 184, "state": 863, "seize": 639, "fetch": 494, "edge": 22, "omit": 287, "quota": 799, "aud": 287, "inner": 918, "hop": 918}

    def first(self) -> None:
        self.consts, self.locals, self.ips, self.wide, self.states, self.flags, self.trusts = {}, {}, {}, {}, {}, {}, {}
        self.gets, self.runs, self.prefixes, self.proofs, self.omits = {}, {}, Prefixes(self), proofs_of(self.L), set()
        self.limits, self.issued, self.inner, self.hops = Limits(self), Issued(self), Inner(self), Hops(self)

    def look(self, fid: str, fn: dict, low: str) -> None:
        if _screen_file(fn["file"]):
            return
        self.inner.note(fid, fn, low)
        self.hops.note(fn, low)
        if any(x in low for x in _GETS) and (no := self._got_at(fn)):
            self.gets[fid] = no
        if any(x in low for x in ("chmod", "setexecutable", "0755", "0o755")) and (no := self._runnable(fn)):
            self.runs[fid] = no
        b = None
        fam = fn["lang"]
        near = "host" in low and ("local" in low or "127.0.0.1" in low or "loopback" in low)
        addr = any(h in low for h in _IPHEAD) or "clientip" in low or "client_ip" in low or "realip" in low or "remoteip" in low or "req.ip" in low or "ipaddr" in low
        w = words_of(fn["name"])
        lost = any(x in low for x in ("return", "raise", "throw", "panic")) and ("if" in low or "unless" in low) and bool(w & _GUARD or any(x in low for x in ("token", "secret", "signature", "password", "allow")))
        off = w & _GUARD and any(x in low for x in ("enabled", "disabled", "strict", "enforce")) and (_ws(fn) & _RUNY)
        shell = any(x in low for x in ("allow", "whitelist", "safe", "permitted")) and any(x in low for x in ("command", "cmd", "executable", "binar", "program"))
        state = any(x in low for x in ("deleted", "status", "active", "disabled", "suspended", "banned", "blocked", "locked", "enabled"))
        seize = bool(w & _AGAIN and (w | words_of(fn.get("cls") or "")) & _SEAT)
        opts = any(q + x + q in low for x in _TRICKY for q in "\"'`") and any(q + "-" in low for q in "\"'`")
        guest = ("&&" in low or " and " in low or low.count("if") > 1) and any(x in low for x in ("403", "404", "forbid", "denied", "unauthor", "abort", "die(", "exit", "throw", "raise", "redirect")) and self._open_door(fid)
        edge = any(x in low for x in _HEADS) and any(x in low for x in _TIDY)
        omit = [p for p in self.proofs.of(fid) if p.how == "open"]
        quota = self.limits.about(fn, low)
        aud = self.issued.about(fn, low)
        if not (near or addr or lost or off or shell or opts or state or seize or guest or edge or omit or quota or aud):
            return
        b = self.reader.of(fn)
        if b is None:
            return
        if shell:
            self.shell(fid, fn, b)
        if edge:
            self.edge(fid, fn, b)
        if quota:
            self.limits.look(fid, fn, b)
        if aud:
            self.issued.look(fid, fn, b, low)
        if fn["kind"] == "file" and fn["lang"] != "php":     # PHP 는 파일이 곧 화면이다
            return
        if near:
            self.near_host(fid, fn, b, low)
        if addr:
            self.addr(fid, fn, b, low)
        if lost:
            self.lost(fid, fn, b)
        if off:
            self.off(fid, fn, b)
        if opts:
            self.opts(fid, fn, b)
        if state:
            self.state(fid, fn, b)
        if seize:
            self.seize(fid, fn, b)
        if omit:
            self.omit(fid, fn, b, omit)
        if guest:
            self.guest(fid, fn, b)

    # ------------------------------------------------------------------ 함께 쓰는 것
    def const(self, fn: dict, name: str) -> str:
        """이 파일에 적어 둔 값의 글: LOCAL = {"localhost", …} → 오른쪽"""
        k = (fn["repo"], fn["file"], name)
        if k in self.consts:
            return self.consts[k]
        out, ls = "", self.L.src.lines(fn["repo"], fn["file"]) or []
        for i, l in enumerate(ls):
            p = l.lower().find(name)
            if p < 0 or l.lstrip().startswith(("#", "//", "*", "/*")) or l[:p][-1:].isalnum() or l[:p][-1:] in ("_", ".") or l[p + len(name):][:1].isalnum() or l[p + len(name):][:1] == "_":
                continue
            rest = l[p + len(name):]
            eq = rest.find("=")
            if eq < 0 or eq > 40 or rest[eq:eq + 2] in ("==", "=>") or rest[max(0, eq - 1):eq] in ("!", "<", ">") or "(" in rest[:eq]:
                continue
            got, j = rest[eq + 1:], i
            while j + 1 < len(ls) and j - i < 25 and (sum(got.count(x) for x in "([{") > sum(got.count(x) for x in ")]}") or not got.strip()):
                j += 1
                got += "\n" + ls[j]
            out = got[:4000]
            break
        self.consts[k] = out
        return out

    def told(self, b: Body, test) -> set:
        """이 값을 담은 이름들 (소문자)"""
        out = set()
        for _ in range(3):
            n = len(out)
            for p in b.puts:
                if not p.pair and (test(p.value) or _idents(p.value) & out and len(p.value) < 200):
                    out |= {t.strip(" {}[]()$*&").lower().split(" ")[-1].split(":")[0] for t in p.to.split(",")}
            if len(out) == n:
                break
        return {x for x in out if x and x not in ("_", "err", "ok", "error")}

    def val(self, b: Body, x, leaf):
        """식의 참거짓 (모르면 None). leaf(마디) 가 아는 것만 넣는다"""
        return b.holds(x, leaf)

    def worlds(self, b: Body, tests: dict) -> tuple:
        """tests {마디 번호: 맞을 때의 참거짓} → (맞는 세상의 leaf, 어긋난 세상의 leaf). 답을 담아 둔 이름도 따라간다"""
        out = []
        for here in (True, False):
            names = {}

            def leaf(x, here=here, names=names):
                if x.id in tests:
                    return tests[x.id] == here
                return names.get(b.t(x).strip().lstrip("$")) if x.type in ("identifier", "variable_name", "simple_identifier") else None
            for p in b.puts:
                if not p.pair and p.val is not None and (v := self.val(b, p.val, leaf)) is not None:
                    names[p.to.strip().lstrip("$").split(" ")[-1]] = v
            out.append(leaf)
        return tuple(out)

    def rejects(self, b: Body, box=None, but=None) -> bool:
        """거절하는 자리가 있는가 (box 안에서, but 은 빼고)"""
        st = [box if box is not None else b.node]
        while st:
            n = st.pop()
            if but is not None and n.id == but.id:
                continue
            if n.type in _THROWS or n.type in _RETURN and len(b.t(n).strip().rstrip(";")) > 7:
                if self.kind(b, n) == "reject" and not (n.type in _RETURN and b.t(n).strip().rstrip(";").split()[-1].lower() in ("none", "null", "nil", "undefined", "false", '""', "''")
                                                        and not words_of(b.fn["name"]) & _GUARD):
                    return True
            elif n.type in _CALL:
                c = b.by.get(n.id)
                low = _flat(b.t(n)[:300])
                if c is not None and c.name.lower() in _STOPS or any(k in low for k in ("status(401", "status(403", "sendstatus(40", "abortwithstatus(40", "senderror(40", "status(http.status", "writeheader(http.status", "http.error(", "statusunauthorized",
                                                                                        "statusforbidden", "http_401", "http_403")):
                    return True
                if c is not None and any(k in low for k in ("forbidden", "unauthorized", "notallowed", "accessdenied")) and words_of(c.name) & {"error", "err", "json", "render", "write", "respond", "send", "abort", "reject", "result", "fail", "status", "deny"}:
                    return True
            st.extend(n.named_children)
        return False

    def role(self, b: Body, tests: dict) -> tuple:
        """이 확인이 하는 일 → (skip 맞으면 다른 확인을 건너뛴다 · gate 맞지 않으면 거절한다 · 빈 글, 그 조건문)"""
        yes_w, no_w = self.worlds(b, tests)
        gate = None
        for s in self._ifs(b):
            cond, yes, no = b.split(s)
            if cond is None or yes is None:
                continue
            a, z = self.val(b, cond, yes_w), self.val(b, cond, no_w)
            if "unless" in s.type:
                a, z = None if a is None else not a, None if z is None else not z
            if a is None and z is None or a == z:
                continue
            k = self.kind(b, yes)
            if a is True and k == "pass":
                then = "reject" if no and all(self.kind(b, x) == "reject" for x in no) else self._then(b, s)
                if then == "check" or z is None and then:    # 다른 확인이 이어진다 · if (isLocal || ok) 통과
                    return "skip", s
                if then:
                    gate = gate or s
            elif a is False and z is None and (k == "reject" or not k and self.rejects(b, yes)) or a is False and z is True and not k and self.rejects(b, yes):
                return "skip", s
            elif a is False and z is True and k == "reject":
                gate = gate or s
        for r in b.rets:                                     # return isLocal || token == expected
            if r.named_children and self.val(b, r.named_children[0], yes_w) is True and self.val(b, r.named_children[0], no_w) is None and words_of(b.fn["name"]) & _GUARD:
                return "skip", r
        return ("gate", gate) if gate is not None else ("", None)

    def _then(self, b: Body, at) -> str:
        """이 조건문을 지나치면: reject 곧바로 거절한다 · check 다른 확인이 이어진다 · 빈 글"""
        while at is not None and at.id != b.node.id:
            s = at.next_named_sibling
            while s is not None:
                if s.type in _IF or s.type in _LOOP_NODES or s.type in _TRY:
                    if self.rejects(b, s):
                        return "check"
                elif self.rejects(b, s):
                    return "reject"
                else:                                        # return jwtAuth(req, res, next) · await verifyToken(req)
                    st = [s]
                    while st:
                        x = st.pop()
                        c = b.by.get(x.id)
                        if c is not None and words_of(c.name) & {"auth", "authenticate", "authorize", "verify", "jwt", "passport", "protect", "requireauth", "requirelogin", "checkauth", "checktoken", "validatetoken"}:
                            return "check"
                        if x.type not in _LAMBDA:
                            st.extend(x.named_children)
                s = s.next_named_sibling
            at = at.parent
        return ""

    def _callee(self, fid: str, name: str):
        return next((f for f in self.near(fid, 1) if self.g.funcs[f]["name"] == name), None)

    # ------------------------------------------------------------------ 이 컴퓨터에서 온 요청인가
    def _loopy(self, fn: dict, s: str) -> bool:
        low = s.lower()
        return any(x in low for x in _LOOP) or any(any(x in self.const(fn, n).lower() for x in _LOOP) for n in list(_idents(s))[:6] if len(n) > 3 and not literal(n))

    def _nears(self, fid: str, b: Body, given: set, deep: int = 0) -> dict:
        """Host 가 이 컴퓨터의 이름인지 보는 마디 → 맞을 때의 참거짓"""
        fam, fn, out = b.fam, b.fn, {}
        names = self.told(b, lambda s: hosty(s, fam)) | given
        is_host = lambda s: hosty(s, fam) or any(c[0] in names for c in _links(s))
        for x in b.cmps:
            if x.op in ("==", "!=", "in", "not in") and (is_host(x.left) and self._loopy(fn, x.right) or x.op in ("==", "!=") and is_host(x.right) and self._loopy(fn, x.left)):
                out[x.node.id] = x.op in ("==", "in")
        for c in b.calls:
            low = c.name.lower()
            if low in _HAS:
                parts = [c.recv, *c.args]
                if any(p and is_host(p) for p in parts) and any(p and self._loopy(fn, p) for p in parts):
                    out[c.node.id] = True
            elif deep < 2 and (f := self._callee(fid, c.name)) is not None:
                hands = [i for i, a in enumerate(c.args) if is_host(a)]
                if (v := self._local_fn(f, tuple(hands), deep + 1)) is not None:
                    out[c.node.id] = v
        return out

    def _local_fn(self, fid: str, hands: tuple, deep: int):
        """부르는 함수가 '이 컴퓨터인가' 를 답하는가 → 이 컴퓨터일 때의 답 (아니면 None)"""
        k = (fid, hands)
        if k not in self.locals:
            self.locals[k] = None
            fn = self.g.funcs[fid]
            b = self.reader.of(fn) if fn["end_line"] - fn["line"] < 40 else None
            if b is not None:
                ps = [p.lstrip("$").lower() for p in fn.get("params") or [] if p not in ("self", "cls", "this")]
                ts = self._nears(fid, b, {ps[i] for i in hands if i < len(ps)}, deep)
                if ts:
                    yes_w, no_w = self.worlds(b, ts)
                    for r in b.rets:
                        v = self.val(b, r.named_children[0], yes_w) if r.named_children else None
                        if v is None and r.named_children:   # hostname && 목록.has(hostname): 비어 있지 않은지도 함께 본다
                            z = self.val(b, r.named_children[0], no_w)
                            v = None if z is None else not z
                        if v is not None:
                            self.locals[k] = v
        return self.locals[k]

    def near_host(self, fid: str, fn: dict, b: Body, low: str) -> None:
        tests = self._nears(fid, b, set())
        if not tests:
            return
        role, at = self.role(b, tests)
        if not role or any(x in b.t(at)[:300].lower() for x in ("production", "node_env", "app_env", "isdev", "debug")):
            return
        line = b.line(at)
        head = _short(b.t(at), 140)
        if role == "skip":
            only = "429" in low and not any(x in low for x in ("401", "403", "unauthor", "forbidden", "token", "permission"))
            self.add("near", fid, line, "P2" if only else "P1", 8 if only else 12, "Host 머리글이 localhost 면 확인을 건너뛴다",
                     ["`Host` 는 보내는 쪽이 적는 값이다: 어디에서든 `Host: localhost` 로 보내면 이 컴퓨터에서 온 요청으로 친다", "건너뛰는 것: " + ("요청 횟수 제한" if only else "로그인 · 권한 확인")],
                     [("condition", "Host 로 가리는 자리", "", line, head)], ["앞단(프록시)이 `Host` 를 정해 둔 이름으로 바꿔 넘기는가?", "접속한 주소(소켓의 상대 주소)를 따로 보는가?"], "`Host: localhost` 로 바꿔 전송")
            return
        if self._checked(b, at):
            return
        wide = self.open_to(fn["repo"])
        if not wide and "0.0.0.0" not in low:
            prio, score, say = "P3", 5, "이 저장소에서 모든 주소에 여는 줄은 보이지 않는다. 앞단에 프록시를 두거나 여는 주소를 바꾸면 밖에서도 지나간다"
        else:
            prio, score, say = "P2", 8, "모든 네트워크 주소에 여는 줄이 있다" + (f": {wide}" if wide else "")
        self.add("near", fid, line, prio, score, "이 컴퓨터에서 온 요청인지를 Host 머리글로만 가린다",
                 ["`Host` 는 보내는 쪽이 적는 값이다: 같은 망의 누구나 `Host: localhost` 로 보내면 지나간다. 브라우저를 거친 공격(DNS 재바인딩)만 막는다", say, "토큰 · 로그인은 꼭 거치지 않는다 (없거나 설정했을 때만 본다)"],
                 [("condition", "Host 로 가리는 자리", "", line, head)], ["서버가 이 컴퓨터 밖에서 닿는 주소로 열리는가?", "토큰을 설정하지 않으면 이 확인만 남는가?"], "`Host: localhost` 로 바꿔 전송")

    def _checked(self, b: Body, at) -> bool:
        """이 문을 지나면 반드시 토큰 · 로그인을 확인하는가 (설정했을 때만 보는 것은 세지 않는다)"""
        for s in self._ifs(b):
            if s.id == at.id or s.start_byte < at.start_byte:
                continue
            cond, yes, _no = b.split(s)
            if cond is None or self.kind(b, yes) != "reject" or not terms(b.t(cond)) & {"token", "auth", "authorization", "session", "user", "key", "apikey", "bearer", "credential", "secret", "signature"}:
                continue
            up, inner = s.parent, False
            while up is not None and up.id != b.node.id:
                inner = inner or up.type in ("if_statement", "if_expression", "if")
                up = up.parent
            if not inner:
                return True
        return False

    def open_to(self, repo: str) -> str:
        """모든 주소에 여는 줄 (없으면 빈 글)"""
        if repo not in self.wide:
            got = ""
            for f in list(self.g.repo_files.get(repo) or [])[:3000]:
                if self.L._TESTPATH.search("/" + f) or _screen_file(f):
                    continue
                for i, l in enumerate(self.L.src.lines(repo, f) or []):
                    if "0.0.0.0" in l and "0.0.0.0/" not in l and not l.lstrip().startswith(("#", "//", "*", "<!--")) and any(x in l.lower() for x in ("host", "bind", "listen", "addr", "serve", "run(")) and "==" not in l and " in " not in l:
                        got = f"{f}:{i + 1}"
                        break
                if got:
                    break
            self.wide[repo] = got
        return self.wide[repo]

    # ------------------------------------------------------------------ 허용한 주소에서 온 요청인가
    def _trusting(self, repo: str, lang: str) -> str:
        """접속 주소를 머리글에서 읽어 주는 틀인가 → 그 부르기의 이름"""
        k = (repo, lang)
        if k not in self.trusts:
            names, args = set(), ""
            for c in self.g.calls_in_repo(repo):
                if c["name"] in ("SetTrustedProxies", "ExtractIPDirect", "ExtractIPFromXFFHeader", "ExtractIPFromRealIPHeader", "ForwardedByClientIP"):
                    names.add(c["name"])
                elif c["name"] == "set" and len(c["args"]) > 1 and "trust proxy" in c["args"][0]["text"]:
                    args = c["args"][1]["text"].strip()
            mods = {str(i.get("mod") or i.get("pkg") or "") for f in self.g.file_scope.values() if (t := self.g.funcs.get(f)) and t["repo"] == repo for i in (t.get("imports") or {}).values()} if lang == "go" else set()
            text = " ".join(mods)
            self.trusts[k] = "clientip" if lang == "go" and "gin-gonic/gin" in text and "SetTrustedProxies" not in names else "realip" if lang == "go" and "labstack/echo" in text and not names else "req.ip" if args == "true" else ""
        return self.trusts[k]

    def _spoof(self, fn: dict, s: str) -> bool:
        low = _flat(s)
        if any(h in low for h in _IPHEAD):
            return True
        t = self._trusting(fn["repo"], fn["lang"])
        return bool(t) and (t == "req.ip" and ("req.ip" in low and "req.ip." not in low) or t != "req.ip" and t + "()" in low)

    def _ip_fn(self, fid: str) -> bool:
        """머리글에 적힌 접속 주소를 돌려주는 함수인가"""
        if fid not in self.ips:
            self.ips[fid] = False
            fn = self.g.funcs[fid]
            if fn["end_line"] - fn["line"] < 60 and (b := self.reader.of(fn)) is not None:
                text = self.text(fid)
                if not ("trusted" in text and "prox" in text):
                    names = self.told(b, lambda s: self._spoof(fn, s))
                    self.ips[fid] = any(self._spoof(fn, b.t(r)) or _idents(b.t(r).strip().removeprefix("return")) & names for r in b.rets)
        return self.ips[fid]

    def addr(self, fid: str, fn: dict, b: Body, low: str) -> None:
        if "trusted" in low and "prox" in low:               # 믿는 프록시를 따로 본다
            return
        fam = b.fam
        makers = {self.g.funcs[f]["name"] for f in self.near(fid, 1) if words_of(self.g.funcs[f]["name"]) & {"ip", "ips", "addr", "address", "remote", "clientip", "ipaddress"} and self._ip_fn(f)}
        src = lambda s: self._spoof(fn, s) or any(m + "(" in s for m in makers)
        names = self.told(b, src)
        is_ip = lambda s: src(s) or any(c[0] in names for c in _links(s))
        tests, said = {}, ""
        for c in b.calls:
            parts = [c.recv, *c.args]
            if any(p and is_ip(p) for p in parts):
                w = words_of(c.name) | set().union(*(terms(p) for p in parts if p and len(p) < 200))
                if (c.name.lower() in _WITHIN and w & _LISTY or words_of(c.name) & _LISTY and w & {"ip", "ips", "addr", "address", "clientip", "host", "cidr"}) and not w & _BANNY:
                    tests[c.node.id], said = True, _short(b.t(c.node), 120)
        for x in b.cmps:
            for p, q in ((x.left, x.right), (x.right, x.left)):
                if x.op in ("==", "!=", "in", "not in") and is_ip(p) and not is_ip(q) and not literal(q.strip("'\"")) | (q.strip().lower() in ("null", "none", "undefined", "nil", "''", '""')):
                    if (terms(q) & _LISTY or any(t in q.lower() for t in _LOOP)) and not terms(q) & _BANNY:
                        tests[x.node.id], said = x.op in ("==", "in"), _short(b.t(x.node), 120)
                elif x.op in ("==", "!=") and is_ip(p) and any(q.strip("'\"` ").startswith(t) for t in ("127.0.0.1", "::1", "localhost", "10.", "192.168.")):
                    tests[x.node.id], said = x.op == "==", _short(b.t(x.node), 120)
        if not tests:
            return
        role, at = self.role(b, tests)
        if not role:
            return
        line = b.line(at)
        how = "보내는 쪽이 `X-Forwarded-For` 에 허용된 주소를 적으면 그 주소에서 온 것으로 친다"
        t = self._trusting(fn["repo"], fn["lang"])
        if t:
            how += {"clientip": " (gin 의 `ClientIP()` 는 `SetTrustedProxies` 를 부르지 않으면 아무나 보낸 머리글을 믿는다)", "realip": " (echo 의 `RealIP()` 는 `IPExtractor` 를 정하지 않으면 머리글을 믿는다)",
                    "req.ip": " (`trust proxy` 가 `true` 면 `req.ip` 는 머리글의 맨 앞 값이다)"}[t]
        self.add("addr", fid, line, "P1" if role == "skip" else "P2", 11 if role == "skip" else 9, "허용한 주소에서 온 요청인지를 보내는 쪽이 적는 머리글로 가린다",
                 [how, "맞으면 로그인 · 권한 확인을 건너뛴다" if role == "skip" else "이 확인이 주소로 막는 유일한 자리면 어디에서든 지나간다"],
                 [("condition", "주소로 가리는 자리", "", line, said)], ["앞단(프록시)이 손님이 보낸 `X-Forwarded-For` 를 지우고 새로 적는가? 그 프록시를 거치지 않는 길은 없는가?", "코드가 읽는 값이 맨 앞(손님이 적은 값)인가, 믿는 프록시가 덧붙인 값인가?"],
                 "`X-Forwarded-For` 에 허용된 주소(예: 127.0.0.1)를 적어 전송")

    # ------------------------------------------------------------------ 알아내지 못하면 지나간다
    def lost(self, fid: str, fn: dict, b: Body) -> None:
        got = self.picks.of(fid)
        given = {p.lstrip("$").lower() for p in fn.get("params") or []} - {"self", "cls", "this", "next", "res", "response", "w"} | {n.lower() for n in got.vals}
        w = words_of(fn["name"])
        guard = bool(w & _GUARD) and not w & {"input", "form", "schema", "format", "type", "email", "field", "fields", "config", "version", "option", "options", "length", "size", "number"}
        seen = set(given)
        found = {}
        for p in b.puts:
            if p.pair or p.val is None or literal(p.value):
                continue
            tos = [t.strip(" $*&{}[]()").lower().split(" ")[-1] for t in p.to.split(",")]
            if not _idents(p.value) & seen:
                continue
            seen |= {t for t in tos if t}
            node = p.val
            while node.type in ("await_expression", "await", "parenthesized_expression", "binary_expression", "boolean_operator", "non_null_expression") and node.named_children:          # 표[이름] ?? null
                if node.type in _BINARY and (b.two(node)[1] not in ("??", "||", "or") or not literal(b.t(b.two(node)[2]))):
                    break
                node = b.two(node)[0] if node.type in _BINARY else node.named_children[-1]
            c = next((c for c in b.calls if c.node.id == node.id), None)
            sub = c is None and node.type in ("subscript", "subscript_expression", "index_expression", "element_access_expression", "element_reference", "map_lookup")
            if c is None and not sub or sub and b.fam == "python":          # 파이썬의 m[k] 는 없으면 오류로 끝난다
                continue
            if c is not None and (c.name.lower() in _FETCH or terms(c.recv[-60:]) & _STORE or words_of(c.name) & {"new", "create", "string", "trim", "lower", "replace", "strip", "split", "join"} or not any(_idents(a) & seen for a in c.args)):
                continue
            for t in tos:
                if t and t not in ("_", "err", "error", "self") and not words_of(t) & _PLAIN and not t.endswith(("error", "err")):
                    found[t] = p
        if not found:
            return
        ifs = self._ifs(b)
        for v, p in found.items():
            leaf = self._missing(b, v)
            conds = [(s, *b.split(s)) for s in ifs]
            conds = [(s, c, y, n, self.val(b, c, leaf)) for s, c, y, n in conds if c is not None and y is not None and s.start_byte > p.node.start_byte]
            if any(t is True and self.kind(b, y) == "reject" for _s, _c, y, _n, t in conds):          # 없으면 거절한다
                continue
            uses = lambda c: any(ln[0] == v for ln in _links(b.t(c)))
            early = next(((s, c) for s, c, y, _n, t in conds if t is True and self.kind(b, y) == "pass" and not any(self.kind(b, x) == "reject" for x in _n)), None)
            if early and guard:
                then = next(((s, c) for s, c, y, _n, t in conds if s.start_byte > early[0].end_byte and uses(c) and self.kind(b, y) == "reject"), None) or next(((r, r) for r in b.rets if r.start_byte > early[0].end_byte and uses(r) and self._yes_no(b, r)), None)
                about = w | words_of(fn.get("cls") or "") | words_of(v) | (terms(b.t(then[0])[:400]) if then else set())
                if then and about & _ACC and not self._whole_list(b, then[1], v, p) and not self._no_limit(b, p):
                    self._lost(fid, b, v, p, early[0], then[0], False)
                    return
            if not words_of(v) & _SECRETY and not (words_of(v) & {"expected", "stored"} and terms(p.value) & _SECRETY):
                continue
            hit = next(((s, c) for s, c, y, _n, t in conds if t is False and self.kind(b, y) == "reject" and uses(c) and self._compares(b, c, v)), None)
            if hit and self.after(b, hit[0]) != "reject":
                self._lost(fid, b, v, p, hit[0], hit[0], True)
                return

    def _whole_list(self, b: Body, cond, v: str, p) -> bool:
        """v 가 확인할 대상이 아니라 '볼 수 있는 것의 목록' 인가: ids = get_accessible_ids(app); if ids is None: return True; return x in ids.
        목록이 없다는 것은 제한을 정하지 않았다는 뜻이다. 이름으로 찾은 규칙(rules[action])은 여기에 들지 않는다"""
        c = next((c for c in b.calls if p.node.start_byte <= c.node.start_byte and c.node.end_byte <= p.node.end_byte), None)
        if c is None or not words_of(c.name) & {"accessible", "allowed", "permitted", "visible", "readable", "granted"}:
            return False
        s = " ".join(b.t(cond).lower().split())
        return f" in {v}" in s or any(f"{v}{x}" in s for x in (".includes(", ".contains(", ".has(", ".some(", ".indexof(")) or f", {v})" in s and ("in_array(" in s or "contains(" in s)

    @staticmethod
    def _no_limit(b: Body, p) -> bool:
        """토큰에 적힌 제한을 꺼낸 것인가: scopes.get("server_id"). 제한이 적히지 않은 토큰은 모두에게 쓰라고 내준 것이다"""
        c = next((c for c in b.calls if p.node.start_byte <= c.node.start_byte and c.node.end_byte <= p.node.end_byte), None)
        return c is not None and c.name.lower() == "get" and bool(terms(c.recv[-40:]) & {"scope", "scopes", "restriction", "restrictions", "constraint", "constraints"})

    @staticmethod
    def _yes_no(b: Body, r) -> bool:
        s = b.t(r)
        return any(o in s for o in ("==", "!=", ".includes(", ".has(", " in ", ".contains(", "in_array(", "compare", "equals(", ".some(", "allowed", "match"))

    def _compares(self, b: Body, cond, v: str) -> bool:
        """이 조건이 v 를 다른 값과 견주는가 (비었는지만 보는 것은 뺀다)"""
        for x in b.cmps:
            if cond.start_byte <= x.node.start_byte and x.node.end_byte <= cond.end_byte and any(c[0] == v for c in _links(x.left + " " + x.right)) and not literal(x.left) and not literal(x.right):
                return True
        return any(cond.start_byte <= c.node.start_byte and c.node.end_byte <= cond.end_byte and len(c.args) > 1 and any(l[0] == v for a in c.args for l in _links(a)) for c in b.calls)

    def _missing(self, b: Body, v: str):
        """v 가 없는 세상의 leaf"""
        blank = ("null", "none", "nil", "undefined", '""', "''", "-1", "0")

        def leaf(x):
            t = " ".join(b.t(x).split())
            if len(t) > 200:
                return None
            low = t.lower().lstrip("$")
            if low == v:
                return False
            if x.type in _BINARY or x.type in ("comparison_operator", "binary_expression"):
                a, op, z = b.two(x)
                if a is None:
                    return None
                l, r = b.t(a).strip().lower().lstrip("$"), b.t(z).strip().lower().lstrip("$")
                if r == v:
                    l, r = r, l
                if l == v and r in blank and op in ("==", "===", "is", "!=", "!==", "is not"):
                    return op in ("==", "===", "is")
                if l == v and op in ("==", "===", "!=", "!==", "is not") and x.type not in ("boolean_operator",):          # 없는 값은 어떤 값과도 같지 않다
                    return None
                return None
            c = b.by.get(x.id)
            if c is not None and len(c.args) <= 1:
                nm = c.name.lower()
                who = (c.args[0] if c.args else c.recv).strip().lower().lstrip("$")
                if who == v and nm in ("empty", "isnull", "is_null", "isempty", "isblank", "nil?", "empty?", "blank?", "isnone", "isnullorempty"):
                    return True
                if who == v and nm in ("isset", "present?", "ispresent", "nonnull", "hastext", "isnotblank", "isnotempty"):
                    return False
            return None
        return leaf

    def _lost(self, fid: str, b: Body, v: str, p, at, check, table: bool) -> None:
        line = b.line(at)
        name = p.to.strip()
        if table:
            t, f = "맞춰 볼 값을 찾지 못하면 확인하지 않고 지나간다", f"`{_short(name, 40)}` 이 없으면 견주지 않는다: 등록되지 않은 이름 · 경로로 보내면 비밀값 없이 지나간다"
        else:
            t, f = "확인할 대상을 알아내지 못하면 확인하지 않고 지나간다", f"`{_short(name, 40)}` 을 알아내지 못하면 거절하지 않고 끝낸다: 알아보지 못하는 모양으로 보내면 확인을 피한다"
        self.add("lost", fid, line, "P2", 8, t, [f, "모르면 막는 쪽으로 끝나야 한다"],
                 [("made", "확인할 값을 꺼내는 자리", "", p.line, _short(b.t(p.node), 140)), ("condition", "없을 때 지나가는 자리", "", line, _short(b.t(at), 120))] + ([("check", "건너뛰는 확인", "", b.line(check), _short(b.t(check), 120))] if check is not at else []),
                 ["어떤 값을 보내면 꺼내지 못하는가? 그 값으로도 뒤의 일이 그대로 되는가?", "뒤에 다른 확인이 있는가?"], "꺼내지 못하는 모양(다른 경로 · 등록되지 않은 이름)으로 바꿔 전송")

    # ------------------------------------------------------------------ 로그인했을 때만 보는 주인 확인
    def _open_door(self, fid: str) -> bool:
        """로그인을 요구하지 않는 주소에서 도는 함수인가"""
        p = self.profiles.get(self.entry(fid))
        if p is None or self.L._non_http_entry(p["entry"]):
            return False
        a = p["auth"]                                        # body-part: 로그인 확인이 다른 조건과 함께 걸려 있다
        return a["status"] not in ("REQUIRED", "LIKELY") or a["status"] == "LIKELY" and (a.get("decisive") or {}).get("kind") == "body-part"

    def _me(self, s: str, mine: set, fam: str) -> bool:
        """로그인한 사람을 가리키는 글인가: req.user.id · currentUser · $_SESSION['uid'] · principal.getName()"""
        got = _links(s)
        if not got or len(s) > 160:
            return False
        c = got[0]
        if c[0] in mine or c[-1] in _SIGNED | _GUEST or c[0] == "auth" and c[-1] == "check" or set(c) & _HOLD and set(c) & _PERSON:
            return True
        if len(c) > 1 and c[-1] in ("userid", "getuserid", "user_id") and not set(c[:-1]) & (_HOLD | _REQ | {"auth", "securityutils", "securityutil", "authutil", "stputil", "currentuser"}):
            return False                                     # order.getUserId() 는 주문의 주인이다
        return principal_at(s) is not None or attached(s, fam)

    def _mine(self, b: Body) -> set:
        """로그인한 사람을 담은 이름들"""
        got = {n.lower().lstrip("$") for n in self.L.keys.given(b.fn)}
        for _ in range(2):
            for p in b.puts:
                if p.pair or p.val is None or len(p.value) > 200:
                    continue
                if p.to.lstrip().startswith("{"):            # const { user, id: uid } = req
                    got |= {name.strip().lower() for x in p.to.strip(" {}").split(",") for key, _, as_ in [x.partition(":")] if (name := as_ or key).strip().isidentifier() and self._me(f"{p.value.strip()}.{key.strip()}", got, b.fam)}
                    continue
                n = p.val
                while n.type in ("await_expression", "await", "parenthesized_expression", "non_null_expression") and n.named_children:
                    n = n.named_children[-1]
                c = b.by.get(n.id)
                w = words_of(c.name) if c is not None else set()
                asks = c is not None and (w & {"session", "currentuser", "loginuser", "authuser"} and w & {"get", "current", "server", "login", "auth", "fetch"} and not w & {"create", "store", "delete", "destroy", "save"} or
                                          c.name.lower() in ("auth", "currentuser", "getsession") and len(c.args) < 2)
                if asks or self._me(p.value, got, b.fam) and (c is None or not c.args or principal_at(p.value) or attached(p.value, b.fam)):
                    got |= {t for x in p.to.split(",") if (t := x.strip(" {}[]()$*&").lower().split(" ")[-1].split(":")[-1].strip()) and t not in ("_", "err", "error")}
        return got

    def _nobody(self, b: Body, mine: set):
        """로그인한 사람이 없는 세상의 leaf"""
        cmps = {c.node.id: c for c in b.cmps}

        def leaf(x):
            if x.type in _NOT or x.type in _BINARY and b.two(x)[1] in ("&&", "and", "||", "or"):
                return None
            t = " ".join(b.t(x).split())
            if not t or len(t) > 200:
                return None
            for want in (True, False):                       # 있을 때 참인 말(user · user != null)은 거짓, 없을 때 참인 말(user == null)은 참
                v = self._absent(Need(t, want, 0, x))
                if v and self._me(v, mine, b.fam):
                    return (not want) != (_links(v)[0][-1] in _GUEST)
            c = cmps.get(x.id)
            if c is not None and self._me(c.left, mine, b.fam) != self._me(c.right, mine, b.fam):          # 없는 사람은 누구와도 같지 않다
                return {"==": False, "in": False, "!=": True, "not in": True}.get(c.op)
            return None
        return leaf

    def _wrong_owner(self, b: Body, cond, mine: set) -> bool:
        """이 조건은 '주인이 아니면' 인가: order.userId !== user.id · !order.getOwner().equals(name) · !team.members.includes(user.id)"""
        for n in b._need(cond, True):
            for c in [*b.cmps, *(Cmp(c.args[0], "in", c.recv, c.line, c.node) for c in b.calls if len(c.args) == 1 and c.recv and c.name.lower() in ("includes", "contains", "include?", "has"))]:
                if not _in(c.node, n.node) or c.op not in ("==", "!=", "in", "not in") or (c.op in ("!=", "not in")) != n.want:
                    continue
                l, r = self._me(c.left, mine, b.fam), self._me(c.right, mine, b.fam)
                other = (c.right if l else c.left).strip()
                if l != r and not literal(other) and len(other) < 160 and words_of("".join(x if x.isalnum() or x == "_" else "." for x in other)) & _OWNER:
                    return True
        return False

    @staticmethod
    def _denies(b: Body, n, hard: bool = False) -> bool:
        """거절하는 말이 있는가: throw · abort(403) · return res.status(403) … hard: 로그인 · 권한이 없다는 거절만"""
        st = [n]
        while st:
            x = st.pop()
            if x.type in _LAMBDA:
                continue
            if x.type in _THROWS:
                return True
            if x.type in _RETURN or x.type in _CALL:
                c, low = b.by.get(x.id), _flat(b.t(x)[:300])
                if c is not None and c.name.lower() in _STOPS or any(k in low for k in _NOGO) or not hard and any(k in low for k in _SORRY):
                    return True
                if not hard and x.type in _RETURN and low.removeprefix("return").strip(";()") in ("", "null", "none", "nil", "false", "[]", "{}"):
                    return True
            st.extend(x.named_children)
        return False

    def _ends_shut(self, b: Body, at) -> bool:
        """이 조건문을 지나치면 묻지 않고 거절하는가"""
        while at is not None and at.id != b.node.id:
            s = at.next_named_sibling
            while s is not None:
                if s.type not in _IF and s.type not in _LOOP_NODES and s.type not in _TRY and s.type not in _LAMBDA and self._denies(b, s, True):
                    return True
                s = s.next_named_sibling
            at = at.parent
        return False

    def guest(self, fid: str, fn: dict, b: Body) -> None:
        mine, hit, away, got = self._mine(b), None, [], self.picks.of(fid)
        leaf = self._nobody(b, mine)
        for s in self._ifs(b):
            cond, yes, no = b.split(s)
            if cond is None or yes is None:
                continue
            flip = "unless" in s.type
            v = self.val(b, cond, leaf)
            v = v if v is None or not flip else not v
            needs = b._need(cond, not flip)
            rest = [n for n in needs if self.val(b, n.node, leaf) is not n.want]
            if v is not False and len(rest) < len(needs) and not any(_in(s, x) for x in away):
                # 로그인하지 않은 사람을 따로 다룬다: if (!user) 거절 · if (!user && 주문 열쇠가 다르면) 거절. 열쇠를 적어 보냈는지만 묻는 것은 확인이 아니다
                if not rest and b.leaves(yes) or any(not (self._absent(n._replace(want=not n.want)) and self.picks.key(b, n.node, got)) for n in rest):
                    return
            if v is False and no and self.kind(b, yes) != "reject":
                return                                       # if (user) { … } else { 손님을 따로 확인한다 }
            if v is False and self._ends_shut(b, s):
                return                                       # if (user) { … return } 401
            shut = not flip and self.kind(b, yes) == "reject" and self._denies(b, yes) and self._wrong_owner(b, cond, mine)
            if shut and (v is False or any(_in(s, x) for x in away)):
                hit = hit or s
            if v is False:
                away.append(yes)                             # 로그인하지 않으면 들어가지 않는 자리
        if hit is None or any(words_of(c.name) & {"require", "ensure", "assert", "must", "demand"} and words_of(c.name) & {"user", "login", "auth", "session", "signin", "authenticated"} for c in b.calls):
            return
        p = self.profiles[self.entry(fid)]
        known = p["auth"]["status"] == "PUBLIC" or p["auth"].get("sub") == "UNPROTECTED"
        line = b.line(hit)
        if (fn["repo"], fn["file"], line) in self.omits:     # 같은 조건을 열쇠 쪽에서 이미 적었다
            return
        self.add("guest", fid, line, "P1" if known else "P2", 10 if known else 8, "로그인하지 않으면 주인 확인을 건너뛴다",
                 ["로그인한 사람이 있을 때만 주인인지 본다. 로그인하지 않고 부르면 거절하는 줄을 지나지 않는다", "이 주소에 로그인을 요구하는 문이 보이지 않는다"],
                 [("condition", "로그인했을 때만 보는 주인 확인", "", line, _short(b.t(b.split(hit)[0]), 140))],
                 ["로그인하지 않은 요청이 이 함수까지 오는가(앞단 · 미들웨어)?", "로그인하지 않은 사람이 봐도 되는 자료인가?"], "로그인 쿠키 · 토큰을 빼고 남의 번호로 요청해 본다")

    # ------------------------------------------------------------------ 값을 보냈을 때만 맞는지 본다
    def omit(self, fid: str, fn: dict, b: Body, found: list) -> None:
        mine = self._mine(b)
        for q in found:
            w = words_of(q.key)
            if w & {"signature", "sign", "sig", "hmac"} and not w & {"token"} or about_content(b, q):          # 서명은 pay/skip 이 본다
                continue
            mine_only = bool(w & {"current", "old", "present"} and w & {"password", "passwd", "pwd"})          # 자기 암호를 바꾸는 화면: 주인은 이미 안다
            if q.where != "session" and not mine_only and any(self._asks_me(b, c, mine) for c in q.rest):
                continue                                     # 열쇠가 없으면 주인인지 따로 본다
            if q.where == "server" and any(words_of("".join(x if x.isalnum() or x == "_" else " " for x in b.t(c))) & (_ACC | {"user", "session", "login"}) or terms(b.t(c)) & {"user", "session", "login", "auth", "token"} for c in q.rest):
                continue                                     # 열쇠가 아니면 로그인으로 들어온다
            eid = self.entry(fid)
            p = self.profiles.get(eid)
            a, z = b.line(q.at[0]), q.at[0].end_point[0] + 1
            if p and q.where != "session" and not mine_only and any(not (o["file"] == fn["file"] and a <= o["line"] <= z) for o in p["owner_cmp"]):
                continue                                     # 주인 확인이 다른 자리에 있다
            shut = bool(p) and p["auth"]["status"] in ("REQUIRED", "LIKELY")
            if q.where == "server" and (shut or self._marks(b, q)):
                continue                                     # 다른 확인이 있거나, 열쇠가 맞는 요청에 표시만 해 둔다
            open_ = bool(p) and not shut and not mine_only
            what = "CSRF 토큰" if w & {"csrf", "xsrf"} else "암호" if w & {"password", "passwd", "pwd", "passcode", "pin", "passphrase"} else "보안 문자" if "captcha" in w else "인증번호" if w & {"otp", "code"} else "열쇠"
            prio, score = ("P2", 8) if q.where == "session" or mine_only else ("P1", 11) if open_ else ("P2", 9 if p else 7)
            if self.add("omit", fid, q.line, prio, score, f"{what}를 보냈을 때만 맞는지 본다" if what not in ("CSRF 토큰", "보안 문자", "인증번호") else f"{what}{'을' if what == 'CSRF 토큰' else '를'} 보냈을 때만 맞는지 본다",
                        [f"`{q.key}` 이(가) 요청에 있을 때만 `{_short(q.other, 50)}` 과 견준다: 그 값을 아예 빼고 보내면 거절하는 줄을 지나지 않는다", "값이 없는 것도 틀린 것과 똑같이 거절해야 한다"]
                        + (["로그인만 하면 누구나 부를 수 있는 주소다: 다른 사람의 자료 번호를 적어도 막는 줄이 없다"] if shut and q.where == "record" and not mine_only else [])
                        + (["로그인된 화면을 잠깐 쓸 수 있게 된 사람이 지금 암호를 몰라도 새 암호로 바꾼다"] if mine_only else []),
                        [("condition", "값이 있을 때만 견주는 자리", "", q.line, q.text)],
                        [f"`{q.key}` 을(를) 빼고 보내면 뒤의 일이 그대로 되는가?", "값이 없을 때 다른 방법(로그인 · 주인 확인)으로 가리는 줄이 있는가?"], f"`{q.key}` 을(를) 빼고 같은 요청을 전송"):
                self.omits.add((fn["repo"], fn["file"], q.line))

    def _asks_me(self, b: Body, cond, mine: set) -> bool:
        """이 조건 안에서 로그인한 사람을 기록의 주인과 견주거나, 그 사람이 할 수 있는지 묻는가"""
        for c in b.cmps:
            if _in(c.node, cond) and c.op in ("==", "!=", "in", "not in") and self._me(c.left, mine, b.fam) != self._me(c.right, mine, b.fam) and not literal(c.left) and not literal(c.right):
                return True
        return any(_in(c.node, cond) and words_of(c.name) & {"can", "cannot", "owns", "owned", "owner", "allows", "allowed", "allow", "authorize", "authorized", "permission", "granted", "isgranted", "member"} for c in b.calls)

    @staticmethod
    def _marks(b: Body, q) -> bool:
        """맞는 열쇠를 보낸 요청에 표시를 남기는가: req.internal = true · c.Set("trusted", true). 빼고 보내면 표시가 없는 보통 요청이다"""
        a = q.at[1].end_byte
        return any(not p.pair and p.node.start_byte > a and p.to.replace("->", ".").lstrip("$").split(".")[0].lower() in ("req", "request", "ctx", "context", "c", "res", "g", "self", "this", "current_user", "user") and "." in p.to.replace("->", ".") for p in b.puts) or any(
            c.node.start_byte > a and (c.recv in ("c", "ctx", "context", "session", "g", "request", "req") and c.name.rpartition(".")[2].lower() in ("set", "put", "setattribute", "add", "withvalue") or "securitycontext" in c.name.lower() or "setauthentication" in c.name.lower()) for c in b.calls)

    # ------------------------------------------------------------------ 폴더 이름의 앞글자만 본다
    def edge(self, fid: str, fn: dict, b: Body) -> None:
        for node, want, path, base, line, end in self.prefixes.found(b):
            at = self._keeps_out(b, node, want)
            if at is None or not _ours(fn["file"]):
                continue
            eid = self.entry(fid)
            home, where = _short(base, 60), _short(path, 60)
            mine = words_of(base) & _OWNER or any(words_of(p.value) & _OWNER for p in b.puts if not p.pair and p.to.strip().lstrip("$") == base.strip().lstrip("$"))
            prio, score = ("P2", 8 if mine else 7) if eid else ("P3", 4)
            if end is None:
                prio, score = "P3", min(score, 4)
            self.add("edge", fid, line, prio, score, "정한 폴더 안인지를 경로의 앞글자만으로 가린다",
                     [f"`{where}` 가 `{home}` 로 시작하는지만 본다: `/data/app` 이 정한 폴더면 `/data/app-old/비밀` 도 `/data/app` 으로 시작하므로 지나간다"]
                     + (["폴더 이름에 사용자마다 다른 값이 들어간다: `kim` 의 폴더를 보는 확인은 `kim2` 의 폴더도 통과시킨다"] if mine else [])
                     + (["폴더 이름의 끝에 구분자(`/`)가 붙어 있는지는 이 코드만으로 알 수 없다"] if end is None else []),
                     [("condition", "앞글자만 견주는 자리", "", line, _short(b.t(node), 140))],
                     ["같은 위치에 이름이 같은 글자로 시작하는 다른 폴더(다른 사용자 · 백업 · 설정)가 있는가?", "보내는 쪽이 이 경로를 고를 수 있는가?"], "`../<정한 폴더 이름>-<다른 글자>/<파일>` 을 경로로 보내 본다")

    def _keeps_out(self, b: Body, node, want: bool):
        """앞글자가 다르면 거절하는 확인인가 → 그 자리. 이름을 줄여 보이려고 견주는 것은 아니다"""
        yes_w, no_w = self.worlds(b, {node.id: want})
        flags = set()                                        # if (맞으면) { ok = true; }
        for s in self._ifs(b):
            cond, yes, _no = b.split(s)
            if cond is not None and yes is not None and self.val(b, cond, yes_w) is True and self.val(b, cond, no_w) is False:
                flags |= {p.to.strip().lstrip("$").split(" ")[-1] for p in b.puts if not p.pair and _in(p.node, yes) and p.value.strip().lower() == "true"}

        def held(leaf, now):
            def of(x):
                if flags and x.type in ("identifier", "variable_name", "simple_identifier") and b.t(x).strip().lstrip("$") in flags:
                    return now
                return leaf(x)
            return of
        yes_w, no_w = held(yes_w, True), held(no_w, False)
        for s in self._ifs(b):
            cond, yes, no = b.split(s)
            if cond is None or yes is None:
                continue
            flip = "unless" in s.type
            a, z = self.val(b, cond, yes_w), self.val(b, cond, no_w)
            if flip:
                a, z = None if a is None else not a, None if z is None else not z
            if s.type in ("conditional_expression", "ternary_expression", "conditional"):
                other = (no[0] if no else None) if z is False else yes if z is True else None
                if other is not None and _flat(b.t(other)) in ("null", "none", "nil", "false", "undefined", "''", '""'):
                    return s
                continue
            if (z is True or z is None and a is False) and self._denies(b, yes):          # if (목록이 있고 && 어긋나면) 거절
                return s
            if z is False and a is not False and (no and any(self._denies(b, x) for x in no) or not no and b.leaves(yes) and self._last_no(b, s)):
                return s
        for c in b.calls:                                    # require(p.startsWith(base)) { … } · assert(…)
            if c.name.lower() in _SURE and c.nodes and self.val(b, c.nodes[0], no_w) is False:
                return c.node
        for n in self._asserts(b):
            if n.named_children and self.val(b, n.named_children[0], no_w) is False:
                return n
        for x in self._answers(b):
            if self.val(b, x, yes_w) is True and self.val(b, x, no_w) is False or self.val(b, x, no_w) is False and x.type in _BINARY:
                return x
        return None

    def _last_no(self, b: Body, at) -> bool:
        """이 조건문을 지나친 뒤에 거절하고 끝나는가: if ok { return file } 뒤의 return 403"""
        while at is not None and at.id != b.node.id:
            s, seen = at.next_named_sibling, False
            while s is not None:
                if s.type not in _IF and s.type not in _LOOP_NODES and s.type not in _LAMBDA and self._denies(b, s):
                    return True
                seen = seen or b.leaves(s) != ""
                s = s.next_named_sibling
            if seen:
                return False
            at = at.parent
        return False

    @staticmethod
    def _asserts(b: Body) -> list:
        out, st = [], [b.node]
        while st:
            n = st.pop()
            if n.type == "assert_statement":
                out.append(n)
            st.extend(n.named_children)
        return out

    @staticmethod
    def _answers(b: Body) -> list:
        """이 함수가 돌려주는 식들"""
        out = [r.named_children[0] for r in b.rets if r.named_children]
        body = b.node.child_by_field_name("body")
        if body is None:
            body = next((c for c in reversed(b.node.named_children) if c.type in ("function_body", "body_statement", "block")), None)
        if body is not None and body.type == "function_body" and b.t(body).lstrip().startswith("="):
            out.append(body.named_children[-1])              # Kotlin: fun inside(x: File) = …
        elif body is not None and b.fam == "ruby" and body.named_children:
            out.append(body.named_children[-1])
        elif body is not None and body.type not in ("statement_block", "block", "compound_statement", "function_body", "body_statement", "constructor_body"):
            out.append(body)                                 # (p) => p.startsWith(base)
        return out

    # ------------------------------------------------------------------ 기본으로 꺼진 검사
    def off(self, fid: str, fn: dict, b: Body) -> None:
        w = _ws(fn)
        if not w & _RUNY or words_of(fn["name"]) & {"rate", "log", "logging", "cache"}:
            return
        for s in self._ifs(b)[:3]:
            cond, yes, _no = b.split(s)
            if cond is None or self.kind(b, yes) != "pass":
                continue
            t = _flat(b.t(cond)).strip("()").replace("->", ".")
            no = t.startswith(("!", "not")) or "==false" in t or "isfalse" in t
            name = (_links(t.removeprefix("!").removeprefix("not").replace("===", " ").replace("==", " ")) or [[""]])[0]
            last = name[-1].replace("_", "")
            if len(name) < 2 or not (no and last.endswith(("enabled", "enable", "strict", "enforced", "enforce", "active", "required", "secure")) or not no and last.endswith(("disabled", "unsafe", "skip", "bypass"))):
                continue
            if not self.rejects(b, None, yes) and not any(self.rejects(x) for f in self.near(fid, 1) if (x := self.reader.of(self.g.funcs[f])) is not None):
                continue
            at = self._default(fn["repo"], last, "false" if no else "true", name)
            if at:
                line = b.line(s)
                self.add("off", fid, line, "P2", 8, "명령 · 코드를 돌리기 전의 검사가 기본으로 꺼져 있다",
                         [f"`{'.'.join(name)}` 이 {'꺼져' if no else '켜져'} 있으면 검사하지 않고 지나간다. 따로 설정하지 않으면 그 상태로 시작한다", "문서에 적힌 대로 실행해도 막는 것이 없다"],
                         [("condition", "검사를 건너뛰는 자리", "", line, _short(b.t(s), 120)), ("default", "기본값", at[0], at[1], at[2])], ["설정 파일 없이 시작하면 이 검사가 켜지는가?", "꺼져 있을 때 시작하지 않거나 크게 알리는가?"],
                         "설정 없이 시작한 서버에 막아야 할 명령을 전송")
                return

    def _default(self, repo: str, last: str, want: str, name: list):
        """이 스위치의 기본값이 want 인 줄"""
        k = (repo, last, want)
        if k not in self.flags:
            got = None
            for f in list(self.g.repo_files.get(repo) or [])[:3000]:
                if self.L._TESTPATH.search("/" + f) or _screen_file(f):
                    continue
                for i, l in enumerate(self.L.src.lines(repo, f) or []):
                    low = l.lower().replace("_", "")
                    p = low.find(last)
                    if p < 0 or low[:p][-1:].isalnum() or want not in low[p:] or l.lstrip().startswith(("#", "//", "*", "if", "return", "assert")):
                        continue
                    rest = "".join(low[p + len(last):].split())
                    if rest.startswith((":" + want, "=" + want, ":=" + want, ":bool=" + want, ":boolean=" + want, "bool=" + want, "=field(default=" + want, ":bool=field(default=" + want)):
                        near = " ".join((self.L.src.lines(repo, f) or [])[max(0, i - 6):i + 1]).lower() + " " + f.lower()
                        if any(x in near for x in ("secur", "sandbox", "command", "exec", "valid", "guard", "safe", "protect", "auth", "polic", *[n for n in name[:-1] if len(n) > 4 and n not in ("config", "settings", "options", "self", "this")])):
                            got = (f, i + 1, _short(l, 120))
                            break
                if got:
                    break
            self.flags[k] = got
        return self.flags[k]

    # ------------------------------------------------------------------ 허용한 명령
    def shell(self, fid: str, fn: dict, b: Body) -> None:
        for p in b.puts:
            w = words_of(p.to.strip("\"' ").split(".")[-1].split(":")[0]) | (words_of(p.to.split(":")[0]) if ":" in p.to else set())
            if not (w & _ALLOW and w & _CMDS) or len(p.value) > 20_000:
                continue
            items = [s.strip().lower().rsplit("/", 1)[-1] for s in _strings(p.value)]
            if len(items) < 2:
                continue
            bad = [(s, _RUNS[s.split(" ")[0]]) for s in dict.fromkeys(items) if s.split(" ")[0] in _RUNS and (" " not in s or _RUNS[s.split(" ")[0]] in _HARD and s.split(" ")[0] in ("sh", "bash", "env", "xargs", "sudo"))]
            if not bad:
                continue
            hard = [s for s, y in bad if y in _HARD]
            line = p.line
            for i, l in enumerate(b.t(p.node).split("\n")):   # 프로그램을 적은 줄
                if any(q + bad[0][0] + q in l.lower() for q in "\"'`"):
                    line = p.line + i
                    break
            self.add("shell", fid, line, "P1" if hard else "P2", 10 if hard else 8, "허용한 명령에 다른 명령을 돌릴 수 있는 프로그램이 들어 있다",
                     ["; ".join(f"`{s}` — {y}" for s, y in bad[:5]) + (f" (모두 {len(bad)}개)" if len(bad) > 5 else ""), "명령 이름만 보고 허용하면 목록에 없는 명령도 이 프로그램을 거쳐 돌아간다"],
                     [("list", "허용 목록", "", p.line, _short(b.t(p.node), 160))], ["명령의 인자까지 정해 두었는가? 사용자나 모델이 인자를 고를 수 있는가?", "컨테이너 · 권한으로 가둔 곳에서 도는가?"], f"허용된 `{bad[0][0]}` 로 다른 명령을 돌리는 인자를 전송")

    def opts(self, fid: str, fn: dict, b: Body) -> None:
        """if cmd == "git": 위험한 옵션이 들어 있으면 거절"""
        for s in self._ifs(b):
            cond, yes, _no = b.split(s)
            if cond is None or yes is None:
                continue
            x = next((x for x in b.cmps if cond.start_byte <= x.node.start_byte and x.node.end_byte <= cond.end_byte and x.op in ("==", "in") and not literal(x.left)), None)
            who = [p for p in (_strings(x.right.lower()) if x else []) if p in _TRICKY]
            if not who or not terms(x.left) & {"cmd", "command", "program", "executable", "binary", "exe", "bin", "name", "base", "argv", "args", "tool"}:
                continue
            said = [t for t in _strings(b.t(yes)) if t.startswith("-") and len(t) > 1 or t.startswith(("core.", "alias.", "diff.", "gpg."))]
            if len(set(said)) < 2 or not self.rejects(b, yes):
                continue
            line = b.line(s)
            self.add("opts", fid, line, "P2", 8, "다른 명령을 돌릴 수 있는 프로그램의 옵션을 차단 목록으로 막는다",
                     [f"`{who[0]}` — {_RUNS.get(who[0], '옵션으로 파일을 쓰거나 다른 명령을 돌린다')}", "막는 옵션: " + ", ".join(f"`{t}`" for t in list(dict.fromkeys(said))[:8]) + ". 목록에 없는 옵션 · 줄여 쓴 옵션 · 붙여 쓴 값이 빠지기 쉽다"],
                     [("condition", "옵션을 골라 막는 자리", "", line, _short(b.t(s), 160))], ["같은 일을 하는 다른 옵션 · 설정 이름 · 환경 변수가 목록에 있는가?", "허용할 하위 명령과 옵션만 적어 두는 방식으로 바꿀 수 있는가?"], f"목록에 없는 옵션을 붙인 `{who[0]}` 명령을 전송")
            return

    # ------------------------------------------------------------------ 정지된 계정
    def state(self, fid: str, fn: dict, b: Body) -> None:
        gone, held, line, code = set(), set(), 0, ""
        for s in self._ifs(b):
            cond, yes, no = b.split(s)
            if cond is None:
                continue
            for c in _links(b.t(cond)[:400]):
                if len(c) < 2 or not set(words_of(c[-2])) & _USERY:
                    continue
                last = c[-1].replace("_", "")
                if last in _GONE and self.kind(b, yes) == "reject":
                    gone.add(c[-1])
                    line, code = line or b.line(s), code or _short(b.t(s), 120)
                elif last in _HELD or last.startswith("is") and last[2:] in _HELD:
                    held.add(c[-1])
        if gone or held:
            self.states.setdefault(fn["repo"], []).append((fid, gone, held, line, code, bool(words_of(fn["name"]) & _DOOR or words_of(fn.get("cls") or "") & _DOOR)))

    # ------------------------------------------------------------------ 받은 실행 파일
    def _runnable(self, fn: dict) -> int:
        """파일에 실행 권한을 주는 줄: chmod(path, 0o755) · chmod +x · os.OpenFile(path, …, 0755)"""
        for no, l in self.L.src.body(fn):
            s = l.strip().lower()
            if s.startswith(("//", "#", "*", "/*")) or not any(m in s for m in _XMODE) or fn["kind"] == "file" and self._cover(fn, no):
                continue
            if "chmod" in s or "setexecutable" in s or ("openfile(" in s or "writefile" in s or "createwritestream" in s or "mode:" in s) and "mkdir" not in s:
                return no
        return 0

    def fetch(self) -> None:
        """받아 오는 것과 실행 권한을 주는 것이 만나는 함수 가운데 가장 안쪽"""
        met = {}
        for fid in dict.fromkeys(x for r in self.runs for x in [r, *self._above(r, 2)]):
            fn = self.g.funcs[fid]
            own = [fid, *self.near(fid, 2)]
            run = next((f for f in own if f in self.runs), None)
            got = next((f for f in own if f in self.gets), None)
            if run is None or got is None or self.skip(fn) or not _ours(self.g.funcs[run]["file"]):
                continue
            met[fid] = (run, got, own)
        for fid, (run, got, own) in met.items():
            if any(f in met for f in own[1:]) or any(f != fid and self._holds(fid, f) for f in met):
                continue
            fn = self.g.funcs[fid]
            files = {(self.g.funcs[f]["repo"], self.g.funcs[f]["file"]) for f in (fid, run, got)}
            said = "\n".join(l for k in files for l in self.L.src.lines(*k) or [] if not l.lstrip().startswith(("//", "#", "*", "/*"))).lower()
            if any(w in said for w in _SAME):
                continue
            at = self.runs[run] if run == fid else self._called_at(fid, run) or fn["line"]
            who = next((f for f, no in self.runs.items() if no == at and f != fid and self._holds(fid, f)), fid)          # 그 줄을 실제로 담은 안쪽 콜백
            plain = "http://" in said and "https://" not in said
            r, o = self.g.funcs[run], self.g.funcs[got]
            line = lambda f, n: ((self.L.src.lines(f["repo"], f["file"]) or [""] * n)[n - 1:n] or [""])[0].strip()[:200]
            self.add("fetch", who, at, "P2" if plain else "P3", 7 if plain else 4, "받아 온 실행 파일이 바뀌지 않았는지 보지 않고 실행 권한을 준다",
                     ["받은 파일의 해시나 서명을 견주는 코드가 이 파일에 없다", "암호화하지 않은 주소(http://)로 받는다 — 같은 망에서 바꿔치기할 수 있다" if plain else "배포하는 계정이나 저장소가 털리면 이 프로그램을 쓰는 모든 컴퓨터에서 바뀐 파일이 돈다"],
                     [("sink", "실행할 수 있게 만든다", r["file"], self.runs[run], line(r, self.runs[run])), ("source", "밖에서 받아 온다", o["file"], self.gets[got], line(o, self.gets[got]))],
                     ["배포하는 쪽이 해시나 서명을 함께 내놓는가?", "받는 판(버전)을 고정하고 그 해시를 코드에 적어 두었는가?"], "받는 주소를 내 서버로 돌려(hosts · 프록시) 다른 파일을 내려보내고 그대로 실행되는지 본다.")

    def _got_at(self, fn: dict) -> int:
        return next((no for no, l in self.L.src.body(fn) if any(x in l.lower() for x in _GETS) and not l.strip().startswith(("//", "#", "*")) and not (fn["kind"] == "file" and self._cover(fn, no))), 0)

    def _above(self, fid: str, most: int) -> list:
        """이 함수를 부르는 함수들 · 이 함수를 안에 적은 함수"""
        out, now = [], [fid]
        for _ in range(most):
            now = [e["src"] for f in now for e in self.g.rev.get(f, [])[:12] if e["src"] in self.g.funcs and e["src"] not in out]
            out += now
        return out[:60]

    def _called_at(self, fid: str, to: str) -> int:
        """fid 에서 to 로 가는 첫 부르기의 줄"""
        for e in self.g.fwd.get(fid, []):
            if e["type"] == "call" and (e["dst"] == to or to in self.near(e["dst"], 1)):
                return e.get("line") or 0
        return 0

    def _holds(self, a: str, b: str) -> bool:
        x, y = self.g.funcs[a], self.g.funcs[b]
        return (x["repo"], x["file"]) == (y["repo"], y["file"]) and (x["kind"] == "file" or x["line"] <= y["line"] and (y.get("end_line") or 0) <= (x.get("end_line") or 0))

    def last(self) -> list:
        self.fetch()
        self.issued.last()
        self.inner.last()
        self.hops.last()
        for repo, rows in self.states.items():
            helds = [(f, h) for f, _g, h, _l, _c, door in rows if h and door]
            for fid, gone, held, line, code, door in rows:
                if not gone or held or not door:
                    continue
                around = "\n".join(self.text(f) for f in [fid, *self.near(fid, 1)])
                other = next(((f, h) for f, h in helds if f != fid), None)
                if other is None or any(x in around for x in ("suspend", "inactive", "disabled", "isactive", "is_active", "banned", "blocked", ".status", "locked")):
                    continue
                o = self.g.funcs[other[0]]
                self.add("state", fid, line, "P2", 8, "지워진 계정은 막는데 정지된 계정은 막지 않는다",
                         [f"여기서는 `{', '.join(sorted(gone))}` 만 본다. 같은 저장소의 `{o['name']}` 은 `{', '.join(sorted(other[1]))}` 도 본다", "정지하기 전에 받아 둔 토큰 · 열쇠로 계속 쓸 수 있다"],
                         [("condition", "계정 상태를 보는 자리", "", line, code), ("sibling", "정지된 계정도 보는 곳", o["file"], o["line"], o["name"])], ["계정을 정지할 때 이미 내준 토큰 · 열쇠도 함께 지우는가?", "이 함수를 부르기 전에 상태를 보는 곳이 있는가?"],
                         "정지한 계정의 토큰 · 열쇠로 전송")
        return self.out

    # ------------------------------------------------------------------ 남의 세션 이어받기
    def seize(self, fid: str, fn: dict, b: Body) -> None:
        text = self.text(fid)
        ps = {p.lstrip("$").lower() for p in fn.get("params") or []}
        if terms(text) & _WHO and any(terms(x.left + " " + x.right) & _WHO for x in b.cmps) or any(words_of(c.name) & {"authorize", "authenticate", "owns", "belongs", "permission", "verify"} for c in b.calls):
            return
        for p in b.puts:
            v = p.to.strip(" $").split(" ")[-1]
            if p.pair or p.val is None or not v.replace("_", "a").isalnum() or not words_of(v) & _SEAT:
                continue
            c = b.by.get(p.val.id) or next((c for c in b.calls if p.val.start_byte <= c.node.start_byte and c.node.end_byte <= p.val.end_byte), None)
            key = c.args[-1] if c is not None and c.args and words_of(c.name) & {"get", "find", "lookup", "by", "load", "fetch"} else ""
            if not key or not _idents(key) & ps or not terms(key) & {"session", "sessionid", "id", "sid", "conversation", "thread", "client", "connection"}:
                continue
            took = next((c for c in b.calls if c.recv.strip().lstrip("$") == v and words_of(c.name) & (_AGAIN | {"attach", "bind", "set", "join", "update", "add", "connect", "replace"})), None) or \
                next((q for q in b.puts if not q.pair and q.to.strip().lstrip("$").replace("->", ".").startswith(v + ".")), None)
            if took is None:
                continue
            self.add("seize", fid, p.line, "P2", 9, "요청이 보낸 세션 번호로 열려 있는 세션을 이어받는다",
                     ["세션 번호로 찾은 세션에 새 연결을 붙이는데, 그 세션의 주인과 지금 들어온 사람을 견주지 않는다", "번호를 알아내면(기록 · 화면 · 짧은 번호) 남의 로그인 상태와 대화를 그대로 물려받는다"],
                     [("find", "세션을 찾는 자리", "", p.line, _short(b.t(p.node), 140)), ("take", "새 연결을 붙이는 자리", "", took.line, _short(b.t(took.node), 120))],
                     ["세션 번호를 추측하거나 다른 곳에서 볼 수 있는가?", "부르는 쪽에서 로그인한 사람과 세션의 주인을 견주는가?"], "다른 계정으로 연결하면서 남의 세션 번호를 전송")
            return

