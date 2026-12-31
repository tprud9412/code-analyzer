"""Go: 앞에 선 함수가 요청에 담아 처리 함수까지 실어 나르는 값.

  r = helpers.SetContextValue(r, "project", project)             담는다
  project := helpers.GetFromContext(r, "project").(db.Project)   꺼낸다

꺼내는 글을 이름 하나(ctx_project)로 바꿔 놓으면 그 뒤로는 보통 변수처럼 읽힌다. 도우미가 이름을 인자로 받는지 안에 적어 두었는지는 도우미의 본문에서 읽는다."""
from __future__ import annotations

from .anon import _CASE, _IF, _RETURN, _SWITCH
from .keys import Keys, _name, _split, _words, kind
from .reqread import chains, closing

_READS = frozenset(("Value", "Get", "MustGet", "GetString", "GetInt", "GetInt64", "GetUint", "Locals"))
_BOX = frozenset(("Context", "Ctx"))                         # *gin.Context · echo.Context · *fiber.Ctx · context.Context
_ASKED = _BOX | {"Request"}
_SELF = ("c", "ctx", "gc", "cc")                             # 안쪽 함수가 바깥 함수의 것을 그대로 쓸 때
_AROUND = frozenset(("ctx", "context", "key", "http", "get", "must", "have", "has", "from", "current", "request", "req", "the", "auth", "authenticated", "logged", "in", "id", "param", "to", "my", "remote", "session", "login", "ok", "info", "claims", "with"))
_SENT = frozenset(("Param", "PathValue", "URLParam", "Vars", "Query", "QueryParam", "FormValue", "PostForm", "Bind", "BindJSON", "ShouldBind", "ShouldBindJSON", "BodyParser", "Decode"))
_GIVEN = frozenset(("param", "params", "path", "url", "target", "requested", "route", "query"))          # 주소가 가리키는 것이라는 말: KeyParamUser 는 로그인한 사람이 아니다
# 로그인을 확인하면서 담기는 하는데 그 사람은 아닌 것
_NOT_ME = _GIVEN | {"token", "raw", "request", "trace", "span", "logger", "log", "db", "tx", "conn", "lang", "language", "locale", "scope", "scopes", "role", "roles", "permission", "permissions", "exp", "expires", "expiry", "device", "ip", "agent",
                    "start", "time", "csrf", "nonce", "config", "method", "version", "authenticated", "signed", "valid", "ok", "error", "err", "header", "headers", "cookie", "cookies", "body", "admin", "plan", "features", "limit"}
_TELLS = frozenset(("JSON", "String", "Status", "IndentedJSON", "PureJSON", "SecureJSON", "XML", "YAML", "HTML", "Data", "Redirect", "Error"))          # gin 이 답을 적기만 하는 부르기
_GIVES = {(own, "ExtractClaims"): "ME" for own in ("jwt", "ginjwt", "gin_jwt", "jwtmiddleware")} | {("jwtauth", "FromContext"): "ME"}          # 라이브러리의 도우미: 확인을 마친 토큰의 내용을 돌려준다
_PEEKS = (".Value(", ".Get", ".MustGet(", ".Locals(", "ExtractClaims(", "jwtauth.FromContext(")
_TAIL = frozenset(("id", "uuid", "guid", "slug", "no", "seq", "key", "name"))
_LOGIN = ("401", "unauthorized", "authorization", "bearer", "cookie", "session", "jwt", "token", "claims")
_WHOSE = frozenset(("claims", "session", "identity", "principal", "org", "organization", "organisation", "tenant", "workspace", "team", "company", "account"))          # 서버가 그 사람을 보고 담아 두는 것


def _args(t: str) -> list:
    """(a, b(c, d)) → a · b(c, d)"""
    return _split(t)


def _key(t: str) -> str:
    """"user" · consts.KeyUser · userKey{} · contextKey("user") → user · KeyUser · userKey · user"""
    t = t.strip().lstrip("&").strip()
    if t.endswith(")") and "(" in t:
        t = t[t.index("(") + 1:-1].strip()
    t = t.removesuffix("{}").strip("\"`'")
    t = t.rpartition(".")[2].replace("-", "_")
    return t if t.replace("_", "a").isalnum() and not t.isdigit() else ""


def _arg(ps: list, t: str) -> int | None:
    """인자로 받은 이름 그대로인가 → 몇째인지"""
    return ps.index(t) if t in ps else None


class Stash:
    def __init__(self, la):
        self.la, self.g, self._repos, self._plain, self._who, self._went, self._stands, self._asks, self._consts, self._inline = la, la.g, {}, {}, {}, {}, {}, {}, {}, {}
        self.slack = {}                                      # 처리 함수 → 앞에 선 미들웨어가 견주기는 하는데 멈추지 못하는 자리
        self._signed, self._others = {}, {}                  # 저장소 → 로그인을 확인하는 미들웨어가 담은 사람 · 주소에서 온 값으로 채운 것
        self._sees = {}                                      # (함수, 깊이) → 로그인한 사람이나 토큰을 보는가

    # ------------------------------------------------------------------ 도우미
    def _of(self, repo: str) -> tuple:
        """→ (꺼내는 도우미 {(묶음, 이름): 이름이나 몇째 인자}, 담는 도우미 {(묶음, 이름): (이름이나 몇째 인자, 값이 몇째 인자)}, 글에 이 말이 없으면 볼 것도 없다)"""
        if repo not in self._repos:
            fs = [f for f in self.g.funcs.values() if f["repo"] == repo and f["lang"] == "go" and f["kind"] != "file" and set(map(_last, (f.get("param_types") or {}).values())) & _ASKED and (f.get("end_line") or 0) - f["line"] < 25]
            reads, puts = dict(_GIVES), {}
            self._repos[repo] = reads, puts, _PEEKS
            for _ in range(3):                               # 도우미가 부르는 도우미
                more = {k: x for f in fs if (k := _place(f)) not in reads and (x := self._reader(f)) is not None}
                if not more:
                    break
                reads.update(more)
                self._plain.clear()
                self._repos[repo] = reads, puts, (*_PEEKS, *sorted({n + "(" for _p, n in reads if (_p, n) not in _GIVES}))
            for f in fs:
                ps = [_name(p) for p in f.get("params") or ()]
                for key, val, _no in self.puts(f, True):
                    if val in ps and (k := _arg(ps, key) if key in ps else self._key(f, key)) != "":
                        puts[_place(f)] = (k, ps.index(val))
            self._sign(repo)
        return self._repos[repo]

    def _reader(self, f: dict):
        """요청에서 꺼낸 것 하나를 돌려주는 함수인가 → 꺼내는 이름, 이름을 인자로 받으면 몇째 인자인지"""
        got = self._takes(f)
        if got is None and len(f.get("params") or ()) == 1 and self._fetches(f) and (_person(f["name"]) and not _GIVEN & set(_words(f["name"])) or self._hands(f)) and self.la.handed.lends(f) != "sent":          # getUsernameFromContext(c): 여러 갈래로 돌려주어도 로그인한 사람이다
            return "ME"
        return got

    def _hands(self, f: dict) -> bool:
        """로그인한 사람의 칸을 돌려주는가: labels := h.config.Labels; if user := UserFromContext(ctx); user != nil { labels = user.ContainerLabels }; return labels"""
        by = f.get("assigns") or {}
        for a in by.get("<return>") or ():
            said = (_args(f"({a.get('text') or ''})") or [""])[0]
            if self._ours(f["repo"], self._trail(f, said)):
                return True
            for x in by.get(said) or ():
                own, _dot, last = (x.get("text") or "").partition(".")
                if last.replace(".", "a").isalnum() and any(self._ours(f["repo"], self.plain(f, y.get("text") or "")) for y in by.get(own) or ()):
                    return True
        return False

    def _trail(self, f: dict, t: str) -> str:
        """이 값이 요청에 실린 것 하나에서 나온 것이면 그 이름: claims["sub"].(string) ← token.Claims.(jwt.MapClaims) ← c.Get("user").(*jwt.Token) → ctx_user"""
        for _ in range(4):
            t = self.plain(f, t)
            while (i := t.find(".(")) >= 0:                  # .(jwt.MapClaims) 는 형을 밝힐 뿐이다
                t = t[:i] + t[closing(t, i + 1) + 1:]
            roots = {r for r, _m, _i in chains(t)}
            r = roots.pop() if len(roots) == 1 else ""
            put = (f.get("assigns") or {}).get(r) or ()
            if r.startswith("ctx_") or len(put) != 1:
                return r if r.startswith("ctx_") else ""
            t = (_args(f"({put[0].get('text') or ''})") or [""])[0]
        return ""

    def _ours(self, repo: str, t: str) -> bool:
        k = t.split(".")[0].split("(")[0].removeprefix("ctx_") if t.startswith("ctx_") else ""
        return bool(k) and (k == "ME" or _person(k) and not _GIVEN & set(_words(k)) or f"ctx_{k}" in self._signed.get(repo, ()) or any(x == k and _person(n) for (_p, n), x in self._repos[repo][0].items()))

    def _takes(self, f: dict):
        ps, got = [_name(p) for p in f.get("params") or ()], set()
        for a in (f.get("assigns") or {}).get("<return>") or ():
            t = (_args(f"({a.get('text') or ''})") or [""])[0]
            head = t.split(".")[0]
            if head.isidentifier() and len(put := (f["assigns"].get(head) or ())) == 1:          # val := ctx.Value(key); return val.(User), true
                t = (put[0].get("text") or "")
            t = self.plain(f, t)
            if t.startswith("ctx_") and t.replace(".", "a").replace("(", "a").replace(")", "a").replace("_", "a").isalnum():
                got.add(t.split(".")[0])
            elif t and not t.endswith("{}") and t not in ("nil", '""', "0", "false") and not t.startswith(("uuid.Nil", "errors.", "fmt.")):
                return None
        if len(got) != 1:
            return None
        k = got.pop()
        return _arg(ps, k[8:]) if k.startswith("ctx_ARG_") else k[4:]

    def _fetches(self, f: dict) -> bool:
        """요청에 실린 것을 꺼내기는 하는데 주소나 본문은 읽지 않는 함수인가"""
        ts = [a.get("text") or "" for lst in (f.get("assigns") or {}).values() for a in lst]
        return any("ctx_" in self.plain(f, t) for t in ts) and not any(c["name"] in _SENT for c in self.g._calls_by_caller.get(f["id"], ()))

    # ------------------------------------------------------------------ 글
    def plain(self, fn: dict, text: str) -> str:
        """꺼내는 글마다 이름 하나로: auth.GetUser(c).ID → ctx_UserKey.ID"""
        if "(" not in text or len(text) > 2000:
            return text
        k = (fn["id"], text)
        if k not in self._plain:
            self._plain[k] = self._bare(fn, text) if any(w in text for w in self._of(fn["repo"])[2]) else text
        return self._plain[k]

    def _bare(self, fn: dict, text: str) -> str:
        reads, spots, j = self._of(fn["repo"])[0], [], -1
        while (j := text.find("(", j + 1)) >= 0:
            a, key, end = _head(text, j), "", closing(text, j)
            recv, _dot, name = text[a:j].rpartition(".")
            args = _args(text[j:end + 1]) if name else []
            if name in _READS and len(args) == 1 and self._box(fn, recv, name):
                key = ("ARG_" if args[0] in map(_name, fn.get("params") or ()) else "") + self._key(fn, args[0]) if self._key(fn, args[0]) else ""
            elif args and self._asked(fn, args[0]):
                k = reads.get((recv.rpartition(".")[2], name), reads.get((_pack(fn), name)) if recv in ("", fn.get("recv_var")) else None)
                key = k if isinstance(k, str) and len(args) == 1 else self._key(fn, args[k]) if isinstance(k, int) and k < len(args) else ""
            if key:
                end = closing(text, end + 2) if text[end + 1:end + 3] == ".(" else end          # .(*db.User)
                spots.append((a, end + 1, "ctx_" + key))
        out, i = "", 0
        for a, z, nm in sorted(spots, key=lambda x: (x[0], -x[1])):
            if a >= i:
                out, i = out + text[i:a] + nm, z
        return out + text[i:]

    def _key(self, fn: dict, t: str) -> str:
        """담는 이름. 상수로 적었으면 그 상수의 글이다: const UserKey = "user" → c.Get(UserKey) 와 c.Get("user") 는 같은 것이다"""
        own, _dot, nm = t.strip().rpartition(".")
        if not nm.isidentifier() or own and not own.isidentifier():
            return _key(t)
        at = fn["file"].rpartition("/")[0]
        if own:
            mod = ((self.g.funcs.get(self.g.file_scope.get((fn["repo"], fn["file"]), "")) or {}).get("imports") or {}).get(own) or {}
            at = "/" + str(mod.get("pkg") or mod.get("mod") or own)
        if (fn["repo"], at) not in self._consts:
            got = self._consts[(fn["repo"], at)] = {}
            fs = [f for f in self.g.repo_files.get(fn["repo"]) or () if f.endswith(".go") and not f.endswith("_test.go") and ((d := f.rpartition("/")[0]) == at or at[:1] == "/" and d and at.endswith("/" + d))]
            most = max((f.count("/") for f in fs), default=0)          # example.test/app/web/auth: auth 보다 web/auth
            for f in fs:
                for l in self.g._file_lines(fn["repo"], f) or () if f.count("/") == most else ():
                    left, eq, right = l.partition("=")
                    ws, v = left.split(), right.split("//")[0].strip()
                    if eq and '"' in v and ws and len(ws := ws[1:] if ws[0] in ("const", "var") else ws) in (1, 2) and ws[0].isidentifier() and (k := _key(v)):
                        got[ws[0]] = k
        return self._consts[(fn["repo"], at)].get(nm) or _key(t)

    def _type(self, fn: dict, nm: str) -> str:
        return _last(str((fn.get("param_types") or {}).get(nm) or ""))

    def _box(self, fn: dict, recv: str, name: str) -> bool:
        """요청에 실어 둔 것을 묻는 자리인가: r.Context().Value(…) · c.Get(…). ret.Get(0) 이나 cache.Get(key) 는 아니다"""
        if recv.endswith("Context()"):
            return name == "Value"
        return recv.isidentifier() and (self._type(fn, recv) in _BOX or not self._type(fn, recv) and recv in _SELF and fn.get("recv_var") != recv)

    def asked(self, fn: dict, t: str) -> bool:
        """주소의 번호를 읽을 수 있는 것을 넘긴 것인가: 처리 함수가 받은 요청 그대로"""
        return t.isidentifier() and self._type(fn, t) in _ASKED and not (self._type(fn, t) == "Context" and (fn.get("quals") or {}).get(t) == "context")

    def _asked(self, fn: dict, t: str) -> bool:
        """요청이나 그 요청의 context 하나를 넘긴 것인가"""
        return t.endswith("Context()") or t.isidentifier() and (self._type(fn, t) in _ASKED or not self._type(fn, t) and t in (*_SELF, "r"))

    # ------------------------------------------------------------------ 담는 것
    def puts(self, fn: dict, raw: bool = False) -> list:
        """이 함수가 요청에 담는 것 [(이름, 담는 값의 글, 줄)]. raw: 이름을 적힌 글 그대로"""
        out, puts = [], self._repos[fn["repo"]][1] if fn["repo"] in self._repos else self._of(fn["repo"])[1]
        for c in self.g._calls_by_caller.get(fn["id"], ()):
            a, recv = [(x.get("text") or "").strip() for x in c["args"]], c["recv"] or ""
            if c["name"] == "WithValue" and len(a) == 3 and recv in ("context", ""):
                out.append((a[1], a[2], c["line"]))
            elif c["name"] in ("Set", "Locals") and len(a) == 2 and self._box(fn, recv, c["name"]):
                out.append((a[0], a[1], c["line"]))
            elif a and (x := puts.get((recv.rpartition(".")[2], c["name"]), puts.get((_pack(fn), c["name"])) if not recv else None)) and x[1] < len(a) and self._asked(fn, a[0]):
                out.append((x[0] if isinstance(x[0], str) else a[x[0]] if x[0] < len(a) else "", a[x[1]], c["line"]))
        return [(k, *x[1:]) for x in out if (k := x[0] if raw else self._key(fn, x[0]))]

    def who(self, repo: str) -> frozenset:
        """로그인한 사람을 담아 두는 이름들. 담는 자리를 읽지 못했을 때 쓴다: 이름이 사람이거나, 꺼내는 도우미의 이름이 사람이다 (MustHaveUser → tokenKey)"""
        if repo not in self._who:
            self._of(repo)
            self._who[repo] = self.people(repo)
        return self._who[repo]

    def people(self, repo: str) -> frozenset:
        """여태 읽은 도우미로 본 who. 도우미를 읽는 동안에도 부른다"""
        reads = self._of(repo)[0]
        names = {k: [k] for k in reads.values() if isinstance(k, str)}
        for (_p, n), k in reads.items():
            if isinstance(k, str):
                names[k].append(n)
        return frozenset(("ctx_ME",)) | frozenset(f"ctx_{k}" for k, ns in names.items() if any(map(_person, ns)) and not any(_GIVEN & set(_words(n)) for n in ns)) | self._signed.get(repo, frozenset())

    def _sign(self, repo: str) -> None:
        """로그인을 확인하는 미들웨어가 담은 것이 하나뿐이면 그것이 로그인한 사람이다. 이름을 모르는 말(runner · courier)이어도 안다. 이름이 사람이면 여럿이어도 그렇다"""
        out, not_me = set(), set()
        for f in self.g.funcs.values():
            if f["repo"] != repo or f["lang"] != "go" or f["kind"] == "file" or not set(map(_last, (f.get("param_types") or {}).values())) & _ASKED or not (puts := self.puts(f)):
                continue
            sent = self._sent(f)
            not_me |= {f"ctx_{k}".replace("-", "_") for k, v, _no in puts if _asks_for(v) or {r for r, _m, _i in chains(v)} & sent}
            low = (self.g._fn_src(f) or "").lower()
            if not any(w in low for w in ("statusunauthorized", "401", "unauthorized(")) or not any(w in low for w in ("authorization", "cookie", "session", "jwt", "claims", "token")):
                continue
            keys = {k for k, _v, _no in puts if k and not _NOT_ME & set(_words(k))}
            if len(keys) == 1 and not any(_person(k) for k, _v, _no in puts):
                out |= {f"ctx_{k}".replace("-", "_") for k in keys}
            out |= {f"ctx_{k}".replace("-", "_") for k in keys if _person(k)}
        self._signed[repo], self._others[repo] = frozenset(out - not_me), not_me

    def vague(self, fn: dict, text: str) -> bool:
        """요청에 담아 둔 것을 꺼내는데 그것이 로그인한 사람인지 아닌지 읽지 못한 글인가: request.Context().Value(contextRestrictedRequest)"""
        got = {r for r, _m, _i in chains(self.plain(fn, text)) if r.startswith("ctx_")} if "(" in text else set()
        if not got or got & self.who(fn["repo"]) or got & self._others.get(fn["repo"], set()):
            return False
        by = [n for (_p, n), k in self._of(fn["repo"])[0].items() if isinstance(k, str) and f"ctx_{k}" in got]
        return not any(_GIVEN & set(_words(x)) for x in (*got, *by))

    def _sent(self, f: dict) -> set:
        """주소나 물음표 뒤, 본문에서 온 값이 든 이름들. 그 값으로 찾아 온 것까지: id := c.Param("orgID"); db.First(&org, "id = ?", id)"""
        out = set()
        rows = [({v}, a.get("text") or "") for v, lst in (f.get("assigns") or {}).items() for a in lst]
        rows += [({t[1:] for t in ts if t[:1] == "&"}, f"f({', '.join(t for t in ts if t[:1] != '&' or '{' in t)})") for c in self.g._calls_by_caller.get(f["id"], ()) for ts in [[(a.get("text") or "").strip() for a in c["args"]]] if any(t[:1] == "&" for t in ts)]
        rows += [({t[1:]}, "Bind()") for c in self.g._calls_by_caller.get(f["id"], ()) if c["name"] in _SENT for a in c["args"] if (t := (a.get("text") or "").strip())[:1] == "&"]
        for _ in range(3):
            was = len(out)
            out |= {v for vs, t in rows if t and (_asks_for(t) or t == "Bind()" or {r for r, _m, _i in chains(t)} & out) for v in vs if v not in ("_", "err", "ok")}
            if len(out) == was:
                break
        return out

    def tied(self, name: str, names) -> set:
        """담는 자리를 읽지 못한 것이 주소의 어느 번호로 찾은 것인지 이름으로 잇는다: KeyParamBot ↔ :botID"""
        ws = set(_words(name[4:])) - _GIVEN - _TAIL - {"ctx", "context", "model"}
        return {n for n in names if ws and ws == set(_words(n)) - _TAIL}

    # ------------------------------------------------------------------ 주소의 번호
    def asks(self, fn: dict, names: tuple) -> dict:
        """주소의 번호를 꺼내 담은 이름 → (번호, 어디에서): tagID := getParamAsUUID(c, consts.ParamTagID) · param, err := parseParam(c) (안에서 c.Param("hepid") 를 읽는다)"""
        k = (fn["id"], names)
        if k not in self._asks:
            self._asks[k] = {v: (of, "path") for v, lst in (fn.get("assigns") or {}).items() if v.isidentifier() and v not in ("err", "ok", "_") for a in lst if (of := self._path(fn, a, names, 0))}
        return self._asks[k]

    def numbers(self, fn: dict, text: str, names: tuple) -> str:
        """주소의 번호를 읽는 도우미를 인자 자리에 바로 적은 것을 번호 그대로로: db.Report(ctx, number(r, "reportID"), me) → db.Report(ctx, r.PathValue("reportID"), me)"""
        k = (fn["id"], text, names)
        if k not in self._inline:
            spots, j = [], -1
            while (j := text.find("(", j + 1)) >= 0 and len(text) < 2000:
                a, end = _head(text, j), closing(text, j)
                nm = text[a:j].rpartition(".")[2]
                if nm in _SENT or not nm.isidentifier() or not any(self.asked(fn, x) for x in _args(text[j:end + 1])):
                    continue
                if (of := self._path(fn, {"text": text[a:end + 1]}, names, 0)) and self._one(fn, nm):
                    spots.append((a, end + 1, f'r.PathValue("{of}")'))
                    j = end
            for a, z, said in reversed(spots):
                text = text[:a] + said + text[z:]
            self._inline[k] = text
        return self._inline[k]

    def _one(self, fn: dict, name: str) -> bool:
        """그 도우미가 번호 하나를 돌려주는가. 기록을 찾아 돌려주는 것(loadGlaze(r, "glazeID"))은 아니다. 몸을 모르면 그렇다고 본다"""
        by = self.g.fwd_by_call(fn["id"])
        to = [self.g.funcs[e["dst"]] for c in self.g._calls_by_caller.get(fn["id"], ()) if c["name"] == name for e in by.get(self.la.nos.of(c), ()) if e["type"] == "call" and e["dst"] in self.g.funcs]
        return not any(f.get("ret") and not f["ret"].upper().endswith(("ID", "NUMBER", "KEY")) for f in to)

    def _path(self, fn: dict, a: dict, names: tuple, depth: int) -> str:
        t = (a.get("text") or "").strip()
        j = t.find("(")
        name, args = t[:j].rpartition(".")[2], _args(t[j:]) if j > 0 else []
        if not name.isidentifier() or closing(t, j) != len(t) - 1 or not any(self.asked(fn, x) for x in args):
            return ""
        for x in args if len(args) > 1 else ():
            of = {x.strip("\"`")} & set(names) if x[:1] in "\"`" else self.tied("ctx_" + x.rpartition(".")[2], names) if not self.asked(fn, x) and x.replace(".", "a").isidentifier() else ()          # &repository 는 채울 곳이다
            if len(of) == 1:
                return next(iter(of))
        c = next((c for c in self.g._calls_by_caller.get(fn["id"], ()) if a.get("line") in (None, c["line"]) and c["name"] == name), None) if len(args) == 1 and depth < 2 else None
        for e in self.g.fwd_by_call(fn["id"]).get(self.la.nos.of(c), ()) if c else ():
            f, got = self.g.funcs.get(e["dst"]) or {}, []
            for b in self.g._calls_by_caller.get(f.get("id"), ()):
                got += [n for x in b["args"] if (n := (x.get("text") or "").strip("\"`")) in names] if b["name"] in _SENT else []
            got += [of for lst in (f.get("assigns") or {}).values() for y in lst if (of := self._path(f, y, names, depth + 1))]
            if one := next((n for n in got if self.la.keys._key(n)), ""):
                return one
        return ""

    def full(self, fn: dict, a: dict) -> str:
        """길어서 잘린 글을 그 줄의 부르기로 다시 잇는다: query := fmt.Sprintf(`SELECT …`, escapeSQL(id))"""
        t = a.get("text") or ""
        if len(t) < 100 or t.count("(") <= t.count(")"):
            return t
        head = t[:t.index("(")]
        c = next((c for c in self.g._calls_by_caller.get(fn["id"], ()) if c["line"] == a.get("line") and head.endswith(c["name"])), None)
        return f"{head}({', '.join(x.get('text') or '' for x in c['args'])})" if c else t

    # ------------------------------------------------------------------ 앞에 선 미들웨어
    def front(self, fn: dict) -> dict:
        """처리 함수 앞의 미들웨어를 차례로 읽는다 → handed.front 와 같은 꼴에 (번호들, 번호 그대로인가) 를 더한 것.
          project_id      주소의 번호를 로그인한 사람과 함께 확인했다
          .ctx_project    요청에 실어 둔 것. 참이면 로그인한 사람의 것이거나 확인이 끝난 번호로 찾은 것, 거짓이면 보낸 번호로 찾기만 한 것이다"""
        from .logic import path_vars                         # logic → stash
        e = self.g.entries.get(fn["id"]) or {}
        names, held, bag = tuple(dict.fromkeys(path_vars(e.get("path") or ""))), {}, {}
        seen = {m: tuple(n for n in names if n in path_vars(at)) for m, at in (e.get("early") or {}).items()}          # chi 의 Use 는 주소를 다 고르기 전에 돈다
        fs = [(f, seen.get(m, names)) for m, file in e.get("mws") or () for f in self.stands(fn["repo"], file, m)]
        for f, ns in fs:
            bag.update(self._chosen(f, ns))
        for _ in range(3) if fs else ():                     # 적힌 순서가 도는 순서와 다를 수 있다: 새로 알게 되는 것이 없을 때까지
            was = len(held), {k: (x[0] - set(held)) for k, x in bag.items()}
            for f, ns in fs:
                more, put, _slack = self._through(f, ns, held, bag)
                held.update({k: x for k, x in more.items() if k not in held})
                bag.update(put)
            if was == (len(held), {k: (x[0] - set(held)) for k, x in bag.items()}):
                break
        self.slack[fn["id"]] = [x for f, ns in fs for x in [*self._through(f, ns, held, bag)[2], *self._blind(f, names, ns, held)]] if set(names) - set(held) else []
        rows = {f".{k}": (not ids - set(held), "", said, at, ids - {""}, raw) for k, (ids, raw, said, at) in bag.items()}
        return {**rows, **{k: (True, "path", *x) for k, x in held.items()}}

    def odd(self, fn: dict, front: dict | None) -> frozenset:
        """이 주소 앞에서는 보낸 번호로 고른 것: 이름이 user · organization 이어도 로그인한 사람의 것이 아니다. r.Route("/users/{userID}", …) 의 UserCtx"""
        me = self.who(fn["repo"])
        return frozenset(nm[1:] for nm, x in (front or {}).items() if nm[0] == "." and len(x) > 4 and not x[0] and (nm[1:] in me or _person(nm[5:])))

    def drawn(self, fn: dict, odd: frozenset) -> set:
        """그것을 꺼내 담은 지역 이름: user := r.Context().Value("user").(*User)"""
        rows = [(v, {r for r, _m, _i in chains(self.plain(fn, a.get("text") or "")) if r.startswith("ctx_")}) for v, lst in (fn.get("assigns") or {}).items() if v.isidentifier() and v not in ("_", "ok", "err") for a in lst]
        return {v for v, got in rows if got} - {v for v, got in rows if got - odd or not got}

    def _chosen(self, f: dict, names: tuple) -> dict:
        """주소의 글로 골라 담은 조직 · 팀. 담는 함수가 로그인한 사람을 보지 않는다: for _, o := range sharing { if o.Slug == slug { found = &o } }; c.Set("organization", found)"""
        me = self.who(f["repo"])
        put = {n: no for k, _v, no in self.puts(f) if (n := f"ctx_{k}".replace("-", "_")) in me and n != "ctx_ME"}
        of = frozenset(x for x, _w in self.asks(f, names).values()) if put and not self._looks(f) else frozenset()
        if not put or self._looks(f) or not of and not self._sent(f):
            return {}
        return {n: (frozenset(self.tied(n, of)) or of or frozenset(("",)), False, f"앞에 선 {_title(f)} 이(가) 로그인한 사람을 보지 않고 {n[4:]} 을(를) 골라 실어 둔다", (f["repo"], f["file"], no, "")) for n, no in put.items()}

    def _looks(self, f: dict, depth: int = 2) -> bool:
        """로그인한 사람이나 토큰을 보는 함수인가. 부르는 함수까지 본다"""
        k = (f["id"], depth)
        if k not in self._sees:
            self._sees[k] = False                            # 서로 부르는 함수
            low, me, put = (self.g._fn_src(f) or "").lower(), self.who(f["repo"]), {f"ctx_{n}".replace("-", "_") for n, _v, _no in self.puts(f)}
            self._sees[k] = any(w in low for w in _LOGIN) or any(r in me and r not in put for _no, l in self.la.src.inside(f) for r, _m, _i in chains(self.plain(f, l))) or \
                depth > 0 and any(self._looks(self.g.funcs[e["dst"]], depth - 1) for es in self.g.fwd_by_call(f["id"]).values() for e in es if e["type"] == "call" and e["dst"] in self.g.funcs)
        return self._sees[k]

    def _blind(self, f: dict, names: tuple, seen: tuple, held: dict) -> list:
        """주소를 다 고르기 전에 돌아서, 확인하려는 번호가 아직 비어 있는 미들웨어"""
        lost = {n: x for n, x in self._through(f, names, {}, {})[0].items() if n not in held} if seen != names else {}
        return [{"repo": at[0], "file": at[1], "line": at[2], "code": at[3], "top": at[2], "end": at[2],
                 "why": f"앞에 선 {_title(f)} 은(는) 주소를 다 고르기 전에 걸려 있어서(Use), 확인하려는 {n} 이(가) 그때는 비어 있다"} for n, (_said, at) in lost.items()]

    def stands(self, repo: str, file: str, m: str) -> list:
        """미들웨어로 적은 글 → 요청을 받는 가장 안쪽 함수들"""
        k = (repo, file, m)
        if k not in self._stands:
            ds, head = self.la.handed.defs(repo, file, m), m.split("(")[0].strip()
            if not ds and head.isidentifier():               # canRead := middlewares.AccessFactory(repo); … g.Use(canRead(Project, Read))
                said = {a.get("text") or "" for f in self.g.funcs_in_file(repo, file) for a in (f.get("assigns") or {}).get(head) or ()}
                ds = self.la.handed.defs(repo, file, said.pop()) if len(said) == 1 else []
            out = []
            for d in ds[:2]:
                xs = [x for x in (d, *self.la.handed.owners.within(d)) if any(_last(t) in _ASKED for t in (x.get("param_types") or {}).values())] if d.get("kind") != "born" else []
                out += xs and [max(xs, key=lambda x: x["line"])]
            self._stands[k] = out
        return self._stands[k]

    def _through(self, f: dict, names: tuple, held: dict, bag: dict) -> tuple:
        """미들웨어 하나를 처리 함수처럼 읽는다 → ({확인한 번호: (말, 자리)}, {실어 둔 이름: (번호들, 번호 그대로인가, 말, 자리)}, [멈추지 못하는 확인])"""
        known = {n: (True, "path") for n in held} | {f".{k}": (not x[0] - set(held), "", "", None, x[0], x[1]) for k, x in bag.items()}
        k = (f["id"], names, tuple(sorted(held)), tuple(sorted((n, tuple(sorted(x[0])), x[1]) for n, x in bag.items())))
        if k not in self._went:
            ks, more, put = Keys(self.la, self.la.keys.principal), {}, {}
            ks.gate = True
            own = set(f.get("assigns") or {}) - self._sent(f) - set(self.asks(f, names))          # id, err := parseToken(…): 주소의 {id} 와 이름만 같은 지역 값이다
            ks.of(f["id"], [{"name": n, "where": "path", "id_like": True, "whole": False, "shadow": n in own} for n in names], front=known)
            ks.scoped = [s for s in ks.scoped if self._heeded(ks, f, s)]
            for n in sorted(ks.covered() & set(names)):
                s = next((s for s in ks.scoped if n in s["ids"]), ks.scoped[0] if ks.scoped else None)
                at = (s["repo"], s["file"], s["line"], (s.get("code") or "").strip()[:200]) if s else (f["repo"], f["file"], f["line"], "")
                more[n] = (f"앞에 선 {_title(f)} 이(가) 요청의 {n} 이(가) 로그인한 사람의 것인지 확인한다", at)
            for view in list(ks.eyes.values()):
                ks._back(view)
                for key, val, no in self.puts(view.fn) if _place(view.fn) not in self._of(f["repo"])[1] else ():
                    t = self.plain(view.fn, val)
                    ids = frozenset() if ks._me(t, view.mine) else frozenset(ks._from(t, view.rec, view.ids)) & set(names) or None
                    if ids is not None:
                        put[f"ctx_{key}".replace("-", "_")] = (ids, len(ids) == 1 and t.isidentifier() and t in view.ids, f"앞에 선 {_title(f)} 이(가) 요청에 {key} 을(를) 실어 둔다", (view.fn["repo"], view.fn["file"], no, val[:200]))
            self._went[k] = more, put, list(ks.ajar.values()) if not more else []
        return self._went[k]


    def _heeded(self, ks, f: dict, s: dict) -> bool:
        """그 확인의 답을 보고 돌려보내는 자리가 있는가. member, _ := store.Member(orgID, me) 로 찾아 담기만 하는 것은 확인이 아니다"""
        view, no = ks.eyes.get(s["fid"]), s["line"]
        while view is not None and view.fn["id"] != f["id"]:
            view, no = view.up, view.call["line"] if view.call is not None else view.fn["line"]
        b = view.body if view is not None else None
        if b is not None and (box := next((n for n in view._at(no, _IF) if b.leaves(b.split(n)[1])), None)) is not None and self._runs_on(f, b, b.split(box)[1]):
            ks.open({k: s[k] for k in ("repo", "file", "line", "code")}, f"앞에 선 {_title(f)} 이(가) 거절하는 답을 적고 나오기만 한다. gin 은 Abort 를 불러야 멈춰서 처리 함수가 그대로 돈다", box.end_point[0] + 1)
            return False
        if b is None or view._at(no, _IF | _RETURN | _SWITCH):         # if ok, err := can(id, me); !ok { return 403 }
            return b is not None
        names = {x.strip() for p in b.puts if p.node.start_point[0] < no <= p.node.end_point[0] + 1 for x in p.to.split(",")} - {"_", ""}
        stack = [b.node]
        while stack:
            n = stack.pop()
            stack += n.named_children
            if n.start_point[0] + 1 > no and n.type in _IF | _RETURN and names & {r for r, _m, _i in chains(b.t(b.split(n)[0] or n) if n.type in _IF else b.t(n))}:
                return True
            if n.start_point[0] + 1 > no and n.type in _CASE and (v := n.child_by_field_name("value")) is not None and n.parent.child_by_field_name("value") is None and names & {r for r, _m, _i in chains(b.t(v))}:
                return True                                  # switch { case err != nil: … case !mine: 404 default: next }
        return False


    def _runs_on(self, f: dict, b, yes, deep: int = 0) -> bool:
        """gin 의 미들웨어에서 이 가지가 답을 적기만 하고 Abort 는 부르지 않는가. 무엇을 하는지 모르는 부르기가 있으면 멈춘다고 본다"""
        gin = "gin" in (self.g.resolver.file_scope(f).get("imports") or {})
        box = [_name(p) for p, t in (f.get("param_types") or {}).items() if _last(t) == "Context"] if gin else []
        calls = [c for c in b.calls if yes.start_byte <= c.node.start_byte and c.node.end_byte <= yes.end_byte] if box else []
        said = False
        for c in calls:
            if c.recv == box[0]:
                if c.name.startswith("Abort"):
                    return False
                said = said or c.name in _TELLS
            elif any(b.t(x).strip() == box[0] for x in c.nodes):          # fail(c, err)
                own = [g for x in self.g._calls_by_caller.get(f["id"], ()) if x["line"] == c.line and x["name"] == c.name for e in self.g.fwd_by_call(f["id"]).get(self.la.nos.of(x), ()) if e["type"] == "call" and (g := self.g.funcs.get(e["dst"]))]
                if not own or deep > 2 or any(".Abort" in (self.g._fn_src(g) or "") or "panic(" in (self.g._fn_src(g) or "") or ".Abort" not in (self.g._fn_src(g) or "") and self._passes(g) for g in own):
                    return False
                said = True
        return said

    def _passes(self, g: dict) -> bool:
        """받은 *gin.Context 를 다시 다른 함수에 넘기는가. 거기서 멈출 수 있다"""
        ps = [_name(p) for p in g.get("params") or ()]
        return any((a.get("text") or "").strip() in ps[:1] for c in self.g._calls_by_caller.get(g["id"], ()) for a in c["args"])


def _title(f: dict) -> str:
    return f["file"].rpartition("/")[2] + ":" + str(f["line"])


def _person(name: str) -> bool:
    ws = [w for w in _words(name) if w not in ("ctx", "context", "key", "http", "get", "must", "have", "from", "current", "request", "req", "remote", "authenticated", "logged")]
    return bool(ws) and (kind("_".join(ws)) == "who" or ws[-1] in _WHOSE or ws[0] in _WHOSE and ws[-1] in ("id", "name", "info", "user"))


def _asks_for(t: str) -> bool:
    """주소나 물음표 뒤, 본문에서 읽는 글인가: c.Param("orgID") · r.URL.Query().Get("org"). 토큰을 그리로 받는 것은 로그인이다"""
    for n in _SENT:
        i = t.find(n + "(")
        if i >= 0 and (not i or not (t[i - 1].isalnum() or t[i - 1] == "_")) and not any(w in t[i:closing(t, i + len(n)) + 40].lower() for w in ("token", "jwt", "session", "ticket", "code", "signature")):
            return True
    return False


def _last(t: str) -> str:
    return str(t).rpartition(".")[2].lstrip("*")


def _pack(f: dict) -> str:
    return f["file"].rpartition("/")[0].rpartition("/")[2]


def _place(f: dict) -> tuple:
    return _pack(f), f["name"]


def _head(text: str, j: int) -> int:
    """text[j] 의 여는 괄호 앞에 적힌 부르기의 시작: c.Request().Context().Value( 의 c"""
    i = j
    while i:
        ch = text[i - 1]
        if ch.isalnum() or ch in "_.":
            i -= 1
        elif ch == ")" and text[i - 2:i - 1] == "(":
            i -= 2
        else:
            break
    return i
