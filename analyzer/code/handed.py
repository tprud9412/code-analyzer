"""앞의 코드가 알아내서 넘겨준 로그인한 사람의 값

요청이 보낸 값이 아니라 서버가 세션이나 토큰으로 알아낸 것이 들어오는 자리 넷을 본다.
  돌려주는 함수   const user = getAuthUser(req)                return { id: req.user.id, … }
  파라미터 표시   get(@GqlUser() user)                         createParamDecorator((_, ctx) => …req.user)
  감싼 함수       withTeam(async (req, { params, team }) => …)   감싼 함수가 세션으로 찾은 team 을 넘긴다
  앞에 선 가드    @UseGuards(TeamMemberGuard)                  요청의 teamId 를 로그인한 사람과 함께 확인하고, 아니면 돌려보낸다
이름이 아니라 본문을 읽어서 정한다: @GetUserLocale() 은 사람이 아니고, @BearerToken() 이 주는 것은 아직 확인하지 않은 값이다.
"""
from __future__ import annotations

from .keys import WHO, Keys, _depends, _name, _pairs, _split, _words, attached, kind, near, slot, taken
from .passes import STOPS
from .reqread import _word, chains, closing, family
from .samedata import _one

DEEP = 4
_JS = ("typescript", "tsx", "javascript")
_EMPTY = ("null", "undefined", "None", "nil", "false", "true", "False", "True", "", "{}", "[]", "()")
# 틀이 요청의 한 부분을 그대로 담아 주는 표시
_PLAIN = frozenset(("Param", "Params", "Query", "QueryParam", "QueryParams", "Body", "BodyParam", "RawBody", "Headers", "Header", "HeaderParam", "Req", "Request", "Res", "Response", "Args", "Arg", "Context", "Ctx", "Parent", "Root", "Info", "Session", "Ip",
                    "HostParam", "UploadedFile", "UploadedFiles", "Next", "Inject", "InjectRepository", "InjectModel", "InjectQueue", "InjectConnection", "InjectDataSource", "Optional", "Self", "Host", "MessageBody", "ConnectedSocket", "Payload", "Cookies",
                    "CookieParam", "PathParam", "PubSub", "State", "Attribute"))
# 정의를 볼 수 없는 표시(라이브러리 것): 이 말들을 떼고 남는 말이 모두 사람이어야 한다
_AROUND = frozenset(("current", "get", "req", "request", "gql", "graphql", "auth", "authenticated", "logged", "in", "login", "active", "my", "ws", "http", "rest", "api", "from", "jwt", "session", "signed", "id", "info", "ctx", "context"))
_PERSON = frozenset(WHO | {"me", "admin", "viewer", "identity", "principal"})
# 요청 객체에 처음부터 있는 것. 이 밖의 것은 앞의 코드가 달아 준 것이다: request.org, req.workspace
_SENT = frozenset(("headers", "header", "cookies", "signedCookies", "query", "params", "param", "body", "ip", "ips", "url", "originalUrl", "baseUrl", "method", "path", "hostname", "host", "protocol", "raw", "rawBody", "rawHeaders", "files", "file", "res",
                   "app", "route", "secure", "subdomains", "xhr", "get", "accepts", "is", "socket", "connection", "id", "log", "logger", "nextUrl", "geo", "json", "text", "formData", "locale", "lang", "t", "i18n", "signal", "server", "routeOptions"))
_SIDE = frozenset(("org", "organization", "organisation", "workspace", "team", "tenant", "company", "project", "shop", "store", "account", "user", "member", "auth", "session", "apikey", "key", "membership", "customer", "principal", "admin"))
_PROVES = ("verif", "decode", "authenticat", "introspect", "getuser", "finduser", "getsession", "currentuser")          # 이 말이 든 부르기가 돌려준 것을 요청에 채우면 로그인한 사람의 것이다
_TURNS = (":unauthorized", "401", "login_path", "login_url", "new_session", "sign_in", "authenticate")          # 로그인하지 않았다고 돌려보내는 말
_TOKENS = ("session[", "session.", "cookies", "token", "warden", "authorization", "jwt", "authenticate")
_ABSENT = ("nil?", "blank?", "present?", "unless ", "!@", " or ", "||")                                              # 없으면 돌려보내는지 묻는 줄
_NOISE = ("log", "debug", "info", "warn", "error", "trace", "emit", "push", "set", "add", "track", "capture", "publish", "send", "print")


def _through(assigns: dict, name: str, asked: list) -> bool:
    """세션이 있는지 묻고 그 세션의 사람을 담는다: ticket = authenticate_with_http_token {…}; return render(…, status: :unauthorized) if ticket.nil?; @current_rower = ticket.rower. 보낸 값으로 찾은 것이면 아니다"""
    for a in assigns.get("this." + name) or ():
        by = (a.get("text") or "").strip().split(".")[0].rstrip("&")
        if by.isidentifier() and (rows := assigns.get(by)) and not any("params" in (r.get("text") or "") for r in rows) and any(by.lower() in l for l in asked):
            return True
    return False


def words(name: str) -> list:
    return _words(name)


class Handed:
    def __init__(self, la):
        self.la, self.g = la, la.g
        self._seats = {}
        self._mine, self._gives, self._marks, self._gate, self._called, self._fills, self._cmps, self._wide, self._said, self._front = {}, {}, {}, {}, {}, {}, {}, {}, {}, {}
        self.deep, self._owners, self._lends, self._signed, self._lost = 0, None, {}, {}, {}

    @property
    def defs(self):
        return self.la.names.passes().defs

    @property
    def owners(self):
        if self._owners is None:
            from .owners import Owners                       # owners → conds → abuse → keys
            self._owners = Owners(self.la)
        return self._owners

    # ------------------------------------------------------------------ 함수 하나
    def _eye(self, fn: dict) -> Keys:
        """이 함수를 읽는 눈"""
        k = Keys(self.la, self.la.keys.principal)
        k.fam, k.at, k.sock = family(fn.get("lang") or ""), fn, k.socket_of(fn)
        return k

    def signed(self, repo: str) -> frozenset:
        """레일스에서 로그인한 사람을 담는 이름들: @current_patron = SessionLookup.patron_for(request); render(…, status: :unauthorized) if @current_patron.nil? · def current_driver = Driver.find_by(id: session[:driver_id]) · devise_for :patrons"""
        if repo not in self._signed:
            out = set()
            for f in self.g.funcs.values():
                if f["repo"] != repo or f["lang"] != "ruby":
                    continue
                own = [k[5:] for k in f.get("assigns") or {} if k.startswith("this.") and k[5:].isidentifier()]
                if not own and not f["name"].startswith("current_") or (f.get("end_line") or 0) - f["line"] > 40 or f["kind"] == "file":
                    continue
                low = (self.g._fn_src(f) or "").lower()
                if f["name"].startswith("current_") and f["name"][8:].isidentifier() and any(w in low for w in _TOKENS):
                    out.add(f["name"])
                elif any(w in low for w in _TURNS):
                    asked = [l for l in low.splitlines() if any(w in l for w in _ABSENT)]
                    out.update(x for x in own if any(("@" + x).lower() in l for l in asked) or _through(f["assigns"], x, asked))
            for c in self.g.calls:
                if c["name"] == "devise_for" and c["args"] and (f := self.g.funcs.get(c["caller"])) and f["repo"] == repo and (one := _one(str(c["args"][0].get("text") or "").strip(" :'\""))):
                    out.add("current_" + one)
            self._signed[repo] = frozenset(out)
        return self._signed[repo]

    def mine(self, fn: dict) -> frozenset:
        """이 함수에서 로그인한 사람의 값이 든 이름 (user · ctx.team)"""
        fid = fn["id"]
        if fid not in self._mine:
            self._mine[fid] = frozenset()                    # 서로 부르는 함수
            k, got = self._eye(fn), set()
            got |= k.given(fn)
            k._locals(fn, k.fam, {}, {}, got)
            self._mine[fid] = frozenset(got)
        return self._mine[fid]

    def seats(self, c: dict) -> frozenset:
        """C#: 넣어 받은 객체의 속성이 로그인한 사람을 돌려준다. me.Id ← class Person(IHttpContextAccessor http) { string Id => http.HttpContext!.User.FindFirstValue(…); }"""
        k = (c["repo"], c["file"], c["name"], c["line"])
        if k not in self._seats:
            self._seats[k] = self.sat(c["repo"], {**(c.get("fields") or {}), **{p: t for m in c["methods"] if (f := self.g.funcs.get(m)) and f["name"] in ("<init>", c["name"]) for p, t in (f.get("param_types") or {}).items()}}, c)
        return self._seats[k]

    def sat(self, repo: str, kinds: dict, but: dict | None = None) -> frozenset:
        """그 이름들(이름 → 타입) 가운데 로그인한 사람을 돌려주는 객체의 속성. 클래스가 넣어 받은 것이든 처리 함수가 바로 받은 것이든 같다: GetVisit(Guid id, CurrentPatient me) → me.Id"""
        g, out = self.g, set()
        for nm, t in kinds.items():
            own = g._class(repo, str(t or "").split("<")[0].strip("? ").rpartition(".")[2]) if str(t or "")[:1].isupper() else None
            for x in (own, *g.resolver.impls(own)) if own is not None and own is not but else ():
                out |= {f"{nm}.{p}" for p, said in (x.get("gives") or {}).items() if self.la.keys.principal(said) or attached(said, "csharp")}
        return frozenset(out)

    def me(self, fn: dict, text: str, more=()) -> bool:
        return self._eye(fn)._me(text, self.mine(fn).union(more))

    def gives(self, fn: dict) -> bool | frozenset:
        """이 함수가 돌려주는 것이 로그인한 사람의 값인가. 묶음의 일부만이면 그 칸 이름들"""
        fid = fn["id"]
        if fid in self._gives:
            return self._gives[fid]
        self._gives[fid] = False
        outs = [t for a in (fn.get("assigns") or {}).get("<return>") or [] if (t := (a.get("text") or "").strip().rstrip(";")) not in _EMPTY]
        if not outs or len(outs) > 12 or self.deep > DEEP:
            return False
        if says := self.lends(fn):                           # const actingFor = (req) => req.get("x-acting-for") || req.user.id
            self._gives[fid] = says == "me"
            return self._gives[fid]
        self.deep += 1
        try:
            got = [self._gave(fn, t) for t in outs]
        finally:
            self.deep -= 1
        if all(x is True for x in got):
            self._gives[fid] = True
        elif all(got):                                       # 어떤 때는 통째로, 어떤 때는 일부만: 언제나 그 사람의 것인 칸
            self._gives[fid] = frozenset.intersection(*[x for x in got if x is not True])
        return self._gives[fid]

    def lends(self, fn: dict) -> str:
        """요청에서 사람을 꺼내 줄 수도 있는 도우미가 돌려주는 것 → "sent" 요청이 적어 보낸 사람일 수 있다 · "me" 언제나 로그인한 사람이다 · "" 모른다 (instead)"""
        from .instead import _worth, helper                  # instead → conds → abuse → keys
        fid = fn["id"]
        if fid not in self._lends:
            self._lends[fid] = ""
            if _worth(self.g, fn):
                self._lends[fid] = helper(self._eye(fn), fn, set())[0]
        return self._lends[fid]

    def _gave(self, fn: dict, text: str) -> bool | frozenset:
        """돌려주거나 넘기는 식 하나. { user, params } 이면 [user]"""
        if text.startswith("{") and text.endswith("}"):
            ps = [(k, v) for k, v in _pairs(text) if k and not k.startswith("...")]
            got = frozenset(k for k, v in ps if self.me(fn, v))
            return True if got and len(got) == len(ps) else got
        return self.me(fn, _plainer(text))

    def called(self, fn: dict, a: dict) -> bool | frozenset:
        """const user = await getAuthUser(req): 이름에 담은 것이 부른 함수가 돌려준 로그인한 사람인가"""
        t = (a.get("text") or "").strip()
        t = t[6:].strip() if t.startswith("await ") else t
        i = t.find("(")
        if i <= 0 or not t.endswith(")") or not (head := t[:i].split("<")[0]).replace(".", "").replace("_", "").replace("$", "").replace("->", "").replace("::", "").replace("?", "").isalnum():
            return False
        k = (fn["id"], a.get("line"), head, a.get("part"))
        if k not in self._called:
            self._called[k] = False
            name, by = head.replace("->", ".").replace("::", ".").rpartition(".")[2], self.g.fwd_by_call(fn["id"])
            for c in self.g._calls_by_caller.get(fn["id"], ()):
                if c["name"] == name and c["line"] == a.get("line"):
                    to = [self.g.funcs[e["dst"]] for e in by.get(self.la.nos.of(c), ()) if e["type"] == "call" and e["dst"] in self.g.funcs]
                    got = [self.gives(f) for f in to[:3]]
                    if got and all(got):
                        some = [x for x in got if x is not True]
                        got = frozenset.intersection(*some) if some else True
                        self._called[k] = (a["part"] in got if a.get("part") else got) if got is not True else True
                    elif not to and fn.get("lang") in _JS and (kind(a.get("part") or "") == "who" or a.get("part") in ("session", "orgId", "orgRole")):
                        self._called[k] = bool({"auth", "session", "authenticate"}.intersection(words(head)))        # const { userId } = await auth() · 라이브러리가 확인해 준 것
                    break
        return self._called[k]

    def compares(self, fn: dict) -> list:
        """이 함수가 두 값을 견주는 자리들. 응답에 담으려고 견준 것(isMine: post.userId === user.id)은 막는 일이 아니다"""
        fid = fn["id"]
        if fid not in self._cmps:
            self._cmps[fid] = [x for x in compares(self.la.src.inside(fn), fn.get("lang") == "php", fn.get("lang") == "go") if ":" not in _outside(x[0]).replace("::", "") or "?" in x[3]]
        return self._cmps[fid]

    # ------------------------------------------------------------------ 파라미터 표시
    def mark(self, fn: dict, name: str) -> str | None:
        """@name 이 붙은 인자에 로그인한 사람이 들어오는가 → 채워 주는 함수의 번호 (라이브러리 것이면 ""). 아니면 None"""
        k = (fn["repo"], fn["file"], name)
        if k not in self._marks:
            self._marks[k] = None
            self._marks[k] = self._mark(fn, name) if name not in _PLAIN and fn.get("lang") in _JS else None
        return self._marks[k]

    def _mark(self, fn: dict, name: str) -> str | None:
        got = self.defs(fn["repo"], fn["file"], name)
        made = next((f for f in got if f.get("kind") == "born"), None)
        if made is None:
            fs = [f for f in got if f.get("has_body", True)]
            if not fs:                                       # 정의가 저장소에 없다
                w = [x for x in words(name) if x not in _AROUND]
                return "" if all(x in _PERSON for x in w) and (w or "user" in name.lower()) else None
            return next((f["id"] for f in fs if self.gives(f)), None)
        if not made["maker"].endswith("createParamDecorator"):
            return None
        inner = sorted((f for f in self.g.funcs_in_file(made["repo"], made["file"]) if made["line"] <= f["line"] <= made["line"] + 4 and f["name"].startswith("<callback:createParamDecorator")), key=lambda f: f["line"])[:1]
        said = _split(made["said"][made["said"].find("("):])[:1]
        inner = inner or (self.defs(made["repo"], made["file"], said[0]) if said and said[0].isidentifier() else [])[:1]
        return next((f["id"] for f in inner if self.gives(f) or self._attached(f)), None)

    def _attached(self, fn: dict) -> bool:
        """앞의 코드가 요청에 달아 둔 것을 꺼내 주는가: return request.org"""
        outs = [a.get("text") or "" for a in (fn.get("assigns") or {}).get("<return>") or [] if (a.get("text") or "").strip() not in _EMPTY]
        asks = {v for v, lst in (fn.get("assigns") or {}).items() for a in lst if "getRequest(" in (a.get("text") or "") or "getContext(" in (a.get("text") or "")} | {"req", "request"}
        bag = {v: a["text"].strip().rpartition(".")[2] for v, lst in (fn.get("assigns") or {}).items() for a in lst if v != "<return>" and (a.get("text") or "").strip().rpartition(".")[0] in asks}
        for t in map(_plainer, outs):
            on = [next((m for m, _v in mem if m not in ("req", "request", "raw")), "") if r in asks else bag.get(r, "") for r, mem, _i in chains(t) if r in asks or r in bag]
            if not on or any(not m or m in _SENT or not _SIDE.intersection(words(m)) for m in on):
                return False
        return bool(outs)

    # ------------------------------------------------------------------ 처리 함수가 받는 것
    def fills(self, fn: dict) -> list:
        """처리 함수의 인자 가운데 서버가 채워 준 로그인한 사람의 값 → [(채워 준 함수 또는 "", 이름)]. 묶음의 한 칸이면 ctx.team"""
        fid = fn["id"]
        if fid not in self._fills:
            self._fills[fid] = []
            if fn.get("lang") in _JS:
                annos = fn.get("param_annos") or []
                self._fills[fid] = [(by, _name(p)) for i, p in enumerate(fn.get("params") or []) for a in (annos[i] if i < len(annos) else ()) if (by := self.mark(fn, a)) is not None]
                e = self.g.entries.get(fid)
                if e and fn.get("params"):
                    self._fills[fid] += self._wrapped(fn, e)
        return self._fills[fid]

    def _wrapped(self, fn: dict, e: dict) -> list:
        """withTeam(async (req, { params, team }) => …): 감싼 함수가 부를 때 무엇을 넘기는가"""
        note, out = e.get("note") or "", []
        names = [fn["name"][10:-1]] if fn["name"].startswith("<callback:") else []
        names += [x.strip().split("(")[0] for x in note[5:].split(",")] if note.startswith("미들웨어:") else []
        for n in dict.fromkeys(names):
            for w in self.defs(fn["repo"], e.get("file") or fn["file"], n)[:2] if n.isidentifier() else ():
                out += [(w["id"], x) for x in self.hands(w, fn)] if w.get("kind") != "born" and w["id"] != fn["id"] else []
        return out

    def hands(self, w: dict, fn: dict) -> list:
        """감싼 함수 w 가 처리 함수를 부르며 넘기는 것 가운데 로그인한 사람의 것 → 처리 함수 안의 이름들"""
        ps, out = {y for p in w.get("params") or [] for y in ([nm for _k, nm in taken(p)] if p.lstrip().startswith("{") else [_name(p)])}, []
        inside = [w, *(f for f in self.g.funcs_in_file(w["repo"], w["file"]) if f["id"] != w["id"] and f["kind"] != "file" and w["line"] <= f["line"] and (f.get("end_line") or 0) <= (w.get("end_line") or 0))]
        for f in inside:
            for c in self.g._calls_by_caller.get(f["id"], ()):
                if c["recv"] or c["name"] not in ps:
                    continue
                more = frozenset().union(*(self.mine(x) for x in inside if x["line"] <= f["line"] and (x.get("end_line") or 0) >= (f.get("end_line") or 0)))       # 바깥 함수의 이름도 보인다
                for a, p in zip(c["args"], fn["params"]):
                    t = (a.get("text") or "").strip()
                    put = (f["assigns"].get(t) or [{}])[-1].get("text") or "" if t.isidentifier() else ""
                    t = put.strip() if put.strip().startswith("{") else t
                    if t.startswith("{"):
                        got = {k for k, v in _pairs(t) if k and self.me(f, v, more)}
                        out += [y for x, y in taken(p) if x in got] if p.lstrip().startswith("{") else [f"{_name(p)}.{k}" for k in sorted(got)]
                    elif t and self.me(f, t, more):
                        out += [y for _x, y in taken(p)] if p.lstrip().startswith("{") else [_name(p)]
        return list(dict.fromkeys(out))

    # ------------------------------------------------------------------ 앞에 선 가드 (NestJS)
    def gates(self, fn: dict) -> list:
        """이 기능 앞에 선 가드가 확인하는 것 → [(가드의 함수, 로그인한 사람과 함께 확인한 요청 값의 이름들, 역할을 견주는 줄 또는 None, 확인하는 줄)]"""
        e = self.g.entries.get(fn["id"]) or {}
        if fn.get("lang") not in _JS or e.get("framework") not in ("nestjs", "graphql"):
            return []
        c, out = self.la.cls_by_fid.get(fn["id"]), []
        worn = [*(fn.get("annotations") or []), *(x for cc in (self.g._chain_of(c) if c else []) for x in cc.get("annotations") or [])]
        names = [(str(n).strip().removeprefix("new ").split("(")[0], fn["file"]) for a in worn if a["name"] == "UseGuards" for n in a.get("args") or []] + (self._global(fn["repo"]) if e["framework"] == "nestjs" or any(
            a["name"] == "Resolver" for a in worn) else [])
        for n, file in dict.fromkeys(names):
            for f in self.defs(fn["repo"], file, n)[:2] if n.isidentifier() else ():
                if f.get("kind") != "born" and f["name"] in ("canActivate", "handleRequest", "validateRequest") and (got := self.checks(f)) and not self._unasked(f, fn, worn):
                    asked, role, at, key = got
                    if key and not self._wears(fn, worn, {key}):                       # 표시(@Permissions)가 붙은 기능만 확인한다
                        asked, at = frozenset(), None
                    if asked or role and not key:
                        out.append((f, asked, role, at))
                if f["id"] in self._lost and not any(x[0] is f and x[1] for x in out):
                    self.la.fronts.slack.setdefault(fn["id"], []).append(self._lost[f["id"]])
        return out

    # ------------------------------------------------------------------ 앞에서 채우거나 확인한 요청의 칸
    def front(self, fn: dict) -> dict:
        """이 기능 앞에서 도는 함수가 손댄 요청의 칸 → {이름: (로그인한 사람의 것인가, 어디에서, 무엇이 어떻게, (저장소, 파일, 줄, 글))}.
          req.body.userId = decoded.id            로그인한 사람의 값으로 채운다
          if (req.user.id !== req.params.id) …    로그인한 사람의 것인지 견주어 아니면 돌려보낸다
          if (memo.ownerId !== req.user.id) …     보낸 번호로 찾은 기록의 주인을 확인한다 (owners)
          req.plotNo = decoded.plotNo             토큰을 확인한 미들웨어가 요청에 달아 둔다. 보낸 칸이 아니라서 이름 앞에 점을 붙인다: .plotNo
        앱 전체에 걸려 이 주소 앞에서도 도는지 모르거나 무엇으로 채우는지 모르면 False: 보낸 값인지 아닌지 모른다"""
        repo, out = fn["repo"], {}
        if repo not in self._front:
            self._front[repo] = [(b.get("on"), got) for fid, b in sorted((self.g.before or {}).items()) if (f := self.g.funcs.get(fid)) and f["repo"] == repo and (got := self._boxed(f) if f["lang"] in ("java", "kotlin") else self._touches(f))]
        for on, got in self._front[repo]:
            for name, x in got.items() if on is None or fn["id"] in on else ():
                me = x[0] and (name[0] == "." or on is not None and on[fn["id"]])
                if name not in out or me:
                    out[name] = (me, *x[1:])
        e = self.g.entries.get(fn["id"]) or {}
        for name, (where, wide, f, no) in self.owners.of(fn).items():
            if not wide or e.get("method") in ("GET", "HEAD"):                         # 모두에게 연 기록이라도 고치는 것은 주인만이어야 한다
                out[name] = (True, where, f"앞에 선 {_said(f)} 이(가) 요청의 {name} 이(가) 로그인한 사람의 것인지 확인한다", (f["repo"], f["file"], no, self._line(f, no)))
        for t, file in [(str((a.get("kv") or {}).get("dependencies") or ""), fn["file"]) for a in fn.get("annotations") or ()] + list(e.get("mws") or ()) if fn["lang"] == "python" else ():          # dependencies=[Depends(same_user)]
            for f in (f for n in _depends(t) for f in self.defs(repo, file, n)[:1] if f.get("kind") != "born"):
                out.update({k: x for k, x in self._touches(f).items() if k not in out or x[0]})
        if fn["lang"] == "go":
            out.update(self.la.stash.front(fn))
            return out
        out.update({k: x for k, x in self.la.fronts.of(fn).items() if k not in out or not out[k][0]})
        for name, (me, no, said) in self.spoken(fn).items():
            out[name] = (me, "", f"{said.partition('(')[0]} 가 요청의 {name} 이(가) 로그인한 사람의 것인지 확인한다", (repo, fn["file"], no, said))
        return out

    @staticmethod
    def spoken(fn: dict) -> dict:
        """표시에 적은 말로 확인하는 인자 → {이름: (로그인한 사람의 것인지 보는가, 줄, 글)}: @PreAuthorize("#memberId == principal.id") · @PreAuthorize(value = "@guard.canModify(#appId)") · @CheckOwner(id = "#orderNo")"""
        out = {}
        for a in fn.get("annotations") or ():
            said, called = " ".join(map(str, (*(a.get("args") or ()), *(a.get("kv") or {}).values()))), set(words(a["name"]))
            for name, at in _spel(said).items() if called & _ALLOWS else ():
                me = ("==" in said or ".equals(" in said) and any(w in said for w in ("principal", "authentication")) or not called & {"pre", "post"} or _asked_of(said, at)
                out[name] = (me, a.get("line") or fn["line"], f"@{a['name']}({said})"[:200])
        return out

    def _boxed(self, f: dict) -> dict:
        """스프링에서 앞에 선 함수가 요청 묶음에 따로 담는 값: map.put("memberNo", session.getAttribute("memberNo")) · form.setMemberNo(user.getNo()). 어느 기능의 것에 담는지는 모른다"""
        out = {}
        for c in self.g._calls_by_caller.get(f["id"], ()):
            n, ts = c["name"], [(a.get("text") or "").strip() for a in c["args"]]
            key = ts[0].strip('"') if n == "put" and len(ts) == 2 and ts[0].startswith('"') else n[3:4].lower() + n[4:] if n.startswith("set") and len(ts) == 1 else ""
            if key.isidentifier():
                out[key] = (False, "", f"앞에 선 {_said(f)} 이(가) {key} 을(를) 담는다", (f["repo"], f["file"], c["line"], (c.get("code") or "").strip()))
        return out

    def _touches(self, f: dict) -> dict:
        out, more, known, last = {}, frozenset(), set(), f.get("end_line") or f["line"]
        xs = [f, *sorted((y for y in self.g.funcs_in_file(f["repo"], f["file"]) if y["id"] != f["id"] and y["kind"] != "file" and f["line"] <= y["line"] and (y.get("end_line") or y["line"]) <= last), key=lambda y: y["line"])]
        knows = f["lang"] in _JS and any(w in c["name"].lower() for x in xs for c in self.g._calls_by_caller.get(x["id"], ()) for w in _PROVES)
        for x in xs:
            calls, k = self.g._calls_by_caller.get(x["id"], ()), self._eye(x)
            for v, a in ((v, a) for v, lst in (x.get("assigns") or {}).items() if knows and v.partition(".")[0] in ("req", "request") for a in lst):
                m, t = v.partition(".")[2], (a.get("text") or "").strip()
                if m.isidentifier() and m not in _SENT and "." in t and all(w.isidentifier() for w in t.replace("?.", ".").split(".")) and not any(k._parts(t, k.fam, {}, {})):
                    out["." + m] = (True, "", f"앞에 선 {_said(f)} 이(가) 요청에 로그인한 사람의 {m} 을(를) 달아 둔다", (f["repo"], f["file"], a.get("line") or x["line"], self._line(f, a.get("line") or x["line"])))
            puts = [(v, a.get("text") or "", a.get("line") or x["line"]) for v, lst in (x.get("assigns") or {}).items() if "." in v or "[" in v for a in lst if slot(v, k.fam)[0]]
            puts += [(f"request.{key}", v, c["line"]) for c in calls if k.fam == "php" and c["name"] in ("merge", "replace", "add") and (c["recv"] or "").lstrip("$").startswith("request") and c["args"] for key, v in _pairs(c["args"][0].get("text") or "")]
            sides, any_ = self.compares(x), k.fam == "ruby"              # 루비의 params 는 주소와 본문을 가리지 않는다
            if not puts and not sides:
                more |= self.mine(x) if x is f else frozenset()
                continue
            more |= self.mine(x)                             # 안쪽 콜백에서도 바깥 이름이 보인다
            asks = {_name(p): (_name(p), "") for p in x.get("params") or () if x["lang"] == "python" and not _depends(str((x.get("param_defaults") or {}).get(p) or "") + str((x.get("param_types") or {}).get(p) or ""))}          # Depends 로 도는 함수
            known |= {v for v, lst in (x.get("assigns") or {}).items() if v.isidentifier() for a in lst if any(w in c["name"].lower() for c in a.get("calls") or () for w in _PROVES)}
            for v, t, no in puts:
                name, where = slot(v, k.fam) if not any_ else (slot(v, k.fam)[0], "")
                if name in (x[0] for x in k._parts(t, k.fam, {}, {})[0]):              # req.body.userId = String(req.body.userId)
                    continue
                me = (k._me(t, more) or any(r in known for r, _m, _i in chains(t))) and out.get(name, (True,))[0]          # const t = jwt.verify(token, key); req.body.userId = t.id
                out[name] = (me, where, f"앞에 선 {_said(f)} 이(가) 요청의 {name} 을(를) 로그인한 사람의 값으로 채운다", (f["repo"], f["file"], no, self._line(f, no)))
            for a, b, no, line in sides:
                if line.lstrip("} ").startswith(("if", "else if", "elif", "unless", "return", "abort", "throw")) or STOPS.search(line):
                    for one, two in ((a, b), (b, a)):
                        for name, _p, where, _at in k._parts(two, k.fam, {}, asks)[0] if k._me(one, more) else ():
                            if name and name not in out:
                                out[name] = (True, where if not any_ else "", f"앞에 선 {_said(f)} 이(가) 요청의 {name} 이(가) 로그인한 사람의 것인지 확인한다", (f["repo"], f["file"], no, line))
        return out

    def _line(self, f: dict, no: int) -> str:
        ls = self.la.src.lines(f["repo"], f["file"]) or []
        return ls[no - 1].strip() if 0 < no <= len(ls) else ""

    def _global(self, repo: str) -> list:
        """앱 전체에 건 가드: { provide: APP_GUARD, useClass: PermissionGuard } → [(이름, 적은 파일)]"""
        if repo not in self._wide:
            self._wide[repo] = []
            for fid in (x for (r, _f), x in self.g.file_scope.items() if r == repo):
                fn = self.g.funcs.get(fid) or {}
                if fn.get("lang") not in _JS or "APP_GUARD" not in (fn.get("imports") or {}):
                    continue
                t = "\n".join(self.g._file_lines(repo, fn["file"]) or [])
                for w in ("useClass", "useExisting"):
                    i = t.find(w)
                    while i >= 0:
                        n = t[i + len(w):i + len(w) + 80].lstrip(" :\n\t").split(",")[0].split("}")[0].strip()
                        if n.isidentifier() and "APP_GUARD" in t[max(0, i - 60):i]:
                            self._wide[repo].append((n, fn["file"]))
                        i = t.find(w, i + 1)
        return self._wide[repo]

    def checks(self, f: dict) -> tuple | None:
        """가드 하나 → (함께 확인한 요청 값의 이름들, 역할을 견주는 (줄, 글), 함께 확인하는 줄, 붙어 있어야 확인하는 표시의 열쇠)"""
        fid = f["id"]
        if fid not in self._gate:
            self._gate[fid] = None
            fs = [f]
            for x in fs:                                     # 같은 클래스에 나눠 적은 것: this.isMember(teamId, user)
                fs += [y for e in self.g.fwd.get(x["id"], ()) if e["type"] == "call" and (y := self.g.funcs.get(e["dst"])) and y["file"] == f["file"] and y.get("has_body", True) and all(y is not z for z in fs)] if len(fs) < 24 else []
            src = " ".join(l for x in fs for _n, l in self.la.src.inside(x))
            says = [(a.get("text") or "").strip() for a in (f.get("assigns") or {}).get("<return>") or []]
            if "throw" in src or any(t not in ("true", "") for t in says):                 # 돌려보낼 수 있는 가드만
                asked, role, at, key = set(), None, None, ""
                for x in fs:
                    got, line, by = self._both(x)
                    if got and (not by or not asked):
                        asked, at, key = (asked if not key or by else set()) | got, line if key and not by else at or line, by
                    role = role or self._role(x)
                self._gate[fid] = (frozenset(asked), role, at, key) if asked or role else None
        return self._gate[fid]

    def _sent(self, fn: dict) -> set:
        """이 함수가 돌려주는 요청의 값: return req.params.baseId || req.params.tableId"""
        k = self._eye(fn)
        return {x[0] for a in (fn.get("assigns") or {}).get("<return>") or [] for x in k._parts(a.get("text") or "", k.fam, {}, {})[0] if x[0]}

    def _both(self, fn: dict) -> tuple:
        """요청의 번호(또는 그 번호로 찾은 것)와 로그인한 사람(또는 이 기능에 필요하다고 붙여 둔 권한)을 한 자리에서 쓰는가 → (번호 이름들, (줄, 글), 권한을 붙인 표시의 열쇠)"""
        k, mine, sent, need = self._eye(fn), self.mine(fn), {}, {}
        flat = sorted(((a.get("line") or 0, v, a) for v, lst in (fn.get("assigns") or {}).items() if v != "<return>" for a in lst), key=lambda x: (x[0], x[1]))
        own = {c["name"]: got for c in self.g._calls_by_caller.get(fn["id"], ()) if (c["recv"] or "") == "this" for e in self.g.fwd_by_call(fn["id"]).get(self.la.nos.of(c), ())
               if e["type"] == "call" and (t := self.g.funcs.get(e["dst"])) and t["file"] == fn["file"] and (got := self._sent(t))}
        for v, lst in (fn.get("assigns") or {}).items():
            for a in lst:
                t = a.get("text") or ""
                if "eflector.get" in t and "(" in t:
                    need[v] = t[t.index("(") + 1:].split(",")[0].strip().strip("'\"()")

        def asks(t: str) -> set:
            labels, _whole = k._parts(t, k.fam, {}, {})
            return {x[0] for x in labels if x[0]} | {n for r, m, _i in chains(t) for n in (sent.get(r) or (m and r == "this" and own.get(m[0][0])) or ())}
        for _line, v, a in flat:
            t = a.get("text") or ""
            if a.get("part") and ("getArgs" in t or k._parts(t, k.fam, {}, {})[1]):            # const { teamId } = request.params · ctx.getArgs()
                sent[v] = {a["part"]}
            elif v not in mine and (got := asks(t)):
                sent[v] = got
        out, at, key = set(), None, ""
        for c in self.g._calls_by_caller.get(fn["id"], ()):
            if c["name"].lower().startswith(_NOISE) or c.get("kind") == "new":
                continue
            ts = [c["recv"] or "", *(a.get("text") or "" for a in c["args"])]
            got = {n for t in ts for n in asks(t)}
            me = got and any(k._me(t, mine) for t in ts)
            if me and self._unheard(k, fn, c, mine):
                continue
            by = "" if me or not got else next((need[r] for t in ts for r, _m, _i in chains(t) if r in need), "")
            if me or by and not out:
                out, at, key = (out if not key else set()) | got, at if at and not key else (c["line"], (c.get("code") or "").strip()), by
        for a, b, no, line in self.compares(fn):
            for x, y in ((a, b), (b, a)):
                if (got := asks(y)) and k._me(x, mine):
                    out, at, key = (out if not key else set()) | got, at if at and not key else (no, line), ""
        return out, at, key

    def _unheard(self, k, fn: dict, c: dict, mine: set) -> bool:
        """비동기로 찾은 것을 기다리지 않고 있는지 없는지만 묻는가. 그러면 이 부르기는 확인이 아니다"""
        from .whose import View                              # whose → handed
        if k.fam != "js":
            return False
        view = View(k, fn, {}, set(mine))
        at = view.spot(c) if view.body is not None else ()
        to = [t for e in self.g.fwd_by_call(fn["id"]).get(self.la.nos.of(c), ()) if e["type"] == "call" and (t := self.g.funcs.get(e["dst"]))] if len(at) == 1 else ()
        if any(view._forgot(at[0], View(k, t, {}, set()), False) for t in to) or not to and view.hasty(c):
            self._lost[fn["id"]] = {"repo": fn["repo"], "file": fn["file"], "line": c["line"], "code": (c.get("code") or "").strip()[:200], "top": c["line"], "end": c["line"],
                                    "why": f"앞에 선 {_said(fn)} 이(가) 비동기로 확인하는 {c['name']}() 를 기다리지(await) 않는다. 약속은 늘 있는 값이라 결과와 상관없이 지나간다"}
            return True
        return False

    def _role(self, fn: dict) -> tuple | None:
        """로그인한 사람의 역할을 견주어 돌려보내는 줄"""
        from .logic import _ONLY_ADMIN, _ROLES, _name_words
        body = list(self.la.src.inside(fn))
        for i, (no, l) in enumerate(body):
            w = _name_words(l)
            if (_ONLY_ADMIN.intersection(w) or _ROLES.intersection(w) and any(x in l for x in ("==", "!=", ".includes(", ".some(", ".has(", ".every("))) and \
                    ({"if", "return"}.intersection(w) or "?" in l) and STOPS.search(" ".join(x for _n, x in body[i:]) + (" throw" if "return" in w and "true" not in w else "")):
                return no, l.strip()
        return None

    def _wears(self, fn: dict, worn: list, keys: set) -> bool:
        """이 기능(이나 클래스)에 그 열쇠를 다는 표시가 붙어 있는가: @Permissions('x') → SetMetadata(PERMISSIONS_KEY, …)"""
        for a in worn:
            if a["name"] in keys or a["name"] == "SetMetadata" and str((a.get("args") or [""])[0]).strip("'\"") in keys:
                return True
            k = (fn["repo"], fn["file"], a["name"])
            if k not in self._said:
                top = self.g.funcs.get(self.g.file_scope.get((fn["repo"], fn["file"])) or "") or {}
                got = self.g.resolver.imported.expr(top, [a["name"]]) if top else None
                self._said[k] = " ".join([got[1] if got else "", *(l for f in self.defs(fn["repo"], fn["file"], a["name"])[:2] if f.get("kind") != "born" for _n, l in self.la.src.inside(f))])
            if any(x in self._said[k] for x in keys):
                return True
        return False

    def _unasked(self, guard: dict, fn: dict, worn: list) -> bool:
        """표시가 없으면 확인하지 않는 가드인데 이 기능에 그 표시가 없는가: const roles = reflector.get('roles', …); if (!roles) return true"""
        keys = {(x["args"][0].get("text") or "").strip().strip("'\"") for x in self.g._calls_by_caller.get(guard["id"], ()) if "eflector" in (x["recv"] or "") and x["args"]}
        src = "\n".join(l for _n, l in self.la.src.inside(guard))
        return bool(keys) and bool(self.la._FAILOPEN_RE.search(src)) and not self._wears(fn, worn, keys)


def _said(f: dict) -> str:
    return f"{f['cls']}.{f['name']}" if f.get("cls") else f["name"]


# 들여보내도 되는지 보는 표시의 이름에 드는 말. 한 번만 받기(@RepeatSubmit) · 기록(@Log) · 저장해 두기(@Cacheable) 도 번호를 받지만 누구의 것인지는 보지 않는다
_ALLOWS = frozenset(("authorize", "authorized", "permission", "permissions", "permit", "owner", "own", "owns", "member", "belongs"))


def _spel(said: str) -> dict:
    """#req.memberId == principal.id → {memberId: [0]} · hasPermission(#id, 'read') → {id: [14]}: 이름과 적힌 자리들"""
    out, i = {}, said.find("#")
    while i >= 0:
        j = _word(said, i + 1)
        while said[j:j + 1] == "." and (e := _word(said, j + 1)) > j + 1 and said[e:e + 1] != "(":
            j = e
        if name := said[i + 1:j].rpartition(".")[2]:
            out.setdefault(name, []).append(i)
        i = said.find("#", i + 1)
    return out


def _asked_of(said: str, at: list) -> bool:
    """그 자리에 적힌 번호를 넘겨 권한을 묻는가: hasPermission(#id, 'Order', 'read') · @guard.canModify(#appId, #env)"""
    from .owners import _ASKS                                # owners → keys
    for i in at:
        d, j = 0, i
        while j and d < 1:
            j -= 1
            d += (said[j] == "(") - (said[j] == ")")
        k = j
        while k and (said[k - 1].isalnum() or said[k - 1] == "_"):
            k -= 1
        if d == 1 and _ASKS.intersection(words(said[k:j])):
            return True
    return False


def _plainer(t: str) -> str:
    """GqlExecutionContext.create(ctx).getContext().req.user → req.req.user"""
    for w in (".getRequest", ".getContext"):
        i = t.rfind(w)
        j = t.find("(", i) if i > 0 else -1
        if j > 0 and t[(z := closing(t, j)) + 1:z + 2] in (".", "[", "?", "!"):
            return "req" + t[z + 1:]
    return t


_OPS = ("!==", "===", "!=", "==")
_EDGE = frozenset(",;{}?&|=<>!\n")                          # 괄호는 짝이 맞지 않을 때만 끝이다: post.author.toString() 의 ( 에서 끊지 않는다
_JOINS = (" and ", " or ")                                   # 파이썬 · 루비 · PHP 의 && 와 ||


def compares(rows, php: bool = False, go: bool = False) -> list:
    """견주는 자리마다 (왼쪽, 오른쪽, 줄, 글). 오른쪽을 다음 줄에 적은 것까지 본다. php: -> 가 칸을 가리키는가. 자바에서는 x -> x.id 의 화살표다"""
    rows, out = list(rows), []
    for i, (no, l) in enumerate(rows):
        if ("quals(" in l or "EqualFold(" in l) and not l.lstrip().startswith(("//", "*")):
            out += [(a, b, no, l.strip()) for a, op, b in _equals(l) if go and op == "!=" and _leaves(l, rows[i + 1:i + 16]) or _guards(l, op, [x for _n, x in rows[i + 1:i + 12]])]
        if "==" not in l and "!=" not in l or l.lstrip().startswith(("//", "*", "#")):
            continue
        at = 0
        while (hit := min(((j, o) for o in _OPS if (j := l.find(o, at)) >= 0), key=lambda x: (x[0], -len(x[1])), default=None)):
            j, o = hit
            left, right = _tail(l[:j], php), l[j + len(o):].strip()
            if not right and i + 1 < len(rows):
                right = rows[i + 1][1].strip()
            if not left and i:                               # 연산자가 줄 앞에 온 것
                left = _tail(rows[i - 1][1], php)
            if go and o == "!=" and _leaves(l, rows[i + 1:i + 16]) or _guards(l, o, [x for _n, x in rows[i + 1:i + 12]]):
                out.append((left, _head(right, php), no, l.strip()))
            at = j + len(o)
    return out


def _equals(l: str) -> list:
    """!memo.getOwnerId().equals(me) · Objects.equals(memo.getOwnerId(), me) → [(왼쪽, 연산자, 오른쪽)]"""
    out, i = [], 0
    while (i := l.find("EqualFold(", i)) >= 0:               # Go: strings.EqualFold(a, b)
        i += 10
        said = _split(l[i - 1:closing(l, i - 1) + 1])
        if len(said) == 2:
            out.append((said[0], "!=" if l[:i].replace("strings.", "").rstrip().endswith("!EqualFold(") else "==", said[1]))
    i = 0
    while (i := l.find("quals(", i)) >= 0:
        j, i = l.rfind(".", 0, i), i + 6
        if l[j + 1:i] not in ("equals(", "Equals("):
            continue
        left, said = _tail(l[:j]), _split(l[i - 1:closing(l, i - 1) + 1])
        no = "!=" if l[:j][:-len(left) or None].rstrip().endswith("!") else "=="
        if len(said) > 1 and said[-1].startswith("StringComparison."):          # C#: 대소문자를 가리는지
            said.pop()
        if len(said) == 1 and left:
            out.append((left, no, said[0]))
        elif len(said) == 2 and (left[:1].isupper() or left in ("string", "object")):
            out.append((said[0], no, said[1]))
    return out


_BAD = frozenset(("left", "err", "error", "fail", "failure", "failed", "invalid", "denied", "forbidden", "conflict", "cannot", "badrequest", "reject"))


def _guards(line: str, op: str, after: list) -> bool:
    """남의 것이면 돌려보내는 비교인가. if (approverId === user.id) throw … 는 제 것을 막는 것이고, if (order.assignee !== user.id) notify() 는 아무도 막지 않는다"""
    s = line.strip().lstrip("} ").removeprefix("else ").lstrip()
    if not s.startswith("if") or any(x in s for x in ("!(", "! (", "||")):
        return True
    if s[2:].lstrip()[:1] == "(":
        near = " ".join([s, *after])
        first = near[closing(near, near.find("(")) + 1:]
    else:                                                    # Python · Go · Ruby: if entry.user_id != me.id:
        first = s[max(s.rfind(": "), s.rfind("{ ")) + 2:] if ": " in s or "{ " in s else next((x for x in after if x.strip()), "")
    first = first.strip().lstrip("{ ").split(";")[0][:240]
    first = _past_notes(line, after) if _LOGS.intersection(_words(first.split("(")[0])) and not STOPS.search(first) else first
    stops = bool(STOPS.search(first)) and not first.startswith("return true") or first.startswith("return") and bool(_BAD.intersection(_words(first[:80])))
    return stops or first.startswith("return") if op[0] == "!" else not stops


_LOGS = frozenset(("log", "logger", "logging", "logs", "slog", "console", "audit", "metrics", "print", "println", "notice"))


def _past_notes(line: str, after: list) -> str:
    """이 if 의 묶음에서 기록만 남기는 줄들을 지나 처음 나오는 문장. 묶음은 들여쓰기로 안다"""
    tab, held = len(line) - len(line.lstrip()), ""
    for x in after:
        if not x.strip():
            continue
        if not held and len(x) - len(x.lstrip()) <= tab:
            return ""
        held = f"{held} {x.strip()}".lstrip()
        if held.count("(") > held.count(")"):
            continue
        if not _LOGS.intersection(_words(held.split("(")[0])):
            return held.split(";")[0][:240]
        held = ""
    return ""


def _leaves(line: str, after: list) -> bool:
    """Go: 이 if 의 블록이 돌아가는가. 답을 먼저 적고 몇 줄 뒤에 return 을 적는다. gofmt 가 맞춰 둔 들여쓰기로 블록의 끝을 안다"""
    tab = line[:len(line) - len(line.lstrip())]
    if not line.lstrip().startswith("if ") or not line.rstrip().endswith("{"):
        return False
    for _no, x in after:
        if x.startswith(tab + "}"):
            return False
        if x.startswith((tab + "\treturn", tab + "\tpanic(")):
            return True
    return False


def _outside(t: str) -> str:
    """괄호 밖의 글자만: (await find({ where: { id } })).ownerId → ().ownerId"""
    d, out = 0, ""
    for ch in t:
        d -= ch in ")]}"
        out += ch if d <= 0 else ""
        d += ch in "([{"
    return out


def _tail(t: str, php: bool = False) -> str:
    """식의 끝에 있는 한 덩이: if (!x && post.author.id → post.author.id"""
    d, i = 0, len(t)
    while i > 0:
        ch = t[i - 1]
        if php and t[i - 2:i] == "->":
            i -= 2
            continue
        d += (ch in ")]") - (ch in "([")
        if d < 0 or not d and (ch in _EDGE and not (ch == "?" and (t[i:i + 1] == "." or t[i:i + 2] == "->")) or t.endswith(_JOINS, 0, i)):
            break
        i -= 1
    return t[i:].rpartition(" if ")[2].rpartition(" unless ")[2].strip().removeprefix("return ").strip()          # head :forbidden if a.id != b.id


def _head(t: str, php: bool = False) -> str:
    """식의 앞에 있는 한 덩이: ctx.user.id) { → ctx.user.id"""
    d, i = 0, 0
    while i < len(t):
        ch = t[i]
        if php and t[i:i + 2] == "->":
            i += 2
            continue
        d += (ch in "([") - (ch in ")]")
        if d < 0 or not d and (ch in _EDGE and not (ch == "?" and (t[i + 1:i + 2] == "." or t[i + 1:i + 3] == "->")) or t.startswith(_JOINS, i)):
            break
        i += 1
    return t[:i].strip()
