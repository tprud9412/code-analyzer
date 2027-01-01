"""처리 함수 앞에서 틀이 부르는 확인을 찾아, 처리 함수와 똑같이 읽는다

'이것은 본인 것인가' 를 적는 자리가 틀마다 정해져 있다. 여기서는 그 자리와 걸리는 주소만 찾는다. 읽고 판단하는 것은 keys 가 한다.
  NestJS     @Param('tripId', OwnedTripPipe) trip            transform(value)
  스프링     addInterceptor(x).addPathPatterns("/a/**")       preHandle(request, …)
  라라벨     Route::bind('form', fn ($value) => …)            resolveRouteBinding($value)
  ASP.NET    [Authorize(Policy = "RouteOwner")]               HandleRequirementAsync(…) · 필터 표시
  레일스     before_action :keeper_only
  정책       can:update,boat · authorizeResource(Boat::class) · load_and_authorize_resource · before_action -> { authorize @boat }
  FastAPI    item = Depends(owned_item)
모델에 걸어 둔 조건은 그 모델을 찾는 모든 질의에 붙는다: 라라벨의 전역 스코프 · EF Core 의 HasQueryFilter · 레일스의 default_scope
"""
from __future__ import annotations

from . import anyteam
from .anon import _BINARY, _CALL, _DEFINE, _IF, _LAMBDA, _RETURN
from .conds import _SAYS, picks_of
from .keys import Keys, _depends, _name, _split
from .reqread import as_names, asked_by_name, chains, closing
from .samedata import _one
from .whose import ways

_JS = ("typescript", "tsx", "javascript")
_YES = frozenset(("preHandle", "canActivate", "test_func", "has_permission", "authorize", "isAccessAllowed"))          # 참을 돌려주면 지나간다
_FILTERS = ("OnActionExecutionAsync", "OnActionExecuting", "OnAuthorizationAsync", "OnAuthorization", "OnResourceExecutionAsync", "OnResourceExecuting")
_ONWARD = frozenset(("next", "call_next", "proceed", "dofilter", "filter", "invoke", "func", "f", "fn", "view_func", "view", "handler", "dispatch"))
_LOADS = ("load_and_authorize_resource", "authorize_resource")
_CHOSEN = ("params[", "params.", "request.headers", "request.query", "request.format", "request.xhr", "request.referer", "cookies[")          # 요청이 고르는 값
_NOTHING = ("false", "null", "none", "nil", "undefined", "")
_WIDE = ("IgnoreQueryFilters", "withoutGlobalScope", "newQueryWithoutScope", "unscoped", "without_tenant")          # 모델에 걸어 둔 조건을 떼고 찾는다
_ACTIONS = ("show", "edit", "update", "destroy")             # authorizeResource 가 거는 자원 기능
_STAFF = ("admin", "superuser", "staff")
_HARMLESS = ("options", "instanceof", *_STAFF, "role", "handlermethod", "runninginconsole")          # 확인 없이 지나가도 되는 때
_THROWING = ("findorfail", "firstorfail", "soleorfail", "sole(", "orelsethrow", "orthrow(", "get_object_or_404", "get_or_404", "first_or_404", "find_by!", "one_or_404", "getorfail", "singleasync(", "firstasync(", ".single(", ".first(")


class Fronts:
    def __init__(self, la):
        self.la, self.g = la, la.g
        self._of, self._went, self._lim, self._bound, self._pol, self._ahead = {}, {}, {}, {}, {}, None
        self._rec, self._did = {}, {}                        # 기능 → {앞에서 찾아 둔 이름: 번호들} · [앞에서 대신 한 일]
        self.slack = {}                                      # 기능 → 앞에서 확인하기는 하는데 요청이 건너뛸 수 있는 자리
        self._sets = {}                                      # 저장소 → {EF 의 자료 이름: 모델}
        self._only = {}                                      # 앞의 함수 → 관리자만 지나가게 하는 줄

    def of(self, fn: dict) -> dict:
        """이 주소 앞에서 로그인한 사람의 것인지 확인한 요청의 이름 → (참, "path", 말, 자리). handed.front 와 같은 꼴"""
        fid = fn["id"]
        if fid not in self._of:
            from .logic import path_vars                     # logic → fronts
            self._of[fid] = {}                               # 앞의 함수를 읽다가 다시 물을 수 있다
            names, out = tuple(dict.fromkeys(path_vars((self.g.entries.get(fid) or {}).get("path") or ""))), {}
            rows = self._rows(fn, names) if names and fn.get("lang") != "go" else []
            rec, did = {}, {}
            for _ in range(2 if fn.get("lang") == "ruby" and len(rows) > 1 else 1):          # before_action 하나가 찾아 둔 @hive 를 다른 것이 확인한다
                for f, binds, how, into in rows:
                    got, found, took = self._read(f, binds, names, "end" if how == "skip" else how, rec)
                    rec = {**rec, **found}
                    if how == "skip" and got:
                        self.slack[fid] = [{"repo": at[0], "file": at[1], "line": at[2], "code": at[3], "top": at[2], "end": at[2],
                                            "why": f"앞에 선 {_said(f)} 을(를) 요청이 보낸 값에 따라 건너뛴다({self._skipped(fn, f['name'])})"} for _say, at in list(got.values())[:1]]
                        got = {}
                    if into and into[0] in took:             # recipe: Recipe = Depends(my_recipe) · @Param('albumId', AlbumPipe) album
                        rec[into[1]] = {into[0]}
                        did.setdefault(into[0], (into[0], "path", into[1], f, took[into[0]]))
                    for v, ns in found.items():
                        did.update({n: (n, "path", "@" + v, f, took[n]) for n in sorted(ns) if n in took and n not in did})
                    for n, x in got.items():
                        out.setdefault(n, (True, "path", *x))
                        if into and into[0] == n:
                            out.setdefault(into[1], (True, "path", *x))
            for p, t in (fn.get("param_types") or {}).items() if fn.get("lang") == "php" else ():          # show(Template $template): 모델에 걸어 둔 조건은 주소의 번호로 찾아 줄 때도 붙는다
                if p in names and p not in out and (at := self.limits(fn["repo"], str(t))):
                    out[p] = (True, "path", *at)
            for n, x in [*self._ruled(fn, names, rec).items(), *((n, x[2:]) for n, x in self._echoed(fn, names).items())] if names else ():
                out.setdefault(n, (True, "path", *x))
            for n, x in self._nested(fn, names, out).items() if fn.get("lang") == "php" and len(names) > 1 and out else ():
                out.setdefault(n, (True, "path", *x))
            self._of[fid], self._rec[fid], self._did[fid] = out, rec, [did[n] for n in sorted(did) if n not in out]
        return self._of[fid]

    def found(self, fn: dict) -> dict:
        """앞의 함수가 주소의 번호로 찾아 이 함수에 넘긴 기록의 이름 → 그 번호들"""
        self.of(fn)
        return self._rec.get(fn["id"]) or {}

    def stead(self, fn: dict) -> list:
        """앞의 함수가 대신 찾아 온 기록. 누구의 것인지 확인한 번호의 것은 뺀다 → [(번호, 어디에서, 담은 이름, 앞의 함수, 줄)] (owners.stead 와 같은 꼴)"""
        self.of(fn)
        return self._did.get(fn["id"]) or []

    def staff(self, fn: dict) -> tuple:
        """앞에 선 함수가 관리자만 지나가게 하는가: if not user.is_superuser and not user.groups.filter(name=ADMIN_GROUP).exists(): return 403 → (말, 저장소, 파일, 줄, 글)"""
        for f, no, _free in self._who_passes(fn):
            if no:
                return f"앞에 선 {_said(f)} 이(가) 관리자만 지나가게 한다", f["repo"], f["file"], no, self._line(f, no)
        return ()

    def anyone(self, fn: dict) -> set:
        """앞에 선 함수 가운데 로그인만 하면 지나가는 것의 이름: if not user.is_authenticated and not user.is_staff: return 403. 이름에 staff 가 들어도 역할은 보지 않는다"""
        return {n for f, _no, free in self._who_passes(fn) if free
                for n in (f["name"], *(x["name"] for x in self.g.funcs_in_file(f["repo"], f["file"]) if x["kind"] != "file" and x["line"] <= f["line"] and (x.get("end_line") or x["line"]) >= (f.get("end_line") or f["line"])))}

    def _who_passes(self, fn: dict):
        """앞에 선 함수마다 → (함수, 관리자만 지나가게 하는 줄, 로그인만 하면 지나가는가)"""
        for f, _binds, how, _into in self._rows(fn, ()) if fn.get("lang") not in (*_JS, "go") else ():
            if f["id"] not in self._only:
                self._only[f["id"]] = 0, False
                ks = Keys(self.la, self.la.keys.principal)
                ks.gate = True
                ks.of(f["id"], [], rec={})
                view = ks.eyes.get(f["id"])
                ways = self._ways(view, view.body, how, False) if view is not None and view.body is not None else []
                at = [next((x.line for x in needs if self._by_staff(view.body, x)), 0) for _p, needs in ways]
                self._only[f["id"]] = at[0] if at and all(at) else 0, any(needs and all(self._logged(view.body, x) for x in needs) for _p, needs in ways)
            yield f, *self._only[f["id"]]

    @staticmethod
    def _by_staff(b, x) -> bool:
        """이 조건이 그렇게 되는 길이 모두 관리자인가"""
        return all(want == ("!=" not in (t := b.t(n).lower())) and any(w in t for w in _STAFF) and not any(w in t for w in ("path", "url", "route")) and not anyteam.role_only(b.t(n)) for n, want in ways(b, x.node, x.want))

    @staticmethod
    def _logged(b, x) -> bool:
        """로그인만 하면 이 조건을 맞출 수 있는가"""
        return any(want == ("anonymous" not in (t := b.t(n).lower().rstrip("()"))) and t.endswith(("is_authenticated", "is_anonymous", "isauthenticated", "is_logged_in", "isloggedin")) for n, want in ways(b, x.node, x.want))

    # ------------------------------------------------------------------ 걸리는 자리
    def _rows(self, fn: dict, names: tuple) -> list:
        """반드시 먼저 도는 함수들 → [(함수, {받는 인자: 주소의 이름}, 어떻게 지나가나, (주소의 이름, 처리 함수에 들어오는 이름))]"""
        lang = fn.get("lang")
        if lang in _JS:
            return self._pipes(fn, names)
        out = (self._policies(fn) if lang == "csharp" else [*self._binds(fn, names), *self._forms(fn)] if lang == "php" else self._depended(fn, names) if lang == "python"
               else self._primed(fn, names) if lang in ("java", "kotlin") and fn.get("cls") else [])
        return out + [(f, {}, "skip" if lang == "ruby" and self._skipped(fn, f["name"]) else "yes" if f["name"] in _YES else "next" if any(_name(p).lower() in _ONWARD or "chain" in p.lower() for p in f.get("params") or ()) else "end", ())
                      for f in self._before(fn["id"])]

    def _echoed(self, fn: dict, names: tuple) -> dict:
        """Nest 의 인터셉터가 내보내기 전에 기록의 주인을 보는가: next.handle().pipe(map((body) => { if (body.ownerId !== user.id) throw …; return body; })). 고치는 기능에서는 이미 늦다"""
        g, hd, e = self.g, self.la.handed, self.g.entries.get(fn["id"]) or {}
        if e.get("framework") != "nestjs" or e.get("method") not in ("GET", "HEAD") or not names:
            return {}
        own = self.la.cls_by_fid.get(fn["id"])
        worn = [*(fn.get("annotations") or ()), *(a for cc in (g._chain_of(own) if own else ()) for a in cc.get("annotations") or ())]
        for n in [str(x).strip().removeprefix("new ").split("(")[0] for a in worn if a["name"] == "UseInterceptors" for x in a.get("args") or ()]:
            for f in [f for f in (hd.defs(fn["repo"], fn["file"], n)[:2] if n.isidentifier() else ()) if f["name"] == "intercept" and f.get("kind") != "born"]:
                inner = [x for x in g.funcs_in_file(f["repo"], f["file"]) if x["id"] != f["id"] and x["kind"] != "file" and f["line"] <= x["line"] and (x.get("end_line") or x["line"]) <= (f.get("end_line") or f["line"])]
                for x in inner:
                    for a, b, no, _line in hd.compares(x):
                        for one, two in ((a, b), (b, a)):
                            r, m, _i = next(iter(chains(one)), ("", [], 0))
                            if r in map(_name, x.get("params") or ()) and len(m) == 1 and hd._eye(x)._me(two, hd.mine(x) | hd.mine(f)) and (self._bare(x, no) or self._shows(fn, m[0][0])):
                                return {nm: (True, "path", f"{_said(f)} 이(가) 찾은 기록을 내보내기 전에 로그인한 사람의 것인지 확인한다", (f["repo"], f["file"], no, self._line(f, no))) for nm in names}
        return {}

    def _bare(self, f: dict, no: int) -> bool:
        """그 줄의 견주기에 다른 조건이 함께 붙지 않았는가: if (note.ownerId !== user.id) throw …. 그 칸이 없는 것을 내보내면 그때도 멈춘다"""
        b = picks_of(self.la).reader.of(f)
        for c in b.cmps if b is not None else ():
            n, up = c.node, c.node.parent
            while up is not None and (up.type == "parenthesized_expression" or up.type in _BINARY and b.two(up)[1] in ("||", "or")):
                n, up = up, up.parent
            if n.start_point[0] < no <= n.end_point[0] + 1:
                return up is not None and up.type in _IF
        return False

    def _shows(self, fn: dict, field: str) -> bool:
        """이 기능이 돌려주는 것에 그 칸이 있는가: show(): Promise<Tree> 의 Tree 에 ownerId"""
        src = " ".join((self.g._fn_src(fn) or "").split("{", 1)[0].split())
        kinds = {w for w in src.rpartition(")")[2].replace("<", " ").replace(">", " ").replace("|", " ").split() if w.isidentifier()}
        return any(field in (c.get("fields") or {}) for k in kinds for own in self.g.classes.get((fn["repo"], k), ()) for c in self.g._chain_of(own))

    def _skipped(self, fn: dict, name: str) -> str:
        """before_action :keeper_only, unless: :tracking_link? 에서 그 조건을 요청이 고르는가 → 그 조건의 글"""
        g, own = self.g, self.la.cls_by_fid.get(fn["id"])
        chain = g._chain_of(own) if own else []
        for a in [*(fn.get("annotations") or ()), *(a for cc in chain for a in cc.get("annotations") or ())]:
            kv = a.get("kv") or {}
            if a["name"] != name or kv.get("filter") != "before_action":
                continue
            for k in ("if", "unless"):
                t = str(kv.get(k) or "").strip()
                m = next((m for cc in chain if (m := g.methods.get((cc["repo"], cc["name"], t.lstrip(":"))))), ()) if t.startswith(":") else ()
                if t and any(w in " ".join([t, *(g._fn_src(g.funcs[x]) or "" for x in m[:1])]) for w in _CHOSEN):
                    return f"{k}: {t}"[:120]
        return ""

    def _before(self, fid: str) -> list:
        """before 가 이 주소 앞에서 반드시 돈다고 적어 둔 함수들"""
        if self._ahead is None:
            self._ahead = {}
            sure = {(k, x) for k, b in (self.g.before or {}).items() for x, every in (b.get("on") or {}).items() if every}
            sure |= {(k, x) for k, on in (self.g.fore or {}).items() for x, alts in on.items() if len(alts) > len((self.g.entries.get(x) or {}).get("alts") or ())}
            for k, x in sorted(sure):
                if k in self.g.funcs and self.g.funcs[k]["lang"] not in (*_JS, "go"):
                    self._ahead.setdefault(x, []).append(self.g.funcs[k])
        return self._ahead.get(fid, [])

    def _pipes(self, fn: dict, names: tuple) -> list:
        """@Param('tripId', OwnedTripPipe) trip: 이 자리의 값은 파이프가 돌려준 것이다"""
        out, src = [], self.g._fn_src(fn) if any("Param" in a for xs in fn.get("param_annos") or () for a in xs) else ""
        i = src.find("@Param(")
        while i >= 0:
            j = closing(src, i + 6)
            name, *pipes = _split(src[i + 7:j]) if j > 0 else [""]
            name, into = name.strip().strip("'\""), _name(_split(src[j + 1:])[0].split(")")[0]) if j > 0 else ""
            for p in pipes if name in names else ():
                cls = p.strip().removeprefix("new ").split("(")[0].strip()
                for f in self._methods(fn["repo"], cls, ("transform",)) if cls.isidentifier() else ():
                    out += [(f, {_name(f["params"][0]): name}, "value", (name, into))] if f.get("params") else []
            i = src.find("@Param(", i + 1)
        return out

    def _methods(self, repo: str, cls: str, names: tuple) -> list:
        return [f for c in self.g.classes.get((repo, cls)) or () for m in c["methods"] if (f := self.g.funcs.get(m)) and f["name"] in names and f.get("has_body", True)][:3]

    def _binds(self, fn: dict, names: tuple) -> list:
        """Route::bind('form', function ($value) { … }) · 모델의 resolveRouteBinding($value)"""
        repo, out = fn["repo"], []
        if repo not in self._bound:
            self._bound[repo] = {}
            for c in self.g.calls:
                if c["name"] == "bind" and len(c["args"]) > 1 and (c["recv"] or "").lstrip("$").rpartition("\\")[2] in ("Route", "router") and (f := self.g.funcs.get(c["caller"])) and f["repo"] == repo:
                    got = next((x for x in sorted(self.g.funcs_in_file(repo, f["file"]), key=lambda x: x["line"]) if x["kind"] != "file" and x["name"].startswith("<") and x["line"] == c["line"] and x.get("params")), None)
                    if got is not None:
                        self._bound[repo][c["args"][0]["text"].strip().strip("'\"")] = got
        for n in names:
            if f := self._bound[repo].get(n):
                out.append((f, {_name(f["params"][0]): n}, "value", ()))
            elif t := str((fn.get("param_types") or {}).get(n) or "").rpartition("\\")[2]:
                out += [(f, {_name(f["params"][0]): n}, "value", ()) for f in self._methods(repo, t, ("resolveRouteBinding",)) if f.get("params")]
        return out

    def _policies(self, fn: dict) -> list:
        """[Authorize(Policy = X)] → AddPolicy(X, … new R()) → AuthorizationHandler<R> · [OwnerOnly] · [ServiceFilter(typeof(OwnerFilter))]"""
        repo, out = fn["repo"], []
        if repo not in self._pol:
            self._pol[repo] = {}
            for c in self.g.calls:
                if c["name"] == "AddPolicy" and len(c["args"]) > 1 and (f := self.g.funcs.get(c["caller"])) and f["repo"] == repo:
                    t = c["args"][1]["text"]
                    needs = {r.partition("(")[0] for r, _m, i in chains(t) if t[:i].rstrip().endswith("new")}
                    self._pol[repo][self._plain(repo, c["args"][0]["text"])] = [f for f in self.g.funcs.values() if f["repo"] == repo and f["name"] == "HandleRequirementAsync" and needs.intersection(str(x) for x in (f.get("param_types") or {}).values())]
        own = self.la.cls_by_fid.get(fn["id"])
        for a in [*(fn.get("annotations") or ()), *((own or {}).get("annotations") or ())]:
            said = [str(x) for x in (*(a.get("args") or ()), *(a.get("kv") or {}).values())]
            if a["name"] == "Authorize":
                for t in said:
                    out += [(f, {}, "succeed", ()) for f in self._pol[repo].get(self._plain(repo, t), ())]
                continue
            for cls in [t.partition("typeof(")[2].split(")")[0].strip() for t in said if "typeof(" in t] if a["name"] in ("ServiceFilter", "TypeFilter") else (a["name"], a["name"] + "Attribute"):
                out += [(f, {}, "next" if f["name"].endswith("ExecutionAsync") else "end", ()) for f in self._methods(repo, cls, _FILTERS)]
        return out

    def _plain(self, repo: str, t: str) -> str:
        """정책 이름: 상수에 적어 두었으면 그 글"""
        t = t.strip()
        cls, _dot, nm = t.rpartition(".")
        got = next((str(c["consts"][nm]) for c in self.g.classes.get((repo, cls.rpartition(".")[2])) or () if nm in (c.get("consts") or {})), t) if cls else t
        return got.strip("\"' ")

    def _depended(self, fn: dict, names: tuple) -> list:
        """item: Item = Depends(owned_item) · dependencies=[Depends(only_owner)]: 주소의 이름과 같은 이름의 인자로 그 번호를 받는다"""
        out, defs = [], self.la.handed.defs
        for p in fn.get("params") or ():
            t = str((fn.get("param_defaults") or {}).get(p) or "") + str((fn.get("param_types") or {}).get(p) or "")
            for f in (f for n in _depends(t) for f in defs(fn["repo"], fn["file"], n)[:1] if f.get("kind") != "born"):
                got = {_name(x): _name(x) for x in f.get("params") or () if _name(x) in names}
                out += [(f, got, "value", (n, _name(p))) for n in got]
        for a in fn.get("annotations") or ():
            for f in (f for n in _depends(str((a.get("kv") or {}).get("dependencies") or "")) for f in defs(fn["repo"], fn["file"], n)[:1] if f.get("kind") != "born"):
                if got := {_name(x): _name(x) for x in f.get("params") or () if _name(x) in names}:
                    out.append((f, got, "end", ()))
        return out

    def _primed(self, fn: dict, names: tuple) -> list:
        """@ModelAttribute("permit") Permit permit(@PathVariable Long permitId, …): 그 컨트롤러의 모든 기능보다 먼저 돈다. 거기서 던지면 기능은 돌지 않고, 돌려준 것은 같은 이름의 인자로 들어온다"""
        g, out = self.g, []
        if (own := g._class(fn["repo"], fn["cls"])) is None:
            return out
        for f in (g.funcs[m] for c in g._chain_of(own) for m in c["methods"] if m in g.funcs and m != fn["id"] and m not in g.entries):
            mark = next((a for a in f.get("annotations") or () if a["name"] == "ModelAttribute"), None)
            binds = {p: n for p, n in path_args(g._fn_src(f) or "").items() if n in names} if mark is not None and f.get("has_body", True) else {}
            made = str(f.get("ret") or "")
            into = [_name(p) for i, p in enumerate(fn.get("params") or ()) if made and "ModelAttribute" in ((fn.get("param_annos") or ())[i:i + 1] or [()])[0]
                    and (str((fn.get("param_types") or {}).get(p) or "") == made or _name(p) in map(str, mark.get("args") or ()))]
            out += [(f, binds, "end", (n, into[0]) if into else ()) for n in list(binds.values())[:len(binds) if into else 1]]
        return out

    def _ruled(self, fn: dict, names: tuple, rec: dict) -> dict:
        """정책을 묻도록 틀에 걸어 둔 자리 → {주소의 이름: (말, 자리)}. 정책 안에서 무엇을 견주는지는 $this->authorize('update', $boat) 처럼 믿는다"""
        g, repo, own, out = self.g, fn["repo"], self.la.cls_by_fid.get(fn["id"]), {}
        rows = self._abilities(fn, own) if fn.get("lang") == "php" else self._macros(fn, own, rec) if fn.get("lang") == "ruby" and own else []
        for ns, (file, line, code), say in rows:
            for n in ns:
                if n in names:
                    out.setdefault(n, (f"앞에서 {say} 이(가) 요청의 {n} 을(를) 두고 로그인한 사람의 권한을 묻는다", (repo, file, line, code.strip()[:200])))
        return out

    def _abilities(self, fn: dict, own: dict | None) -> list:
        """라라벨: ->middleware('can:update,boat') · ->can('update', 'boat') · 생성자의 $this->middleware('can:…')->only('update') · authorizeResource(Boat::class, 'boat')"""
        e, out = self.g.entries.get(fn["id"]) or {}, []
        t = " ".join([self._sentence(fn["repo"], e.get("file") or fn["file"], e.get("line") or 0) or e.get("code") or "", *(str(x[0]) for x in e.get("mws") or ())])
        out += [(ns, (e.get("file") or fn["file"], e.get("line") or 0, e.get("code") or ""), "can") for ns in [_can(t)] if ns]
        for m in [m for nm in ("__construct", "middleware") for m in self.g.methods.get((fn["repo"], own["name"], nm), ())] if own else ():
            for c in self.g._calls_by_caller.get(m, ()):
                ts, code = [str(a.get("text") or "") for a in c["args"]], c.get("code") or ""
                at, more = (self.g.funcs[m]["file"], c["line"], code), " ".join([*ts[1:], code])
                if not _applies(more, fn["name"]):
                    continue
                if c["name"] == "authorizeResource" and ts and fn["name"] in _ACTIONS:
                    ns = _words(ts[1]) if len(ts) > 1 else {_snake(x) for x in _words(ts[0].replace("::class", ""))}
                    out.append((ns, at, "authorizeResource"))
                elif c["name"] in ("middleware", "Middleware") and ts and (ns := _can(ts[0])):
                    out.append((ns, at, "can"))
        return out

    def _sentence(self, repo: str, file: str, line: int) -> str:
        """그 줄에서 시작하는 문장 전체: Route::get(…)\n->middleware('can:view,plan')->scopeBindings();"""
        t, d, q = "\n".join((self.g._file_lines(repo, file) or [])[max(0, line - 1):line + 20]) if line else "", 0, ""
        for i, ch in enumerate(t):
            if q:
                q = "" if ch == q and t[i - 1] != "\\" else q
            elif ch in "'\"":
                q = ch
            else:
                d += (ch in "([{") - (ch in ")]}")
                if d < 0 or ch == ";" and not d:
                    return t[:i]
        return t

    def _forms(self, fn: dict) -> list:
        """update(UpdatePlanRequest $request, …): FormRequest 의 authorize() 가 거짓을 돌려주면 처리 함수는 돌지 않는다"""
        g, out = self.g, []
        for t in (fn.get("param_types") or {}).values():
            own = g._class(fn["repo"], str(t or "").rpartition("\\")[2])
            if own is not None and own["name"].endswith("Request") and (chain := g._chain_of(own)) and any(b.rpartition("\\")[2] == "FormRequest" for c in chain for b in c["bases"]):
                f = next((g.funcs[m] for c in chain for m in c["methods"] if m in g.funcs and g.funcs[m]["name"] == "authorize"), None)
                out += [(f, {}, "yes", ())] if f else []
        return out

    def _nested(self, fn: dict, names: tuple, out: dict) -> dict:
        """scopeBindings() 를 붙이면 {day} 는 앞의 {plan} 에 딸린 것에서만 찾는다. 앞의 것을 확인했으면 뒤의 것도 그 사람의 것이다"""
        e, got = self.g.entries.get(fn["id"]) or {}, {}
        repo, file, line = fn["repo"], e.get("file") or fn["file"], e.get("line") or 0
        said = self._sentence(repo, file, line)
        if "scopeBindings" not in said and "->scoped(" not in said:
            t, near = "\n".join(self.g._file_lines(repo, file) or []), False
            i = t.find("scopeBindings()")
            while i >= 0 and not near:                       # Route::scopeBindings()->group(function () { … })
                j = t.find("->group(", i)
                a = t.count("\n", 0, i) + 1
                near = 0 < j - i < 200 and ";" not in t[i:j] and a <= line <= t.count("\n", 0, closing(t, j + 7)) + 1
                i = t.find("scopeBindings()", i + 1)
            if not near:
                return {}
        for a, b in zip(names, names[1:]):
            if a in out or a in got:
                got[b] = (f"scopeBindings() 라서 {b} 은(는) 앞에서 확인한 {a} 에 딸린 것만 찾아 준다", (repo, file, line, " ".join(said.split())[:200]))
        return got

    def _macros(self, fn: dict, own: dict, rec: dict) -> list:
        """레일스: 컨트롤러의 몸에 적은 load_and_authorize_resource(CanCanCan) · before_action -> { authorize @boat, :update? }(Pundit)"""
        g, out, me = self.g, [], _one(own["name"].removesuffix("Controller")) or ""
        for cc in g._chain_of(own):
            top = next((f["id"] for f in g.funcs_in_file(cc["repo"], cc["file"]) if f["kind"] == "file"), "")
            bare = [{"name": w, "args": [], "line": no, "code": w} for no, l in enumerate((g._file_lines(cc["repo"], cc["file"]) or [])[cc["line"]:cc.get("end_line") or 0], cc["line"] + 1)
                    for w in [l.partition("#")[0].strip()] if w.removeprefix("skip_") in _LOADS]
            for c in sorted([*bare, *g._calls_by_caller.get(top, ())], key=lambda c: c["line"]):
                if not cc["line"] <= c["line"] <= (cc.get("end_line") or 0):
                    continue
                opts = {a.get("name"): str(a.get("text") or "") for a in c["args"] if a.get("name")}
                if "if" in opts or "unless" in opts or "only" in opts and fn["name"] not in _words(opts["only"]) or fn["name"] in _words(opts.get("except") or ""):
                    continue
                at = (cc["file"], c["line"], c.get("code") or "")
                if c["name"].removeprefix("skip_") in _LOADS and c["name"] != c["name"].removeprefix("skip_"):
                    return [x for x in out if x[2] not in _LOADS]
                if c["name"] in _LOADS:
                    what = next((a["text"].strip().lstrip(":") for a in c["args"] if not a.get("name") and str(a.get("text") or "").strip().startswith(":")), "")
                    of = opts.get("id_param", "").strip(" :'\"") or ("id" if not what or _one(what.replace("_", "")) == _one(me.replace("_", "")) else what + "_id")
                    if c["name"] == "load_and_authorize_resource" or any(of in x for x in rec.values()):
                        out.append(({of}, at, c["name"]))
                elif c["name"] in ("before_action", "prepend_before_action", "append_before_action") and c["args"] and (t := str(c["args"][0].get("text") or "")).lstrip()[:2] in ("->", "do") and "authorize" in t:
                    out.append(({i for v, x in rec.items() if "@" + v in t.replace(",", " ").replace(")", " ").split() or "(@" + v in t for i in x}, at, "authorize"))
        return out

    # ------------------------------------------------------------------ 읽기
    def _read(self, f: dict, binds: dict, names: tuple, how: str, rec: dict) -> tuple:
        """앞의 함수 하나를 처리 함수처럼 읽는다 → ({확인한 번호: (말, 자리)}, {번호로 찾은 것을 담은 이름: 번호들}, {자료를 고르는 데 쓴 번호: 줄})"""
        k = (f["id"], tuple(sorted(binds.items())), names, how, tuple(sorted((n, tuple(sorted(x))) for n, x in rec.items())))
        if k not in self._went:
            self._went[k] = {}, {}, {}
            ks, nos = Keys(self.la, self.la.keys.principal), {**{n: n for n in names}, **self._taken(f, names), **binds}
            ks.gate = True
            picked = ks.of(f["id"], [{"name": n, "where": "path", "id_like": True, "whole": False} for n in nos], rec={**{n: {n} for n in nos}, **rec})[0]
            ks.scoped = [s for s in [*ks.scoped, *self._rights(ks, f, nos)] if self._stops(ks, f, how, s)]
            out = {}
            for n in sorted(ks.covered()):
                if (of := nos.get(n)) in names and of not in out:
                    s = next((s for s in ks.scoped if n in s["ids"]), ks.scoped[0])
                    out[of] = (f"앞에 선 {_said(f)} 이(가) 요청의 {of} 이(가) 로그인한 사람의 것인지 확인한다", (s["repo"], s["file"], s["line"], (s.get("code") or "").strip()[:200]))
            view = ks.eyes.get(f["id"])
            self._went[k] = (out, {n: {nos.get(i, i) for i in x} for n, x in (view.rec if view is not None else {}).items() if x and "this." + n in (f.get("assigns") or {})},
                             {nos[x["key"]]: x["line"] for x in picked if x["key"] in nos and x["fid"] == f["id"]})
        return self._went[k]

    def _rights(self, ks, f: dict, nos: dict) -> list:
        """앞의 함수가 정책에 묻는 자리: return $this->user()->can('update', $this->route('plan'))"""
        view, out = ks.eyes.get(f["id"]), []
        for c in view.body.calls if f.get("lang") == "php" and view is not None and view.body is not None else ():
            if c.name in _RIGHTS and len(c.nodes) > 1:
                ids = sorted({nos[r] for r, m, _i in chains(as_names(c.args[1], tuple(nos)).replace("$this->", "").replace("$", "")) if r in nos and not m})
                out += [{"repo": f["repo"], "file": f["file"], "line": c.line, "code": " ".join(view.body.t(c.node).split())[:200], "ids": ids, "fid": f["id"]}] if ids else []
        return out

    def _taken(self, f: dict, names: tuple) -> dict:
        """주소의 이름을 대고 꺼낸 번호를 담은 이름: Long policyId = Long.valueOf(variables.get("policyId")) · int.TryParse(http.GetRouteValue("id")?.ToString(), out var templateId)"""
        out = {v: of for v, lst in (f.get("assigns") or {}).items() if v.isidentifier() for a in lst if len(of := asked_by_name(a.get("text") or "", names)) == 1}
        for c in self.g._calls_by_caller.get(f["id"], ()) if f.get("lang") == "csharp" else ():
            if c["name"].startswith("TryParse") and len(c["args"]) > 1 and len(of := asked_by_name(c["args"][0]["text"], names)) == 1:
                out[c["args"][-1]["text"].split()[-1]] = of
        return {v: next(iter(of)) for v, of in out.items()}

    def _stops(self, ks, f: dict, how: str, s: dict) -> bool:
        """그 확인을 거치지 않고는 처리 함수로 갈 수 없는가. how: 어떻게 지나가나 (yes 참을 돌려준다 · value 값을 돌려준다 · next 다음을 부른다 · succeed · end 끝까지 간다)"""
        view, no, deep = ks.eyes.get(s["fid"]), s["line"], False
        while view is not None and view.fn["id"] != f["id"]:
            here = view.body
            deep = here is not None and any(b.leaves(b.split(n)[1]) == "throw" for b in (here,) for n in view._at(no, _IF) if b.split(n)[1] is not None) or any(w in here.t(here.node).lower() for w in _THROWING) if here is not None else False
            view, no = view.up, view.call["line"] if view.call is not None else view.fn["line"]
        b = view.body if view is not None else None
        if b is None:
            return False
        names = {x.strip().lstrip("$") for p in b.puts if p.node.start_point[0] < no <= p.node.end_point[0] + 1 for x in p.to.split(",")} - {"_", ""}

        def on(n) -> bool:
            return n.start_point[0] < no <= n.end_point[0] + 1 or bool(names) and bool(names & {r for r, _m, _i in chains(b.t(n))})
        line = next((n for n in _under(b.node) if n.start_point[0] < no <= n.end_point[0] + 1 and n.parent is not None and ("block" in n.parent.type + n.type or n.parent.type == "body_statement" or n.parent.id == b.node.id and n.type in _CALL)), None)
        said = b.t(line).lower() if line is not None else ""
        if deep or any(w in said for w in _THROWING) and line is not None and line.type not in _IF or f["lang"] == "ruby" and ".find(" in said and line.type not in _IF:          # 없으면 거기서 멈춘다
            return True
        ways = self._ways(view, b, how, it=on)
        return bool(ways) and all(any(on(x.node) and self._fits(view, x) for x in needs) or p is not None and on(p) and p.type in _RETURN | _CALL and how != "end" for p, needs in ways)

    @staticmethod
    def _fits(view, x) -> bool:
        """이 조건이 그렇게 되는 것이 본인의 것이라는 뜻인가. 모르면 그렇다고 본다: return true if @loan.patron_id == current_patron.id 를 지나 내려온 길은 본인의 것이 아닐 때다"""
        b = view.body
        a, op, z = b.two(x.node) if x.node.type in _BINARY else (None, "", None)
        if a is None or op not in ("==", "===", "!=", "!==", "is", "is not") or not (view.me(b.t(a)) ^ view.me(b.t(z))):
            return True
        other = b.t(z if view.me(b.t(a)) else a).strip().lower()
        return other in _NOTHING or x.want == (op in ("==", "===", "is"))

    def _ways(self, view, b, how: str, spare: bool = True, it=None) -> list:
        """지나가는 자리마다 → [(마디, 거기까지 오려면 맞아야 하는 조건들)]. 역할을 보거나 OPTIONS 라서 그냥 보내는 자리는 뺀다.
        it: 바로 그 확인의 조건인가. 그것은 빼지 않는다: Member.objects.filter(user=request.user, org=kwargs["org"], role__in=roles).exists() 는 역할이 아니라 그 단체의 회원인지 본다"""
        spots = [n for n in _under(b.node) if (n.type in _RETURN and _worth(b.t(n)) if how in ("yes", "value") else n.type in _CALL and n.id in b.by and (
            b.by[n.id].name == "Succeed" if how == "succeed" else b.by[n.id].name.lower().lstrip("$") in _ONWARD) if how != "end" else False)]
        out = [(n, x) for n in spots for x in self._forks(b, b.needs(n), _earlier(b, n))]
        if how == "value" and not spots:                     # fn ($value) => Auth::user()->forms()->findOrFail($value)
            out = [(b.node, [])]
        if how == "end":                                     # 던지거나 답을 정하지 않으면 처리 함수로 간다. return 은 거기서 끝날 뿐이다
            box = b.node.child_by_field_name("body") or b.node
            flow = [n for n in (box.named_children if box.type not in _IF else [box]) if "comment" not in n.type]
            out = [(n, x) for n in _under(b.node) if n.type in _RETURN and not self._answered(view, b, n) for x in self._forks(b, b.needs(n), _earlier(b, n))]
            if not flow or b.leaves(flow[-1]) not in ("throw", "stop", "return") and not any(n.type not in _IF and self._replies(view, b, n, n) for n in flow):
                out += [(None, x) for x in self._forks(b, [x for n in flow for x in (b.guard(n) or view.told_off(n))], flow)]
        easy = _HARMLESS if spare else ("options", "instanceof", "handlermethod", "runninginconsole")
        return [(p, needs) for p, needs in out if not any(x.want != ("!=" in b.t(x.node)) and w in b.t(x.node).lower() for x in needs if it is None or not it(x.node) for w in easy) and (p is None or not any(_gone(b, x, view.rec) for x in needs))]

    @staticmethod
    def _forks(b, needs: list, before: list) -> list:
        """관리자만 건너뛰는 확인을 지나온 길은 둘이다: if (!user.isAdmin()) { if (!member) return 403; } → [관리자라서 들어가지 않은 길, 들어가서 안의 확인을 지나온 길]"""
        rows = [needs]
        for s in before:
            cond, yes, no = b.split(s) if s.type in _IF and not b.guard(s) else (None, None, ())
            inner = [x for t in yes.named_children for x in b.guard(t)] if cond is not None and yes is not None and not no else []
            if inner and len(rows) < 8:
                flip = "unless" in s.type
                rows = [[*r, *x] for r in rows for x in (b._need(cond, flip), [*b._need(cond, not flip), *inner])]
        return rows

    @staticmethod
    def _answered(view, b, n) -> bool:
        """이 return 앞에서 이미 답을 정했는가: render(…, status: 403); return · context.Result = new ForbidResult(); return"""
        up, box = n, b.node.child_by_field_name("body")
        while up.parent is not None and up.parent.id not in (b.node.id, box.id if box is not None else 0) and up.parent.type not in _IF and up.parent.type != "body_statement":
            up = up.parent
        return Fronts._replies(view, b, up, n)

    @staticmethod
    def _replies(view, b, top, n) -> bool:
        """top 이 시작하는 곳부터 n 이 끝나는 곳까지에 답을 정하는 말이 있는가"""
        return any(top.start_byte <= c.node.start_byte < n.end_byte and (view._reply(c) or view.fam == "ruby" and c.name in _SAYS) for c in b.calls) or ".result =" in b.src[top.start_byte:n.end_byte].decode("utf-8", "replace").lower()

    # ------------------------------------------------------------------ 모델에 걸어 둔 조건
    def limits(self, repo: str, model: str) -> tuple:
        """이 모델을 찾는 모든 질의에 로그인한 사람의 조건이 붙는가 → (말, 자리)"""
        if repo not in self._lim:
            self._lim[repo] = {}
            self._lim[repo] = self._limited(repo)
        return self._lim[repo].get(_one(model.rpartition("\\")[2].rpartition(".")[2]) or "", ())

    def sets(self, repo: str) -> dict:
        """EF 의 자료 이름 → 모델: public DbSet<EvidenceDocument> Documents => Set<EvidenceDocument>();"""
        if repo not in self._sets:
            out = {}
            for (r, _n), cs in self.g.classes.items():
                for c in cs if r == repo else ():
                    if "DbSet" in (c.get("fields") or {}).values():
                        for l in (self.g._file_lines(repo, c["file"]) or [])[c["line"] - 1:c.get("end_line") or c["line"]]:
                            head, _lt, rest = l.partition("DbSet<")
                            model, _gt, nm = rest.partition(">")
                            nm = nm.strip().split(" ")[0].strip(";{=?")
                            if nm.isidentifier() and model.strip().rpartition(".")[2].isidentifier() and "(" not in head:
                                out[nm] = model.strip().rpartition(".")[2]
            self._sets[repo] = out
        return self._sets[repo]

    def astray(self, fn: dict, row: dict, calls: list) -> bool:
        """저장할 때 함께 도는 확인이 이 기능이 만지는 모델은 보지 않는가: foreach (var e in ChangeTracker.Entries<IHolderRecord>()) … 인데 IHolderRecord 가 아닌 것을 고친다.
        calls: 이 기능이 자료를 만지는 부르기들의 글"""
        f = next((f for f in self.g.funcs_in_file(row["repo"], row["file"]) if f["name"].startswith("SaveChanges") and f["line"] <= row["line"] <= (f.get("end_line") or 0)), None) if row["file"].endswith(".cs") else None
        kinds = {x.partition(">")[0].strip().rpartition(".")[2] for x in (self.g._fn_src(f) or "").split("Entries<")[1:]} if f is not None else set()
        if not kinds:
            return False
        sets = self.sets(row["repo"])
        met = {sets[n] for t in calls for r, m, _i in chains(t) for n in (r, *(x for x, _by in m)) if n in sets}
        return bool(met) and not any(k in {c["name"], *(c.get("bases") or ())} for n in met for own in self.g.classes.get((row["repo"], n), ()) for c in self.g._chain_of(own) for k in kinds)

    def limited(self, fn: dict, recv: str, text: str) -> tuple:
        """이 질의가 그런 모델의 것인가: _db.Envelopes.AsNoTracking() · Template::query(). IgnoreQueryFilters() 처럼 떼고 찾으면 아니다"""
        if fn.get("lang") not in ("php", "csharp", "ruby") or any(w in text for w in _WIDE):
            return ()
        got = next(iter(chains(recv)), None)
        return next((x for w in (got[0], *(n for n, by in got[1] if by == ".")) if (x := self.limits(fn["repo"], w))), ()) if got else ()

    def _limited(self, repo: str) -> dict:
        out, g = {}, self.g
        for (r, name), cs in g.classes.items():
            for c in cs if r == repo else ():
                for f in self._scopes(c) if c["file"].endswith(".php") else ():
                    if no := self._mine_where(f):
                        out.setdefault(_one(name), (f"{name} 을(를) 찾는 모든 질의에 로그인한 사람의 조건이 붙는다 ({_said(f)})", (f["repo"], f["file"], no, self._line(f, no))))
        for c in g.calls:
            f = g.funcs.get(c["caller"])
            if f is None or f["repo"] != repo or c["name"] not in ("HasQueryFilter", "default_scope") or not c["args"] and c["name"] == "HasQueryFilter":
                continue
            if c["name"] == "default_scope":                 # default_scope { where(user: Current.user) }
                own, said = self.la.cls_by_fid.get(f["id"]) or next((k for ks in g.classes.values() for k in ks if (k["repo"], k["file"]) == (repo, f["file"]) and k["line"] <= c["line"] <= (k.get("end_line") or 0)), None), " ".join([c.get("code") or "", *(a["text"] for a in c["args"])])
                model = (own or {}).get("name") or ""
            else:
                model, said = _entity("\n".join((g._file_lines(repo, f["file"]) or [])[:c["line"]])), c["args"][0]["text"]
            eye = self.la.handed._eye(f)
            if model and eye._me(said.partition("=>")[2] or said, eye.given(f)):
                out.setdefault(_one(model), (f"{model} 을(를) 찾는 모든 질의에 로그인한 사람의 조건이 붙는다 ({c['name']})", (repo, f["file"], c["line"], (c.get("code") or "").strip()[:200])))
        for nm, model in self.sets(repo).items() if out else ():          # _db.Documents 는 EvidenceDocument 다
            if _one(model) in out and (repo, nm) not in g.classes:
                out.setdefault(_one(nm), out[_one(model)])
        return out

    def _scopes(self, c: dict) -> list:
        """이 모델에 걸어 둔 전역 스코프의 함수들: #[ScopedBy([X::class])] · static::addGlobalScope(new X) · addGlobalScope('owner', function ($q) { … }) (트레이트에 적은 것도)"""
        g, repo, out = self.g, c["repo"], []
        for a in c.get("annotations") or ():
            out += [f for x in a.get("args") or () for n in str(x).replace("[", " ").replace("]", " ").replace(",", " ").split() if a["name"] == "ScopedBy" and n.endswith("::class") for f in self._methods(repo, n[:-7].rpartition("\\")[2], ("apply",))]
        for own in g._chain_of(c):
            for m in own["methods"]:
                f = g.funcs.get(m) or {}
                for x in g._calls_by_caller.get(m, ()) if str(f.get("name") or "").startswith("boot") else ():
                    if x["name"] != "addGlobalScope" or not x["args"]:
                        continue
                    t = x["args"][-1]["text"].strip()
                    if t.startswith("new "):
                        out += self._methods(repo, t[4:].split("(")[0].strip().rpartition("\\")[2], ("apply",))
                    else:
                        out += [y for y in g.funcs_in_file(repo, own["file"]) if y["name"].startswith("<") and y["line"] == x["line"]][:1]
        return out

    def _mine_where(self, f: dict) -> int:
        """이 함수가 질의에 로그인한 사람의 조건을 붙이는 줄. 없으면 0"""
        eye = self.la.handed._eye(f)
        mine = eye.given(f) | self.la.handed.mine(f)
        return next((c["line"] for c in self.g._calls_by_caller.get(f["id"], ()) if c["name"].lower().startswith(("where", "orwhere")) and not c["name"].lower().startswith("or") and any(eye._me(a.get("text") or "", mine) for a in c["args"])), 0)

    def secured(self, repo: str) -> bool:
        """메서드에 적은 @PreAuthorize 가 켜져 있는가"""
        k = ("켬", repo)
        if k not in self._lim:
            self._lim[k] = any(a["name"] in ("EnableMethodSecurity", "EnableGlobalMethodSecurity", "EnableReactiveMethodSecurity") for (r, _n), cs in self.g.classes.items() if r == repo for c in cs for a in c.get("annotations") or ())
        return self._lim[k]

    def _line(self, f: dict, no: int) -> str:
        ls = self.g._file_lines(f["repo"], f["file"]) or []
        return ls[no - 1].strip()[:200] if 0 < no <= len(ls) else ""


_RIGHTS = frozenset(("can", "allows", "authorize", "check", "inspect", "canAny"))


def _earlier(b, n) -> list:
    """n 에 이르기 전에 지나온 문장들"""
    out = []
    while n.id != b.node.id and n.parent is not None:
        out += [s for s in n.parent.named_children if s.start_byte < n.start_byte] if n.parent.type not in _IF else []
        n = n.parent
    return out


def _under(top):
    """안에 따로 적은 함수는 빼고, 그 아래의 마디 전부를 적힌 차례로"""
    stack = [top]
    while stack:
        n = stack.pop()
        yield n
        stack += [x for x in reversed(n.named_children) if x.type not in _LAMBDA and x.type not in _DEFINE]


def _words(t: str) -> set:
    """[:show, :edit] · %i[show edit] · ['post', 'comment'] 에 든 이름들"""
    return set("".join(ch if ch.isalnum() or ch in "_!?" else " " for ch in t).split())


def _can(t: str) -> set:
    """'can:update,boat' · ->can('update', 'boat') 가 권한을 묻는 주소의 이름들"""
    out = set()
    for q in ("'can:", '"can:'):
        for x in t.split(q)[1:]:
            out |= {w.strip() for w in x.partition(q[0])[0].split(",")[1:]}
    for x in t.split("->can(")[1:]:
        out |= _words(x[:max(0, closing("(" + x, 0) - 1)].partition(",")[2])
    return out


def _applies(t: str, name: str) -> bool:
    """->only(['update']) · ->except('show') · only: ['update'] · ['except' => ['index']] 로 고른 기능에 드는가"""
    for w in ("only", "except"):
        i = next((j + len(q) for q in (f"->{w}(", f"{w}:", f"'{w}' =>", f"'{w}'=>") if (j := t.find(q)) >= 0), -1)
        if i >= 0:
            x = t[i:].lstrip(" (")
            ns = _words(x[:closing(x, 0)] if x[:1] == "[" else x.partition(")")[0])
            if (name in ns) != (w == "only"):
                return False
    return True


def _snake(t: str) -> str:
    return "".join("_" + ch.lower() if ch.isupper() and i else ch.lower() for i, ch in enumerate(t.rpartition("\\")[2]))


def _gone(b, x, rec) -> bool:
    """찾은 것이 없다는 조건인가: @hive.nil? · board == null · !plan. 없는 것은 처리 함수도 찾지 못한다"""
    t, want = b.t(x.node).strip(), x.want
    if x.node.type in _BINARY:
        a, op, z = b.two(x.node)
        if a is None or b.t(z).strip().lower() not in _NOTHING or op not in ("==", "===", "is", "!=", "!==", "is not"):
            return False
        t, want = b.t(a).strip(), want == (op in ("==", "===", "is"))
    else:
        name = t.rpartition(".")[2]
        want = want if name in ("nil?", "blank?") else not want
        t = t.rpartition(".")[0] if name in ("nil?", "blank?", "present?") else t
    return want and t.lstrip("@$") in rec


def _worth(t: str) -> bool:
    return t.strip().removeprefix("return").strip(" ;()").lower().split(".")[-1] not in _NOTHING


def _entity(text: str) -> str:
    """HasQueryFilter 바로 앞에 적힌 모델: model.Entity<Envelope>(e => { … · Configure(EntityTypeBuilder<Envelope> builder)"""
    i = max(text.rfind("Entity<"), text.rfind("EntityTypeBuilder<"))
    return text[text.index("<", i) + 1:].partition(">")[0].strip() if i >= 0 else ""


def path_args(src: str) -> dict:
    """주소에서 받는 인자 → 주소에 적은 이름: @PathVariable("id") Long permitId → {permitId: id} · @Param('id', ParseIntPipe) noteId: number → {noteId: id}"""
    out = {}
    for mark in ("@PathVariable", "@Param("):
        i = src.find(mark)
        while i >= 0:
            j, said = i + len(mark.rstrip("(")), ""
            if src[j:j + 1] == "(":
                z = closing(src, j)
                said, j = next((x for x in src[j + 1:z].replace("'", '"').split('"')[1::2]), ""), z + 1
            name = (_split(src[j:j + 200])[0].split(")")[0].split(":")[0].split() or [""])[-1]
            if name.isidentifier():
                out[name] = said or name
            i = src.find(mark, j)
    return out


def _said(f: dict) -> str:
    return f"{f['cls']}.{f['name']}" if f.get("cls") and not f["name"].startswith("<") else f["name"] if not f["name"].startswith("<") else f["file"].rpartition("/")[2] + ":" + str(f["line"])
