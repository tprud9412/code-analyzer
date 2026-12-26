"""요청 값이 메서드 인자가 아니라 클래스의 필드로 들어오는 틀.

Struts 2 는 액션 클래스의 setter 로, JAX-RS 는 @QueryParam 을 붙인 필드로, ASP.NET 은 [BindProperty] 를 붙인 속성으로 값을 채운 뒤 메서드를 부른다.
Livewire 는 브라우저가 컴포넌트의 public 속성을 고쳐 보낸다. 메서드의 인자만 보면 이런 기능은 아무 값도 받지 않는 것처럼 보인다."""
from __future__ import annotations

from .livewire import live_of

_JAX = {"QueryParam": "query", "PathParam": "path", "FormParam": "form", "HeaderParam": "header", "CookieParam": "cookie", "MatrixParam": "path", "BeanParam": "form",
        "RestQuery": "query", "RestPath": "path", "RestForm": "form", "RestHeader": "header", "RestCookie": "cookie"}
_NET = {"BindProperty": "query/form", "FromForm": "form", "FromBody": "body", "FromQuery": "query", "FromRoute": "path", "FromHeader": "header",
        "SupplyParameterFromQuery": "query", "SupplyParameterFromForm": "form"}
# setter 가 있어도 요청이 채우지 않는 것: 주입받는 부품, 틀이 넣어 주는 객체
_PARTS = ("Service", "ServiceImpl", "Dao", "DAO", "DaoImpl", "DAOImpl", "Repository", "Mapper", "ManagerImpl", "Facade", "Factory", "Logger", "DataSource", "EntityManager", "ServletRequest", "ServletResponse",
          "ServletContext", "ApplicationContext", "ActionMapping")
_MAYBE = ("Manager", "Log", "Client", "Template", "Helper", "Config", "Configuration", "Session")          # 값을 담는 클래스의 이름이기도 하다 (거래처 Client)
_WIRED = {"Autowired", "Inject", "Resource", "Value", "Reference", "EJB", "PersistenceContext", "Qualifier"}
_GIVEN = {"session", "application", "request", "response", "servletRequest", "servletResponse", "servletContext", "applicationMap", "requestMap", "sessionMap", "cookies", "cookiesMap"}

_POSTED = "[BindProperty] 속성 (GET 이 아닌 요청만)"          # SupportsGet = true 를 적지 않으면 GET 요청은 채우지 않는다


class Bound:
    """필드 이름 → (요청의 어디에서 오나, 형, 어떻게 들어오나, 요청에 적는 이름)"""

    def __init__(self, g):
        self.g, self._of, self._acts, self._made = g, {}, None, {}

    def of(self, fn: dict, name: str) -> tuple | None:
        """이 메서드가 읽는 이 이름이 요청이 채워 주는 필드인가"""
        got = self.fields(fn).get(name) if fn.get("cls") else None
        return None if got and got[2] == _POSTED and fn["name"].startswith("OnGet") else got

    def fields(self, fn: dict) -> dict:
        if fn["lang"] == "php":
            return {n: ("livewire", t, "브라우저가 고쳐 보낼 수 있는 public 속성", n) for n, t in live_of(self.g).open_in(fn).items()}
        key = (fn["repo"], fn["file"], fn.get("cls") or "")
        if key not in self._of:
            c = next(iter(self.g.resolver.own_class(fn)), None) if fn["lang"] in ("java", "kotlin", "csharp") else None
            self._of[key] = self._read(c) if c else {}
        return self._of[key]

    def used(self, fn: dict) -> dict:
        """그 가운데 이 메서드(와 여기서 부르는 같은 클래스의 메서드)가 읽는 것"""
        got = {n: v for n in self.fields(fn) if (v := self.of(fn, n))}
        if not got:
            return {}
        g, seen, todo, more, php = self.g, {fn["id"]}, [fn], [], fn["lang"] == "php"
        while todo and len(seen) < 12:
            f = todo.pop()
            for e in g.fwd.get(f["id"], ()):
                t = g.funcs.get(e["dst"])
                if t and t["id"] not in seen and (php and live_of(g).open_in(t) or t.get("cls") == fn["cls"] and t["file"] == fn["file"]) and not t["name"].startswith(("get", "set", "is")):
                    seen.add(t["id"])
                    todo.append(t)
                    more.append(t)
        out = {}
        for n, v in got.items():
            put = self._puts(fn, n)
            if self._live(fn, n, put) or not put and any(self._live(t, n, self._puts(t, n)) for t in more):
                out[n] = v
        return out

    def _calls(self, fn: dict) -> list:
        return self.g._calls_by_caller.get(fn["id"], [])

    def _puts(self, fn: dict, name: str) -> list:
        """이 메서드가 그 필드에 스스로 넣는 자리 [(줄, 어느 가지 안인가)]"""
        up = "set" + name[:1].upper() + name[1:]
        return [(a["line"], list(a.get("ctl") or ())) for k in (name, "this." + name) for a in fn["assigns"].get(k) or [] if not a.get("dead")] + \
               [(c["line"], list(c.get("ctl") or ())) for c in self._calls(fn) if c["name"] == up and c["recv"] in ("", "this")]

    def _live(self, fn: dict, name: str, puts: list) -> bool:
        """스스로 넣기 전에 읽는가 (order = dao.find(…) 뒤에 읽는 order 는 요청 값이 아니다)"""
        if not puts:
            return _reads(self.g._fn_src(fn) or "", "this->" + name if fn["lang"] == "php" else name)
        up, reads = name[:1].upper() + name[1:], []
        said = lambda ids: any(i in (name, "()get" + up, "()is" + up) or i.startswith((name + ".", "this." + name)) for i in ids or ())          # noqa: E731
        for k, lst in fn["assigns"].items():
            reads += [(a["line"], list(a.get("ctl") or ())) for a in lst if said(a.get("idents"))]
        for c in self._calls(fn):
            if c["name"] in ("get" + up, "is" + up) or (c["recv"] or "").removeprefix("this.").split(".")[0] == name or any(said(a.get("idents")) for a in c["args"]):
                reads.append((c["line"], list(c.get("ctl") or ())))
        return any(not any(w < line and ctl[:len(at)] == at for w, at in puts) for line, ctl in reads)

    # ------------------------------------------------------------------
    def _read(self, c: dict) -> dict:
        out, net = {}, c["file"].endswith(".cs")
        kinds = _NET if net else _JAX
        for cc in reversed(self.g._chain_of(c)):
            annos, whole = cc.get("field_annos") or {}, next((a for a in cc.get("annotations") or [] if a["name"] == "BindProperties"), None)
            for f, t in (cc.get("fields") or {}).items():
                hit = next((a for a in annos.get(f) or [] if a["name"] in kinds), None)
                if hit:
                    kv = hit.get("kv") or {}
                    said = [str(x).strip().strip('"') for x in [*(hit.get("args") or []), *((v for k, v in kv.items() if k in ("Name", "name", "value")))]]
                    how = f"@{hit['name']} 필드" if not net else _POSTED if hit["name"] == "BindProperty" and not _on_get(hit) else f"[{hit['name']}] 속성"
                    out[f] = (kinds[hit["name"]], t, how, next((x for x in said if x and x.replace("-", "").replace("_", "").replace(".", "").isalnum() and not x.isupper()), f))
                elif whole and f[:1].isupper():
                    out[f] = ("query/form", t, "[BindProperties] 클래스의 속성" if _on_get(whole) else _POSTED, f)
        if c["file"].endswith((".java", ".kt")) and (c["repo"], c["file"], c["name"]) in self._actions():
            out.update({f: v for f, v in self._struts(c).items() if f not in out})
        return out

    def _actions(self) -> set:
        """Struts 액션으로 불리는 클래스와 그 부모들"""
        if self._acts is None:
            self._acts, g = set(), self.g
            for fid in getattr(getattr(g, "struts", None), "of", None) or ():
                for c in g.resolver.own_class(g.funcs[fid]):
                    self._acts.update((cc["repo"], cc["file"], cc["name"]) for cc in g._chain_of(c))
        return self._acts

    def _struts(self, c: dict) -> dict:
        """params 인터셉터가 채우는 것: setter 가 있는 값, 만들어 둔 객체를 돌려주는 getter, ModelDriven 의 모델"""
        g, out, chain = self.g, {}, self.g._chain_of(c)
        has = {g.funcs[m]["name"]: g.funcs[m] for cc in reversed(chain) for m in cc["methods"]}
        for cc in chain:
            lombok = any(a["name"] in ("Data", "Setter") for a in cc.get("annotations") or [])
            made = "\n".join(g._file_lines(cc["repo"], cc["file"]) or []) if cc.get("fields") else ""
            for f, t in (cc.get("fields") or {}).items():
                marks, up, kind = {a["name"] for a in (cc.get("field_annos") or {}).get(f) or []}, f[:1].upper() + f[1:], (t or "").split("<")[0].split(".")[-1]
                if f in out or marks & _WIRED or f in _GIVEN or kind.endswith(_PARTS) or kind.endswith(_MAYBE) and not self._model(c["repo"], kind):
                    continue
                if "set" + up in has or lombok or "Setter" in marks:
                    out[f] = ("query/form", t, f"요청이 set{up}() 로 채우는 값", f)
                elif "get" + up in has and f" {f} = new " in made:
                    out[f] = ("query/form", t, f"요청이 get{up}() 으로 꺼내 채우는 객체", f)
        model = has.get("getModel")
        if model is not None and any(b.split("<")[0].split(".")[-1] == "ModelDriven" for cc in chain for b in cc["bases"]):
            for a in model["assigns"].get("<return>") or []:
                f = a["text"].strip(" ;()").removeprefix("this.")
                if f.isidentifier():
                    t = next((cc["fields"][f] for cc in chain if f in (cc.get("fields") or {})), "")
                    out[f] = ("query/form", t, "요청이 채우는 모델 (ModelDriven)", f)
        return out

    def _model(self, repo: str, kind: str) -> bool:
        """값을 담는 클래스인가"""
        if (repo, kind) not in self._made:
            cs, name = self.g.classes.get((repo, kind)) or [], lambda f: self.g.funcs[f]["name"]
            self._made[(repo, kind)] = any(any(a["name"] in ("Entity", "Table", "Data", "Document") for a in c.get("annotations") or []) or
                                           c["methods"] and 2 * sum(name(m).startswith(("get", "set", "is")) for m in c["methods"]) > len(c["methods"]) for c in cs)
        return self._made[(repo, kind)]


def _on_get(a: dict) -> bool:
    return str((a.get("kv") or {}).get("SupportsGet")).lower() == "true"


def _reads(src: str, name: str) -> bool:
    """이 글이 name 이나 그 getter 를 읽는가 (name = … 처럼 넣기만 하는 것은 아니다)"""
    up = name[:1].upper() + name[1:]
    if f"get{up}()" in src or f"is{up}()" in src:
        return True
    at = src.find(name)
    while at >= 0:
        a, b = src[at - 1:at], src[at + len(name):]
        if not (a.isalnum() or a in ("_", '"')) and not (b[:1].isalnum() or b[:1] == "_"):
            rest = b.lstrip()
            if not (rest[:1] == "=" and rest[:2] != "==") and not (a == "." and not src[:at].endswith("this.")):
                return True
        at = src.find(name, at + 1)
    return False


def bound_of(g) -> Bound:
    if getattr(g, "_bound", None) is None:
        g._bound = Bound(g)
    return g._bound
