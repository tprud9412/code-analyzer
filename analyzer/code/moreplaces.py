"""틀이 주소를 정하는 서비스, 두 번째 묶음 (places.py 가 부른다). 자바스크립트는 jsplaces.py

  Python   Frappe(ERPNext) · Odoo · Flask-AppBuilder(Superset) · Flask-Admin · Home Assistant · Jupyter 확장 · Dash · web2py · web.py
  PHP      라이믹스/XE(conf/module.xml) · MediaWiki(extension.json) · Moodle(db/services.php) · Nette · TYPO3 · October/Winter · Hyperf · API Platform · Fat-Free · Flight · FastRoute
  Java     JAX-WS · Spring-WS · Actuator · Spring Data REST · DWR · GWT-RPC · Jenkins(Stapler) · JSF · Hilla · graphql-java-kickstart · Quarkus @Route · Helidon · Undertow · http4k
  C#       ABP · ServiceStack · Nancy · WCF
  Go       go-zero · Huma · go-restful · GoFrame · Revel · oapi-codegen
  Ruby     Hanami · Roda · Rack · ActiveAdmin

로그인이 필요한지를 틀이 정해 두면 door 로 적는다. 요청 값이 어느 인자로 오는지는 takes() 가 말한다."""
from __future__ import annotations

import json

from ..common import fault, read_text
from .jsplaces import Tree
from .microjava import Micro
from .pathrules import close, split
from .unroll import Unrolled, _braces

REQ, PUB, MAYBE = "REQUIRED", "PUBLIC", "LIKELY"
_VERBS = ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
# 처리 함수의 인자가 모두 보낸 값인 틀 (파이썬은 logic.inputs 가 인자를 모두 센다)
ALL = frozenset(("typo3-eid", "dwr", "gwt", "jax-ws", "hilla", "graphql-java", "nette", "typo3", "hyperf", "moodle", "abp", "wcf", "revel", "servicestack", "go-zero", "huma", "goframe", "oapi", "actuator", "data-rest"))
FRAMEWORKS = ALL | {"nicegui", "frappe", "odoo", "flask-appbuilder", "flask-admin", "home-assistant", "jupyter", "dash", "web2py", "web.py", "rhymix", "mediawiki", "october", "api-platform", "fat-free", "flight",
                    "spring-ws", "jenkins", "jsf", "quarkus-route", "helidon", "undertow", "http4k", "nancy", "go-restful", "hanami", "roda", "rack", "activeadmin"}
# 아무것도 걸려 있지 않으면 누구나 부르는 틀 (auth._MODELED_FW 에 더한다)
OPEN = frozenset(("nicegui", "dash", "web2py", "web.py", "flask-appbuilder", "mediawiki", "fat-free", "flight", "nancy", "abp", "servicestack", "go-zero", "huma", "go-restful", "goframe", "revel", "roda", "rack", "october", "api-platform", "hyperf",
                  "jenkins", "quarkus-route", "undertow", "helidon", "http4k"))


def _bare(s) -> str:
    s = str(s or "").strip()
    return s[1:-1] if len(s) > 1 and s[0] == s[-1] and s[0] in "\"'`" else ""


def _said(s) -> list:
    """글 안의 따옴표 글들"""
    out, i, s = [], 0, str(s or "")
    while i < len(s):
        if s[i] in "\"'":
            j = s.find(s[i], i + 1)
            if j < 0:
                break
            out.append(s[i + 1:j])
            i = j
        i += 1
    return out


def _last(s: str) -> str:
    return s.strip().strip("'\"").removesuffix("::class").replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1].rsplit(".", 1)[-1]


def _low(s: str) -> str:
    return s[:1].lower() + s[1:]


def _kebab(s: str) -> str:
    out = ""
    for i, ch in enumerate(s):
        out += "-" if ch.isupper() and i and (s[i - 1].islower() or i + 1 < len(s) and s[i + 1].islower()) and out[-1:] != "-" else ""
        out += ch.lower()
    return out


def _cells(t: str) -> dict:
    """'a' => 1, 'b' => [ … ] → {a: "1", b: "[ … ]"}"""
    out = {}
    for x in split(t):
        k, eq, v = x.partition("=>")
        if eq and _bare(k):
            out[_bare(k)] = v.strip()
    return out


def _given(a: dict, *names) -> str:
    """#[Controller(prefix: '/pay')] · @Route(path = "/x") · @GetMapping("/x") 에서 그 이름으로 적은 값"""
    kv = a.get("kv") or {}
    for n in names:
        if kv.get(n):
            return str(kv[n])
    for x in a.get("args") or ():
        k, sep, v = str(x).partition(":")
        if sep and k.strip() in names:
            return _bare(v) or v.strip()
    return ""


class MorePlaces:
    def __init__(self, P):
        self.P, self.F, self.g, self.put = P, P.F, P.g, P.put

    def run(self) -> None:
        for step in (self.python, self.rhymix, self.mediawiki, self.moodle, self.php_classes, self.php_calls, self.java, self.java_calls, self.dwr, self.cs, self.go, self.go_calls, self.go_spec, self.ruby):
            try:
                step()
            except Exception as ex:  # noqa: BLE001  (틀 하나를 읽다가 실패해도 나머지는 읽는다)
                fault(f"moreplaces.{step.__name__}", ex)
                print(f"[moreplaces] {step.__name__} 건너뜀: {type(ex).__name__} {ex}")

    # ------------------------------------------------------------------ 공통
    def text(self, c: dict) -> str:
        return self.F.text(c["repo"], c["file"])

    def classes(self, *exts):
        for c in self.F.classes():
            if c["file"].endswith(exts):
                yield c

    def marks(self, x: dict) -> dict:
        return {a["name"]: a for a in x.get("annotations") or ()}

    def head(self, m: dict) -> str:
        """함수의 머리: 붙은 표시부터 이름 앞까지. private 인지 public 인지는 여기 적혀 있다"""
        out = ""
        for ln in self.F.lines(m["repo"], m["file"])[m["line"] - 1:m["line"] + 11]:
            a, hit, _ = ln.partition(m["name"] + "(")
            out += " " + a
            if hit:
                break
        return out

    def named(self, repo: str, cls: str, *names) -> dict | None:
        """클래스 이름과 메서드 이름으로 찾은 함수 (부모까지)"""
        for c in self.g.classes.get((repo, _last(cls))) or ():
            ms = {m["name"]: m for m in self.F.methods_of(c)}
            for cc in self.g._chain_of(c)[1:]:
                for m in self.F.methods_of(cc):
                    ms.setdefault(m["name"], m)
            got = next((ms[n] for n in names if n in ms), None)
            if got:
                return got
        return None

    # ------------------------------------------------------------------ Python
    def python(self) -> None:
        for (repo, file), fns in list(self.F.by_file.items()):
            if not file.endswith(".py"):
                continue
            t = self.F.text(repo, file)
            if "whitelist" in t and "frappe" in t:
                self._frappe(file, fns)
            if "callback" in t and ("import dash" in t or "from dash" in t):
                for f in fns:
                    a = next((a for a in f["annotations"] if a["name"] in ("callback", "clientside_callback") and any(w in "".join(map(str, a.get("args") or [])) for w in ("Input(", "Output("))), None)
                    if a is not None:
                        self.put(f, "POST", f"/_dash-update-component#{f['name']}", "dash", a["line"])
            if "web.application(" in t:
                self._webpy(repo, t)
            if "nicegui" in t:
                for f in fns:
                    a = next((a for a in f["annotations"] if a["name"] == "page" and (a.get("recv") or "").split(".")[-1] == "ui" and a.get("args")), None)
                    if a is not None and str(a["args"][0]).startswith("/"):
                        self.put(f, "GET", str(a["args"][0]), "nicegui", a["line"])
            if "/controllers/" in "/" + file and any(w in t for w in ("SQLFORM", "request.vars", "request.post_vars", "request.get_vars", "auth.requires", "auth()")) and not any(w in t for w in ("import odoo", "from odoo", "openerp")):
                app = ("/" + file).partition("/applications/")[2].split("/")[0]
                for f in fns:
                    if f["kind"] == "function" and not f["cls"] and not f["params"] and not f["name"].startswith("_"):
                        self.put(f, "ANY", "/" + "/".join(x for x in (app, file.rsplit("/", 1)[-1][:-3], f["name"]) if x), "web2py")
        for e in list(self.g.entries.values()):              # 토네이도의 r"/pay/(\d+)" 는 이름이 없다: 처리 함수의 인자 이름을 붙인다
            if e["framework"] == "tornado" and "{p}" in e["path"]:
                for p in [x for x in self.g.funcs[e["fid"]]["params"] if x != "self"][:e["path"].count("{p}")]:
                    e["path"] = e["path"].replace("{p}", "{" + p.split("=")[0].split(":")[0].strip() + "}", 1)
        for c in self.classes(".py"):
            b, ms = self.P.bases(c), self.F.methods_of(c)
            if "HomeAssistantView" in b:
                self._hass(c, ms)
            elif b & {"APIHandler", "JupyterHandler", "IPythonHandler", "ExtensionHandlerMixin", "ExtensionHandlerJinjaMixin", "APIEntryPointHandler"}:
                self._jupyter(c, ms)
            elif any(a["name"] == "route" for m in ms for a in m["annotations"]) and any(w in self.text(c)[:6000] for w in ("odoo", "openerp")):
                self._odoo(ms)
            elif any(a["name"] in ("expose", "expose_api") and not a.get("recv") for m in ms for a in m["annotations"]):
                self._exposed(c, b, ms)

    def _frappe(self, file: str, fns: list) -> None:
        """@frappe.whitelist(allow_guest=True) def pay(order, amount) → /api/method/shop.api.pay"""
        segs = file[:-3].split("/")
        mod = ".".join(segs[2:] if segs[0] == "apps" else segs)
        for f in fns:
            a = next((a for a in f["annotations"] if a["name"] == "whitelist"), None)
            if a is None:
                continue
            kv = a.get("kv") or {}
            verbs = [v for v in _VERBS if v in str(kv.get("methods", ""))]
            path = f"/api/method/run_doc_method?method={f['name']}" if f["cls"] else f"/api/method/{mod}.{f['name']}"
            door = (PUB, "allow_guest=True: 로그인하지 않아도 부를 수 있다") if str(kv.get("allow_guest")) in ("True", "1") or "True" in (a.get("args") or []) else \
                (REQ, "@frappe.whitelist(): 로그인한 사람이면 역할과 상관없이 누구나 부를 수 있다 (역할은 함수 안에서 따로 확인해야 한다)")
            self.put(f, ",".join(verbs) or "ANY", path, "frappe", a["line"], door=door)

    def _webpy(self, repo: str, t: str) -> None:
        """urls = ('/pay/(.*)', 'Pay', …)"""
        i = t.find("urls")
        o = t.find("(", i) if i >= 0 else -1
        cells = split(t[o + 1:close(t, o)]) if o >= 0 else []
        for p, h in zip(cells[::2], cells[1::2]):
            path, cls = _bare(p.lstrip("rR")), _bare(h) or h
            for c in (self.g.classes.get((repo, cls.rsplit(".", 1)[-1])) or [])[:1] if path else ():
                for m in self.F.methods_of(c):
                    if m["name"] in _VERBS:
                        n, out = 0, path.strip("^$")
                        while "(" in out:
                            z = close(out, out.find("("))
                            n += 1
                            ps = [x for x in m["params"] if x != "self"]
                            out = out[:out.find("(")] + "{" + (ps[n - 1] if len(ps) >= n else f"p{n}") + "}" + out[z + 1:]
                        self.put(m, m["name"], out, "web.py")

    def _hass(self, c: dict, ms: list) -> None:
        at = c.get("attrs") or {}
        door = (PUB, "requires_auth = False: 로그인하지 않아도 부를 수 있다") if str(at.get("requires_auth")).strip() == "False" else (REQ, "Home Assistant 는 requires_auth 를 끄지 않으면 로그인을 요구한다")
        for m in ms:
            if m["name"].upper() in _VERBS:
                self.put(m, m["name"].upper(), _bare(at.get("url")) or f"/api/{_kebab(c['name'])}", "home-assistant", door=door)

    def _jupyter(self, c: dict, ms: list) -> None:
        """(url_path_join(base, "ext", "run"), RunHandler)"""
        want = [m for m in ms if m["name"].upper() in _VERBS and m["id"] not in self.g.entries]
        path = ""
        for (repo, file) in self.F.by_file if want else ():
            if repo != c["repo"] or not file.endswith(".py"):
                continue
            for ln in self.F.lines(repo, file):
                head, hit, _ = ln.partition(c["name"])
                if hit and head.rstrip().endswith(",") and "(" in head:
                    path = path or "/" + "/".join(x.strip("/") for x in _said(head[head.find("("):]) if x.strip("/") and x.replace("_", "").replace("-", "").replace("/", "").isalnum() and x != "base_url")
        for m in want:
            self.put(m, m["name"].upper(), path or f"/{_kebab(c['name'].removesuffix('Handler'))}", "jupyter")

    def _odoo(self, ms: list) -> None:
        """@http.route(['/my/orders', '/my/orders/page/<int:page>'], type='http', auth='user')"""
        for m in ms:
            for a in m["annotations"]:
                if a["name"] != "route":
                    continue
                kv = a.get("kv") or {}
                said = str((a.get("args") or [""])[0] or kv.get("route") or "")
                auth = str(kv.get("auth", "user")).strip("'\"")
                door = (PUB, f"auth='{auth}': 로그인하지 않아도 부를 수 있다") if auth in ("public", "none") else (REQ, f"auth='{auth}': 로그인해야 부를 수 있다 (어떤 사람인지는 함수 안에서 따로 봐야 한다)")
                verbs = [v for v in _VERBS if v in str(kv.get("methods", ""))]
                for p in _said(said) if said[:1] in "[(" else [said]:
                    if p.startswith("/"):
                        self.put(m, ",".join(verbs) or "ANY", p, "odoo", a["line"], door=door)
                e = self.g.entries.get(m["id"])
                if e is not None and e["framework"] == "fastapi/flask":
                    e["framework"] = "odoo"

    def _exposed(self, c: dict, b: set, ms: list) -> None:
        """Flask-AppBuilder · Flask-Admin: @expose('/pay/<int:oid>', methods=['POST'])"""
        t, at, name = self.text(c), c.get("attrs") or {}, c["name"]
        admin = "flask_admin" in t
        if not admin and "flask_appbuilder" not in t and not any(x.endswith(("RestApi", "SupersetView", "BaseApi", "ModelView", "BaseView")) for x in b | {name}):
            return
        api = any(x.endswith(("Api", "RestApi")) for x in b)
        res = _bare(at.get("resource_name"))
        base = _bare(at.get("route_base")) or (f"/api/v1/{res or name.lower()}" if api else f"/admin/{name.lower()}" if admin else f"/{name.lower()}")
        door = None
        if admin:
            gate = next((m for cc in self.g._chain_of(c) for m in self.F.methods_of(cc) if m["name"] == "is_accessible"), None)
            door = (REQ, "is_accessible() 이 볼 수 있는 사람을 정한다", gate["file"], gate["line"]) if gate else (PUB, "Flask-Admin 은 is_accessible() 을 적지 않으면 누구에게나 연다")
        for m in ms:
            for a in m["annotations"]:
                if a["name"] in ("expose", "expose_api"):
                    kv = a.get("kv") or {}
                    verbs = [v for v in _VERBS if v in str(kv.get("methods", "")).upper()]
                    self.put(m, ",".join(verbs) or "GET", base + "/" + str((a.get("args") or [kv.get("url") or ""])[0]).lstrip("/"), "flask-admin" if admin else "flask-appbuilder", a["line"], door=door)

    # ------------------------------------------------------------------ PHP
    def rhymix(self) -> None:
        """modules/pay/conf/module.xml: <action name="procPayCreate" type="controller" permission="member" />"""
        from .places import _xml
        for repo, p, rel in self.P.files("conf/module.xml"):
            root, home = _xml(p), rel.rsplit("conf/module.xml", 1)[0]
            mod = home.rstrip("/").rsplit("/", 1)[-1]
            text = (read_text(p) or "").split("\n") if root is not None else []
            for a in root.iter("action") if root is not None else ():
                name, kind, perm = a.get("name") or "", a.get("type") or a.get("class") or "", (a.get("permission") or "").strip()
                if not name:
                    continue
                f = next((f for x in self.g.by_name.get((repo, name)) or () for f in [self.g.funcs[x]] if f["file"].startswith(home)), None)
                if f is None:
                    continue
                no = next((i for i, ln in enumerate(text, 1) if f'"{name}"' in ln), 1)
                admin = "Admin" in name or "admin" in kind.lower()
                door = (PUB, "permission=\"guest\": 로그인하지 않아도 부를 수 있다") if perm == "guest" else (REQ, f"module.xml 의 permission=\"{perm}\" 이 있어야 부를 수 있다") if perm else \
                    (REQ, "관리자 기능이라 관리자로 로그인해야 부를 수 있다") if admin else (PUB, "module.xml 에 permission 이 없어 로그인하지 않아도 부를 수 있다 (모듈의 접근 권한 설정이 따로 막을 수 있다)")
                self.put(f, "POST" if name.startswith("proc") else "GET", f"/index.php?module={mod}&act={name}", "rhymix", no, door=(*door, rel, no), file=rel)

    def mediawiki(self) -> None:
        """extension.json: APIModules · SpecialPages · RestRoutes"""
        for repo, p, rel in self.P.files("extension.json"):
            try:
                d = json.loads(read_text(p) or "{}")
            except ValueError:
                continue
            who = lambda v: _last(str(v.get("class") or v.get("factory") or "") if isinstance(v, dict) else str(v))
            for key, way in (("APIModules", "/api.php?action="), ("APIListModules", "/api.php?action=query&list="), ("APIPropModules", "/api.php?action=query&prop="), ("SpecialPages", "/index.php?title=Special:")):
                for name, v in (d.get(key) or {}).items() if isinstance(d, dict) and isinstance(d.get(key), dict) else ():
                    f = self.named(repo, who(v), "execute")
                    if f is not None:
                        self.put(f, "ANY", way + name, "mediawiki")
            for r in d.get("RestRoutes") or () if isinstance(d, dict) else ():
                f = self.named(repo, who(r), "run", "execute") if isinstance(r, dict) else None
                if f is not None:
                    verbs = r.get("method") or "GET"
                    self.put(f, ",".join(verbs) if isinstance(verbs, list) else str(verbs), "/rest.php" + str(r.get("path") or ""), "mediawiki")

    def moodle(self) -> None:
        """db/services.php: $functions = ['local_pay_create' => ['classname' => …, 'methodname' => …, 'loginrequired' => false]]"""
        for (repo, file) in list(self.F.by_file):
            if not ("/" + file).endswith("/db/services.php"):
                continue
            t = self.F.text(repo, file)
            i = t.find("$functions")
            o = min((x for x in (t.find("[", i), t.find("(", i)) if x >= 0), default=-1) if i >= 0 else -1
            for name, v in _cells(t[o + 1:close(t, o)]).items() if o >= 0 else ():
                c = _cells(v[v.find("[") + 1 if v.startswith("[") else v.find("(") + 1:].rstrip("]) \n"))
                f = self.named(repo, _bare(c.get("classname")) or c.get("classname") or "", _bare(c.get("methodname")) or "execute")
                if f is not None:
                    no = t[:max(t.find(name), 0)].count("\n") + 1
                    door = (PUB, "loginrequired 가 false: 로그인하지 않아도 부를 수 있다", file, no) if (c.get("loginrequired") or "").lower() in ("false", "0") else (REQ, "Moodle 의 웹서비스 함수는 loginrequired 를 끄지 않으면 로그인해야 한다", file, no)
                    self.put(f, "POST", f"/webservice/rest/server.php?wsfunction={name}", "moodle", no, door=door, file=file)

    def php_classes(self) -> None:
        for c in self.P.php():
            b, name, marks = self.P.bases(c), c["name"], self.marks(c)
            if any(x.endswith("Presenter") for x in b) and self.P.marked(c, "Nette\\", "nette/application"):
                self._nette(c)
            elif "ActionController" in b and self.P.marked(c, "TYPO3\\", "typo3/cms"):
                for m in self.P.shown(c):
                    if m["name"].endswith("Action") and len(m["name"]) > 6:
                        ctl = name.removesuffix("Controller")
                        self._as(m, "ANY", f"/index.php?tx_EXT_PLUGIN[controller]={ctl}&tx_EXT_PLUGIN[action]={m['name'][:-6]}", "typo3")
            elif "ComponentBase" in b and self.P.marked(c, "Cms\\Classes", "october/", "winter/"):
                for m in self.P.shown(c):
                    if m["name"].startswith("on") and m["name"][2:3].isupper():
                        self.put(m, "POST", f"/PAGE#{m['name']}", "october", code=f"{name}::{m['name']} (X-OCTOBER-REQUEST-HANDLER)")
            elif "Controller" in b and self.P.marked(c, "Backend\\Classes\\Controller"):          # 싼 확인부터: marked 는 파일을 연다
                segs = [x.lower() for x in (c.get("package") or "").split("\\")] if c.get("package") else ("/" + c["file"].lower()).partition("/plugins/")[2].split("/")
                free = self.P.prop(c, "publicActions")
                for m in self.P.shown(c):
                    opened = free and f"'{m['name']}'" in free[0].replace('"', "'")
                    self._as(m, "ANY", "/backend/" + "/".join([x for x in segs if x != "controllers"][:2] + [name.lower(), m["name"]]), "october",
                             (PUB, "$publicActions 에 들어 있다: 로그인하지 않아도 부를 수 있다", free[1], free[2]) if opened else (REQ, "관리 화면의 컨트롤러라 관리자로 로그인해야 한다"))
            elif {"Controller", "AutoController"} & set(marks) and "Hyperf\\" in self.text(c)[:4000]:
                self._hyperf(c, marks)
        for c in self.classes(".php"):                       # 엔터티에는 함수가 없을 수 있다
            if any(a["name"] in ("ApiResource", "Get", "Post", "Put", "Patch", "Delete", "GetCollection") for a in c.get("annotations") or ()) and "ApiPlatform\\" in self.text(c)[:4000]:
                self._api_platform(c)
        for (repo, file) in list(self.F.by_file):            # TYPO3 의 eID: $GLOBALS['TYPO3_CONF_VARS']['FE']['eID_include']['shop_pay'] = \V\Shop\Eid\Pay::class . '::run'
            if file.endswith("ext_localconf.php") and "eID_include" in self.F.text(repo, file):
                for no, ln in enumerate(self.F.lines(repo, file), 1):
                    head, hit, tail = ln.partition("eID_include")
                    tail = tail.lstrip("'\"")
                    said = _said(tail)
                    if hit and len(said) > 1:
                        cls, _, act = (tail.partition("=")[2].split("::class")[0].strip() + "::" + said[-1].strip(":")).partition("::") if "::class" in tail else said[-1].partition("::")
                        f = self.named(repo, cls, act or "__invoke")
                        if f is not None:
                            self.put(f, "ANY", f"/index.php?eID={next((x for x in said if x.replace('_', '').isalnum()), '')}", "typo3-eid", no, door=(PUB, "eID 로 등록한 함수는 로그인을 거치지 않고 바로 돈다", file, no), file=file)

    def _as(self, f: dict, verb: str, path: str, fw: str, door=None) -> None:
        """이름 규칙으로 짐작해 둔 주소가 있으면 그것을 고쳐 적는다"""
        e = self.g.entries.get(f["id"])
        if e is not None and e["framework"] in ("php-mvc", "codeigniter", "php"):
            del self.g.entries[f["id"]]
        self.put(f, verb, path, fw, door=door)

    def _nette(self, c: dict) -> None:
        """PayPresenter::actionCreate(int $id) → /pay/create?id= · handleGift(string $to) → /pay/?do=gift&to="""
        ctl, door = _kebab(c["name"].removesuffix("Presenter")), None
        for cc in self.g._chain_of(c):
            for m in self.F.methods_of(cc):
                if m["name"] in ("startup", "checkRequirements") and "isLoggedIn" in self.P.body(m):
                    door = door or (REQ, f"{cc['name']}::{m['name']}() 이 로그인했는지 확인한다", m["file"], m["line"])
        for m in self.P.shown(c):
            kind = next((k for k in ("action", "render", "handle") if m["name"].startswith(k) and m["name"][len(k):][:1].isupper()), "")
            if kind:
                act = _kebab(m["name"][len(kind):])
                self._as(m, "ANY", f"/{ctl}/?do={_low(m['name'][6:])}" if kind == "handle" else f"/{ctl}/{act}", "nette", door)

    def _hyperf(self, c: dict, marks: dict) -> None:
        top = marks.get("Controller") or marks["AutoController"]
        pre = _given(top, "prefix") or "/" + _kebab(c["name"].removesuffix("Controller")).replace("-", "_")
        names = lambda x: [_last(y.split("::class")[0]) for a in x.get("annotations") or () if a["name"] in ("Middleware", "Middlewares") for y in split(" ".join(map(str, a.get("args") or [])).strip("[] ")) if "::class" in y]
        for m in self.P.shown(c):
            a = next((a for a in m["annotations"] if a["name"].endswith("Mapping")), None)
            if a is None and "AutoController" not in marks:
                continue
            verb = a["name"][:-7].upper() if a is not None and a["name"] != "RequestMapping" else ",".join(v for v in _VERBS if a is not None and v in _given(a, "methods").upper()) or "ANY"
            path = (_given(a, "path") or next((_bare(x) or str(x) for x in a.get("args") or () if ":" not in str(x).split("'")[0]), "") if a is not None else "") or m["name"]
            self._as(m, verb, path if path.startswith("/") else pre.rstrip("/") + "/" + path, "hyperf")
            e = self.g.entries.get(m["id"])
            if e is not None and (mw := names(c) + names(m)):
                e["note"] = self.F.mw(mw)

    def _api_platform(self, c: dict) -> None:
        """#[ApiResource(operations: [new Post(uriTemplate: '/pay/{id}', processor: PayProcessor::class, security: "is_granted('ROLE_USER')")])]"""
        for a in c.get("annotations") or ():
            whole = " ".join([*map(str, a.get("args") or ()), *(f"{k}: {v}" for k, v in (a.get("kv") or {}).items())])
            top = whole.partition("operations:")[0]
            ops, i = [], whole.find("new ")
            while i >= 0:
                o = whole.find("(", i)
                if o < 0:
                    break
                ops.append((whole[i + 4:o].strip(), whole[o + 1:close(whole, o)]))
                i = whole.find("new ", close(whole, o))
            if a["name"] in ("Get", "Post", "Put", "Patch", "Delete", "GetCollection"):
                ops.append((a["name"], whole))
            for kind, args in ops:
                cell = {k.strip(): v.strip() for x in split(args) for k, s, v in [x.partition(":")] if s}
                lock = next((x for x in (args, top) if "security" in x and ("is_granted" in x or "ROLE_" in x)), "")
                for key, meth in (("processor", "process"), ("provider", "provide"), ("controller", "__invoke")):
                    f = self.named(c["repo"], cell[key].split("::class")[0], meth) if key in cell else None
                    if f is not None:
                        path = _bare(cell.get("uriTemplate")) or f"/{_kebab(c['name']).replace('-', '_')}s" + ("" if kind in ("Post", "GetCollection") else "/{id}")
                        self.put(f, "GET" if kind == "GetCollection" else kind.upper(), "/api" + path, "api-platform", a.get("line") or c["line"], file=c["file"],
                                 door=(REQ, "security 식이 역할을 확인한다", c["file"], a.get("line") or c["line"]) if lock else None)

    def php_calls(self) -> None:
        """$f3->route('POST /pay/@id', 'Pay->create') · Flight::route('GET /list', ['Pay', 'index']) · $r->addRoute('POST', '/pay/{id:\\d+}', 'Pay@create')"""
        for (repo, file), calls in list(self.F.calls_by_file.items()):
            if not file.endswith((".php", ".inc")) or not any(c["name"] in ("route", "get", "post", "put", "patch", "delete", "addRoute") for c in calls):
                continue                                     # 주소를 적는 호출이 없으면 파일을 열지 않는다
            t = self.F.text(repo, file)
            f3, fl = "Base::instance" in t or "f3" in t and "->route(" in t, "Flight::" in t
            for c in calls:
                n, r, a = c["name"], c["recv"] or "", c["args"]
                if n == "eID_include":
                    continue
                if (f3 and n == "route" and r.startswith("$") or fl and r.split("::")[0].endswith("Flight") and n in ("route", "get", "post", "put", "patch", "delete")) and len(a) > 1 and a[0]["literal"]:
                    said = _bare(a[0]["text"]).split()
                    if not said:
                        continue
                    verbs = said[0].split("|") if len(said) > 1 and not said[0].startswith(("/", "@")) else [n.upper() if n != "route" else "ANY"]
                    path = next((x for x in said if x.startswith("/")), "/")
                    f = self._php_target(repo, file, c, a[1]["text"])
                    out, i = "", 0
                    while (k := path.find("@", i)) >= 0:
                        e = k + 1
                        while path[e:e + 1].isalnum() or path[e:e + 1] == "_":
                            e += 1
                        out, i = out + path[i:k] + "{" + path[k + 1:e] + "}", e
                    if f is not None:
                        self._only_routes(repo, file)
                        for v in verbs:
                            self.put(f, v if v in _VERBS else "ANY", out + path[i:], "fat-free" if f3 and r.startswith("$") else "flight", c["line"], c["code"], file=file)
                elif n == "addRoute" and len(a) > 2 and r.startswith("$") and (_bare(a[1]["text"]).startswith("/")):
                    f = self._php_target(repo, file, c, a[2]["text"])
                    if f is not None and f["id"] not in self.g.entries or f is not None and self.g.entries[f["id"]]["framework"] in ("php-method", "php"):
                        self.g.entries.pop(f["id"], None)
                        self._only_routes(repo, file)
                        verbs = [v for v in _VERBS if v in a[0]["text"].upper()] or ["ANY"]
                        path = _bare(a[1]["text"])
                        self.put(f, ",".join(verbs), "/".join("{" + s[1:].split(":")[0].rstrip("}") + "}" if s[:1] == "{" else s for s in path.split("/")), "php-router", c["line"], c["code"], file=file)

    def _only_routes(self, repo: str, file: str) -> None:
        """주소를 등록하기만 하는 파일(public/index.php)은 그 자체가 기능이 아니다. 요청 값을 스스로 읽으면 남긴다"""
        fid = self.g.file_scope.get((repo, file)) or ""
        e = self.g.entries.get(fid)
        reads = lambda c: c["name"] not in ("route", "get", "post", "put", "patch", "delete", "addRoute") and any(a["sources"] for a in c["args"])
        if e is not None and e["framework"] == "php-file" and not any(map(reads, self.g._calls_by_caller.get(fid) or ())) and not any(x["type"] == "call" and self.g.funcs[x["dst"]]["kind"] != "anon" for x in self.g.fwd.get(fid) or ()):
            del self.g.entries[fid]

    def _php_target(self, repo: str, file: str, c: dict, text: str) -> dict | None:
        """'Pay->index' · 'Pay@index' · 'Pay::index' · ['Pay', 'index'] · [Pay::class, 'index'] · function ($id) { … }"""
        s = text.strip()
        if s.startswith(("function", "static function", "fn")):
            return self.P._inline(c, self.F.by_file[(repo, file)])
        cls = act = ""
        if s.startswith(("[", "array(")):
            two = split(s[s.find("[") + 1 if s[0] == "[" else 6:].rstrip("])"))
            if len(two) == 2:
                cls, act = two[0], _bare(two[1])
        elif _bare(s):
            for sep in ("->", "@", "::"):
                if sep in _bare(s):
                    cls, _, act = _bare(s).partition(sep)
                    break
            else:
                ids = self.g.by_name.get((repo, _bare(s))) or []
                return self.g.funcs[ids[0]] if len(ids) == 1 else None
        if cls.startswith("$"):
            fn = self.g.funcs[c["caller"]]
            cls = (fn.get("local_types") or {}).get(cls[1:], "") or cls[1:2].upper() + cls[2:]
        return self.named(repo, cls, act) if cls and act else None

    # ------------------------------------------------------------------ Java · Kotlin
    def java(self) -> None:
        for c in self.classes(".java", ".kt"):
            marks, b, ms, name = self.marks(c), {str(x).split("<")[0].rsplit(".", 1)[-1] for x in c["bases"]}, None, c["name"]
            said = lambda k: any(k in ln for ln in self.F.lines(c["repo"], c["file"])[:60])
            own = lambda: [m for m in self.F.methods_of(c) if m["name"] not in ("<init>", name) and m.get("has_body", True) and not {"private", "protected"} & set(self.head(m).split())]
            ports = [x for y in sorted(b) for x in self.g.classes.get((c["repo"], y)) or () if any(a["name"] == "WebService" for a in x.get("annotations") or ())]
            if "WebService" in marks and own() or ports:
                names = {m["name"] for x in ports for m in self.F.methods_of(x)}
                for m in own():
                    if names and m["name"] not in names or "WebMethod" in self.marks(m) and str((self.marks(m)["WebMethod"].get("kv") or {}).get("exclude")) == "true":
                        continue
                    self.put(m, "POST", f"/services/{_given(marks.get('WebService') or {}, 'serviceName', 'name') or name}#{m['name']}", "jax-ws")
            elif "Endpoint" in marks and (said("com.vaadin") or said("dev.hilla")) or "BrowserCallable" in marks:
                for m in own():
                    k = set(marks) | set(self.marks(m))
                    door = (PUB, "@AnonymousAllowed: 로그인하지 않아도 부를 수 있다") if "AnonymousAllowed" in k else (REQ, "로그인하거나 역할이 있어야 부를 수 있다 (Hilla 는 아무 표시도 없으면 모두 막는다)")
                    self.put(m, "POST", f"/connect/{name}/{m['name']}", "hilla", door=door)
            elif {"Endpoint", "WebEndpoint", "JmxEndpoint"} & set(marks) and said("boot.actuate"):
                for m in own():
                    verb = next((v for k, v in (("ReadOperation", "GET"), ("WriteOperation", "POST"), ("DeleteOperation", "DELETE")) if k in self.marks(m)), "")
                    if verb:
                        eid = _given(marks.get("Endpoint") or marks.get("WebEndpoint") or {}, "id", "value")
                        tail = "".join("/{" + p + "}" for i, p in enumerate(m["params"]) if i < len(m.get("param_annos") or []) and "Selector" in m["param_annos"][i])
                        self.put(m, verb, f"/actuator/{eid or _low(name)}{tail}", "actuator")
            elif "Endpoint" in marks and said("springframework.ws"):
                for m in self.F.methods_of(c):
                    a = self.marks(m).get("PayloadRoot") or self.marks(m).get("SoapAction")
                    if a is not None:
                        self.put(m, "POST", f"/ws#{_given(a, 'localPart', 'value') or m['name']}", "spring-ws")
            elif {"RepositoryRestResource", "RestResource"} & set(marks) and str((marks.get("RepositoryRestResource") or marks.get("RestResource") or {}).get("kv", {}).get("exported")) != "false":
                rest = marks.get("RepositoryRestResource") or marks["RestResource"]
                path = _given(rest, "path") or _low(name.removesuffix("Repository")) + "s"
                for m in self.F.methods_of(c):
                    if str((self.marks(m).get("RestResource") or {}).get("kv", {}).get("exported")) != "false" and m["params"]:
                        self.put(m, "GET", f"/{path}/search/{m['name']}", "data-rest")
            elif "RemoteServiceServlet" in b:
                ifs = [x for y in sorted(b) for x in self.g.classes.get((c["repo"], y)) or () if any(str(z).endswith("RemoteService") for z in x["bases"])]
                rel = next((_said(" ".join(map(str, a.get("args") or [])))[:1] or [str((a.get("args") or [""])[0])] for x in ifs for a in x.get("annotations") or () if a["name"] == "RemoteServiceRelativePath"), [""])[0]
                names = {m["name"] for x in ifs for m in self.F.methods_of(x)}
                for m in own():
                    if m["name"] in names:
                        self.put(m, "POST", f"/{rel or _kebab(name)}#{m['name']}", "gwt")
            elif any(x.startswith("GraphQL") and x.endswith("Resolver") for x in b):
                op = next((k for k in ("Mutation", "Query", "Subscription") if any(k in x for x in b)), "")
                for m in own():
                    self.put(m, "POST", f"/graphql#{op or name.removesuffix('Resolver')}.{_low(m['name'].removeprefix('get')) if m['name'].startswith('get') and op == 'Query' else m['name']}", "graphql-java")
            elif {"Named", "ManagedBean"} & set(marks) and (said("faces") or said("javax.inject") or said("jakarta.inject")) and self._faces(c["repo"]):
                self._jsf(c, marks)
            elif said("org.kohsuke.stapler") or said("jenkins.model") or said("hudson.model"):
                self._stapler(c)
            else:
                for m in self.F.methods_of(c) if said("io.quarkus.vertx.web") else ():
                    for a in m["annotations"]:
                        if a["name"] == "Route" and "RouteBase" not in marks or a["name"] == "Route":
                            pre = _given(marks.get("RouteBase") or {}, "path", "value")
                            path = _given(a, "path", "value") or "/" + _kebab(m["name"])
                            self.put(m, next((v for v in _VERBS if v in _given(a, "methods").upper()), "ANY"), _braces("/" + "/".join(x.strip("/") for x in (pre, path) if x.strip("/"))), "quarkus-route", a.get("line") or m["line"])

    def _faces(self, repo: str) -> bool:
        """화면 파일(.xhtml)이 있는 저장소인가"""
        box = self.__dict__.setdefault("_jsf_repos", {})
        if repo not in box:
            box[repo] = any(f.endswith((".xhtml", "faces-config.xml")) for _rel, f in self.P._conf(repo)) or \
                any("jakarta.faces" in self.F.text(r, f)[:3000] or "javax.faces" in self.F.text(r, f)[:3000] for r, f in self.F.by_file if r == repo and f.endswith((".java", ".kt")))
        return box[repo]

    def _jsf(self, c: dict, marks: dict) -> None:
        """#{payBean.pay} 로 누르는 단추: 인자 없는 공개 함수. 값은 setX 로 채워진다"""
        bean = str((marks.get("Named") or marks["ManagedBean"]).get("args") or [""]).strip("[]'\"") or _given(marks.get("Named") or marks["ManagedBean"], "value", "name") or _low(c["name"])
        fields = set(c.get("fields") or ())
        for m in self.F.methods_of(c):
            n = m["name"]
            if n in ("<init>", c["name"]) or {"private", "protected"} & set(self.head(m).split()) or {"PostConstruct", "PreDestroy", "Override"} & set(self.marks(m)):
                continue
            if n.startswith("set") and _low(n[3:]) in fields and len(m["params"]) == 1:
                self.put(m, "POST", f"/PAGE.xhtml#{bean}.{_low(n[3:])}", "jsf")
            elif not n.startswith(("get", "is", "set")) and len(m["params"]) <= 2 and n not in ("toString", "hashCode", "equals"):
                self.put(m, "POST", f"/PAGE.xhtml#{bean}.{n}", "jsf")

    def _stapler(self, c: dict) -> None:
        """젠킨스: doRun(StaplerRequest req, @QueryParameter String cmd) → …/run"""
        b = self.P.bases(c)
        url = next((_said(self.P.body(m)) for m in self.F.methods_of(c) if m["name"] == "getUrlName"), [])
        open_ = "UnprotectedRootAction" in b
        for m in self.F.methods_of(c):
            n, ts = m["name"], " ".join(str(x) for x in (m["param_types"] or {}).values())
            annos = {x for row in m.get("param_annos") or () for x in row}
            if not (n.startswith("do") and n[2:3].isupper() or n == "doIndex") or not ({"QueryParameter", "AncestorInPath"} & annos or "Stapler" in ts or any(w in (m.get("ret") or "") for w in ("HttpResponse", "FormValidation", "ListBoxModel", "ComboBoxModel"))
                                                                                       or {"RequirePOST", "POST", "GET", "WebMethod", "JavaScriptMethod"} & set(self.marks(m)) or not m["params"] and url):
                continue
            head = f"/{url[-1].strip('/')}" if url else f"/descriptorByName/{(c.get('package') + '.') if c.get('package') else ''}{c['name']}"
            verb = "POST" if {"RequirePOST", "POST"} & set(self.marks(m)) else "ANY"
            self.put(m, verb, head + ("" if n == "doIndex" else "/" + _low(n[2:])), "jenkins",
                     door=(PUB, "UnprotectedRootAction: 로그인하지 않아도 닿는 주소다") if open_ else None)

    def java_calls(self) -> None:
        """Helidon rules.post("/a", this::a) · Undertow Handlers.routing().post("/a", new H()) · http4k "/a" bind POST to ::a"""
        micro = Micro(self.g)
        for (repo, file), calls in list(self.F.calls_by_file.items()):
            if not file.endswith((".java", ".kt")):
                continue
            t = self.F.text(repo, file)
            fw = "helidon" if "io.helidon" in t else "undertow" if "io.undertow" in t else "http4k" if "org.http4k" in t else ""
            if fw == "http4k":
                self._http4k(repo, file, t)
            for c in calls if fw and fw != "http4k" else ():
                n, a, r = c["name"], c["args"], c["recv"] or ""
                if n not in ("get", "post", "put", "delete", "patch", "head", "options", "any", "route", "add", "addPrefixPath", "addExactPath") or len(a) < 2:
                    continue
                said = [_bare(x["text"]) for x in a]
                path = next((x for x in said if x.startswith("/")), "")
                if not path or fw == "undertow" and not any(w in r for w in ("routing(", "Routing", "path(", "handler", "Handler")) and r not in ("routes", "router"):
                    continue
                verb = n.upper() if n.upper() in _VERBS else next((v for v in _VERBS if any(v == x or x_t.strip().endswith("." + v) for x, x_t in zip(said, [y["text"] for y in a]))), "ANY")
                h = a[-1]["text"]
                fs = [self.P._inline(c, self.F.by_file[(repo, file)])] if Micro.is_lambda(h) else micro.handler(self.g.funcs[c["caller"]], h, "handleRequest" if fw == "undertow" else "handle")
                for f in fs[:1]:
                    if f is not None:
                        self.put(f, verb, path, fw, c["line"], c["code"], file=file)

    def _http4k(self, repo: str, file: str, t: str) -> None:
        """"/pay/{id}" bind POST to ::pay"""
        for no, ln in enumerate(t.split("\n"), 1):
            head, hit, tail = ln.partition(" bind ")
            if not hit or not _said(head):
                continue
            verb = next((v for v in _VERBS if tail.lstrip().removeprefix("Method.").startswith(v)), "")
            to = tail.partition(" to ")[2].strip().rstrip(",)")
            if not verb:
                continue
            fns = self.F.by_file[(repo, file)]
            f = next((f for f in fns if f["kind"] == "anon" and no <= f["line"] <= no + 1), None) if to[:1] == "{" else next((self.g.funcs[x] for x in self.g.by_name.get((repo, to.lstrip(":").split("(")[0].split("::")[-1])) or ()), None)
            f = f or (self.g.funcs.get(self.g.file_scope.get((repo, file)) or "") if to[:1] == "{" else None)          # 파일 맨 바깥에 적은 람다는 파일의 코드로 센다
            if f is not None:
                self.put(f, verb, _said(head)[-1], "http4k", no, file=file)

    def dwr(self) -> None:
        """dwr.xml: <create creator="new" javascript="PayDwr"><param name="class" value="a.PayDwr"/></create> · @RemoteProxy"""
        from .places import _xml
        for repo, p, rel in self.P.files("dwr.xml"):
            root = _xml(p)
            if root is None:                                 # DOCTYPE 이 있는 것이 보통이다: 글로 읽는다
                t = read_text(p) or ""
                rows = []
                for part in t.split("<create ")[1:]:
                    one = part.split("</create>")[0]
                    cell = lambda k, s=one: s.partition(f"{k}=")[2][1:].split(s.partition(f"{k}=")[2][:1] or '"')[0]
                    rows.append((cell("javascript"), next((x.partition("value=")[2][1:].split(x.partition("value=")[2][:1] or '"')[0] for x in one.split("<param")[1:] if "class" in x or "beanName" in x), ""),
                                 [x.partition("method=")[2][1:].split(x.partition("method=")[2][:1] or '"')[0] for x in one.split("<include")[1:]], [x.partition("method=")[2][1:].split(x.partition("method=")[2][:1] or '"')[0] for x in one.split("<exclude")[1:]]))
            else:
                rows = [(x.get("javascript") or "", next((y.get("value") or "" for y in x.iter("param") if y.get("name") in ("class", "beanName", "beanId")), ""), [y.get("method") for y in x.iter("include")], [y.get("method") for y in x.iter("exclude")])
                        for x in root.iter("create")]
            for js, cls, only, but in rows:
                name = _last(cls)
                cs = self.g.classes.get((repo, name)) or self.g.classes.get((repo, name[:1].upper() + name[1:])) or self.g.classes.get((repo, name[:1].upper() + name[1:] + "Impl")) or []
                for m in self.F.methods_of(cs[0]) if cs else ():
                    if m["name"] not in ("<init>", cs[0]["name"]) and m.get("visibility") not in ("private", "protected") and (not only or m["name"] in only) and m["name"] not in but:
                        self.put(m, "POST", f"/dwr/call/plaincall/{js or name}.{m['name']}.dwr", "dwr", file=rel, line=1)
        for c in self.classes(".java", ".kt"):
            a = self.marks(c).get("RemoteProxy")
            for m in self.F.methods_of(c) if a is not None else ():
                if "RemoteMethod" in self.marks(m):
                    self.put(m, "POST", f"/dwr/call/plaincall/{_given(a, 'name') or c['name']}.{m['name']}.dwr", "dwr")

    # ------------------------------------------------------------------ C#
    def cs(self) -> None:
        for c in self.classes(".cs"):
            b, name = self.P.bases(c), c["name"]
            ms = [m for m in self.F.methods_of(c) if m["name"] != "<init>"]
            shown = lambda m: "public" in self.head(m).split()
            if name.endswith("AppService") and any(x.endswith("ApplicationService") or x.endswith("AppService") for x in b) and c.get("kind") != "interface" and not any("false" in str(a.get("args")) for a in c.get("annotations") or () if a["name"] == "RemoteService"):
                for m in ms:
                    if not shown(m) or any(a["name"] == "RemoteService" and "false" in str(a.get("args")) for a in m["annotations"]):
                        continue
                    n = m["name"].removesuffix("Async")
                    verb, cut = next(((v, w) for v, ws in (("GET", ("GetList", "GetAll", "Get")), ("PUT", ("Put", "Update")), ("DELETE", ("Delete", "Remove")), ("POST", ("Create", "Add", "Insert", "Post")), ("PATCH", ("Patch",)))
                                      for w in ws if n.startswith(w)), ("POST", ""))
                    key = "/{id}" if m["params"][:1] == ["id"] else ""
                    rest = _kebab(n[len(cut):])
                    self.put(m, verb, f"/api/app/{_kebab(name.removesuffix('AppService'))}{key}" + (f"/{rest}" if rest else ""), "abp")
            elif "Service" in b and any(m["name"] in ("Any", "Get", "Post", "Put", "Delete", "Patch") for m in ms) and "ServiceStack" in self.text(c):
                for m in ms:
                    t = str(next(iter((m["param_types"] or {}).values()), "")).split("<")[0]
                    for dto in (self.g.classes.get((c["repo"], t)) or [])[:1] if m["name"] in ("Any", "Get", "Post", "Put", "Delete", "Patch") else ():
                        ways = [a for a in dto.get("annotations") or () if a["name"] == "Route"]
                        locks = [a["name"] for x in (dto, c, m) for a in x.get("annotations") or () if a["name"] in ("Authenticate", "RequiredRole", "RequiredPermission", "ValidateIsAuthenticated", "ValidateHasRole")]
                        for a in ways or [{"args": [f"/api/{t}"]}]:
                            args = [str(x) for x in a.get("args") or []]
                            self.put(m, args[1].replace(" ", ",") if len(args) > 1 and args[1].split(",")[0].split()[0] in _VERBS else m["name"].upper().replace("ANY", "ANY"), args[0], "servicestack",
                                     door=(REQ, f"[{locks[0]}] 가 붙어 있다", dto["file"], dto["line"]) if locks else None)
            elif "NancyModule" in b:
                self._nancy(c)
            elif c.get("kind") != "interface":
                for x in b:
                    for i in self.g.classes.get((c["repo"], x)) or ():
                        if any(a["name"] == "ServiceContract" for a in i.get("annotations") or ()):
                            opens = {m["name"]: m for m in self.F.methods_of(i) if any(a["name"] == "OperationContract" for a in m["annotations"])}
                            for m in ms:
                                if m["name"] in opens:
                                    w = next((a for a in opens[m["name"]]["annotations"] if a["name"] in ("WebInvoke", "WebGet")), None)
                                    path = _given(w or {}, "UriTemplate") or m["name"]
                                    self.put(m, "GET" if w is not None and w["name"] == "WebGet" else "POST", f"/{name}.svc/{path.lstrip('/')}", "wcf")

    def _nancy(self, c: dict) -> None:
        """Post("/pay/{id}", args => …) · Get["/list"] = _ => …"""
        src, base, gate = self.P.src(c).split("\n"), "", 0
        fns = [f for f in self.F.by_file[(c["repo"], c["file"])] if f["kind"] == "anon" and f["cls"] == c["name"]]
        for no, ln in enumerate(src, c["line"]):
            if ": base(" in ln and _said(ln):
                base = _said(ln[ln.find(": base("):])[0]
            if "RequiresAuthentication(" in ln or "RequiresClaims(" in ln:
                gate = no
        for no, ln in enumerate(src, c["line"]):
            s = ln.strip()
            verb = next((v for v in _VERBS if s.startswith((v.capitalize() + "(", v.capitalize() + "[", v.capitalize() + "<"))), "")
            f = next((f for f in fns if f["line"] == no), None) if verb and _said(s) else None
            if f is not None:
                self.put(f, verb, "/" + "/".join(x.strip("/") for x in (base, _said(s)[0]) if x.strip("/")), "nancy", no, door=(REQ, "this.RequiresAuthentication() 이 걸려 있다", c["file"], gate) if gate else None)

    # ------------------------------------------------------------------ Go
    def go(self) -> None:
        """GoFrame: 요청 구조체의 g.Meta `path:"/pay" method:"post"` 와 그것을 받는 메서드"""
        metas = {}
        for c in self.classes(".go"):
            if "Meta" in c["bases"]:
                ln = next((x for x in self.P.src(c).split("\n") if "g.Meta" in x or "gmeta.Meta" in x), "")
                tag = lambda k: ln.partition(f'{k}:"')[2].split('"')[0]
                if tag("path"):
                    metas[(c["repo"], c["name"])] = tag("path"), tag("method").upper() or "ANY"
        for f in list(self.g.funcs.values()) if metas else ():
            if f["lang"] != "go" or f["kind"] != "method":
                continue
            t = next((str(x).split(".")[-1].lstrip("*") for x in (f["param_types"] or {}).values() if (f["repo"], str(x).split(".")[-1].lstrip("*")) in metas), "")
            if t:
                path, verb = metas[(f["repo"], t)]
                self.put(f, verb, _braces(path), "goframe")

    def _tree(self, repo: str, file: str):
        from .extract import _parser
        try:
            src = (self.g.root / repo / file).read_bytes()
            return Tree(repo, file, src, _parser("go").parse(src).root_node, self.F.by_file[(repo, file)])
        except (OSError, KeyError, ValueError):
            return None

    def go_calls(self) -> None:
        """go-zero server.AddRoutes([]rest.Route{…}, rest.WithJwt(…)) · huma.Register(api, huma.Operation{…}, fn) · ws.Route(ws.POST("/{id}").To(p.create))"""
        U = None
        for (repo, file) in list(self.F.by_file):
            if not file.endswith(".go"):
                continue
            t = self.F.text(repo, file)
            zero, huma, rest = "go-zero" in t and "AddRoute" in t, "danielgtaylor/huma" in t, "go-restful" in t and ".To(" in t
            if not (zero or huma or rest):
                continue
            T = self._tree(repo, file)
            U = U or Unrolled(self.g, self.g.handlers)
            tops, held = {}, {}
            for n in T.calls if T is not None and rest else ():                                        # ws.Filter(auth): 이 묶음의 주소 모두에 걸린다
                f = n.child_by_field_name("function")
                if f is not None and T.t(f).endswith(".Filter") and T.t(f).count(".") == 1:
                    held.setdefault(T.t(f).split(".")[0], []).append(T.t(n.child_by_field_name("arguments")).strip("()"))
            for n in T.calls if T is not None else ():
                f = n.child_by_field_name("function")
                if f is None or f.type != "selector_expression":
                    continue
                name, recv = T.t(f.child_by_field_name("field")), T.t(f.child_by_field_name("operand"))
                args = [a for a in n.child_by_field_name("arguments").named_children if a.type != "comment"]
                line = n.start_point[0] + 1
                if zero and name in ("AddRoute", "AddRoutes") and args:
                    self._go_zero(U, T, args, line)
                elif huma and recv.split(".")[-1] == "huma" and len(args) > 2:
                    op = U.norm(T.x.of(args[1]), {}, T.at)
                    if name == "Register" and op[0][0] == "o":
                        cell = lambda k: U.norm(x, op[1], op[2]) if (x := U.pick(op[0], k, op[2])) is not None else (["?"], {}, T.at)
                        path, verb, lock = cell("Path")[0], U.how(cell("Method")), U.pick(op[0], "Security", op[2]) is not None
                    elif name.upper() in _VERBS:
                        path, verb, lock = op[0], [name.upper()], False
                    else:
                        continue
                    ids, wraps = U.hand((T.x.of(args[2]), {}, T.at))
                    if ids and path[0] == "s":
                        self.put(self.g.funcs[ids[0]], ",".join(verb), path[1], "huma", line, door=(MAYBE, "Operation 에 Security 를 적어 두었다 (확인하는 미들웨어가 있는지 볼 것)") if lock else None, file=file)
                elif rest and name == "Path" and len(args) == 1:
                    tops[recv.split(".")[0].split("(")[0]] = T.x.of(args[0])[1] if T.x.of(args[0])[0] == "s" else ""
                elif rest and name == "To" and len(args) == 1:
                    m = T.t(f.child_by_field_name("operand"))
                    verb = next((v for v in _VERBS if f".{v}(" in m), "")
                    said = _said(m.partition(f".{verb}(")[2]) if verb else []
                    ids, _w = U.hand((T.x.of(args[0]), {}, T.at))
                    if not ids and T.t(args[0]).count(".") == 1:                                       # To(p.create): 같은 묶음에 적은 메서드
                        home, act = file.rpartition("/")[0], T.t(args[0]).split(".")[1]
                        ids = [x for x in self.g.by_name.get((repo, act)) or () if self.g.funcs[x]["file"].rpartition("/")[0] == home][:1]
                    if verb and ids:
                        gates, up, x = list(held.get(m.split(".")[0], ())), n.parent, f.child_by_field_name("operand")
                        while x is not None and x.type == "call_expression" and (g := x.child_by_field_name("function")).type == "selector_expression":                        # .POST("/a").Filter(auth).To(f)
                            if T.t(g).endswith(".Filter"):
                                gates.append(T.t(x.child_by_field_name("arguments")).strip("()"))
                            x = g.child_by_field_name("operand")
                        while up is not None and up.type in ("selector_expression", "call_expression"):                        # .Filter(auth)
                            if up.type == "call_expression" and T.t(up.child_by_field_name("function")).endswith(".Filter"):
                                gates.append(T.t(up.child_by_field_name("arguments")).strip("()"))
                            up = up.parent
                        self.put(self.g.funcs[ids[0]], verb, tops.get(m.split(".")[0], "") + (said[0] if said else ""), "go-restful", line, file=file, note=self.F.mw(gates))

    def _go_zero(self, U, T, args: list, line: int) -> None:
        pre, lock, gates = "", None, []
        for a in args[1:]:
            x = T.x.of(a)
            who = x[1][2] if x[0] == "c" and x[1][0] == "g" else ""
            if who == "WithPrefix" and x[2] and x[2][0][0] == "s":
                pre = x[2][0][1]
            elif who == "WithJwt" or who == "WithJwtTransition":
                lock = REQ, "rest.WithJwt: 로그인 토큰을 확인한다"
        head = T.x.of(args[0])
        if head[0] == "c" and head[1][0] == "g" and head[1][2] == "WithMiddlewares" and len(head[2]) > 1:                             # rest.WithMiddlewares([]rest.Middleware{ctx.CheckAuth}, []rest.Route{…}...)
            gates = [y[2] if y[0] == "g" else str(y[1]) for y in head[2][0][1] if y[0] in ("g", "v")] if head[2][0][0] == "l" else []
            head = head[2][1][1] if head[2][1][0] == "*" else head[2][1]
        rows = U.norm(head, {}, T.at)
        for row in (rows[0][1] if rows[0][0] == "l" else [rows[0]] if rows[0][0] == "o" else ()):
            cell = lambda k: U.pick(row, k, rows[2])
            path = U.norm(cell("Path"), rows[1], rows[2])[0] if row[0] == "o" and cell("Path") is not None else ["?"]
            if path[0] != "s" or cell("Handler") is None:
                continue
            ids, wraps = U.hand((cell("Handler"), rows[1], rows[2]))
            verb = U.how(U.norm(cell("Method"), rows[1], rows[2])) if cell("Method") is not None else ["ANY"]
            if ids:
                self.put(self.g.funcs[ids[0]], ",".join(verb), pre + _braces(path[1]), "go-zero", line, door=lock, file=T.file, note=self.F.mw([*gates, *(w[0] for w in wraps)]))

    def go_spec(self) -> None:
        """oapi-codegen: openapi.yaml 의 operationId: createPay → 서버 구조체의 CreatePay. 이름만 같은 서비스 함수나 시험의 가짜는 주소가 아니다.
        만들어진 코드가 등록하는 같은 주소(siw.CreatePay)는 이 함수 하나로 합치고, 거기 걸린 미들웨어를 옮겨 온다"""
        for repo, files in self.P.by_repo.items():
            if not any(f.endswith(".go") for f in files) or "oapi-codegen" not in (read_text(self.g.root / repo / "go.mod") or "") and not any("oapi-codegen" in self.F.text(repo, f)[:400] for f in files if f.endswith(".go")):
                continue
            made, met = {}, set()
            for e in list(self.g.entries.values()):
                f = self.g.funcs.get(e["fid"]) or {}
                if e["repo"] == repo and (f.get("cls") or "").endswith("Wrapper") and "generated" in self.F.text(repo, f["file"])[:400].lower():
                    for x in (e, *(e.get("alts") or ())):
                        x["path"] = x["path"][10:] or "/" if x["path"].lower().startswith("/{baseurl}") else x["path"]
                        made.setdefault((f["name"], x["path"]), x)
                    e["alt_paths"] = [a for a in dict.fromkeys((x["method"], x["path"]) for x in e.get("alts") or ()) if a != (e["method"], e["path"])]
                    e["alts"] = [x for x in e.get("alts") or () if (x["method"], x["path"]) in e["alt_paths"]]
            for rel, base in self.P._conf(repo):
                if not base.endswith((".yaml", ".yml")):
                    continue
                path = verb = ""
                for ln in (read_text(self.g.root / repo / rel) or "").split("\n"):
                    s = ln.strip()
                    if s.startswith(("/", "'/", '"/')) and s.endswith(":"):
                        path = s[:-1].strip("'\"")
                    elif s.rstrip(":").upper() in _VERBS and s.endswith(":"):
                        verb = s[:-1].upper()
                    elif s.startswith("operationId:") and path:
                        op = s[12:].strip().strip("'\"")
                        name = "".join(x[:1].upper() + x[1:] for x in op.replace("-", "_").split("_"))
                        for x in self.g.by_name.get((repo, name)) or ():
                            f = self.g.funcs[x]
                            ts = {p: str(y) for p, y in (f["param_types"] or {}).items()}
                            if f["kind"] == "method" and not f["file"].endswith((".gen.go", "_gen.go", "_test.go")) and "Client" not in (f["cls"] or "") and \
                                    any("ResponseWriter" in y or "RequestObject" in y or "Ctx" in y or "Context" in y and (f.get("quals") or {}).get(p) != "context" for p, y in ts.items()):
                                self.put(f, verb or "ANY", path, "oapi", door=None)
                                old, new = made.get((name, _braces(path))), self.g.entries.get(x)
                                if old is not None and new is not None:
                                    new.update({k: old[k] for k in ("mws", "mw_at", "on", "note", "missed", "early") if old.get(k) and not new.get(k)})
                                    met.add(old["fid"])
            for x in met:
                self.g.entries.pop(x, None)

    # ------------------------------------------------------------------ Ruby
    def ruby(self) -> None:
        for (repo, file), calls in list(self.F.calls_by_file.items()):
            if not file.endswith((".rb", ".ru")):
                continue
            t, fns = self.F.text(repo, file), self.F.by_file[(repo, file)]
            if "Hanami" in t and "outes" in t:
                for c in calls:
                    if c["name"].upper() in _VERBS and len(c["args"]) > 1 and c["args"][0]["literal"]:
                        said = _bare(c["args"][1]["text"].partition(":")[2].strip() if c["args"][1]["text"].startswith("to:") else c["args"][1]["text"])
                        f = self._hanami(repo, said) if said else None
                        if f is not None:
                            self.put(f, c["name"].upper(), _braces(_bare(c["args"][0]["text"])), "hanami", c["line"], c["code"], file=file)
            elif "Roda" in t:
                self._roda(calls, fns, file)
            elif "ActiveAdmin.register" in t:
                self._activeadmin(calls, fns)
            if file.endswith(".ru"):
                for c in calls:
                    if c["name"] == "run" and c["args"]:
                        cls = c["args"][0]["text"].split(".new")[0].rsplit("::", 1)[-1].strip()
                        f = self.named(repo, cls, "call") or self.P._inline(c, fns)
                        if f is not None and f["id"] not in self.g.entries:
                            self.put(f, "ANY", "/*", "rack", c["line"], c["code"], file=file)

    def _hanami(self, repo: str, said: str) -> dict | None:
        """pay.create → app/actions/pay/create.rb 의 handle(call)"""
        tail = "/" + said.replace(".", "/").replace("#", "/") + ".rb"
        for (r, file), fns in self.F.by_file.items():
            if r == repo and ("/" + file).endswith(tail):
                return next((f for n in ("handle", "call") for f in fns if f["name"] == n), None)
        return None

    def _roda(self, calls: list, fns: list, file: str) -> None:
        """r.on 'pay' do … r.post Integer do |id| … end end → POST /pay/{id}"""
        anon = [f for f in fns if f["kind"] == "anon"]
        at = {}
        for c in calls:
            if c["recv"] == "r" and c["name"] in ("on", "is", "get", "post", "put", "delete", "patch", "root"):
                f = next((f for f in anon if f["line"] == c["line"] and f["id"] not in at), None)
                if f is not None:
                    at[f["id"]] = (f, c)
        for f, c in list(at.values()):
            if c["name"] in ("on",) or c["name"] == "is" and any(g["line"] > f["line"] and g["end_line"] < f["end_line"] for g, _c in at.values()):
                continue
            segs, verb = [], c["name"].upper() if c["name"].upper() in _VERBS else "GET" if c["name"] == "root" else "ANY"
            for g, d in sorted(at.values(), key=lambda x: (x[0]["line"], -x[0]["end_line"])):
                if g["line"] <= f["line"] and f["end_line"] <= g["end_line"]:
                    ps = iter(g["params"])
                    for a in d["args"]:
                        s = a["text"].strip()
                        if _bare(s):
                            segs.append(_bare(s))
                        elif s in ("Integer", "String") or s.startswith(("/", ":")):
                            segs.append("{" + next(ps, "p") + "}")
            self.put(f, verb, "/" + "/".join(segs), "roda", c["line"], c["code"], file=file)

    def _activeadmin(self, calls: list, fns: list) -> None:
        model = next((c["args"][0]["text"] for c in calls if c["recv"] == "ActiveAdmin" and c["name"] == "register" and c["args"]), "")
        res = _kebab(model.rsplit("::", 1)[-1]).replace("-", "_") + "s"
        for c in calls:
            if c["name"] in ("member_action", "collection_action", "batch_action", "page_action") and c["args"]:
                f = next((f for f in fns if f["kind"] == "anon" and f["line"] == c["line"]), None)
                verb = next((v for v in _VERBS if any(a["text"].strip(": ").upper() == v for a in c["args"][1:]) or f"method: :{v.lower()}" in c["code"]), "POST" if c["name"] == "batch_action" else "GET")
                act = c["args"][0]["text"].strip(":'\"")
                if f is not None:
                    self.put(f, verb, f"/admin/{res}" + ("/{id}" if c["name"] == "member_action" else "") + f"/{act}", "activeadmin", c["line"], c["code"], door=(REQ, "ActiveAdmin 화면이라 관리자로 로그인해야 한다"))


# ====================================================================== 요청 값이 들어오는 인자
_SKIP = frozenset(("ctx", "context", "_", "w", "r", "rc", "session", "info", "env", "environment", "dataFetchingEnvironment", "operation", "serverCtx", "svcCtx", "res", "resp", "response"))
_SKIP_T = frozenset(("Context", "HttpSession", "HttpServletRequest", "HttpServletResponse", "DataFetchingEnvironment", "CancellationToken", "RequestInterface", "ResponseInterface", "ResponseWriter", "Request", "MessageContext", "Principal"))
_PLAIN = frozenset(("string", "String", "int", "Integer", "long", "Long", "double", "decimal", "Decimal", "bool", "Boolean", "boolean", "float", "Float", "Double", "BigDecimal", "Guid", "UUID", "mixed", "object", "Object", "DateTime", "int64", "int32",
                    "uint64", "uint", "Date", "LocalDate", "LocalDateTime", "array", "List", "Set", "string?", "int?", ""))


def takes(fn: dict, e: dict) -> list:
    """→ [(이름, 묶음 전체인가, 형)]"""
    fw, types, out = e["framework"], fn.get("param_types") or {}, []
    annos = fn.get("param_annos") or []
    for i, p in enumerate(str(x) for x in fn.get("params") or ()):
        n, t = p.lstrip("$*&").split("=")[0].split(":")[0].strip(), str(types.get(p) or "")
        core = t.rsplit(".", 1)[-1].split("<")[0].split("\\")[-1].lstrip("*?")
        if not n.isidentifier() or core in _SKIP_T or n in _SKIP or "{" + n + "}" in e["path"]:
            continue
        if fw == "api-platform":
            if n in ("data", "uriVariables"):
                out.append((n, True, ""))
        elif fw == "jsf":
            if fn["name"].startswith("set"):
                out.append((n, False, t))
        elif fw == "spring-ws":
            if i < len(annos) and "RequestPayload" in annos[i]:
                out.append((n, True, t))
        elif fw in ALL:
            out.append((n, core not in _PLAIN and core[:1].isupper(), t))
    return out
