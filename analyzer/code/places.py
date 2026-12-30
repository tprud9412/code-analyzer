"""주소를 코드의 부르기로 적지 않는 틀: 파일이 놓인 자리 · 클래스와 함수의 이름 · 따로 둔 설정 파일이 주소를 정한다.

  PHP     PrestaShop · Magento 1/2 · OpenCart · CakePHP · ThinkPHP · Laminas/Zend · Drupal · Symfony(yaml) · Nextcloud · Joomla · WordPress(REST · 결제 알림)
  JS/TS   Cloudflare Worker · Deno/Bun · Firebase Functions · Vercel · AdonisJS · LoopBack 4 · Elysia · node:http · gRPC · NestJS 마이크로서비스 · 챗봇(Slack·Discord·Telegram)
          그 밖에 설정 객체 · 파일 자리 · 클래스로 적는 틀(Payload · Strapi · Medusa · Meteor · Feathers · Sails …)은 jsplaces.py
  Java    Vert.x(이름으로 가리킨 것) · Play(conf/routes) · gRPC
  C#      FastEndpoints · gRPC · WebForms · .asmx · .ashx · Web API 2
  Go      Beego · gRPC · Connect
  Python  gRPC · CherryPy · Channels · Gradio · Streamlit · Chainlit · 챗봇
  그 밖의 PHP · Python · Java · C# · Go · Ruby 틀(Frappe · Odoo · 라이믹스 · Moodle · DWR · JAX-WS · Jenkins · go-zero …)은 moreplaces.py

로그인이 필요한지를 틀이 정해 두는 것(관리자 화면, 결제 알림 주소, 스스로 잠가 두는 틀)은 door 로 함께 적는다. 판정은 auth.py 가 한다.
요청 값이 어느 인자로 들어오는지는 given() 이 말한다."""
from __future__ import annotations

import re
from xml.etree import ElementTree as ET

from ..common import fault, load_yaml_docs, read_text
from .jsplaces import FRAMEWORKS as JS_MADE, JsPlaces, sent, takes
from .keys import keylike
from .livewire import live_of
from .moreplaces import FRAMEWORKS as MORE, MorePlaces, takes as more_takes
from .pathrules import close, split

REQ, PUB, MAYBE = "REQUIRED", "PUBLIC", "LIKELY"
_LIFE = frozenset(("initialize", "beforeFilter", "beforeRender", "afterFilter", "beforeRedirect", "implementedEvents", "invokeAction", "init", "_initialize", "beforeAction", "afterAction", "behaviors",
                   "middleware", "render", "redirect", "startupProcess", "shutdownProcess", "components", "loadModel", "loadComponent", "paginate", "isAuthorized", "createView", "viewClasses"))
_GREETS = ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")


def _bare(s: str) -> str:
    s = (s or "").strip()
    return s[1:-1] if len(s) > 1 and s[0] == s[-1] and s[0] in "\"'`" else ""


def _last(s: str) -> str:
    """\\App\\Http\\Order::class · 'App\\Order' → Order"""
    return s.strip().strip("'\"").removesuffix("::class").replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1].rsplit(".", 1)[-1]


def kebab(s: str) -> str:
    """PayNow → pay-now"""
    out = ""
    for i, ch in enumerate(s):
        out += "-" if ch.isupper() and i and (s[i - 1].islower() or i + 1 < len(s) and s[i + 1].islower()) and out[-1:] != "-" else ""
        out += ch.lower() if ch != "_" else "-"
    return out


def _low(s: str) -> str:
    return s[:1].lower() + s[1:]


def named(path: str, mark: str, pair: str) -> str:
    """주소의 이름표를 {이름} 으로 적는다: `:id([0-9]+)`(":", "()") · `$id<[0-9]+>`("$", "<>") · `(?P<id>[0-9]+)`("(?P<", ">)")"""
    out, i = "", 0
    while (k := path.find(mark, i)) >= 0:
        j = k + len(mark)
        e = j
        while path[e:e + 1].isalnum() or path[e:e + 1] == "_":
            e += 1
        out += path[i:k] + ("{" + path[j:e] + "}" if e > j else mark)
        i = e
        if e > j and path[e:e + 1] == pair[0]:
            z = path.find(pair[1], e + 1)
            i = z + 1 if z > 0 else len(path)
    return out + path[i:]


def _quoted_after(text: str, word: str) -> list:
    """word 뒤의 첫 따옴표 글들: .middleware(['auth:web' … → [auth:web]"""
    out, i = [], text.find(word)
    while i >= 0:
        rest = text[i + len(word):].lstrip().removeprefix("[").lstrip()
        if rest[:1] in ("'", '"') and rest[1:2]:
            out.append(rest[1:].split(rest[0])[0])
        i = text.find(word, i + len(word))
    return out


def _xml(path) -> ET.Element | None:
    """바깥 것을 읽지 않고(DOCTYPE 이 있으면 읽지 않는다) 설정 XML 을 읽는다"""
    t = read_text(path) or ""
    if not t.strip() or "<!DOCTYPE" in t[:3000] or "<!ENTITY" in t:
        return None
    try:
        return ET.fromstring(t.encode("utf-8"))
    except (ET.ParseError, ValueError):
        return None


class Places:
    def __init__(self, F):
        self.F, self.g, self._subs, self._srcs = F, F.g, {}, {}
        self.by_repo = {}
        for repo, file in F.by_file:
            self.by_repo.setdefault(repo, []).append(file)
        self.cls_of = {}
        for lst in self.g.classes.values():
            for c in lst:
                self.cls_of.setdefault((c["repo"], c["file"]), []).append(c)

    def run(self) -> None:
        for step in (self.livewire, self.php_classes, self.magento, self.yaml_routes, self.nextcloud, self.wordpress, self.js_files, self.js_calls, self.js_made, self.java_classes, self.vertx, self.small_servers, self.play,
                     self.dotnet, self.beego, self.go_rpc, self.python_classes, self.screens, self.more, self.sockets, self.bots):
            try:
                step()
            except Exception as ex:  # noqa: BLE001  (틀 하나를 읽다가 실패해도 나머지는 읽는다)
                fault(f"places.{step.__name__}", ex)
                print(f"[places] {step.__name__} 건너뜀: {type(ex).__name__} {ex}")

    # ------------------------------------------------------------------ 공통
    def put(self, f: dict, verb: str, path: str, fw: str, line: int = 0, code: str = "", door=None, file: str = "", note: str = "") -> None:
        """진입점 하나. door = (상태, 이유[, 파일, 줄]): 틀이 스스로 정해 둔 로그인 여부"""
        file, line = file or f["file"], line or f["line"]
        self.F.add(f["id"], verb, path, fw, file, line, code or self.line(f["repo"], file, line), note)
        e = self.g.entries.get(f["id"])
        if door and e is not None:
            regs = [e, *(e.get("alts") or ())]
            one = next((x for x in regs if (x["file"], x["line"], x["method"]) == (file, line, verb)), None) or next((x for x in regs if x["path"] == path), None)
            if one is not None and not one.get("door"):
                at = door[2:] if len(door) > 3 else (file, line)
                one["door"] = {"status": door[0], "kind": "framework-door", "detail": door[1], "file": at[0], "line": at[1], "repo": f["repo"], "code": self.line(f["repo"], at[0], at[1])[:200]}

    def line(self, repo: str, file: str, no: int) -> str:
        ls = self.F.lines(repo, file)
        return ls[no - 1].strip()[:200] if 0 < no <= len(ls) else ""

    def bases(self, c: dict) -> set:
        """이 클래스와 부모들이 물려받는 것의 이름 전부 (저장소 밖의 것도)"""
        k = (c["repo"], c["file"], c["name"])
        if k not in self._subs:
            self._subs[k] = {str(b).split("<")[0].split("[")[0].rsplit("\\", 1)[-1].rsplit(".", 1)[-1] for cc in self.g._chain_of(c) for b in cc["bases"]}
        return self._subs[k]

    def src(self, c: dict) -> str:
        """클래스의 글"""
        k = (c["repo"], c["file"], c["name"])
        if k not in self._srcs:
            self._srcs[k] = "\n".join(self.F.lines(c["repo"], c["file"])[c["line"] - 1:c.get("end_line") or c["line"]])
        return self._srcs[k]

    def body(self, f: dict) -> str:
        return "\n".join(self.F.lines(f["repo"], f["file"])[f["line"] - 1:f["end_line"]])

    def prop(self, c: dict, name: str) -> tuple | None:
        """PHP 클래스(부모까지)에 적은 속성 값 → (글, 파일, 줄): public $auth = true;"""
        for cc in self.g._chain_of(c):
            for no, ln in enumerate(self.src(cc).split("\n"), cc["line"]):
                s = ln.strip()
                if s.startswith(("public ", "protected ", "private ", "var ", "static ")) and "$" + name in s:
                    head, eq, v = s.partition("=")
                    if eq and head.split()[-1] == "$" + name:
                        return v.strip().rstrip(";").strip(), cc["file"], no
        return None

    def shown(self, c: dict) -> list:
        """밖에서 부를 수 있는 함수들"""
        return [m for m in self.F.methods_of(c) if (m.get("visibility") or "public") == "public" and not m["name"].startswith("__") and m["name"] != "<init>" and m.get("has_body", True)]

    def php(self):
        for c in self.F.classes():
            if c["file"].endswith((".php", ".inc", ".module")) and c["methods"]:
                yield c

    def files(self, name: str, ext: str = ""):
        """(저장소, 파일의 절대 경로, 저장소 안의 경로). name 으로 끝나는 설정 파일"""
        for repo in self.by_repo:
            for rel in self.g.repo_files.get(repo) or ():
                if rel.endswith(name):
                    yield repo, self.g.root / repo / rel, rel
            for p in self._conf(repo):
                if p[0].endswith(name) and p[0] not in (self.g.repo_files.get(repo) or ()):
                    yield repo, self.g.root / repo / p[0], p[0]

    _SKIP = frozenset(("node_modules", "vendor", ".git", "dist", "build", "target", "bin", "obj", "test", "tests", "Test", "Tests"))

    def _conf(self, repo: str) -> list:
        """이 저장소의 주소를 적는 설정 파일들 (저장소마다 한 번만 훑는다)"""
        box = self.__dict__.setdefault("_confs", {})
        if repo not in box:
            box[repo] = out = []
            if not any(f.endswith((".php", ".module", ".inc", ".java", ".kt", ".go")) for f in self.by_repo.get(repo) or ()):
                return out                                   # 이런 설정 파일로 주소를 적는 언어가 없다
            go = any(f.endswith(".go") for f in self.by_repo[repo])
            from ..common import walk
            top = self.g.root / repo
            for n, (d, dirs, fs) in enumerate(walk(top)):
                dirs[:] = [x for x in dirs if x not in self._SKIP]
                if n > 20_000:
                    break
                for f in fs:
                    if f in ("routes.xml", "webapi.xml", "di.xml", "schema.graphqls", "routes", "routing.yml", "routes.yml", "routing.yaml", "routes.yaml", "module.xml", "extension.json", "dwr.xml", "faces-config.xml") or \
                            f.endswith((".routing.yml", ".routes")) or f.endswith(".xhtml") and not any(x.endswith(".xhtml") for _r, x in out) or go and f.endswith((".yaml", ".yml")) and any(w in f.lower() for w in ("openapi", "swagger", "api", "spec")) or \
                            "/config/routes/" in f"{d}/".replace("\\", "/") and f.endswith((".yml", ".yaml")):
                        out.append(((type(top)(d) / f).relative_to(top).as_posix(), f))
        return box[repo]

    def livewire(self) -> None:
        live_of(self.g).entries(self.put)

    def more(self) -> None:
        MorePlaces(self).run()

    # ------------------------------------------------------------------ PHP: 클래스의 자리와 이름
    def php_classes(self) -> None:
        seen = {}
        for c in self.php():
            repo, file, b, name = c["repo"], c["file"], self.bases(c), c["name"]
            at = "/" + file
            if b & {"ModuleFrontController", "FrontController", "ProductListingFrontController", "ModuleAdminController", "AdminController", "FrontControllerCore", "AdminControllerCore"} and "Laravel" not in name:
                self._presta(c, b, at)
            elif "Module" in b or "PaymentModule" in b or "CarrierModule" in b:
                for m in self.shown(c):
                    if m["name"] == "getContent":
                        self.put(m, "ANY", f"/admin/index.php?controller=AdminModules&configure={c['name'].lower()}", "prestashop", door=(REQ, "PrestaShop 모듈 설정 화면: 관리자로 로그인해야 열린다"))
            elif name.startswith("Controller") and "/controller/" in at and "Controller" in b or "/controller/" in at and "Controller" in b and self.marked(c, "Opencart\\"):
                self._opencart(c, at)
            elif "/controller" in at.lower() and self.marked(c, "think\\", "topthink") and (b or name not in ("Base", "BaseController")):
                self._think(c, at)
            elif b & {"Mage_Core_Controller_Front_Action", "Mage_Adminhtml_Controller_Action", "Mage_Core_Controller_Varien_Action"}:
                front = self._front_name(c)
                admin = "Mage_Adminhtml_Controller_Action" in b
                for m in self.shown(c):
                    if m["name"].endswith("Action") and m["name"] != "Action":
                        ctl = _low(name.rsplit("_", 1)[-1].removesuffix("Controller"))
                        self.put(m, "ANY", f"/{front}/{ctl}/{_low(m['name'][:-6])}", "magento1", door=(REQ, "Magento 관리자 컨트롤러: 관리자로 로그인해야 열린다") if admin else None)
            elif name.endswith("Controller") and ("/Controller/" in at or "/controllers/" in at.lower()) and any(x == "AppController" or x == "Controller" for x in b) and self._cake_repo(repo):
                self._cake(c, at)
            elif any(x.endswith(("ActionController", "AbstractController", "AbstractRestfulController", "Zend_Controller_Action")) or x == "Controller" for x in b) or name.endswith("Controller"):
                if seen.setdefault((repo, "sf"), self._symfony_repo(repo)):
                    continue                                 # 주소를 애너테이션·yaml 로 적는 저장소: 이름만으로 짐작하지 않는다
                for m in self.shown(c):
                    if m["name"].endswith("Action") and len(m["name"]) > 6 and m["id"] not in self.g.entries:
                        self.put(m, "ANY", f"/{kebab(name.removesuffix('Controller'))}/{kebab(m['name'][:-6])}", "php-mvc")
            elif b & {"JControllerLegacy", "JController", "JControllerForm", "JControllerAdmin"} or b & {"BaseController", "FormController", "AdminController"} and self.marked(c, "Joomla\\"):
                self._joomla(c, at)

    def marked(self, c: dict, *words) -> bool:
        """이 파일이나 저장소가 그 틀의 것인가"""
        box = self.__dict__.setdefault("_marks", {})
        k = (c["repo"], c["file"])
        if k not in box:
            box[k] = self.F.text(*k)[:6000]
        if any(w in box[k] for w in words):
            return True
        k = (c["repo"], "")
        if k not in box:
            box[k] = read_text(self.g.root / c["repo"] / "composer.json") or ""
        return any(w.rstrip("\\") in box[k] for w in words)

    def _symfony_repo(self, repo: str) -> bool:
        return any(e["framework"] == "symfony" and e["repo"] == repo for e in self.g.entries.values()) or "symfony/framework-bundle" in (read_text(self.g.root / repo / "composer.json") or "")

    def _presta(self, c: dict, b: set, at: str) -> None:
        """modules/pay/controllers/front/validation.php → index.php?fc=module&module=pay&controller=validation"""
        page = at.rsplit("/", 1)[-1].rsplit(".", 1)[0]
        admin = bool(b & {"ModuleAdminController", "AdminController", "AdminControllerCore"}) and not b & {"ModuleFrontController", "FrontController"}
        if admin:
            path = f"/admin/index.php?controller={c['name'].removesuffix('Core').removesuffix('Controller')}"
            door = (REQ, "PrestaShop 관리자 컨트롤러: 직원으로 로그인해야 열린다")
        else:
            segs = at.split("/")
            i = segs.index("controllers") if "controllers" in segs else 0
            mod = segs[i - 1] if i > 1 else c["repo"].rsplit("/", 1)[-1]
            php_self = self.prop(c, "php_self")
            path = f"/index.php?fc=module&module={mod}&controller={page}" if "ModuleFrontController" in b else \
                f"/index.php?controller={_bare(php_self[0]) if php_self and _bare(php_self[0]) else kebab(page.removesuffix('Controller'))}"
            auth = self.prop(c, "auth")
            door = (REQ, "PrestaShop 프런트 컨트롤러의 $auth = true: 로그인하지 않은 손님은 로그인 화면으로 보낸다", auth[1], auth[2]) if auth and auth[0].lower() == "true" else None
        for m in self.shown(c):
            n = m["name"]
            if n in ("postProcess", "initContent", "init", "display", "displayAjax", "run", "process", "initProcess", "renderForm", "renderView", "renderList") or \
                    n.startswith(("displayAjax", "ajaxProcess", "process")) and n[-1:].islower() or n.startswith("ajax"):
                act = n.removeprefix("displayAjax").removeprefix("ajaxProcess")
                self.put(m, "ANY", path + (f"&ajax=1&action={act}" if act != n and act else ""), "prestashop", door=door)

    def _opencart(self, c: dict, at: str) -> None:
        """catalog/controller/extension/payment/pay.php 의 callback() → index.php?route=extension/payment/pay/callback"""
        side, _, rest = at.partition("/controller/")
        route = rest.rsplit(".", 1)[0]
        four = "namespace Opencart\\" in self.F.text(c["repo"], c["file"])[:3000]
        if four and "/extension/" in side + "/":
            route = "extension/" + side.split("/extension/")[1].split("/")[0] + "/" + route if "/extension/" in side else route
        admin = side.rstrip("/").endswith(("/admin", "/administrator")) or side.rstrip("/").rsplit("/", 1)[-1] in ("admin", "backend")
        free = route.startswith(("common/login", "common/forgotten", "common/reset", "error/", "startup/", "common/logout"))
        for m in self.shown(c):
            path = ("/admin" if admin else "") + f"/index.php?route={route}" + ("" if m["name"] == "index" else ("." if four else "/") + m["name"])
            self.put(m, "ANY", path, "opencart", door=(REQ, "OpenCart 관리자 화면: 로그인과 user_token 이 있어야 열린다") if admin and not free else None)

    def _think(self, c: dict, at: str) -> None:
        """application/index/controller/Order.php 의 pay() → /index/order/pay · app/controller/Order.php → /order/pay"""
        head, _, rest = at.partition("/controller/")
        mod = head.rsplit("/", 1)[-1]
        mod = "" if mod in ("app", "application", "") else mod
        ctl = "/".join(kebab(x).replace("-", "_") for x in rest.rsplit(".", 1)[0].split("/"))
        free, right = self.prop(c, "noNeedLogin"), self.prop(c, "noNeedRight")          # FastAdmin 의 관례: 로그인하지 않아도 되는 기능의 이름
        for m in self.shown(c):
            if m["name"] in _LIFE or m["name"].startswith("_"):
                continue
            door = None
            if free or right:
                names = [x.lower() for x in (free[0] if free else "").replace('"', "'").split("'")[1::2]]
                door = (PUB, f"$noNeedLogin 에 {m['name']} 이(가) 들어 있다: 로그인하지 않아도 부를 수 있다", *(free or right)[1:]) if "*" in names or m["name"].lower() in names else \
                    (REQ, "$noNeedLogin 에 없는 기능이라 로그인해야 부를 수 있다", *(free or right)[1:])
            self.put(m, "ANY", "/" + "/".join(x for x in (mod, ctl, m["name"].lower() if m["name"] != "index" else "") if x), "thinkphp", door=door)

    def _front_name(self, c: dict) -> str:
        """Magento 1 모듈의 etc/config.xml 에 적은 <frontName>"""
        top = c["file"].partition("/controllers/")[0]
        t = read_text(self.g.root / c["repo"] / top / "etc" / "config.xml") or ""
        i = t.find("<frontName>")
        name = t[i + 11:t.find("<", i + 11)].strip() if i >= 0 else ""
        return name if name.replace("_", "").replace("-", "").isalnum() else c["name"].split("_")[1].lower() if c["name"].count("_") > 1 else "{frontName}"

    def _cake_repo(self, repo: str) -> bool:
        box = self.__dict__.setdefault("_cakes", {})
        if repo not in box:
            files = self.g.repo_files.get(repo) or ()
            box[repo] = "cakephp/cakephp" in (read_text(self.g.root / repo / "composer.json") or "") or any(f.endswith(("/lib/Cake/Core/App.php", "app/Config/core.php", "cake/libs/controller/controller.php")) for f in files) or \
                any("use Cake\\" in self.F.text(repo, f)[:3000] for f in list(files)[:400] if f.endswith("Controller.php"))
        return box[repo]

    def _cake(self, c: dict, at: str) -> None:
        """src/Controller/Admin/OrdersController.php 의 payNow() → /admin/orders/pay-now"""
        sub = at.rsplit("/Controller/", 1)[-1] if "/Controller/" in at else at.lower().rsplit("/controllers/", 1)[-1]
        pre = "".join("/" + kebab(x) for x in sub.split("/")[:-1])
        lock = self._cake_lock(c)
        for m in self.shown(c):
            if m["name"] in _LIFE or m["name"].startswith("_"):
                continue
            door = None
            if lock:
                where, names, all_, unsure = lock
                door = (PUB, f"{m['name']} 은(는) 로그인하지 않아도 되는 기능 목록에 들어 있다", *names[m["name"].lower()]) if m["name"].lower() in names else \
                    (PUB, "모든 기능을 로그인 없이 부르게 열어 두었다", *all_) if all_ else (MAYBE if unsure else REQ, "CakePHP 인증 컴포넌트가 걸려 있고 이 기능은 예외 목록에 없다", *where)
            self.put(m, "ANY", f"{pre}/{kebab(c['name'].removesuffix('Controller'))}" + ("" if m["name"] == "index" else "/" + kebab(m["name"])), "cakephp", door=door)

    def _cake_lock(self, c: dict):
        """인증 컴포넌트를 건 자리와 거기서 빼 둔 기능들 → ((파일, 줄), {기능: (파일, 줄)}, 모두 연 자리, 모르는 것이 있는가)"""
        where, names, all_, unsure = None, {}, None, False
        for cc in self.g._chain_of(c):
            t = self.src(cc)
            for no, ln in enumerate(t.split("\n"), cc["line"]):
                if where is None and ("loadComponent('Auth" in ln or 'loadComponent("Auth' in ln or "$components" in ln and "'Auth'" in ln or "'Auth' =>" in ln and "$components" in t):
                    where = (cc["file"], no)
                for w in ("allowUnauthenticated(", "addUnauthenticatedActions(", "Auth->allow("):
                    i = ln.find(w)
                    if i < 0 or ln.strip().startswith(("//", "*", "#")):
                        continue
                    j = t.find(ln)
                    j = t.find(w, j) + len(w) - 1
                    args = t[j + 1:close(t, j)].strip()
                    said = [x for x in args.replace('"', "'").split("'")[1::2] if x]
                    if not args or args in ("'*'", "['*']", "array('*')"):
                        all_ = (cc["file"], no)
                    elif said:
                        names.update({x.lower(): (cc["file"], no) for x in said})
                    else:
                        unsure = True
        return (where, names, all_, unsure) if where else None

    def _joomla(self, c: dict, at: str) -> None:
        com = next((x for x in at.split("/") if x.startswith("com_")), "")
        admin = "/administrator/" in at or "/admin/" in at
        ctl = at.rsplit("/", 1)[-1].rsplit(".", 1)[0].removesuffix("Controller").lower()
        for m in self.shown(c):
            if m["name"] not in ("getModel", "display", "execute", "__construct") and not m["name"].startswith("_"):
                self.put(m, "ANY", ("/administrator" if admin else "") + f"/index.php?option={com or 'com_{name}'}&task={ctl}.{m['name']}", "joomla", door=(REQ, "Joomla 관리자 쪽 컨트롤러: 관리자로 로그인해야 열린다") if admin else None)

    # ------------------------------------------------------------------ Magento 2
    def magento(self) -> None:
        fronts, prefer = {}, {}
        for repo, p, rel in self.files("routes.xml"):
            root = _xml(p)
            for r in root.iter("route") if root is not None else ():
                mod = next((m.get("name") for m in r.iter("module") if m.get("name")), "")
                if r.get("frontName") and mod:
                    fronts[(repo, rel.partition("/etc/")[0] if "/etc/" in rel else "", "adminhtml" in rel)] = r.get("frontName")
        for repo, p, rel in self.files("di.xml"):
            root = _xml(p)
            for r in root.iter("preference") if root is not None else ():
                prefer[(repo, _last(r.get("for") or ""))] = _last(r.get("type") or "")
        for c in self.php():
            at, b = "/" + c["file"], self.bases(c)
            if "/Controller/" not in at or not (b & {"Action", "HttpGetActionInterface", "HttpPostActionInterface", "ActionInterface", "CsrfAwareActionInterface", "HttpPutActionInterface", "HttpDeleteActionInterface"} or
                                                any(x.endswith("Action") for x in b) and self.marked(c, "Magento\\")):
                continue
            if not self.marked(c, "Magento\\"):
                continue
            f = next((m for cc in self.g._chain_of(c)[:3] for m in self.F.methods_of(cc) if m["name"] == "execute"), None)
            if f is None:
                continue
            top, _, sub = at[1:].partition("/Controller/") if "/Controller/" in at[1:] else ("", "", at[1:].partition("Controller/")[2])
            admin = sub.startswith("Adminhtml/")
            front = next((fronts[k] for k in ((c["repo"], top, admin), (c["repo"], top, not admin)) if k in fronts), "") or top.rsplit("/", 1)[-1].lower() or "{frontName}"
            tail = sub.removeprefix("Adminhtml/").rsplit(".", 1)[0].split("/")
            path = "/" + "/".join((["admin"] if admin else []) + [front] + ["_".join(x.lower() for x in tail[:-1])] * bool(tail[:-1]) + [_low(tail[-1]).lower()])
            verbs = [v for v, w in (("GET", "HttpGetActionInterface"), ("POST", "HttpPostActionInterface"), ("PUT", "HttpPutActionInterface"), ("DELETE", "HttpDeleteActionInterface")) if w in b]
            self.put(f, ",".join(verbs) or "ANY", path, "magento", door=(REQ, "Magento 관리자 컨트롤러: 관리자로 로그인하고 ADMIN_RESOURCE 권한이 있어야 열린다") if admin else None)
        for repo, p, rel in self.files("webapi.xml"):
            root = _xml(p)
            text = (read_text(p) or "").split("\n") if root is not None else []
            for r in root.iter("route") if root is not None else ():
                s = r.find("service")
                if s is None or not r.get("url"):
                    continue
                want, name = _last(s.get("class") or ""), s.get("method") or ""
                who = [x for x in (prefer.get((repo, want)), want) if x] + [i["name"] for i in self.g.implementers.get(want, []) if i["repo"] == repo]
                fid = next((x for n in dict.fromkeys(who) for x in self.g.methods.get((repo, n, name), []) if self.g.funcs[x].get("has_body", True)), None)
                if fid is None:
                    continue
                no = next((i for i, ln in enumerate(text, 1) if f'"{r.get("url")}"' in ln and (r.get("method") or "") in ln), 1)
                refs = [x.get("ref") or "" for x in r.iter("resource")]
                door = (PUB, "webapi.xml 의 resource 가 anonymous: 로그인하지 않아도 부를 수 있다", rel, no) if "anonymous" in refs else \
                    (REQ, "webapi.xml 의 resource 가 self: 로그인한 고객만 부를 수 있다", rel, no) if refs == ["self"] else (REQ, f"webapi.xml 의 resource 권한({', '.join(refs)[:80]})이 있어야 부를 수 있다", rel, no) if refs else None
                path = "/rest" + "/".join("{" + x[1:] + "}" if x.startswith(":") else x for x in r.get("url").split("/"))
                self.put(self.g.funcs[fid], (r.get("method") or "ANY").upper(), path, "magento-api", no, door=door, file=rel)
        for repo, p, rel in self.files("schema.graphqls"):
            op, text = "", read_text(p) or ""
            for no, ln in enumerate(text.split("\n"), 1):
                s = ln.strip()
                if s.startswith(("type ", "extend type ", "interface ", "input ")):
                    op = s.removeprefix("extend ").split()[1].split("{")[0]
                i = s.find("@resolver(")
                if i < 0:
                    continue
                cls = _last(_bare(s[i + 10:].partition(":")[2].split(")")[0].split(",")[0].strip()).replace("\\\\", "\\"))
                fld = s.split("(")[0].split(":")[0].strip()
                for fid in self.g.methods.get((repo, cls, "resolve"), [])[:1]:
                    self.put(self.g.funcs[fid], "POST", f"/graphql#{op}.{fld}", "graphql", no, file=rel, code=s[:200])

    # ------------------------------------------------------------------ yaml 로 적은 라우트: Drupal · Symfony
    def yaml_routes(self) -> None:
        for repo in self.by_repo:
            for rel, f in self._conf(repo):
                if not f.endswith((".yml", ".yaml")):
                    continue
                text = read_text(self.g.root / repo / rel) or ""
                if not any(w in text for w in ("_controller", "_form", "controller:")):
                    continue
                lines = text.split("\n")
                for d in load_yaml_docs(text):
                    for name, r in d.items() if isinstance(d, dict) else ():
                        if isinstance(r, dict) and isinstance(r.get("path"), str):
                            self._yaml_route(repo, rel, lines, str(name), r, f.endswith(".routing.yml"))

    def _yaml_route(self, repo: str, rel: str, lines: list, name: str, r: dict, drupal: bool) -> None:
        d = r.get("defaults") if isinstance(r.get("defaults"), dict) else {}
        need = r.get("requirements") if isinstance(r.get("requirements"), dict) else {}
        no = next((i for i, ln in enumerate(lines, 1) if ln.startswith(name + ":")), 1)
        ms = r.get("methods") or []
        verb = ",".join(str(m).upper() for m in (ms if isinstance(ms, list) else str(ms).replace("|", ",").split(","))) or "ANY"
        ref = str(d.get("_controller") or r.get("controller") or "")
        cls, _, m = ref.replace("::", ":").rpartition(":")
        got = [self.g.funcs[x] for x in (self.g.methods.get((repo, _last(cls), m)) or self.g.methods.get((repo, _last(ref), "__invoke")) or [])[:1]] if ref else []
        if d.get("_form"):
            got = [self.g.funcs[x] for k in ("submitForm", "validateForm", "buildForm") for x in self.g.methods.get((repo, _last(str(d["_form"])), k), [])[:1]]
        door = None
        if drupal and need:
            said = {k: str(v) for k, v in need.items()}
            perm = said.get("_permission", "")
            if perm and perm.strip() != "access content" or said.get("_role") or said.get("_user_is_logged_in", "").upper() == "TRUE":
                door = (REQ, f"라우트에 권한이 걸려 있다: {perm or said.get('_role') or '로그인한 사용자만'}")
            elif said.get("_custom_access") or said.get("_entity_access") or said.get("_entity_create_access"):
                door = (MAYBE, f"접근을 판단하는 함수가 따로 있다: {said.get('_custom_access') or said.get('_entity_access') or said.get('_entity_create_access')}")
            elif said.get("_access", "").upper() == "TRUE" or perm:
                door = (PUB, "라우트가 누구에게나 열려 있다 (_access: TRUE)" if not perm else "'access content' 권한은 보통 로그인하지 않은 사람에게도 준다")
        for f in got:
            self.put(f, verb, r["path"], "drupal" if drupal else "symfony", no, door=door, file=rel, code=f"{name}: {r['path']} → {ref or d.get('_form')}")

    # ------------------------------------------------------------------ Nextcloud
    def nextcloud(self) -> None:
        ways = {}
        for repo, p, rel in self.files("appinfo/routes.php"):
            t = read_text(p) or ""
            i = t.find("'name'")
            while i >= 0:
                a = max(t.rfind("[", 0, i), t.rfind("array(", 0, i))
                one = t[a:close(t, t.find("(", a) if t.startswith("array(", a) else a)]
                kv = {k.strip().strip("'\""): v.strip().strip("'\"") for k, s, v in (x.partition("=>") for x in split(one.partition("[" if one[:1] == "[" else "(")[2])) if s}
                if "#" in kv.get("name", ""):
                    ways[(repo, kv["name"].lower().replace("_", ""))] = (kv.get("url", ""), kv.get("verb", "GET").upper(), rel, t.count("\n", 0, i) + 1)
                i = t.find("'name'", i + 6)
        for c in self.php():
            b = self.bases(c)
            if not b & {"Controller", "ApiController", "OCSController", "PublicShareController", "AuthPublicShareController"} or "/Controller/" not in "/" + c["file"] or not self.marked(c, "OCP\\AppFramework", "OCA\\"):
                continue
            app = c["repo"].rsplit("/", 1)[-1]
            for m in self.shown(c):
                w = ways.get((c["repo"], f"{c['name'].removesuffix('Controller')}#{m['name']}".lower().replace("_", "")))
                own = next((a for a in m["annotations"] if a["name"] in ("FrontpageRoute", "ApiRoute")), None)
                doc = self.above(m)
                if not w and not own and "NoAdminRequired" not in doc and "PublicPage" not in doc:
                    continue
                names = {a["name"] for a in m["annotations"]}
                door = (PUB, "PublicPage: 로그인하지 않아도 부를 수 있다") if "PublicPage" in doc or "PublicPage" in names else \
                    (REQ, "로그인한 사용자면 누구나 부를 수 있다 (NoAdminRequired)" if "NoAdminRequired" in doc or "NoAdminRequired" in names else "Nextcloud 는 따로 적지 않으면 관리자만 부르게 한다")
                verb = w[1] if w else next((v for v in _GREETS if f"'{v}'" in str(own) or f'"{v}"' in str(own)), "ANY") if own else "ANY"
                url = re.sub(r"\{(\w+)\}", r"{\1}", w[0]) if w else "/" + m["name"]
                self.put(m, verb, f"/index.php/apps/{app}/" + url.lstrip("/"), "nextcloud", door=door)

    def above(self, fn: dict) -> str:
        """함수 바로 위에 붙은 설명글과 #[…] 표시 (앞 함수의 것은 넣지 않는다)"""
        ls, i = self.F.lines(fn["repo"], fn["file"]), fn["line"] - 1
        while i > 0 and ls[i - 1].strip()[:2] in ("#[", "/*", "*", "* ", "*/", "//", "") or i > 0 and ls[i - 1].strip()[:1] == "*":
            i -= 1
        return "\n".join(ls[i:fn["line"]])

    # ------------------------------------------------------------------ WordPress: 배열로 적은 처리 함수
    _WP_VERBS = {"READABLE": "GET", "CREATABLE": "POST", "EDITABLE": "POST,PUT,PATCH", "DELETABLE": "DELETE", "ALLMETHODS": "ANY"}

    def _wp_target(self, repo: str, file: str, at: dict, text: str) -> dict | None:
        """array($this, 'x') · [__CLASS__, 'x'] · [Pay::class, 'x'] · 'Pay::x' · 'x' 가 가리키는 함수"""
        t = text.strip()
        if t.startswith(("array(", "[")):
            two = [x.strip() for x in split(t[t.find("(" if t[0] == "a" else "[") + 1:close(t, t.find("(" if t[0] == "a" else "["))])]
            name = _bare(two[1]) if len(two) == 2 else ""
            who = two[0].strip("&") if len(two) == 2 else ""
            cls = at.get("cls") if who in ("$this", "__CLASS__", "self::class", "static::class", "get_class($this)", "get_class( $this )") else _last(who) if "::class" in who or _bare(who) else ""
        else:
            cls, _, name = (_bare(t) or "").rpartition("::")
            cls = _last(cls) if cls else ""
        if not name:
            return None
        got = self.g.methods.get((repo, cls, name), []) if cls else [x for x in self.g.by_name.get((repo, name), []) if not self.g.funcs[x]["cls"]]
        if cls and not got:                                  # 부모 클래스의 함수
            c = self.g._class(repo, cls)
            got = [x for cc in (self.g._chain_of(c) if c else ()) for x in self.g.methods.get((repo, cc["name"], name), [])]
        return self.g.funcs[got[0]] if got else None

    def wordpress(self) -> None:
        for (repo, file), calls in list(self.F.calls_by_file.items()):
            if not file.endswith(".php"):
                continue
            for c in calls:
                if c["name"] not in ("add_action", "register_rest_route") or len(c["args"]) < 2:
                    continue
                at, text = self.g.funcs[c["caller"]], self.F.text(repo, file)
                i = sum(len(x) + 1 for x in self.F.lines(repo, file)[:c["line"] - 1])
                i = text.find(c["name"], i)
                j = text.find("(", i)
                if i < 0 or j < 0:
                    continue
                args = [x.strip() for x in split(text[j + 1:close(text, j)])]
                if len(args) < 2:
                    continue
                if c["name"] == "add_action":
                    self._wp_hook(repo, file, at, c, args)
                elif len(args) > 2:
                    self._wp_rest(repo, file, at, c, args)

    def _wp_hook(self, repo: str, file: str, at: dict, c: dict, args: list) -> None:
        hook = args[0].strip("'\"")
        f = self._wp_target(repo, file, at, args[1]) if args[1].startswith(("array(", "[")) or hook.startswith(("woocommerce_api_", "'woocommerce_api_")) else None
        if f is None:
            return
        if hook.startswith("woocommerce_api_"):
            name = hook.removeprefix("woocommerce_api_")
            name = name if name.replace("_", "").replace("-", "").isalnum() else "{id}"
            self.put(f, "ANY", f"/?wc-api={name}", "wordpress", c["line"], c["code"], (PUB, "WooCommerce 가 결제사의 알림을 받는 주소: 로그인 없이 누구나 부를 수 있다"), file)
        elif hook.startswith(("wp_ajax_nopriv_", "admin_post_nopriv_")):
            self.put(f, "POST", f"/wp-admin/admin-{'ajax' if 'ajax' in hook else 'post'}.php?action={hook.split('nopriv_', 1)[1]}", "wordpress", c["line"], c["code"], (PUB, "nopriv: 로그인하지 않아도 부를 수 있다"), file)
        elif hook.startswith(("wp_ajax_", "admin_post_")):
            e = self.g.entries.get(f["id"])
            if e is None or e["framework"] == "php-method":
                self.put(f, "POST", f"/wp-admin/admin-{'ajax' if 'ajax' in hook else 'post'}.php?action={hook.removeprefix('wp_ajax_').removeprefix('admin_post_')}", "wordpress", c["line"], c["code"],
                         (REQ, f"{'wp_ajax_' if 'ajax' in hook else 'admin_post_'}: 로그인한 사용자면 (구독자라도) 누구나 부를 수 있다"), file)
        elif hook in ("init", "admin_init", "wp_loaded", "template_redirect", "parse_request", "wp", "plugins_loaded") and any(w in self.body(f) for w in ("$_GET", "$_POST", "$_REQUEST", "php://input")):
            self.put(f, "ANY", f"(wp hook) {hook}", "wordpress", c["line"], c["code"], (PUB, f"{hook} 은(는) 로그인하지 않은 요청에도 돈다"), file)

    def _wp_rest(self, repo: str, file: str, at: dict, c: dict, args: list) -> None:
        base = "/wp-json/" + (_bare(args[0]) or "{namespace}").strip("/") + "/" + named(_bare(args[1]) or "{route}", "(?P<", ">)").strip("/")
        whole = args[2]
        ones = [whole]
        if whole.startswith(("array(", "[")):
            k = whole.find("(" if whole[0] == "a" else "[")
            inner = [x.strip() for x in split(whole[k + 1:close(whole, k)])]
            nested = [x for x in inner if x.startswith(("array(", "["))]
            ones = nested or ones
        for one in ones:
            k = one.find("(" if one[:1] == "a" else "[")
            kv = {_bare(a): v.strip() for a, s, v in (x.partition("=>") for x in split(one[k + 1:close(one, k)])) if s and _bare(a)} if k >= 0 else {}
            kv = {key.strip(): v for key, v in kv.items()} or {}
            if not kv.get("callback"):
                kv = {a.strip().strip("'\""): v.strip() for a, s, v in (x.partition("=>") for x in split(one[k + 1:close(one, k)])) if s} if k >= 0 else {}
            f = self._wp_target(repo, file, at, kv.get("callback", ""))
            if f is None:
                continue
            m = kv.get("methods", "")
            verb = next((v for w, v in self._WP_VERBS.items() if w in m), "") or ",".join(v for v in _GREETS if v in m.upper()) or "GET"
            pc = kv.get("permission_callback", "")
            pf = self._wp_target(repo, file, at, pc) if pc else None
            if not pc or "__return_true" in pc:
                door = (PUB, "permission_callback 이 없거나 늘 참이다: 로그인하지 않아도 부를 수 있다")
            elif pf is not None or pc.startswith(("function", "fn", "static f")):
                t = self.body(pf) if pf is not None else pc
                door = (REQ, "permission_callback 이 권한을 확인한다") if any(w in t for w in ("current_user_can", "is_user_logged_in", "get_current_user_id", "wp_get_current_user")) else \
                    (PUB, "permission_callback 이 확인 없이 참을 돌려준다") if "return true" in " ".join(t.lower().split()) and t.lower().count("return") == 1 or pc.replace(" ", "").endswith("=>true") else \
                    (MAYBE, "permission_callback 이 따로 있다 (무엇을 확인하는지 볼 것)")
                if pf is not None:
                    door = (*door, pf["file"], pf["line"])
            else:
                door = (MAYBE, f"permission_callback: {pc[:60]}")
            self.put(f, verb, base, "wordpress", c["line"], c["code"], door, file)

    # ------------------------------------------------------------------ JS / TS
    def _inline(self, c: dict, fns: list, wide: int = 3) -> dict | None:
        """이 부르기의 인자로 그 자리에 적은 함수. 없으면 이름으로 가리킨 함수"""
        got = [f for f in fns if f["kind"] == "anon" and c["line"] <= f["line"] <= c["line"] + wide and f["name"].startswith(f"<callback:{(c['recv'] + '.') if c['recv'] else ''}{c['name']}"[:40])]
        plain = all(a.get("literal") or a["text"].strip().replace("$", "_").replace(".", "_").isidentifier() for a in c["args"])           # 적어 넣은 함수가 없다
        got = got or [f for f in fns if f["kind"] == "anon" and c["line"] <= f["line"] <= c["line"] + wide and not plain]
        if got:
            return max(got, key=lambda f: (f["end_line"] - f["line"], -f["line"]))
        for a in reversed(c["args"]):
            t = a["text"].strip()
            if t.replace("$", "_").isidentifier():
                mine = [f for f in fns if f["name"] == t and not f["cls"]]
                if mine:
                    return mine[0]
                at = self.g.funcs[c["caller"]]
                top = self.g.funcs.get(self.g.file_scope.get((at["repo"], at["file"])) or "")
                imp = (top.get("imports") or {}).get(t) if top else None
                ids = self.g.resolver.imported.func(top, imp) if imp and imp.get("mod") else []
                if ids:
                    return self.g.funcs[ids[0]]
        return None

    def _made(self, f: dict, line: int, repo: str, file: str) -> str:
        """exports.pay = onCall(…) · export const pay = onCall(…) 의 pay"""
        head = self.line(repo, file, line).partition("=")[0].split(":")[0].split()
        head = head[-1].removeprefix("module.").removeprefix("exports.") if head else ""
        return head if head.replace("$", "_").isidentifier() and head not in ("default", "exports", "return", "const", "let", "var") else ""

    def js_files(self) -> None:
        """파일의 자리나 내보내는 모양이 주소가 되는 것"""
        g = self.g
        for (repo, file), fns in list(self.F.by_file.items()):
            if not file.endswith((".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx")):
                continue
            t = self.F.text(repo, file)
            if "export default" in t and ("fetch" in t or "Request" in t):
                i = t.find("export default")
                rest = t[i:]
                here = t.count("\n", 0, i) + 1
                if rest[14:].lstrip().startswith(("{", "<")) or "ExportedHandler" in rest[:200]:                          # Cloudflare Worker · Bun
                    f = next((x for x in fns if x["name"] == "fetch" and x["line"] >= here), None)
                    if f is not None:
                        self.put(f, "ANY", "/*", "worker", code="export default { fetch(request, …) }")
            if "onRequest" in t and ("/functions/" in "/" + file) and "firebase" not in t:                                    # Cloudflare Pages
                for f in fns:
                    if f["name"].startswith("onRequest") and f["name"][9:].upper() in ("", *_GREETS):
                        path = "/" + ("/" + file).partition("/functions/")[2].rsplit(".", 1)[0].removesuffix("/index").removesuffix("index")
                        self.put(f, f["name"][9:].upper() or "ANY", path.replace("[[", "{").replace("]]", "}").replace("[", "{").replace("]", "}"), "worker")
            low = "/" + file
            if "/api/" in low and "/pages/api/" not in low and "/app/" not in low and (g.root / repo / "vercel.json").exists() and low.split("/api/")[0].count("/") <= 1 and "export default" in t:     # Vercel
                no = t.count("\n", 0, t.find("export default")) + 1
                f = next((x for x in fns if x["line"] == no and x["kind"] in ("function", "anon")), None)
                if f is not None:
                    self.put(f, "ANY", "/api/" + low.partition("/api/")[2].rsplit(".", 1)[0].removesuffix("/index").replace("[", "{").replace("]", "}"), "vercel")
            if "@loopback/rest" in t:
                for f in fns:
                    a = next((a for a in f["annotations"] if a["name"] in ("get", "post", "put", "patch", "del", "operation")), None)
                    if a is None or not f["cls"]:
                        continue
                    c = g._class(repo, f["cls"])
                    marks = {x["name"] for x in f["annotations"]} | {x["name"] for x in (c or {}).get("annotations", [])}
                    said = [_bare(str(x)) or str(x) for x in a.get("args") or []]
                    verb, path = (said[0].upper(), said[1]) if a["name"] == "operation" and len(said) > 1 else ("DELETE" if a["name"] == "del" else a["name"].upper(), said[0] if said else "/")
                    door = (REQ, "@authenticate 가 붙어 있다") if "authenticate" in marks and "skip" not in marks else None
                    self.put(f, verb, path, "loopback", a.get("line") or f["line"], door=door)

    def js_made(self) -> None:
        JsPlaces(self).run()

    def js_calls(self) -> None:
        g = self.g
        for (repo, file), calls in list(self.F.calls_by_file.items()):
            if not file.endswith((".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx")):
                continue
            fns, t = self.F.by_file[(repo, file)], self.F.text(repo, file)
            fire = "firebase-functions" in t
            adonis = "@adonisjs/core" in t or "@ioc:Adonis" in t
            grpc = "@grpc/grpc-js" in t or "'grpc'" in t or '"grpc"' in t
            http = "http" in t and "createServer" in t
            for c in calls:
                n, r = c["name"], (c["recv"] or "").replace("?.", ".")
                if n in ("onCall", "onRequest") and (fire and (r.endswith("https") or not r)):
                    f = self._inline(c, fns)
                    if f is not None:
                        name = self._made(f, c["line"], repo, file) or self._made(f, c["line"] - 1, repo, file) or "{name}"
                        self.put(f, "POST" if n == "onCall" else "ANY", "/" + name, "firebase-call" if n == "onCall" else "firebase", c["line"], c["code"])
                elif n == "serve" and (r in ("Deno", "Bun") or not r and ("deno.land/std" in t or "jsr:@std/http" in t or "supabase/functions/" in file or "@hono/node-server" not in t and "Deno." in t)):
                    f = next((x for x in fns if x["name"] == "fetch" and c["line"] <= x["line"] <= c["line"] + 30), None) if r == "Bun" else self._inline(c, fns)
                    if f is not None and "fetch(" not in "".join(a["text"][:1] for a in c["args"]):
                        sup = ("/" + file).partition("/supabase/functions/")[2].split("/")[0]
                        self.put(f, "ANY", f"/functions/v1/{sup}" if sup else "/*", "supabase" if sup else "deno" if r != "Bun" else "bun", c["line"], c["code"])
                elif n == "addEventListener" and c["args"] and _bare(c["args"][0]["text"]) == "fetch" and r in ("", "self", "globalThis"):
                    f = self._inline(c, fns)
                    if f is not None and ("respondWith" in self.body(f)) and "caches" not in t:                                 # 서비스 워커(브라우저)는 아니다
                        self.put(f, "ANY", "/*", "worker", c["line"], c["code"])
                elif n == "createServer" and http and (r.rsplit(".", 1)[-1] in ("http", "https", "http2", "") or "http" in r.lower()):
                    f = self._inline(c, fns, 1)
                    if f is not None and len(f["params"]) >= 2 and f["id"] not in g.entries:
                        self.put(f, "ANY", "/*", "node-http", c["line"], c["code"])
                elif n == "addService" and grpc and len(c["args"]) == 2:
                    self._node_rpc(repo, file, c, fns, t)
                elif adonis and n in ("get", "post", "put", "patch", "delete", "any", "route", "resource") and c["args"] and c["args"][0]["literal"] and r.lower().split(".")[-1] in ("router", "route"):
                    self._adonis(repo, file, c, fns, t)
                elif n in ("get", "post", "put", "patch", "delete", "all") and "elysia" in t[:4000].lower() and "Elysia(" in r and c["args"] and c["args"][0]["literal"]:
                    f = self._inline(c, fns)
                    if f is not None and f["id"] not in g.entries:
                        i = r.find("prefix:")
                        pre = _bare(r[i + 7:].split(",")[0].split("}")[0]) if i >= 0 else ""
                        on = [x for x in ("onBeforeHandle", "beforeHandle", "derive", "guard", "jwt", "bearer") if "." + x + "(" in r or "use(" + x in r]
                        self.put(f, n.upper() if n != "all" else "ANY", pre + _bare(c["args"][0]["text"]), "elysia", f["line"], c["code"][:80], note=self.F.mw([x for x in on if x in ("jwt", "bearer")]))
            for f in fns:                                    # NestJS 마이크로서비스
                a = next((a for a in f["annotations"] if a["name"] in ("GrpcMethod", "GrpcStreamMethod", "MessagePattern", "EventPattern")), None)
                if a is not None and f["cls"]:
                    said = [_bare(str(x)) or str(x) for x in a.get("args") or []]
                    if a["name"].startswith("Grpc"):
                        self.put(f, "GRPC", "/" + "/".join((said + [f["name"][:1].upper() + f["name"][1:]])[:2] if len(said) < 2 else said[:2]), "grpc", a.get("line") or f["line"])
                    else:
                        self.put(f, "MQ", "topic:" + (said[0] if said else f["name"])[:80], "message", a.get("line") or f["line"])

    def _node_rpc(self, repo: str, file: str, c: dict, fns: list, t: str) -> None:
        """server.addService(proto.Pay.service, { send, list: (call, cb) => … }) · addService(PayService, handlers)"""
        svc = c["args"][0]["text"].replace("?.", ".").removesuffix(".service").rsplit(".", 1)[-1].strip()
        lines = self.F.lines(repo, file)
        i = t.find("addService(", sum(len(x) + 1 for x in lines[:c["line"] - 1]))
        whole = t[i + 11:close(t, i + 10)] if i >= 0 else ""
        two = split(whole)
        obj = two[1].strip() if len(two) == 2 else ""
        start = t.count("\n", 0, t.find(obj, i)) + 1 if obj else 0
        if obj.replace("$", "_").isidentifier():             # const handlers = { … }
            k = next((k for w in ("const ", "let ", "var ") if (k := t.find(w + obj)) >= 0), -1)
            k = t.find("{", k) if k >= 0 else -1
            obj, start = (t[k:close(t, k) + 1], t.count("\n", 0, k) + 1) if k >= 0 else ("", 0)
        if not obj.startswith("{"):
            return
        end = start + obj.count("\n")
        for x in split(obj[1:-1]):
            key, colon, v = x.strip().partition(":")
            key = key.strip().split("(")[0].replace("async ", "").strip()
            v = v.strip() if colon and "(" not in x.strip().partition(":")[0] else key
            if not key.isidentifier():
                continue
            f = next((f for f in fns if f["name"] == (v if v.isidentifier() else key) and (not v.isidentifier() or True)), None)
            if f is None and "=>" in v or f is None and v.startswith(("function", "async")):
                no = start + obj[:obj.find(x)].count("\n") + (len(x) - len(x.lstrip("\n ")) and x[:len(x) - len(x.lstrip())].count("\n"))
                f = next((f for f in fns if f["kind"] == "anon" and no <= f["line"] <= min(no + 1, end)), None)
            if f is None and v.replace(".", "").replace("_", "").isalnum():
                top = self.g.funcs.get(self.g.file_scope.get((repo, file)) or "")
                ids, _c = self.g.handlers._script(top, None, v) if top else ([], [])
                f = self.g.funcs[ids[0]] if ids else None
            if f is not None:
                self.put(f, "GRPC", f"/{svc}/{key[:1].upper() + key[1:]}", "grpc", c["line"], c["code"])

    def _adonis(self, repo: str, file: str, c: dict, fns: list, t: str) -> None:
        """router.post('/a', [OrdersController, 'a']).use(middleware.auth()) · Route.get('/x', 'OrdersController.show')"""
        lines = self.F.lines(repo, file)
        i = sum(len(x) + 1 for x in lines[:c["line"] - 1])
        i = t.find("." + c["name"] + "(", i)
        if i < 0:
            return
        j = i + len(c["name"]) + 1
        z = close(t, j)
        args = [x.strip() for x in split(t[j + 1:z])]
        tail, k = "", z + 1
        while t[k:].lstrip().startswith(".") and len(tail) < 2000:                                 # 뒤에 이어 부른 것들
            o = t.find("(", k)
            if o < 0 or not t[k:o].strip().lstrip(".").replace("_", "").isalnum():
                break
            e = close(t, o)
            tail += t[k:e + 1]
            k = e + 1
        pre, mws = "", tail
        for m in re.finditer(r"\.group\(", t[:i]):                                             # router.group(() => { … }).prefix('/api').use(middleware.auth())
            e = close(t, m.end() - 1)
            if e > i:
                k = e + 1
                while t[k:].lstrip().startswith("."):
                    o = t.find("(", k)
                    e2 = close(t, o) if o >= 0 else -1
                    if e2 < 0 or not t[k:o].strip().lstrip(".").isidentifier():
                        break
                    if t[k:o].strip() == ".prefix":
                        pre += "/" + (_bare(t[o + 1:e2]) or "").strip("/")
                    mws += t[k:e2 + 1]
                    k = e2 + 1
        names = [m for m in re.findall(r"middleware\.(\w+)", mws)] + _quoted_after(mws, ".middleware(")
        ref = args[1] if len(args) > 1 else ""
        cls = m = ""
        if ref.startswith("["):
            two = [x.strip() for x in split(ref[1:-1])]
            cls, m = two[0], _bare(two[1]) if len(two) > 1 else "handle"
        elif _bare(ref) and "." in _bare(ref):
            cls, _, m = _bare(ref).rpartition(".")
            cls = _last(cls)
        verb = c["name"].upper() if c["name"].upper() in _GREETS else "ANY"
        path = re.sub(r":(\w+)\??", r"{\1}", pre + "/" + (_bare(args[0]) if args else "").strip("/"))
        acts = [(m, verb, path)] if m else []
        if c["name"] == "resource" and ref.replace("$", "_").isidentifier():
            cls, acts = ref, [("index", "GET", path), ("store", "POST", path), ("show", "GET", path + "/{id}"), ("update", "PUT", path + "/{id}"), ("destroy", "DELETE", path + "/{id}")]
        cs = self.g.classes.get((repo, cls)) or []
        for m, verb, path in acts:
            for f in [x for cc in cs[:1] for x in self.F.methods_of(cc) if x["name"] == m]:
                self.put(f, verb, path, "adonis", c["line"], c["code"], note=self.F.mw(names), file=file)
        if not acts and "=>" in ref or ref.startswith("function"):               # 그 자리에 적은 함수는 일반 JS 라우터로 이미 읽었다: 묶음의 앞 주소와 미들웨어를 보탠다
            for e in self.g.entries_in_file(repo, file):
                if e["line"] == c["line"] and e["framework"] != "adonis":
                    e["framework"], e["path"] = "adonis", path
                    self.g._entries_ver = self.g.__dict__.get("_entries_ver", 0) + 1               # 주소로 찾는 색인을 다시 만들게
                    if names and "미들웨어:" not in (e.get("note") or ""):
                        e["note"] = self.F.mw(names)

    # ------------------------------------------------------------------ Java / Kotlin
    def java_classes(self) -> None:
        for c in self.F.classes():
            if not c["file"].endswith((".java", ".kt")):
                continue
            impl = next((str(b) for b in c["bases"] if str(b).split("<")[0].endswith("ImplBase")), "")
            if not impl:
                continue
            svc = impl.split("<")[0].rsplit(".", 1)[-1].removesuffix("ImplBase").removesuffix("Coroutine")
            for m in self.F.methods_of(c):
                if m["name"] in ("<init>", c["name"]) or m.get("visibility") == "private" or not m["params"]:
                    continue
                types = [str(x) for x in (m["param_types"] or {}).values()]
                if "StreamObserver" in " ".join(types) or impl.split("<")[0].endswith("CoroutineImplBase") and any(a["name"] == "Override" for a in m["annotations"]) or \
                        c["file"].endswith(".kt") and "override" in self.line(m["repo"], m["file"], m["line"]):
                    self.put(m, "GRPC", f"/{svc}/{m['name'][:1].upper() + m['name'][1:]}", "grpc")

    def vertx(self) -> None:
        """router.post("/a").handler(this::a) · router.route(HttpMethod.POST, "/b").handler(new BHandler())"""
        from .microjava import Micro
        micro = Micro(self.g)
        for (repo, file), calls in list(self.F.calls_by_file.items()):
            if not file.endswith((".java", ".kt")) or "io.vertx" not in self.F.text(repo, file):
                continue
            for c in calls:
                r = c["recv"] or ""
                if c["name"] not in ("handler", "blockingHandler", "respond", "coHandler") or not c["args"] or "(" not in r:
                    continue
                head = re.search(r"\.(get|post|put|delete|patch|route|head|options)\(([^()]*)\)", r)
                if not head or Micro.is_lambda(c["args"][0]["text"]):
                    continue
                said = [x.strip() for x in split(head.group(2))]
                path = next((_bare(x) for x in said if _bare(x)), "/")
                verb = head.group(1).upper() if head.group(1) != "route" else next((v for v in _GREETS if any(x.endswith("." + v) for x in said) or f"HttpMethod.{v}" in r), "ANY")
                gates = re.findall(r"\.handler\(\s*([\w.]+(?:\([^()]*\))?)\s*\)", r)
                for f in micro.handler(self.g.funcs[c["caller"]], c["args"][0]["text"]):
                    if not any("RoutingContext" in str(x) for x in (f["param_types"] or {}).values()) and "::" not in c["args"][0]["text"] and not c["args"][0]["text"].startswith("new "):
                        continue
                    self.put(f, verb, re.sub(r":(\w+)", r"{\1}", path), "vertx", c["line"], c["code"], file=file, note=self.F.mw(gates))

    def small_servers(self) -> None:
        """언어에 딸린 작은 서버: server.createContext("/a", new Page()) (com.sun.net.httpserver) · server.mount_proc '/w' do |req, res| (WEBrick)"""
        from .microjava import Micro
        micro = Micro(self.g)
        for (repo, file), calls in list(self.F.calls_by_file.items()):
            if file.endswith((".java", ".kt")) and "sun.net.httpserver" in self.F.text(repo, file):
                for c in calls:
                    if c["name"] == "createContext" and len(c["args"]) > 1 and not Micro.is_lambda(c["args"][1]["text"]):
                        path = _bare(c["args"][0]["text"])
                        for f in micro.handler(self.g.funcs[c["caller"]], c["args"][1]["text"]):
                            self.put(f, "ANY", path if path.startswith("/") else "/*", "httpserver", c["line"], c["code"], file=file)
            elif file.endswith((".rb", ".ru")) and "WEBrick" in self.F.text(repo, file):
                for c in calls:
                    if c["name"] not in ("mount_proc", "mount") or not c["args"] or not c["args"][0]["literal"]:
                        continue
                    path = _bare(c["args"][0]["text"])
                    if c["name"] == "mount_proc":
                        fs = [(f, "ANY") for f in self.F.by_file[(repo, file)] if f["kind"] == "anon" and c["line"] <= f["line"] <= c["line"] + 1][:1]
                    else:
                        kinds = self.g.classes.get((repo, c["args"][1]["text"].rsplit("::", 1)[-1])) or [] if len(c["args"]) > 1 else []
                        fs = [(m, m["name"][3:].upper()) for k in kinds for m in self.F.methods_of(k) if m["name"].startswith("do_") and m["name"][3:].upper() in _GREETS]
                    for f, verb in fs:
                        self.put(f, verb, path, "webrick", c["line"], c["code"], file=file)

    def play(self) -> None:
        """conf/routes 의 한 줄: POST  /orders/:id  controllers.OrderController.pay(id: Long)"""
        for repo in self.by_repo:
            for rel, f in self._conf(repo):
                if not (rel.endswith("conf/routes") or f.endswith(".routes")):
                    continue
                for no, ln in enumerate((read_text(self.g.root / repo / rel) or "").split("\n"), 1):
                    two = ln.split(None, 2)
                    if len(two) < 3 or two[0] not in _GREETS:
                        continue
                    who = two[2].split("(")[0].strip().lstrip("@")
                    cls, _, m = who.rpartition(".")
                    for fid in self.g.methods.get((repo, _last(cls), m), [])[:1]:
                        path = re.sub(r"[:*](\w+)", r"{\1}", named(two[1], "$", "<>"))
                        f = self.g.funcs[fid]
                        self.put(f, two[0], path, "revel" if f["lang"] == "go" else "play", no, ln.strip(), file=rel)

    # ------------------------------------------------------------------ C#
    def dotnet(self) -> None:
        maps = {}
        for (repo, file), calls in self.F.calls_by_file.items():
            if file.endswith(".cs"):
                for c in calls:
                    if c["name"].startswith("MapGrpcService"):
                        t = self.line(repo, file, c["line"])
                        for x in re.findall(r"MapGrpcService<\s*([\w.]+)\s*>", t):
                            maps[(repo, x.rsplit(".", 1)[-1])] = (file, c["line"], "RequireAuthorization" in t)
        for c in self.F.classes():
            if not c["file"].endswith(".cs"):
                continue
            b, repo, file = self.bases(c), c["repo"], c["file"]
            ms = [m for m in self.F.methods_of(c) if m["name"] != "<init>"]
            text = None
            if any(x.startswith("Endpoint") for x in b) and any(m["name"] == "Configure" for m in ms):
                self._fast(c, ms)
            elif (repo, c["name"]) in maps or any(x.endswith("Base") and any("ServerCallContext" in str(t) for m in ms for t in (m["param_types"] or {}).values()) for x in b):
                svc = next((x[:-4] for x in b if x.endswith("Base") and len(x) > 4), c["name"])
                at = maps.get((repo, c["name"]))
                for m in ms:
                    if any("ServerCallContext" in str(t) for t in (m["param_types"] or {}).values()):
                        self.put(m, "GRPC", f"/{svc}/{m['name']}", "grpc", door=(REQ, "MapGrpcService 에 RequireAuthorization 이 붙어 있다", at[0], at[1]) if at and at[2] else None)
            elif ("Page" in b or "MasterPage" in b or "UserControl" in b) and (file.lower().endswith((".aspx.cs", ".ascx.cs", ".master.cs")) or "System.Web.UI" in self.F.text(repo, file)):          # WPF 의 Page 는 아니다
                page = "/" + file[:-3]
                page = page[:page.lower().rfind(".a" if page.lower().endswith((".aspx", ".ascx")) else ".m")] if page.lower().endswith((".aspx", ".ascx", ".master")) else page
                for m in ms:
                    ts = [str(t) for t in (m["param_types"] or {}).values()]
                    web = any(a["name"] == "WebMethod" for a in m["annotations"])
                    if web or len(ts) == 2 and ts[1].endswith("EventArgs"):
                        self.put(m, "POST" if web or not m["name"].startswith("Page_") else "ANY", page + ".aspx" + ("/" + m["name"] if web else ""), "webforms", code=f"{c['name']}.{m['name']}")
            elif any(a["name"] == "WebMethod" for m in ms for a in m["annotations"]):
                for m in ms:
                    if any(a["name"] == "WebMethod" for a in m["annotations"]):
                        self.put(m, "POST", f"/{file.removesuffix('.cs').removesuffix('.asmx')}.asmx/{m['name']}", "asmx")
            elif b & {"IHttpHandler", "IHttpAsyncHandler", "IRequiresSessionState", "HttpTaskAsyncHandler"}:
                for m in ms:
                    if m["name"] in ("ProcessRequest", "ProcessRequestAsync", "BeginProcessRequest"):
                        self.put(m, "ANY", f"/{file.removesuffix('.cs').removesuffix('.ashx')}.ashx", "ashx")
            elif "ApiController" in b:
                text = self.F.lines(repo, file)
                for m in ms:
                    if m["id"] in self.g.entries or "public" not in (text[m["line"] - 1] if m["line"] <= len(text) else "") or any(a["name"] == "NonAction" for a in m["annotations"]):
                        continue
                    verb = next((v for v in _GREETS if m["name"].upper().startswith(v) or any(a["name"] == "Http" + v.capitalize() for a in m["annotations"])), "POST")
                    self.put(m, verb, f"/api/{c['name'].removesuffix('Controller')}", "aspnet", code=f"{c['name']}.{m['name']} (Web API 2 의 이름 규칙)")

    def _fast(self, c: dict, ms: list) -> None:
        """FastEndpoints: Configure() 에 주소와 여는 조건을 적고 HandleAsync() 가 처리한다. 아무것도 안 적으면 로그인해야 한다"""
        conf = next(m for m in ms if m["name"] == "Configure")
        t = self.body(conf)
        ways, free = [], None
        for v in ("Get", "Post", "Put", "Delete", "Patch", "Head"):
            for m in re.finditer(rf"\b{v}\(\s*\"([^\"]*)\"", t):
                ways.append((v.upper(), m.group(1)))
        if not ways:
            r = re.search(r"\bRoutes\(\s*\"([^\"]*)\"", t)
            vs = [v for v in _GREETS if f"Http.{v}" in t.split("AllowAnonymous")[0]]
            ways = [(",".join(vs) or "ANY", r.group(1))] if r else []
        i = t.find("AllowAnonymous(")
        if i >= 0 and not t[t.rfind("\n", 0, i) + 1:i].strip().startswith("//"):
            free = [v for v in _GREETS if f"Http.{v}" in t[i:close(t, i + 14)]] or ["*"]
        no = conf["line"] + (t.count("\n", 0, i) if i >= 0 else 0)
        for f in [m for m in ms if m["name"] in ("HandleAsync", "ExecuteAsync")]:
            for verb, path in ways:
                opened = free is not None and ("*" in free or any(v in free for v in verb.split(",")))
                self.put(f, verb, "/" + path.lstrip("/"), "fastendpoints", door=(PUB, "AllowAnonymous(): 로그인하지 않아도 부를 수 있다", c["file"], no) if opened else
                         (REQ, "FastEndpoints 는 AllowAnonymous() 를 적지 않으면 로그인을 요구한다", c["file"], conf["line"]))

    # ------------------------------------------------------------------ Go
    def beego(self) -> None:
        for (repo, file), calls in list(self.F.calls_by_file.items()):
            if not file.endswith(".go"):
                continue
            t = self.F.text(repo, file)
            if "beego" not in t:
                continue
            for c in calls:
                if c["name"] not in ("Router", "NSRouter", "AutoRouter", "NSAutoRouter", "Include", "NSInclude") or not c["args"]:
                    continue
                pre, gates = self._beego_space(repo, file, c, t)
                auto, only = c["name"].endswith("AutoRouter"), c["name"].endswith("Include")
                for a in c["args"] if only else c["args"][:1] if auto else c["args"][1:2]:
                    cls = a["text"].strip().lstrip("&").split("{")[0].rsplit(".", 1)[-1].strip()
                    path = _bare(c["args"][0]["text"]) if not auto and not only else ""
                    how = _bare(c["args"][2]["text"]) if len(c["args"]) > 2 and not only and not auto else ""
                    table = {}
                    for one in how.split(";") if how else ():
                        vs, _, m = one.partition(":")
                        for v in vs.split(","):
                            table.setdefault(m.strip(), []).append("ANY" if v.strip() == "*" else v.strip().upper())
                    for cc in (self.g.classes.get((repo, cls)) or [])[:1]:
                        for m in self.F.methods_of(cc):
                            if only:
                                got = self._beego_mark(m)
                                if got:
                                    self.put(m, got[1], pre + got[0], "beego", note=self.F.mw(gates))
                            elif auto and m["name"][:1].isupper() and m["name"] not in ("Prepare", "Finish", "Init", "Render"):
                                self.put(m, "ANY", f"{pre}/{cls.removesuffix('Controller').lower()}/{m['name'].lower()}", "beego", c["line"], c["code"], file=file, note=self.F.mw(gates))
                            elif not auto and (m["name"] in table or not table and m["name"].upper() in _GREETS and m["name"][:1].isupper()):
                                self.put(m, ",".join(table.get(m["name"]) or [m["name"].upper()]), named(pre + path, ":", "()"), "beego", c["line"], c["code"], file=file, note=self.F.mw(gates))

    def _beego_mark(self, m: dict) -> tuple | None:
        """// @router /all/:key [get]"""
        lines = self.F.lines(m["repo"], m["file"])
        for no in range(m["line"] - 1, max(0, m["line"] - 25), -1):
            s = lines[no - 1].strip()
            if not s.startswith("//"):
                return None
            s = s.lstrip("/ ")
            if s.startswith("@router"):
                p = s.split()
                return re.sub(r":(\w+)", r"{\1}", p[1]) if len(p) > 1 else "/", (p[2].strip("[]").upper() if len(p) > 2 else "GET")
        return None

    def _beego_space(self, repo: str, file: str, c: dict, t: str) -> tuple:
        """이 부르기를 감싼 NewNamespace("/v1", …) · NSNamespace("/x", …) 의 주소와 NSBefore(…) 에 건 것들"""
        lines = self.F.lines(repo, file)
        i = t.find(c["name"] + "(", sum(len(x) + 1 for x in lines[:c["line"] - 1]))
        pre, gates = "", []
        for m in re.finditer(r"\b(?:NewNamespace|NSNamespace)\(\s*\"([^\"]*)\"", t):
            o = t.find("(", m.start())
            e = close(t, o)
            if o < i < e:
                pre += m.group(1)
                gates += [x.strip().split("(")[0].split(")")[0] for x in t[o:e].split("NSBefore(")[1:]]
        gates += [x.split("(")[0] for x in re.findall(r"InsertFilter\(\s*\"/?\*\"\s*,\s*[\w.]+\s*,\s*([\w.]+)", t)]
        return pre, gates

    def go_rpc(self) -> None:
        """pb.RegisterPayServer(s, &server{}) · UnimplementedPayServer 를 품은 구조체 · Connect 의 *connect.Request 를 받는 메서드"""
        svc, locks = {}, {}
        for (repo, file), calls in self.F.calls_by_file.items():
            if not file.endswith(".go"):
                continue
            for c in calls:
                n = c["name"]
                if n.startswith("Register") and n.endswith("Server") and len(c["args"]) == 2 and len(n) > 14 and "cosmos-sdk" not in self.F.text(repo, file)[:4000]:
                    cls = c["args"][1]["text"].strip().lstrip("&").split("{")[0].rsplit(".", 1)[-1].strip()
                    fn = self.g.funcs[c["caller"]]
                    cls = cls if (repo, cls) in self.g.classes else (fn.get("local_types") or {}).get(cls, "") or cls
                    svc.setdefault((repo, cls), n[8:-6])
                elif n in ("UnaryInterceptor", "ChainUnaryInterceptor", "StreamInterceptor", "ChainStreamInterceptor", "WithUnaryServerChain", "WithInterceptors"):
                    locks.setdefault(repo, []).append((file, c["line"], [a["text"].split("(")[0].rsplit(".", 1)[-1] if "(" not in a["text"][:1] else "" for a in c["args"]], c["code"]))
        from . import sinks as S
        for c in self.F.classes():
            if not c["file"].endswith(".go"):
                continue
            own = next((str(b) for b in c["bases"] if str(b).startswith("Unimplemented") and str(b).endswith(("Server", "Handler"))), "")
            if own and "cosmos-sdk" in self.F.text(c["repo"], c["file"])[:4000]:                    # 체인의 Msg 처리: 서명한 거래로만 들어온다
                continue
            name = svc.get((c["repo"], c["name"])) or own.removeprefix("Unimplemented").removesuffix("Server").removesuffix("Handler")
            for m in self.F.methods_of(c):
                ts = [str(x) for x in (m["param_types"] or {}).values()]
                rpc = name and m["name"][:1].isupper() and len(m["params"]) in (1, 2) and (ts[:1] == ["Context"] and len(m["params"]) == 2 or any(x.endswith("Server") for x in ts))
                conn = len(m["params"]) == 2 and m["name"][:1].isupper() and "connect.Request[" in self.line(m["repo"], m["file"], m["line"])
                if not rpc and not conn:
                    continue
                gate = next((x for x in locks.get(c["repo"], []) if any(S.auth_like(n) for n in x[2] if n)), None)
                self.put(m, "GRPC", f"/{name or c['name']}/{m['name']}", "grpc",
                         door=(MAYBE, f"gRPC 인터셉터({', '.join(n for n in gate[2] if n)[:60]})가 걸려 있다 (이 메서드에도 도는지 볼 것)", gate[0], gate[1]) if gate else None)

    # ------------------------------------------------------------------ Python
    def python_classes(self) -> None:
        ws = {}
        for (repo, file), calls in self.F.calls_by_file.items():
            if file.endswith(".py"):
                for c in calls:
                    if c["name"] in ("path", "re_path", "url") and len(c["args"]) > 1 and ".as_asgi" in c["args"][1]["text"]:
                        ws[(repo, c["args"][1]["text"].split(".as_asgi")[0].rsplit(".", 1)[-1].strip())] = "/" + c["args"][0]["text"].strip("rR\"'^$").lstrip("/")
        for c in self.F.classes():
            if not c["file"].endswith(".py"):
                continue
            b, ms = self.bases(c), self.F.methods_of(c)
            svc = next((x[:-8] for x in b if x.endswith("Servicer") and len(x) > 8), "")
            for m in ms:
                if svc and not m["name"].startswith("_") and len([p for p in m["params"] if p != "self"]) == 2:
                    self.put(m, "GRPC", f"/{svc}/{m['name']}", "grpc")
                elif any(x.endswith(("WebsocketConsumer", "JsonWebsocketConsumer")) for x in b) and m["name"] in ("receive", "receive_json", "connect", "websocket_receive"):
                    self.put(m, "WS", ws.get((c["repo"], c["name"]), f"/ws/{kebab(c['name'].removesuffix('Consumer'))}"), "channels")
                elif any(a["name"] == "expose" and (a.get("recv") or "") in ("cherrypy", "") for a in m["annotations"]) and "cherrypy" in self.F.text(c["repo"], c["file"])[:4000]:
                    self.put(m, "ANY", "/" + ("" if m["name"] in ("index", "default") else m["name"]), "cherrypy")

    _GRADIO = ("click", "submit", "change", "upload", "load", "then", "success", "select", "input", "blur", "like", "retry", "undo", "tick", "release", "stop", "edit", "clear", "play")

    def screens(self) -> None:
        """Gradio 의 처리 함수는 화면 뒤에서 그대로 부를 수 있는 주소가 된다. Streamlit 은 파일 하나가 화면 하나다"""
        locks = {}
        for (repo, file), calls in self.F.calls_by_file.items():
            if file.endswith(".py"):
                for c in calls:
                    if c["name"] == "launch" and any((a.get("name") or a["text"].split("=")[0].strip()) == "auth" and not a["text"].replace(" ", "").endswith("=None") and a["text"].strip() != "None" for a in c["args"]):
                        locks.setdefault(repo, (file, c["line"]))
        for (repo, file), calls in list(self.F.calls_by_file.items()):
            if not file.endswith(".py"):
                continue
            t = self.F.text(repo, file)
            fns = self.F.by_file[(repo, file)]
            if "import gradio" in t or "from gradio" in t:
                at = locks.get(repo)
                door = (REQ, "launch(auth=…) 로 로그인을 걸었다", at[0], at[1]) if at else None
                for c in calls:
                    if c["name"] in ("Interface", "ChatInterface", "api", "on") and (c["recv"] or "") in ("gr", "gradio", "") or c["name"] in self._GRADIO and c["recv"] and c["args"]:
                        by = {a.get("name") or "": a["text"].partition("=")[2] if a.get("name") and "=" in a["text"] else a["text"] for a in c["args"]}
                        first = by.get("fn") or (c["args"][1]["text"] if c["name"] == "on" and len(c["args"]) > 1 else c["args"][0]["text"] if c["args"] and not c["args"][0].get("name") else "")
                        f = self._py_named(repo, file, fns, first, c)
                        if f is not None:
                            self.put(f, "POST", f"/gradio_api/call/{f['name'] if f['name'].isidentifier() else c['name']}", "gradio", c["line"], c["code"], door, file)
                for f in fns:
                    a = next((a for a in f["annotations"] if a["name"] in self._GRADIO and a.get("recv")), None)
                    if a is not None:
                        self.put(f, "POST", f"/gradio_api/call/{f['name']}", "gradio", a.get("line") or f["line"], door=door)
            if "import streamlit" in t:
                top = self.g.funcs.get(self.g.file_scope.get((repo, file)) or "")
                if top is not None and any((c["recv"] or "").split(".")[0] in ("st", "streamlit") for c in calls):
                    page = file.rsplit("/", 1)[-1].rsplit(".", 1)[0]
                    gate = next((no for no, ln in enumerate(self.F.lines(repo, file), 1) if "is_logged_in" in ln and ln.strip().startswith("if ")), 0)
                    self.put(top, "WS", f"/{page if '/pages/' in '/' + file else ''}", "streamlit", 1, "(Streamlit 화면)", (REQ, "로그인하지 않으면 멈춘다", file, gate) if gate else None)

    def _py_named(self, repo: str, file: str, fns: list, text: str, c: dict) -> dict | None:
        t = text.strip()
        if t.startswith("lambda"):
            return next((f for f in fns if f["kind"] == "anon" and c["line"] <= f["line"] <= c["line"] + 3), None)
        if not t.replace(".", "").replace("_", "a").isalnum():
            return None
        own = [f for f in fns if f["name"] == t.rsplit(".", 1)[-1] and f["kind"] != "file"]
        if own:
            return own[0]
        got = self.F._handler(repo, file, t)
        return got[0] if got and "params" in got[0] else None

    # ------------------------------------------------------------------ 웹소켓: 연결한 쪽이 보내는 메시지마다 도는 함수
    def sockets(self) -> None:
        """ws · express-ws · Flask-SocketIO · python-socketio · websockets · NestJS 게이트웨이 · 자바 웹소켓"""
        g = self.g
        for (repo, file), fns in list(self.F.by_file.items()):
            calls, t = self.F.calls_by_file.get((repo, file), []), ""
            if file.endswith((".js", ".ts", ".mjs", ".cjs", ".tsx")):
                t = self.F.text(repo, file)
                if any(w in t for w in ('"ws"', "'ws'", "express-ws", "@fastify/websocket", "WebSocketServer")):
                    path = re.search(r"WebSocketServer\(\s*\{[^{}]*\bpath:\s*['\"]([^'\"]*)['\"]", t)
                    for c in calls:
                        root = (c["recv"] or "").split(".")[0]
                        if c["name"] != "on" or len(c["args"]) < 2 or _bare(c["args"][0]["text"]) != "message" or root not in [str(p).split(":")[0].strip() for f in self._around(c, fns) for p in f["params"]]:
                            continue                         # 밖의 서버에 붙은 쪽(const ws = new WebSocket(url))은 받는 쪽이 아니다
                        f = self._inline(c, fns)
                        if f is not None and f["params"]:
                            self.put(f, "WS", (path.group(1) if path else "/") or "/", "ws", c["line"], c["code"])
                for f in fns:
                    a = next((a for a in f["annotations"] if a["name"] == "SubscribeMessage"), None)
                    if a is not None and f["cls"]:
                        self.put(f, "WS", "/#" + (next((_bare(str(x)) or str(x) for x in a.get("args") or []), "") or f["name"]), "nestjs", a.get("line") or f["line"])
            elif file.endswith(".py"):
                t = self.F.text(repo, file)
                if "socketio" in t:
                    for f in fns:
                        a = next((a for a in f["annotations"] if a["name"] in ("on", "event") and (a.get("recv") or "").split(".")[-1].lower() in ("socketio", "sio", "socket_io", "io")), None)
                        if a is not None:
                            self.put(f, "WS", "/#" + (next((_bare(str(x)) or str(x) for x in a.get("args") or []), "") or f["name"]), "socketio", a.get("line") or f["line"])
                if "import websockets" in t or "from websockets" in t:
                    for c in calls:
                        if c["name"] == "serve" and c["args"] and (c["recv"] or "").split(".")[0] in ("websockets", ""):
                            f = self._py_named(repo, file, fns, c["args"][0]["text"], c)
                            if f is not None and f["params"]:
                                self.put(f, "WS", "/", "ws", c["line"], c["code"], file=file)
            elif file.endswith((".java", ".kt")):
                for f in fns:
                    a = next((a for a in f["annotations"] if a["name"] in ("OnMessage", "MessageMapping", "SubscribeMapping")), None)
                    if a is not None and f["cls"]:
                        c = g._class(repo, f["cls"])
                        end = next((x for x in (c or {}).get("annotations", []) if x["name"] in ("ServerEndpoint", "MessageMapping")), None)
                        said = [next((_bare(str(x)) or str(x) for x in (y.get("args") or [])), "") for y in (end, a) if y is not None]
                        self.put(f, "WS", "/" + "/".join(x.strip("/") for x in said if x), "websocket", a.get("line") or f["line"])
                    elif f["name"] in ("handleTextMessage", "handleBinaryMessage", "handleMessage") and f["cls"] and any("WebSocketSession" in str(x) for x in (f["param_types"] or {}).values()):
                        self.put(f, "WS", f"/ws/{kebab(f['cls'])}", "websocket")

        for e in [e for e in g.entries.values() if e["method"] == "WS"]:
            if e["framework"] in ("ws", "socketio", "websocket", "nestjs"):
                e["opened"] = self._opened(e, g.funcs[e["fid"]])
            elif e["framework"].startswith("fastapi"):       # 연결을 받는 함수가 메시지도 받는다
                e["opened"] = [e["fid"]]

    def _around(self, c: dict, fns: list) -> list:
        """이 부르기를 둘러싼 함수들, 안쪽부터"""
        top = self.g.funcs[c["caller"]]
        return [top] + sorted((f for f in fns if f["kind"] != "file" and f is not top and f["line"] <= top["line"] and (top.get("end_line") or 0) <= (f.get("end_line") or 0)), key=lambda f: (-f["line"], f["end_line"]))

    def _opened(self, e: dict, h: dict) -> list:
        """이 메시지를 받기 전에 도는 함수들의 id. 연결을 맺는 함수 · io.use() · upgrade 를 받는 함수 · verifyClient · @OnOpen · connect 이벤트"""
        g, repo, file, out = self.g, h["repo"], h["file"], []
        if h["lang"] in ("java", "kotlin", "typescript") and h.get("cls"):
            out = [x for n in ("handleConnection", "afterConnectionEstablished") for x in g.methods.get((repo, h["cls"], n), []) if x in g.funcs]
            out += [f["id"] for f in self.F.by_file.get((repo, file), []) if f.get("cls") == h["cls"] and any(a["name"] == "OnOpen" for a in f["annotations"])]
            shakes = [f["id"] for f in g.funcs_in_repo(repo) if f["name"] == "beforeHandshake" and f.get("cls")] if h["lang"] != "typescript" else []
            return out + (shakes if len(shakes) == 1 else [])
        if h["lang"] == "python":
            return [f["id"] for f in self.F.by_file.get((repo, file), []) if f is not h and any(a["name"] == "on" and [_bare(str(x)) or str(x) for x in a.get("args") or []][:1] == ["connect"] or
                                                                                                          a["name"] == "event" and f["name"] == "connect" for a in f["annotations"])]
        calls, fns = self.F.calls_by_file.get((repo, file), []), self.F.by_file.get((repo, file), [])
        reg = next((c for c in calls if c["line"] == e["line"] and c["name"] == "on" and g.funcs[c["caller"]]["kind"] != "file"), None)
        for cf in self._around(reg, fns) if reg is not None else ():
            c = next((c for c in calls if c["name"] in ("on", "once") and c["args"] and _bare(c["args"][0]["text"]) in ("connection", "connect") and c["line"] <= cf["line"] <= c["line"] + 1), None)
            if c is not None:
                out += [cf["id"], *(f["id"] for u in calls if u["name"] == "use" and u["recv"] == c["recv"] and u["args"] and (f := self._inline(u, fns)) is not None)]
                break
        else:
            return out
        ups = [(c, fs) for (r, x), cs in self.F.calls_by_file.items() if r == repo and x.endswith((".js", ".ts", ".mjs", ".cjs")) for c in cs
               if c["name"] in ("on", "once") and len(c["args"]) > 1 and _bare(c["args"][0]["text"]) == "upgrade" for fs in [self.F.by_file.get((r, x), [])]]
        ups = [x for x in ups if g.funcs[x[0]["caller"]]["file"] == file] or ups
        if len(ups) == 1 and (f := self._inline(*ups[0])) is not None:
            out.append(f["id"])
        return out + [f["id"] for f in fns if f["name"] == "verifyClient"]

    # ------------------------------------------------------------------ 챗봇: 누구나 말을 걸 수 있다
    def bots(self) -> None:
        for (repo, file), fns in list(self.F.by_file.items()):
            calls = self.F.calls_by_file.get((repo, file), [])
            t = self.F.text(repo, file) if file.endswith((".py", ".js", ".ts", ".mjs", ".cjs")) else ""
            if file.endswith(".py"):
                kinds = [k for k, ws in (("slack", ("slack_bolt",)), ("discord", ("import discord", "from discord", "nextcord", "disnake")), ("telegram", ("telegram.ext", "telebot", "aiogram", "pyrogram", "telethon")),
                                         ("chainlit", ("import chainlit",)), ("line", ("linebot",))) if any(w in t for w in ws)]
                for kind, f in ((k, f) for k in kinds for f in fns):
                    for a in f["annotations"]:
                        n, r = a["name"], (a.get("recv") or "").split(".")[-1]
                        if kind == "chainlit" and r in ("cl", "chainlit") and n in ("on_message", "on_chat_start", "action_callback", "on_audio_chunk", "on_settings_update") or \
                                kind == "discord" and (n in ("command", "slash_command", "hybrid_command", "event", "user_command", "message_command") and r) and (n != "event" or f["name"] in ("on_message", "on_message_edit", "on_interaction")) or \
                                kind == "slack" and r and n in ("message", "command", "event", "action", "shortcut", "view", "options") or \
                                kind in ("telegram", "line") and r and n in ("message_handler", "callback_query_handler", "inline_handler", "message", "callback_query", "inline_query", "edited_message", "on_message", "add", "on") and \
                                (n not in ("add", "on") or "Event" in str(a.get("args"))):
                            said = next((_bare(str(x)) for x in a.get("args") or [] if _bare(str(x))), "") or f["name"]
                            self.put(f, "WS" if kind == "chainlit" else "BOT", f"/{said.lstrip('/')}" if kind != "chainlit" else "/ws/socket.io#" + n, kind if kind == "chainlit" else "chatbot", a.get("line") or f["line"])
                            break
                for c in calls if "telegram" in kinds else ():
                    if c["name"] in ("CommandHandler", "MessageHandler", "CallbackQueryHandler", "InlineQueryHandler", "ConversationHandler", "register") and c["args"]:
                        for a in c["args"][:3]:
                            f = self._py_named(repo, file, fns, a["text"].partition("=")[2] if a.get("name") else a["text"], c)
                            if f is not None and len(f["params"]) >= 1:
                                self.put(f, "BOT", "/" + (_bare(c["args"][0]["text"]) or f["name"]), "chatbot", c["line"], c["code"], file=file)
                                break
            elif file.endswith((".js", ".ts", ".mjs", ".cjs")):
                kind = next((k for k, ws in (("slack", ("@slack/bolt",)), ("discord", ("discord.js",)), ("telegram", ("telegraf", "node-telegram-bot-api", "grammy")), ("botbuilder", ("botbuilder",)), ("line", ("@line/bot-sdk",))) if any(w in t for w in ws)), "")
                for c in calls if kind else ():
                    n, r = c["name"], (c["recv"] or "").split(".")[-1]
                    if not c["args"] or not (kind == "slack" and n in ("message", "command", "event", "action", "shortcut", "view", "options") and r in ("app", "bolt", "slack", "slackApp", "boltApp") or
                                             kind == "discord" and n in ("on", "once") and any(w in c["args"][0]["text"] for w in ("messageCreate", "interactionCreate", "MessageCreate", "InteractionCreate", "'message'", '"message"')) or
                                             kind == "telegram" and r in ("bot", "composer", "telegram", "tg") and n in ("command", "hears", "on", "onText", "action", "start", "help") or
                                             kind == "botbuilder" and n in ("onMessage", "onTurn")):
                        continue
                    f = self._inline(c, fns)
                    if f is not None and f["params"]:
                        e = self.g.entries.get(f["id"])
                        if e is not None and e["framework"] == "message":
                            del self.g.entries[f["id"]]
                        self.put(f, "BOT", "/" + (_bare(c["args"][0]["text"]) or n).lstrip("/")[:60], "chatbot", c["line"], c["code"])


# ====================================================================== 요청 값이 들어오는 인자
_PLAIN_TYPES = frozenset(("string", "String", "int", "Integer", "long", "Long", "double", "decimal", "Decimal", "bool", "Boolean", "boolean", "float", "Float", "Double", "BigDecimal", "Guid", "UUID", "number", "str", "bytes", "char",
                          "short", "byte", "object", "DateTime", "int64", "int32", "uint64", "Optional"))
_NOT_ASKED = frozenset(("Context", "StreamObserver", "ServerCallContext", "CancellationToken", "EventArgs", "HttpContext", "ActorSystem", "ServicerContext"))


_BACK = frozenset(("cb", "callback", "ack", "fn", "done", "respond", "next", "socket", "ws", "client", "sid", "environ", "session", "websocket", "isBinary", "binary", "principal", "path", "headerAccessor", "accessor"))
_SESSION = frozenset(("Session", "WebSocketSession", "Principal", "SimpMessageHeaderAccessor", "StompHeaderAccessor", "MessageHeaders", "Socket", "Server", "EndpointConfig", "WebSocket"))
_TALK = frozenset(("ctx", "context", "update", "message", "msg", "interaction", "event", "body", "command", "payload"))
_SAID = ("content", "text", "message.text", "message.content", "effective_message.text", "callback_query.data", "args", "match", "data")
OWN = frozenset(("chatbot", "chainlit", "gradio", "grpc", "cherrypy", "channels", "ws", "socketio", "streamlit"))          # 파이썬: 요청 값이 무엇인지 given 이 모두 말하는 틀
_NUMBERS = frozenset(("number", "int", "Integer", "long", "Long", "boolean", "Boolean"))


def _torn(ps: list) -> list:
    """({ input, ctx: c }) => … 처럼 풀어 받은 이름들 (바꿔 적은 이름이 있으면 그것)"""
    out = []
    for p in ps:
        s = p.strip()
        if s.startswith("{"):
            out += [(x.partition(":")[2] or x.partition(":")[0]).split("=")[0].strip() for x in split(s[1:close(s, 0)])]
    return [x for x in out if x.replace("$", "_").isidentifier()]


def given(fn: dict, e: dict) -> list:
    """이 틀이 요청을 담아 주는 인자 → [(이름, 묶음 전체인가, 형)]"""
    fw, lang, types, out = e.get("framework") or "", fn["lang"], fn.get("param_types") or {}, []
    ps = [str(p) for p in fn.get("params") or [] if str(p) not in ("self", "cls")]
    if fw in JS_MADE and (lang != "php" and lang != "python"):
        return takes(fn, e)
    if fw in MORE and lang != "python":
        return more_takes(fn, e)
    if lang == "php" and fw in ("php-mvc", "codeigniter", "codeigniter4", "cakephp", "thinkphp"):                            # 주소의 조각이나 질의가 인자로 온다: public function view($id)
        return [(p.lstrip("&.").lstrip("$"), False, str(types.get(p) or "")) for p in ps if "{" + p.lstrip("$") + "}" not in e["path"] and str(types.get(p) or "")[:1].islower() | (str(types.get(p) or "") == "")]
    if fw in ("gradio", "cherrypy", "asmx", "magento-api") or fw == "webforms" and e["path"].rsplit("/", 1)[-1] == fn["name"]:
        return [(p.lstrip("$*&").split("=")[0].split(":")[0].strip(), str(types.get(p) or "")[:1].isupper() and types.get(p) not in _PLAIN_TYPES, str(types.get(p) or "")) for p in ps]
    if fw == "graphql" and lang == "php":
        return [("args", True, "")] if any(p.lstrip("$") == "args" for p in ps) else []
    if fw == "grpc":
        p = next((p for p in ps if str(types.get(p) or "").rsplit(".", 1)[-1].split("<")[0] not in _NOT_ASKED and p.split(":")[0].strip() not in ("ctx", "context", "_", "stream", "call", "cb", "callback")), None)
        return [(p.split(":")[0].strip().lstrip("*&"), True, str(types.get(p) or ""))] if p else []
    if fw == "firebase-call":
        return [(ps[0].split(":")[0].strip(), True, "")] if ps and ps[0].split(":")[0].strip().isidentifier() and len(ps) > 1 else []
    if fw == "fastendpoints":
        return [(p, True, str(types.get(p) or "")) for p in ps[:1] if str(types.get(p) or "") not in _NOT_ASKED]
    if fw == "channels":
        return [(p, True, "") for p in ps if p in ("text_data", "content", "bytes_data")]
    if fw == "wordpress":
        return [(ps[0].lstrip("$&"), True, str(types.get(ps[0]) or "WP_REST_Request"))] if ps and e["path"].startswith("/wp-json/") else []
    if fw == "trpc":
        return sent("".join(ps[:1]), ("input", "rawInput"))
    if fw == "elysia":
        return sent("".join(ps[:1]), ("body", "query", "params", "headers", "cookie"))
    if fw in ("socketio", "ws", "websocket"):                # (주문, 응답 콜백) 이면 주문이 묶음이고, (방, 금액) 이면 하나하나가 값이다
        names = [p.lstrip("$*&").split("=")[0].split(":")[0].strip() for p in ps]
        rest = [n for n in names if n.isidentifier() and n not in _BACK and str(types.get(n) or "").rsplit(".", 1)[-1] not in _SESSION]
        return [(n, len(rest) == 1 and types.get(n) not in _NUMBERS and not keylike(n), str(types.get(n) or "")) for n in rest] + [(x, False, "") for x in _torn(ps)]
    if fw == "nextjs" and e["path"].startswith("/_action/") and fn["name"].startswith("<callback:"):                            # next-safe-action · zsa 가 검사해서 넘긴 묶음
        return sent("".join(ps[:1]), ("parsedInput", "clientInput", "input", "bindArgsParsedInputs", "bindArgsClientInputs"))
    if fw == "nextjs" and e["path"].startswith("/_action/"):
        out = [(p.split(":")[0].split("=")[0].strip(), str(types.get(p) or "")) for p in ps if not p.lstrip().startswith("{")]
        return [(n, t == "FormData" or n == "formData" or t[:1].isupper() or t[:1] == "{", t) for n, t in out if n not in ("prevState", "previousState", "_prevState", "state", "_") and n.isidentifier()] + [(x, False, "") for x in _torn(ps)]
    if fw == "loopback":
        annos = fn.get("param_annos") or []
        return [(p.split(":")[0].strip(), any(a.startswith("requestBody") for a in annos[i]), str(types.get(p) or "")) for i, p in enumerate(ps) if i < len(annos) and annos[i] and not any(a.startswith(("inject", "service", "repository")) for a in annos[i])]
    if fw == "adonis":
        return []
    if lang == "python" and any(a["name"] in ("use_args", "use_json_args") or a["name"] == "arguments" and a.get("recv") for a in fn["annotations"]):                          # webargs · flask-smorest: 검사한 요청을 첫 인자로 준다
        free = [p for p in ps if "{" + p.split("=")[0].strip() + "}" not in e["path"] and f"<{p}>" not in e["path"] and f":{p}>" not in e["path"]]
        return [(free[0].split("=")[0].strip(), True, "")] if free else []
    if fw in ("chatbot", "chainlit"):                        # 보낸 글만 고른 값이다. 보낸 사람의 번호(message.author.id)는 그 서비스가 채운다
        out = []
        for p in ps:
            n = p.strip("* ").split(":")[0].split("=")[0].strip()
            if n in _TALK:
                out += [(f"{n}.{x}", False, "") for x in _SAID]
            elif n.isidentifier() and n not in ("say", "ack", "client", "respond", "logger", "bot", "state", "next", "args", "kwargs"):
                out.append((n, False, str(types.get(p) or "")))
        return out + [(f"{x}.{y}", False, "") for x in _torn(ps) if x in _TALK for y in _SAID]
    return out
