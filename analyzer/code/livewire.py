"""Livewire 컴포넌트 (Laravel): 브라우저가 서버에 있는 PHP 객체를 직접 움직인다.

  class Show extends Component { public $orderId;  public function cancel() { Order::find($this->orderId)->delete(); } }

  · public 메서드는 화면에 버튼이 없어도 브라우저에서 모두 부를 수 있고, 인자도 보내는 쪽이 정한다
  · #[Locked] 가 없는 public 속성은 모두 고쳐 보낼 수 있다. mount() 에서 본인 것인지 확인했더라도, 그 뒤의 요청에는 mount() 가 돌지 않는다
  · 모델을 담은 속성은 번호가 저절로 잠긴다

요청은 모두 한 주소로 들어가 라우트에 나타나지 않는다. 모르고 보면 컴포넌트가 통째로 '밖에서 닿지 않는 코드' 가 된다.
로그인이 필요한지는 컴포넌트가 아니라, 그 컴포넌트를 보여 주는 화면이 정한다. 화면을 연 사람만 서명된 상태(snapshot)를 받기 때문이다.
그래서 라우트에 바로 이은 것, 화면(blade) 안에 <livewire:이름> 으로 끼워 넣은 것을 찾아 그 화면의 판정을 물려준다."""
from __future__ import annotations

from collections import defaultdict

_BASES = frozenset(("Livewire\\Component", "Livewire\\Volt\\Component", "LivewireUI\\Modal\\ModalComponent", "Rappasoft\\LaravelLivewireTables\\DataTableComponent",
                    "PowerComponents\\LivewirePowerGrid\\PowerGridComponent"))
_FORM = "Livewire\\Form"
# 브라우저가 부를 수 없거나, 부를 수 있어도 정해 둔 목록만 돌려주는 것
_QUIET = frozenset(("with", "exception", "scriptSrc", "rules", "messages", "validationAttributes", "attributes", "placeholder", "paginationView", "paginationSimpleView",
                    "getListeners", "queryString", "layout", "title"))
_HOOKS = ("updated", "updating", "mount", "boot", "booted", "hydrate", "dehydrate", "rendering", "rendered")
_PLAIN = frozenset(("", "string", "int", "float", "bool", "array", "mixed", "iterable", "object", "numeric", "null", "Collection", "Stringable"))
_SHOWS = frozenset(("view", "make", "render", "layout", "extends", "renderWhen", "first", "component", "slot"))
_FINDS = ("::find(", "::findOrFail(", "::first(", "::firstOrFail(", "::firstOrNew(", "::firstOrCreate(", "::create(", "::make(", "->find(", "->findOrFail(", "->first(", "->firstOrFail(",
          "->sole(", "->user(", "->get(", "->fresh(", "->load(", "::all(", "->create(")
# 화면에서 로그인한 사람에게만 보여 주는 묶음: 여는 말 → 닫는 말
_ONLY = {"auth": "endauth", "can": "endcan", "canany": "endcanany", "role": "endrole", "hasrole": "endhasrole", "hasanyrole": "endhasanyrole", "permission": "endpermission"}
PATH = "/livewire/update#"
FRAME = "livewire"
AGAIN = "$refresh"
_KEEP = 12          # 한 메서드에 남겨 두는 다른 주소의 수


def _hook(name: str) -> tuple | None:
    """updatedCurrentPlan → (updated, currentPlan) · mount → (mount, "")"""
    for h in _HOOKS:
        if name == h or name.startswith(h) and name[len(h)].isupper():
            rest = name[len(h):]
            return h, rest[:1].lower() + rest[1:]
    return None


def _named(text: str, i: int) -> str:
    """i 부터 이어지는 이름: services.upgrade · billing-portal.cart.coupon · ns::x"""
    z = i
    while z < len(text) and (text[z].isalnum() or text[z] in "._-:"):
        z += 1
    return text[i:z].strip(".:-")


def _first(text: str, i: int) -> str:
    """i 부터의 첫 인자: 따옴표 글이면 그 글, X::class 면 'X::class'. 다른 것이면 빈 글"""
    while i < len(text) and text[i] in " \t\r\n([":
        i += 1
    if text[i:i + 1] in ("'", '"'):
        z = text.find(text[i], i + 1)
        return text[i + 1:z] if z > 0 else ""
    z = i
    while z < len(text) and (text[z].isalnum() or text[z] in "_\\:"):
        z += 1
    return text[i:z] if text[i:z].endswith("::class") else ""


def _asks_login(cond: str) -> bool | None:
    """화면의 @if (…) 가 로그인했는지 묻는가 → True: 맞을 때 로그인한 사람 · False: 아닐 때 로그인한 사람 · None: 모른다"""
    t = "".join(cond.split())
    if "||" in t or "or" in cond.split():
        return None
    for one in t.split("&&"):
        no = one.startswith("!")
        x = one.lstrip("!(")
        while x.count(")") > x.count("("):
            x = x[:-1]
        if x.startswith(("auth(", "Auth::", "\\Auth::", "\\Illuminate\\Support\\Facades\\Auth::")) and x.endswith(("check()", "->user()", "::user()", "guest()")):
            yes = x.endswith("guest()") == no
            if yes or "&&" not in t:
                return yes
    return None


def _places(text: str) -> list:
    """화면 글에 적힌 것 [(무엇, 이름, 로그인한 사람에게만 보이는가, 자리)]. 무엇: live(컴포넌트를 놓음) · more(다른 화면을 불러들임)"""
    out, held, i, n = [], [], 0, len(text)
    while i < n:
        a = text.find("@", i)
        b = text.find("<", i)
        i = min(x for x in (a, b, n) if x >= 0)
        if i >= n:
            break
        only = any(y for _w, y in held)
        if text[i] == "<":
            if text.startswith("<livewire:", i):
                name = _named(text, i + 10)
                out.append(("live", "*" if name in ("dynamic-component", "is") else name, only, i))
            elif text.startswith("<x-", i):
                out.append(("more", "components." + _named(text, i + 3).replace("::", "."), only, i))
            elif text.startswith("<!--", i):
                i = max(text.find("-->", i), i)
            i += 1
            continue
        if text[i - 1:i] == "@":                             # @@if: 글자 그대로
            i += 1
            continue
        z = i + 1
        while z < n and (text[z].isalnum() or text[z] == "_"):
            z += 1
        word, at = text[i + 1:z], z
        while at < n and text[at] in " \t":
            at += 1
        args, end = "", z
        if text[at:at + 1] == "(":
            depth, end = 0, at
            while end < n:
                depth += (text[end] == "(") - (text[end] == ")")
                end += 1
                if depth == 0:
                    break
            args = text[at + 1:end - 1]
        if word == "livewire":
            out.append(("live", _first(args, 0) or "*", only, i))
        elif word in ("include", "includeIf", "extends", "component", "each"):
            out.append(("more", _first(args, 0), only, i))
        elif word in ("includeWhen", "includeUnless"):
            out.append(("more", _first(args, args.find(",") + 1), only, i))
        elif word in _ONLY:
            held.append((_ONLY[word], True))
        elif word == "guest":
            held.append(("endguest", False))
        elif word in ("if", "unless"):
            yes = _asks_login(args)
            held.append(("end" + word, yes if word == "if" else None if yes is None else not yes))
        elif word in ("else", "elseif", "elsecan") and held:
            was, now = held[-1]
            if word == "elseif" and now is None:
                now = _asks_login(args)
            elif now is not None or was == "endguest":
                now = word != "elsecan" and (was == "endguest" or now is False)          # 로그인하지 않은 사람의 가지 다음은 로그인한 사람의 가지다
            held[-1] = (was, now)
        elif held and word == held[-1][0]:
            held.pop()
        elif word.startswith("end") and any(w == word for w, _y in held):
            while held.pop()[0] != word:
                pass
        i = max(end, i + 1) if word not in ("if", "elseif", "unless") else max(z, i + 1)
    return [(k, n_, bool(o), at) for k, n_, o, at in out if n_]


class Livewire:
    def __init__(self, g):
        self.g, self._is, self._up, self._names, self._views, self._fs, self._kin, self._obj = g, {}, {}, {}, {}, {}, None, {}

    # ------------------------------------------------------------------ 어느 클래스인가
    def _full(self, c: dict, raw: str) -> str:
        """이 파일에서 이 이름이 가리키는 것의 온전한 이름"""
        if "\\" in raw.strip("\\") and not raw.startswith("\\"):
            head, _, rest = raw.partition("\\")
            got = self._imports(c).get(head)
            return f"{got}\\{rest}" if got else raw if raw in _BASES or raw == _FORM else f"{c.get('package') or ''}\\{raw}".strip("\\")
        if raw.startswith("\\"):
            return raw.strip("\\")
        return self._imports(c).get(raw) or f"{c.get('package') or ''}\\{raw}".strip("\\")

    def _imports(self, c: dict) -> dict:
        top = self.g.funcs.get(self.g.file_scope.get((c["repo"], c["file"])) or "") or {}
        return {k: str(v.get("fqcn") or "").strip("\\") for k, v in (top.get("imports") or {}).items() if v.get("fqcn")}

    def _rec(self, c: dict, full: str) -> dict | None:
        got = [x for x in self.g.resolver.by_fqcn.get(full) or () if x["repo"] == c["repo"]]
        return got[0] if got else None

    def _line(self, c: dict) -> tuple:
        """(이 클래스와 섞어 넣은 trait · 부모들, 저장소 밖에서 물려받는 것의 온전한 이름들)"""
        k = (c["repo"], c["file"], c["name"], c["line"])
        if k not in self._up:
            out, away, todo, seen = [], [], [c], set()
            while todo and len(out) < 40:
                x = todo.pop(0)
                if id(x) in seen:
                    continue
                seen.add(id(x))
                out.append(x)
                near, far = [], []
                for raw, box in [*((u, near) for u in x.get("uses") or ()), *((u, far) for u in x.get("up") or ())]:
                    full = self._full(x, raw)
                    rec = self._rec(x, full)
                    if rec is None:
                        away.append(full)
                    else:
                        box.append(rec)
                todo = near + todo + far                     # trait 의 것이 부모의 것보다 앞선다
            self._up[k] = out, away
        return self._up[k]

    def is_one(self, c: dict | None) -> bool:
        return bool(c and c.get("up") and c.get("kind") == "class") and not _BASES.isdisjoint(self._line(c)[1])

    def all(self) -> list:
        """이 저장소들의 컴포넌트 전부. 물려주기만 하는 바탕 클래스는 화면에 놓을 수 없으니 뺀다"""
        if "all" not in self._is:
            every = [c for lst in self.g.classes.values() for c in lst if c["file"].endswith(".php") and self.is_one(c)]
            above = {id(x) for c in every for x in self._line(c)[0][1:]}
            self._is["all"] = [c for c in every if not c.get("abstract") and (id(c) not in above or any(f["name"] == "render" for f in self._methods(c)) or self.sheets(c["repo"], "livewire." + self.name(c)))]
        return self._is["all"]

    def name(self, c: dict) -> str:
        """화면에서 부르는 이름: App\\Livewire\\Orders\\Show → orders.show"""
        from .places import kebab
        k = (c["repo"], c["file"], c["name"])
        if k not in self._names:
            segs = [*filter(None, (c.get("package") or "").split("\\")), c["name"]]
            at = max((i for i, s in enumerate(segs[:-1]) if s == "Livewire"), default=len(segs) - 2)
            self._names[k] = ".".join(kebab(s) for s in segs[at + 1:])
        return self._names[k]

    # ------------------------------------------------------------------ 무엇을 부르고 무엇을 고칠 수 있는가
    def _methods(self, c: dict):
        seen = set()
        for cc in self._line(c)[0]:
            for m in cc["methods"]:
                f = self.g.funcs.get(m)
                if f and f["name"] not in seen:
                    seen.add(f["name"])
                    yield f

    def actions(self, c: dict) -> list:
        """브라우저의 요청으로 도는 것 [(함수, 요청에 적는 이름)]: cancel(직접 부른다) · $term(그 속성을 고치면 불린다) · $refresh(요청마다 돈다)"""
        out, open_ = [], self.fields(c)
        for f in self._methods(c):
            name, marks = f["name"], {a["name"].split("\\")[-1] for a in f["annotations"]}
            if f.get("static") or name.startswith("__") or name in _QUIET or not f.get("has_body", True):
                continue
            if name == "render" or "Computed" in marks or name.startswith("get") and name.endswith("Property"):
                out.append((f, AGAIN))
                continue
            if (f.get("visibility") or "public") != "public":
                continue
            hook = _hook(name)
            if hook is None:
                out.append((f, name))
            elif hook[0] in ("updated", "updating"):
                if hook[1] in open_ or not hook[1] and open_:
                    out.append((f, "$" + (hook[1] or "*")))
            elif hook[0] != "mount":
                out.append((f, AGAIN))
        return out

    def fields(self, c: dict) -> dict:
        """보내는 쪽이 고칠 수 있는 속성 {이름: 형}"""
        k = (c["repo"], c["file"], c["name"])
        if k not in self._fs:
            out, shut, line = {}, set(), self._line(c)[0]
            for cc in line:
                for name, (marks, _line) in (cc.get("open") or {}).items():
                    if name in out or name in shut:
                        continue
                    kind = str((cc.get("fields") or {}).get(name) or "").strip("?")
                    form = kind and kind not in _PLAIN and self._form(cc, kind)
                    if "Locked" in marks or not (form or all(x.strip("\\").split("\\")[-1] in _PLAIN for x in kind.split("|")) or self._enum(cc, kind)) or not kind and self._object(line, name):
                        shut.add(name)                       # 모델을 담은 속성은 번호가 잠기고, 다른 객체는 고칠 수 없다
                    else:
                        out[name] = kind
            self._fs[k] = out
        return self._fs[k]

    def _object(self, line: list, name: str) -> bool:
        """형을 적지 않은 속성에 모델이나 다른 객체를 담아 두었는가: $this->order->total · $this->order = Order::find($id)"""
        me = f"$this->{name}"
        for cc in line:
            text = "\n".join((self.g._file_lines(cc["repo"], cc["file"]) or [])[cc["line"] - 1:cc.get("end_line") or cc["line"]])
            i = text.find(me)
            while i >= 0:
                rest = text[i + len(me):]
                if rest.lstrip("?").startswith("->"):
                    return True
                if rest.lstrip()[:1] == "=" and rest.lstrip()[1:2] not in ("=", ">"):
                    said = rest.partition(";")[0]
                    if "new " in said[:12] or any(w in said for w in _FINDS) and not said.rstrip().endswith(("->toArray()", "->count()", ")->value('id')")) and not (")->" in said and said.rpartition(")->")[2].strip().isidentifier()):          # Product::first()->price 는 값이다
                        return True
                i = text.find(me, i + len(me))
            for m in cc["methods"]:                          # mount(Order $order) { $this->order = $order; }
                f = self.g.funcs.get(m) or {}
                for a in (f.get("assigns") or {}).get("this." + name) or ():
                    t = a["text"].strip().lstrip("$")
                    if t in (f.get("params") or ()) and self.model(f, (f.get("param_types") or {}).get(t) or ""):
                        return True
        return False

    def _form(self, c: dict, kind: str) -> bool:
        rec = self._rec(c, self._full(c, kind))
        return rec is not None and _FORM in self._line(rec)[1]

    def _enum(self, c: dict, kind: str) -> bool:
        rec = self._rec(c, self._full(c, kind))
        return rec is not None and rec.get("kind") == "enum"

    def model(self, fn: dict, kind: str) -> bool:
        """인자의 형이 모델인가: 보낸 번호로 틀이 찾아다 준다. 다른 클래스는 틀이 만들어 넣어 주는 부품이다"""
        c = next(iter(self.g.resolver.own_class(fn)), None)
        rec = self._rec(c, self._full(c, kind.strip("?"))) if c and kind else None
        if rec is None:
            return False
        line, away = self._line(rec)
        return any(x.rsplit("\\", 1)[-1] in ("Model", "Authenticatable", "Pivot", "MorphPivot") for x in away) or any("/Models/" in "/" + x["file"] for x in line)

    def args(self, fn: dict) -> list:
        """브라우저가 채우는 인자 [(이름, 형, 모델인가)]"""
        out, c = [], next(iter(self.g.resolver.own_class(fn)), None)
        for p in fn.get("params") or ():
            kind = str((fn.get("param_types") or {}).get(p) or "").strip("?")
            plain = all(x.strip("\\").split("\\")[-1] in _PLAIN for x in kind.split("|"))
            if plain or c is not None and self._enum(c, kind):
                out.append((p.lstrip("$&."), kind if plain else "string", False))
            elif self.model(fn, kind):
                out.append((p.lstrip("$&."), kind, True))
        return out

    def open_in(self, fn: dict) -> dict:
        """이 메서드가 읽는, 보내는 쪽이 고칠 수 있는 속성 {이름: 형}. 물려받거나 섞어 넣은 메서드는 쓰는 컴포넌트의 속성도 본다"""
        if self._kin is None:
            self._kin = defaultdict(dict)
            for c in self.all():
                for cc in self._line(c)[0]:
                    self._kin[(cc["repo"], cc["file"], cc["name"])].update({n: k for n, k in self.fields(c).items() if n not in self._kin[(cc["repo"], cc["file"], cc["name"])]})
            if self._is["all"]:
                for lst in list(self.g.classes.values()):
                    for c in lst:
                        if c["file"].endswith(".php") and c.get("up") and _FORM in self._line(c)[1]:
                            self._kin[(c["repo"], c["file"], c["name"])] = self.fields(c)
        return self._kin.get((fn["repo"], fn["file"], (fn.get("cls") or "").split("\\")[-1]), {}) if fn["name"] != "mount" else {}

    # ------------------------------------------------------------------ 어느 화면에 놓였는가
    def opened_by(self, r: dict, classes: list) -> list:
        """라우트에 바로 이은 화면이나 컴포넌트: 그 주소를 열면 도는 함수. r[view] · r[livewire] 는 이름으로 적은 것"""
        if r.get("view"):
            return [x for x in [self.sheet_file(r["repo"], r["view"])] if x]
        if r.get("livewire"):
            classes = [c for c in self.all() if c["repo"] == r["repo"] and self.name(c) == r["livewire"]]
        for c in classes[:1]:
            if self.is_one(c):
                has = {f["name"]: f["id"] for f in self._methods(c)}
                return [has[n] for n in ("mount", "render") if n in has][:1]
        return []

    def _blades(self, repo: str) -> dict:
        """화면 이름 → (파일, 놓인 것들): resources/views/orders/show.blade.php → orders.show"""
        if repo not in self._views:
            out = self._views[repo] = {}
            for rel in sorted(self.g.repo_files.get(repo) or ()):
                head, cut, name = ("/" + rel.removesuffix(".blade.php")).rpartition("/views/")
                if rel.endswith(".blade.php") and cut:
                    text = "\n".join(self.g._file_lines(repo, rel) or [])
                    while (a := text.find("{{--")) >= 0:     # 주석
                        z = text.find("--}}", a)
                        z = len(text) if z < 0 else z + 4
                        text = text[:a] + "\n" * text.count("\n", a, z) + text[z:]
                    out.setdefault(name.replace("/", "."), (rel, [(k, n, only, text.count("\n", 0, at) + 1) for k, n, only, at in _places(text)]))
            tails = defaultdict(list)
            for n in out:
                segs = n.split(".")
                for i in range(1, len(segs)):
                    tails[".".join(segs[i:])].append(n)
            self._views[(repo, "tails")] = tails
        return self._views[repo]

    def sheets(self, repo: str, name: str) -> list:
        """view('orders.show') 가 가리키는 화면들의 이름. 앞에 붙는 폴더(테마)는 몰라도 된다"""
        out, tails, s = self._blades(repo), self._views[(repo, "tails")], name.replace("/", ".").replace("::", ".")
        for x in (s, s + ".index"):
            if x in out:
                return [x]
        return (tails.get(s) or tails.get(s + ".index") or [])[:6]

    def sheet_file(self, repo: str, name: str) -> str:
        """Route::view('/home', 'home') 이 여는 화면의 파일 전체를 가리키는 함수"""
        got = self.sheets(repo, name)
        return self.g.file_scope.get((repo, self._blades(repo)[got[0]][0]), "") if got else ""

    def _layout(self, repo: str) -> list:
        """따로 적지 않은 컴포넌트가 들어가는 틀 화면"""
        for w in ("config/livewire.php",):
            text = "\n".join(self.g._file_lines(repo, w) or [])
            for k in ("'component_layout'", "'layout'"):
                if k in text:
                    return [_first(text.partition(k)[2].partition("=>")[2], 0)]
        return ["components.layouts.app", "layouts.app"]

    def shown(self) -> dict:
        """컴포넌트 (저장소, 파일, 클래스) → {그것을 보여 주는 함수의 id: 로그인한 사람에게만 보여 주는 자리 (파일, 줄) | None}"""
        g, out = self.g, defaultdict(dict)
        for repo in sorted({c["repo"] for c in self.all()}):
            blades, mine = self._blades(repo), [c for c in self.all() if c["repo"] == repo]
            if not blades:
                continue
            by_name, own = {}, {(c["repo"], c["file"], c["name"]): c for c in mine}
            for c in mine:
                for n in (self.name(c), self.name(c).removesuffix(".index"), "\\".join(filter(None, (c.get("package"), c["name"]))) + "::class", c["name"] + "::class"):
                    by_name.setdefault(n, c)
            who = defaultdict(set)                           # 화면 → 그것을 그리는 함수들
            for f in g.funcs_in_repo(repo):
                if f["lang"] != "php":
                    continue
                if f["kind"] == "file" and f["file"].endswith(".blade.php"):
                    if f["id"] in g.entries:                 # Route::view 로 바로 여는 화면
                        for n, (rel, _p) in blades.items():
                            if rel == f["file"]:
                                who[n].add(f["id"])
                    continue
                for cl in g._calls_by_caller.get(f["id"], ()):
                    if cl["name"] not in _SHOWS:
                        continue
                    texts = [a["text"].strip() for a in cl["args"][:2]]
                    if cl["name"] == "component" and cl["recv"].split("\\")[-1] == "Livewire" and len(texts) > 1 and texts[0][:1] in ("'", '"'):
                        if (c := by_name.get(texts[1].lstrip("\\"))) is not None:                      # Livewire::component('cart', Cart::class)
                            by_name[texts[0].strip("'\"")] = c
                        continue
                    for t in texts:
                        if t[:1] in ("'", '"') and t.count(t[0]) == 2 and t[-1] == t[0]:
                            for n in self.sheets(repo, t[1:-1]):
                                who[n].add(f["id"])
            home, plain = defaultdict(set), []               # 컴포넌트가 그리는 화면
            for k, c in own.items():
                acts = {f["id"] for f in self._methods(c)}
                drawn = {n for n, fs in who.items() if fs & acts}
                home[k] = drawn or set(self.sheets(repo, "livewire." + self.name(c)) or self.sheets(repo, self.name(c)))
                if any(i in g.entries and any(x["framework"] != FRAME for x in (g.entries[i], *(g.entries[i].get("alts") or ()))) for i in acts):
                    plain += [(i, n) for i in acts if i in g.entries for n in self._layout(repo)]
            for i, name in plain:                            # 주소에 바로 이은 컴포넌트는 틀 화면 안에 그려진다
                for n in self.sheets(repo, name):
                    who[n].add(i)
            holds, kids = defaultdict(list), defaultdict(list)       # 화면을 품은 화면, 컴포넌트가 놓인 화면
            back = defaultdict(set)
            for k, ns in home.items():
                for n in ns:
                    back[n].add(k)
            for n, (rel, spots) in blades.items():
                for kind, x, only, no in spots:
                    gate = (rel, no) if only else None
                    if kind == "more":
                        for m in self.sheets(repo, x):
                            if m != n:
                                holds[m].append((n, gate))
                    elif x != "*":
                        if (c := by_name.get(x.lstrip("\\"))) is not None:
                            kids[(c["repo"], c["file"], c["name"])].append((n, gate))
                    else:                                    # @livewire($this->component): 이 화면을 그리는 컴포넌트가 이름을 든 컴포넌트들
                        for k in back.get(n, ()):
                            for c in self._named_in(own[k]):
                                kids[(c["repo"], c["file"], c["name"])].append((n, gate))
            for k in own:
                seen, todo = {}, list(kids.get(k, ()))
                while todo:
                    n, gate = todo.pop()
                    if n in seen and (seen[n] is None or gate is not None):
                        continue
                    seen[n] = gate
                    for f in who.get(n, ()):
                        if out[k].get(f, gate) is not None or f not in out[k]:
                            out[k][f] = gate
                    todo += [(m, gate or x) for m, x in holds.get(n, ())]
                    for up in back.get(n, ()):               # 다른 컴포넌트의 화면 안에 놓였다: 그 컴포넌트가 놓인 곳이 곧 이 컴포넌트가 놓인 곳이다
                        if up != k:
                            todo += [(m, gate or x) for m, x in kids.get(up, ())]
                            for f in self._methods(own[up]):
                                if f["name"] in ("mount", "render") and (f["id"] not in out[k] or gate is None):
                                    out[k][f["id"]] = gate
        return out

    def _named_in(self, c: dict) -> list:
        """이 클래스가 X::class 로 이름을 든 다른 컴포넌트들"""
        text = "\n".join(self.g._file_lines(c["repo"], c["file"]) or [])
        out, i = [], text.find("::class")
        while i >= 0:
            a = i
            while a > 0 and (text[a - 1].isalnum() or text[a - 1] in "_\\"):
                a -= 1
            rec = self._rec(c, self._full(c, text[a:i])) if a < i else None
            if rec is not None and rec is not c and rec not in out and self.is_one(rec):
                out.append(rec)
            i = text.find("::class", i + 7)
        return out

    # ------------------------------------------------------------------ 진입점과 로그인
    def entries(self, put) -> None:
        for c in self.all():
            for f, said in self.actions(c):
                put(f, "POST", f"{PATH}{self.name(c)}.{said}", FRAME)

    def sent(self, e: dict, fn: dict, names: list, val) -> dict:
        """이 기능을 부르는 요청 본문의 한 칸: 무엇을 고치고(updates) 무엇을 부르는가(calls). names: 이 기능이 읽는 인자와 속성, val(이름, 형) → 보낼 값"""
        said, open_, takes = e["path"][len(PATH):].rpartition(".")[2], self.open_in(fn), [(n, "int" if model else t) for n, t, model in self.args(fn)]
        own, up, calls = {n for n, _t in takes}, {}, []
        for n in names:
            if n in open_ and n not in own:
                up.update(self._filled(fn, n, open_[n], val))
        if said[:1] == "$" and said != AGAIN:                # 속성을 고치면 도는 메서드: 부르지 않고 고치기만 한다
            name = said[1:] if said != "$*" else next(iter(open_), "name")
            up[name] = val(*takes[-1 if said == "$*" else 0]) if takes else val(name, open_.get(name, ""))
        else:
            calls = [{"path": "", "method": said, "params": [val(n, t) for n, t in takes] if said != AGAIN else []}]
        return {"snapshot": "{{SNAPSHOT}}", "updates": up, "calls": calls}

    def _filled(self, fn: dict, name: str, kind: str, val) -> dict:
        """속성 하나에 보낼 값. 폼 객체와 표는 코드가 읽는 칸마다 적는다: form.title · filter.name"""
        c = next(iter(self.g.resolver.own_class(fn)), None)
        rec = self._rec(c, self._full(c, kind)) if c is not None and kind not in _PLAIN else None
        if rec is not None and _FORM in self._line(rec)[1]:
            return {f"{name}.{n}": val(n, t) for n, t in self.fields(rec).items()} or {name: {}}
        text, me, out = self.g._fn_src(fn) or "", f"$this->{name}[", {}
        i = text.find(me)
        while i >= 0:
            q = text[i + len(me):i + len(me) + 1]
            z = text.find(q, i + len(me) + 1) if q in ("'", '"') else -1
            if z > 0:
                key = text[i + len(me) + 1:z]
                out[f"{name}.{key}"] = val(key, "")
            i = text.find(me, i + len(me))
        return out or {name: [] if kind in ("array", "Collection", "iterable") else val(name, kind)}

    def settle(self) -> None:
        """컴포넌트를 부르는 요청은 그것을 보여 주는 화면의 판정을 따른다. 여러 화면에 놓였으면 가장 열린 화면이 문이다"""
        from .auth import to_front
        g = self.g
        if not self.all():
            return
        rank = {"PUBLIC": 0, "UNKNOWN": 1, "LIKELY": 2, "REQUIRED": 3}
        weight = lambda r: rank.get(r["status"], 1) - (0.5 if r.get("sub") == "UNPROTECTED" else 0)          # noqa: E731
        shown, doors = self.shown(), {}
        for c in self.all():
            seen, spots = [], {f["id"]: None for f in self._methods(c) if f["name"] in ("mount", "render")} | shown.get((c["repo"], c["file"], c["name"]), {})
            for fid, gate in spots.items():
                e = g.entries.get(fid)
                for x, r in [(e, g.auth.get(fid)), *((a, a.get("judged")) for a in e.get("alts") or ())] if e else ():
                    if r and x["framework"] != FRAME:
                        if gate and r["status"] != "REQUIRED":
                            r = {"status": "REQUIRED", "decisive": _ev("login-only", "화면에서 로그인한 사람에게만 보여 주는 자리에 놓여 있다", gate[0], gate[1], c["repo"], self.line(c["repo"], *gate))}
                        seen.append((x, r))
            if seen:
                x, r = min(seen, key=lambda t: weight(t[1]))
                many = f" (이 컴포넌트를 보여 주는 주소 {len(seen)}곳 가운데 가장 열린 곳)" if len(seen) > 1 else ""
                why = ((r.get("decisive") or {}).get("detail") or "")[:140]
                ev = _ev("livewire-page", f"이 컴포넌트를 보여 주는 화면 {x['method']} {x['path']} 의 판정을 따른다{many}" + (f": {why}" if why else ""), x["file"], x["line"], x["repo"], (x.get("code") or "")[:200])
                doors[self.name(c), c["repo"]] = {"status": r["status"], **({"sub": r["sub"]} if r.get("sub") else {}), "page": [x["method"], x["path"]], "decisive": ev,
                                                  "evidence": [ev, *[y for y in [r.get("decisive"), *(r.get("evidence") or [])] if y][:2]]}
        for fid, e in list(g.entries.items()):
            regs = [e, *(e.get("alts") or ())]
            if fid in g.auth and any(x["framework"] == FRAME for x in regs):
                got = []
                for x in regs:                               # 메서드가 스스로 확인하는 것과 화면의 판정 가운데 센 쪽이 이 주소의 문이다
                    r = x.get("judged") or g.auth[fid]
                    d = doors.get((x["path"][len(PATH):].rpartition(".")[0], x["repo"])) if x["framework"] == FRAME else None
                    got.append(d if d and (r["status"] == "UNKNOWN" or weight(d) >= weight(r)) else r)
                    x["judged"] = got[-1]
                low = min(range(len(regs)), key=lambda i: weight(got[i]))
                e.pop("judged", None)
                if low:                                      # 여러 컴포넌트가 물려받은 메서드: 가장 열린 컴포넌트가 문이다
                    to_front(g, e, regs[low], got[0])
                g.auth[fid] = got[low]
                if len(e.get("alts") or ()) > _KEEP:
                    e["alts"], e["alt_paths"] = e["alts"][:_KEEP], e["alt_paths"][:_KEEP]

    def line(self, repo: str, file: str, no: int) -> str:
        ls = self.g._file_lines(repo, file) or []
        return ls[no - 1].strip()[:200] if 0 < no <= len(ls) else ""


def _ev(kind: str, detail: str, file: str, line: int, repo: str, code: str) -> dict:
    return {"kind": kind, "detail": detail, "file": file, "line": line, "repo": repo, "code": code}


def live_of(g) -> Livewire:
    if getattr(g, "_live", None) is None:
        g._live = Livewire(g)
    return g._live
