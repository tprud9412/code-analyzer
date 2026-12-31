"""호출 대상 해석 (LSP 없이, 근거와 해석 방법을 남긴다).

우선순위
  1. 콜백/include 등 구조적 연결
  2. this/self/super → 같은 클래스(상속 포함)
  3. 수신자 타입:  선언 타입(필드/파라미터/지역변수) → import/package 로 정확한 클래스 결정
                 체인 호출 a.getB().doC() → getB 의 반환 타입
                 지역변수 x = repo.find() → find 의 반환 타입
                 필드 체인 this.a.b.c() → 필드 타입을 따라감
                 Lombok/record getter → 필드 타입
                 정적 호출 ClassName.m()
                 모듈 별칭 (JS import * as m / require, Python import x)
  4. 수신자 없는 호출 → 같은 파일 → import 된 이름 → Java static import
  5. 이름 기반 (레포 내 유일 / 후보 2~4) — 신뢰도 낮음

각 엣지의 how: same_class, typed, import_type, chain_return, assign_return, field_chain, lombok, static_class,
              import_module, same_file, import, static_import, name_unique, name_multi, library_name, inline, include
"""
from __future__ import annotations

import functools
import posixpath
import re
import sys
from collections import defaultdict

from ..common import is_test_code
from .callnos import CallNos
from .golang import GoNames
from .imported import FOLLOW, JS, Imported, required
from .libs import Libs
from .modules import services

LOMBOK = {"Data", "Getter", "Setter", "Value", "Builder", "AllArgsConstructor", "Entity", "Getter_", "Setter_"}
JS_EXT = ["", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", "/index.ts", "/index.tsx", "/index.js", "/index.jsx"]
_BUILT = {"js": ("ts", "tsx"), "jsx": ("tsx",), "mjs": ("mts",), "cjs": ("cts",)}          # 타입스크립트(ESM)는 빌드한 뒤의 이름으로 적는다: './access.js' 는 access.ts 다


# 타입 이름 자리에 와도 어떤 클래스인지 말해 주지 않는 것
_NOT_A_CLASS = {"var", "val", "def", "Object", "Any", "self", "static", "parent", "object", "mixed", "callable", "iterable", "array"}
# 가져오지 않고 쓰는 자바·코틀린 기본 클래스
_BUILT_IN = {"String", "System", "Math", "Integer", "Long", "Short", "Byte", "Boolean", "Double", "Float", "Character", "Number", "Class", "ClassLoader",
             "Thread", "Runtime", "Process", "ProcessBuilder", "StringBuilder", "StringBuffer", "CharSequence", "Iterable", "Throwable", "Exception",
             "RuntimeException", "Error", "Enum", "Void", "Package", "ThreadLocal", "Int", "List", "Map", "Set", "Collection", "MutableList", "MutableMap",
             "MutableSet", "Array", "ByteArray", "IntArray", "LongArray", "Regex", "Pair", "Triple", "Sequence"}
_LIBS = ("java.", "javax.", "jakarta.", "kotlin.", "kotlinx.", "android.", "androidx.", "org.springframework.", "org.apache.", "org.junit.", "com.google.", "io.netty.")
_LOCALS = (*FOLLOW, "go")                                    # 함수를 변수에 담아 부르는 언어
_VERBS = frozenset(("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"))
_WEB = ("req", "request", "res", "response", "resp", "reply")          # 서버나 라이브러리가 넘겨주는 요청·응답 객체의 이름
# 자바스크립트가 기본으로 주는 묶음들. window 와 document 에는 저장소가 함수를 달아 쓰기도 해서 넣지 않는다
_JS_OWN = frozenset(("Object", "Array", "JSON", "Math", "Promise", "Number", "String", "Boolean", "Date", "URL", "Symbol", "Reflect", "Intl", "Buffer", "BigInt", "RegExp", "console", "localStorage", "sessionStorage", "navigator", "performance"))
_SAME_RESPONSE = frozenset(("status", "type", "set", "header", "headers", "cookie", "clearCookie", "append", "attachment", "links", "location", "vary", "format", "code", "setHeader"))          # 응답 객체를 그대로 돌려준다
# 서로 부를 수 있는 언어끼리 한 묶음
_FAMILY = {"typescript": "js", "tsx": "js", "javascript": "js", "kotlin": "java", "scala": "java", "groovy": "java", "cpp": "c", "objc": "c", "swift": "c"}


# 운영 코드가 이름만 보고 부르는 함수가 있을 리 없는 폴더 (저장소나 패키지 바로 밑에 있을 때만: 깊은 곳의 test/ 는 시험을 치는 기능일 수 있다)
_ASIDE = frozenset(("test", "spec", "specs", "example", "examples", "fixtures", "testdata", "benchmark", "benchmarks"))
_PACKS = frozenset(("packages", "apps", "libs", "modules", "services", "crates", "plugins"))


@functools.lru_cache(maxsize=65536)
def _aside(f: str) -> bool:
    """시험이나 예제만 모아 둔 곳인가: test/clients/a.ts · packages/server/examples/b.ts"""
    ps = f.split("/")
    return len(ps) > 1 and ps[0] in _ASIDE or len(ps) > 3 and ps[0] in _PACKS and ps[2] in _ASIDE


class Resolver:
    def __init__(self, g):
        self.g = g
        self.memo: list = [None] * len(g.calls)
        self._none: dict[tuple, tuple] = {}                  # 잇지 못한 까닭 → 그 답 (호출의 대부분이라 한 벌만 둔다)
        self.ret_memo: dict[int, list] = {}
        self.active: set[int] = set()
        self.active_depth = 0
        self._given: dict[tuple, bool] = {}
        self.cid_index = CallNos(g)                          # (레포, 파일, 자리) → 호출 번호
        self.by_fqcn: dict[str, list[dict]] = defaultdict(list)
        self.classes_in_file: dict[tuple, list[dict]] = defaultdict(list)
        for lst in g.classes.values():
            for c in lst:
                sep = "\\" if c["file"].endswith((".php", ".inc", ".phtml")) else "."
                if c.get("package"):
                    self.by_fqcn[c["package"] + sep + c["name"]].append(c)
                self.classes_in_file[(c["repo"], c["file"])].append(c)
        self.py_mods: dict[str, dict[str, str]] = defaultdict(dict)   # repo -> dotted -> file
        self.py_global: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for repo, files in g.repo_files.items():
            for f in files:
                if not f.endswith(".py"):
                    continue
                parts = f[:-3].split("/")
                if parts[-1] == "__init__":
                    parts = parts[:-1]
                for k in range(len(parts)):
                    key = ".".join(parts[k:])
                    if key and (len(parts) - k >= 2 or k == 0 or len(parts) == 1):
                        self.py_mods[repo].setdefault(key, f)
                        self.py_global[key].append((repo, f))
        self.npm: dict[str, tuple[str, str, str]] = {}
        for repo, xc in g.xconf.items():
            for p in xc.get("npm", []):
                self.npm[p["name"]] = (repo, p["dir"], p["main"])
        self.stats = defaultdict(int)
        self.imported = Imported(self)
        self.golang = GoNames(self)
        self._base_memo: dict[tuple, bool] = {}
        self._impls: dict[int, tuple] = {}                   # 아래 다섯: 만들어 낸 코드에는 이름이 같은 클래스 · 함수가 수천 개라 같은 것을 두 번 고르지 않는다
        self._spread: dict[int, tuple] = {}
        self._could: dict[tuple, tuple] = {}
        self._reach: dict[tuple, tuple] = {}
        self._fit: dict[tuple, list] = {}
        self._here: set | None = None
        self.libs, self._called = Libs(g.root), {}          # package.json 에 적어 둔 꾸러미 · 이름으로만 부르는 함수인가

    # ============================================================ 공통
    def file_scope(self, fn: dict) -> dict:
        fid = self.g.file_scope.get((fn["repo"], fn["file"]))
        return self.g.funcs.get(fid, {}) if fid else {}

    def _exists(self, repo: str, path: str) -> bool:
        return path in self.g.repo_files.get(repo, set())

    def _js_file(self, repo: str, base: str) -> str:
        """가져오는 줄에 적은 자리의 파일: ./access → access.ts · ./access/index.ts · ./access.js 인데 그런 파일이 없으면 access.ts"""
        files, (stem, _dot, end) = self.g.repo_files.get(repo, ()), base.rpartition(".")
        return next((base + x for x in JS_EXT if base + x in files), "") or next((f"{stem}.{x}" for x in _BUILT.get(end, ()) if f"{stem}.{x}" in files), "")

    # ------------------------------------------------------------ 모듈 해석
    def resolve_module(self, fn: dict, mod: str) -> list[tuple[str, str]]:
        repo, file, lang = fn["repo"], fn["file"], fn["lang"]
        if lang in ("typescript", "tsx", "javascript"):
            cands = []
            if mod.startswith("."):
                cands.append((repo, posixpath.normpath(posixpath.join(posixpath.dirname(file), mod))))
            else:
                for tc in self.g.xconf.get(repo, {}).get("tsconfig", []):
                    base = posixpath.join(tc["dir"], tc.get("baseUrl") or "")
                    for pat, targets in (tc.get("paths") or {}).items():
                        pre = pat.rstrip("*")
                        if (pat.endswith("*") and mod.startswith(pre)) or mod == pat:
                            rest = mod[len(pre):] if pat.endswith("*") else ""
                            for t in targets:
                                cands.append((repo, posixpath.normpath(posixpath.join(base, t.rstrip("*") + rest))))
                    if tc.get("baseUrl"):
                        cands.append((repo, posixpath.normpath(posixpath.join(base, mod))))
                pkg = mod if mod.startswith("@") is False else mod
                for name, (r, d, main) in self.npm.items():
                    if mod == name or mod.startswith(name + "/"):
                        sub = mod[len(name):].lstrip("/")
                        if sub:
                            cands.append((r, posixpath.normpath(posixpath.join(d, sub))))
                            cands.append((r, posixpath.normpath(posixpath.join(d, "src", sub))))
                        else:
                            for m in filter(None, [main, "src/index", "index"]):
                                cands.append((r, posixpath.normpath(posixpath.join(d, re.sub(r"\.(js|ts|d\.ts)$", "", m)))))
                _ = pkg
                rest = next((mod[len(a):] for a in ("@/", "~/", "$lib/", "src/") if mod.startswith(a)), "")
                d = posixpath.dirname(file)
                while rest and not any(self._js_file(r, b) for r, b in cands):          # 설정 파일에 적히지 않은 별칭: 위로 올라가며 src 폴더에서 찾는다
                    for base in (posixpath.join(d, "src", "lib" if mod.startswith("$lib/") else "", rest), posixpath.join(d, rest)):
                        if self._js_file(repo, base):
                            cands.append((repo, base))
                            break
                    if not d:
                        break
                    d = posixpath.dirname(d)
            out = []
            for r, base in cands:
                if got := self._js_file(r, base.lstrip("./") if base.startswith("./") else base):
                    out.append((r, got))
            return out[:2]
        if lang == "python":
            if mod.startswith("."):
                dots = len(mod) - len(mod.lstrip("."))
                pkg = posixpath.dirname(file)
                for _ in range(dots - 1):
                    pkg = posixpath.dirname(pkg)
                rest = mod.lstrip(".").replace(".", "/")
                base = posixpath.join(pkg, rest) if rest else pkg
                for cand in (base + ".py", base + "/__init__.py"):
                    if self._exists(repo, cand):
                        return [(repo, cand)]
                return []
            # 파이썬이 실제로 찾는 순서: 실행하는 폴더부터다. 부르는 파일에서 위로 올라가며 가장 가까운 것 (한 저장소의 여러 서비스가 저마다 app/models.py 를 갖는다)
            d, rest = posixpath.dirname(file), mod.replace(".", "/")
            while True:
                if not self._exists(repo, posixpath.join(d, "__init__.py")) or "/" in rest:          # 패키지 안의 형제 파일은 점을 붙여야 가져온다
                    for cand in (posixpath.join(d, rest + ".py"), posixpath.join(d, rest, "__init__.py")):
                        if self._exists(repo, cand) and not (d and mod in sys.stdlib_module_names):
                            return [(repo, cand)]
                if not d:
                    break
                d = posixpath.dirname(d)
            f = self.py_mods.get(repo, {}).get(mod)
            if f:
                return [(repo, f)]
            hits = self.py_global.get(mod, [])
            return hits[:1] if len(hits) == 1 else []
        return []

    # ------------------------------------------------------------ 타입 해석
    def closest(self, hit: list[dict], ctx: dict, once: bool = False) -> list[dict]:
        """전체 이름까지 같은 클래스가 여러 곳에 있으면 같은 저장소, 그 안에서는 같은 모듈의 것만.
        서비스마다 com.회사.common.JwtUtil 을 복사해 두는 일이 흔하다: 다른 서비스의 복사본은 이 코드가 부르는 것이 아니다"""
        if len(hit) < 2:
            return hit
        near, box = services(self.g).near, None if once else self._spread.get(id(hit))
        if box is None or box[0] is not hit or box[1] != len(hit):
            by = defaultdict(list)
            for c in hit:
                by[c["repo"]].append(c)
                by[c["repo"], near(c["repo"], c["file"])].append(c)
            box = (hit, len(hit), by)
            if not once:                                     # once: 이번에만 쓰는 목록
                self._spread[id(hit)] = box
        mine = box[2].get(ctx["repo"], [])
        if len(mine) > 1 and ctx.get("file"):
            mine = box[2].get((ctx["repo"], near(ctx["repo"], ctx["file"]))) or mine
        return mine or hit

    def extends(self, impl: dict, cls: dict) -> bool:
        """impl 이 상속·구현한 것이 이름만 같은 다른 클래스가 아니라 바로 이 cls 인가"""
        key = (impl["repo"], impl["file"], impl["name"], cls["repo"], cls["file"], cls["name"])
        if key not in self._base_memo:
            here = {"repo": impl["repo"], "file": impl["file"], "lang": self._lang_of(impl)}
            got = self.resolve_type(cls["name"], here)
            self._base_memo[key] = any(c is cls for c in got) or impl["repo"] == cls["repo"] and (len(got) > 2 or not got and not self._outside(cls["name"], here))
        return self._base_memo[key]

    def impls(self, cls: dict) -> list[dict]:
        """이 클래스를 바로 상속·구현한 클래스"""
        lst = self.g.implementers.get(cls["name"], [])
        hit = self._impls.get(id(cls))
        if hit is None or hit[0] != len(lst):
            hit = self._impls[id(cls)] = (len(lst), [i for i in lst if i is not cls and self.extends(i, cls)], cls)      # 객체를 함께 들고 있어야 그 번호(id)가 다른 것에 다시 쓰이지 않는다
        return hit[1]

    def resolve_type(self, name: str, ctx: dict) -> list[dict]:
        """ctx 함수가 있는 파일 기준으로 타입 이름 → 클래스."""
        if not name:
            return []
        g = self.g
        if ctx["lang"] == "go":
            return self.golang.named(ctx, name)[0]
        if "." in name and ctx["lang"] in ("java", "kotlin"):
            # 전체 경로로 적은 타입 (디컴파일된 소스는 전부 이렇게 적는다)
            hit = self.by_fqcn.get(name.split("<", 1)[0].split("[", 1)[0].strip())
            if hit:
                return self.closest(hit, ctx)[:3]
        # 같은 파일에 선언된(내부/중첩) 클래스가 가장 우선 (Java 멤버 클래스는 같은 패키지/임포트 이름을 가린다).
        # 이걸 먼저 보지 않으면 파일마다 있는 내부 클래스 Test 가 패키지 FQCN 으로 서로 전부 연결된다.
        same_file = [c for c in self.classes_in_file.get((ctx["repo"], ctx["file"]), []) if c["name"] == name]
        if same_file:
            return same_file
        fs = self.file_scope(ctx)
        imps = fs.get("imports", {})
        lang = ctx["lang"]
        imp = imps.get(name)
        if imp:
            if imp.get("fqcn"):
                hit = self.by_fqcn.get(imp["fqcn"])
                if hit:
                    return self.closest(hit, ctx)
                if lang in ("java", "kotlin"):
                    return []        # 외부 라이브러리 타입
            elif imp.get("mod"):
                for r, f in self.resolve_module(ctx, imp["mod"]):
                    cls = [c for c in self.classes_in_file.get((r, f), [])
                           if c["name"] == (imp["name"] if imp["name"] not in ("default", "*") else name)]
                    if not cls and imp["name"] == "default":
                        cls = self.classes_in_file.get((r, f), [])[:1]
                    if cls:
                        return cls
        full = (fs.get("full_types") or {}).get(name) if not imps and not fs.get("wildcards") else None
        if full:                                             # 가져오기 없이 전부 전체 경로로 적은 소스 (디컴파일된 앱)
            return list({id(c): c for p in (full, *((fs.get("full_more") or {}).get(name) or ())) for c in self._at_path(p, ctx)}.values())
        pkg = fs.get("package", "")
        if pkg:
            sep = "\\" if lang == "php" else "."
            hit = self.by_fqcn.get(pkg + sep + name)
            if hit:
                # 같은 FQCN 이 여러 파일에 있으면(파일마다 내부 클래스) 파일 이름이 클래스 이름인 것만 (최상위 클래스)
                hit = self.closest(hit, ctx)
                if len(hit) > 3:
                    top = [c for c in hit if c["file"].rsplit("/", 1)[-1].split(".")[0] == name]
                    return top[:3]
                return hit
        for w in fs.get("wildcards", []):
            hit = self.by_fqcn.get(w + "." + name)
            if hit:
                return self.closest(hit, ctx)
        same_file = [c for c in self.classes_in_file.get((ctx["repo"], ctx["file"]), []) if c["name"] == name]
        if same_file:
            return same_file
        lst = g.classes.get((ctx["repo"], name))
        if lst:
            return self.closest(lst, ctx)[:3]
        lst = g.classes_by_name.get(name, [])
        return lst[:1] if len(lst) == 1 else []

    def _at_path(self, full: str, ctx: dict) -> list[dict]:
        """전체 경로로 적은 타입의 클래스. 저장소에 없으면 라이브러리의 것이다: 이름만 같은 앱의 클래스로 잇지 않는다"""
        outer, name = full.rsplit(".", 1)
        hit = self.by_fqcn.get(full, [])
        if hit:
            return self.closest([c for c in hit if c["file"].rsplit("/", 1)[-1].split(".")[0] == name] or hit, ctx, once=True)[:3]
        while "." in outer:                                  # 안쪽 클래스(com.x.Outer.a)는 색인에 com.x.a 로 있다: 바깥 클래스의 파일에서 찾는다
            own = [c for o in self.closest(self.by_fqcn.get(outer, []), ctx) for c in self.classes_in_file.get((o["repo"], o["file"]), []) if c["name"] == name]
            if own:
                return own[:3]
            outer = outer.rsplit(".", 1)[0]
        return []

    def _chain(self, cls: dict, depth=0) -> list[dict]:
        out = [cls]
        if depth > 6:
            return out
        for b in [*(x.rsplit("\\", 1)[-1] for x in cls.get("uses") or ()), *cls["bases"]]:
            for bc in self.resolve_type(b, {"repo": cls["repo"], "file": cls["file"], "lang": self._lang_of(cls)})[:1]:
                if bc is not cls:
                    out += self._chain(bc, depth + 1)
        return out

    @staticmethod
    def _lang_of(cls: dict) -> str:
        f = cls["file"]
        return ("java" if f.endswith((".java", ".kt", ".kts")) else "php" if f.endswith((".php", ".inc", ".phtml"))
                else "python" if f.endswith(".py") else "go" if f.endswith(".go") else "typescript")

    def own_class(self, fn: dict) -> list[dict]:
        """함수가 정의된 바로 그 클래스 (같은 이름의 다른 클래스와 혼동하지 않도록 파일로 구분)."""
        if not fn.get("cls"):
            return []
        if fn["lang"] == "go":                               # 타입을 적은 파일과 메서드를 적은 파일이 다를 수 있다
            return sorted(self.golang.parts.get((fn["repo"], posixpath.dirname(fn["file"]), fn["cls"]), []), key=lambda c: not (c["fields"] or c["bases"]))
        own = [c for c in self.classes_in_file.get((fn["repo"], fn["file"]), []) if c["name"] == fn["cls"]]
        return own[:1] or self.g.classes.get((fn["repo"], fn["cls"]), [])[:1]

    def _own_methods(self, c: dict, mname: str) -> list[str]:
        # 클래스마다 이름 → 메서드 id 색인을 한 번만 만든다 (구현체가 많은 저장소에서 호출마다 전체를 훑으면 수 분이 걸린다).
        # 결과와 순서는 전체를 훑을 때와 같다. 메서드 수가 바뀌면 다시 만든다.
        cache = self.__dict__.setdefault("_own_idx", {})
        key = id(c)
        hit = cache.get(key)
        if hit is None or hit[0] != len(c["methods"]) or hit[2] is not c:
            idx: dict = {}
            for m in c["methods"]:
                idx.setdefault(self.g.funcs.get(m, {}).get("name"), []).append(m)
            hit = cache[key] = (len(c["methods"]), idx, c)
        return list(hit[1].get(mname, ()))

    def methods_of(self, classes: list[dict], mname: str) -> list[str]:
        if classes and classes[0]["file"].endswith(".go"):
            return self.golang.methods(classes, mname)[0]
        key = (*map(id, classes), mname, len(self.g.funcs))
        if key in self._reach:
            return self._reach[key][0][:]
        out = []
        for cls in classes:
            for c in self._chain(cls):
                found = self._own_methods(c, mname)
                if found:
                    out += found
                    break
            # 구현체/하위 클래스
            seen, stack = set(), [cls]
            while stack:
                for impl in self.impls(stack.pop()):
                    k = (impl["repo"], impl["file"], impl["name"])
                    if k in seen:
                        continue
                    seen.add(k)
                    out += self._own_methods(impl, mname)
                    stack.append(impl)
        out = list(dict.fromkeys(out))
        self._reach[key] = (out, classes)
        return out[:]

    def field_type(self, classes: list[dict], field: str) -> list[dict]:
        if classes and classes[0]["file"].endswith(".go"):
            return self.golang.fields(classes, field)[0]
        for cls in classes:
            for c in self._chain(cls):
                t = c["fields"].get(field)
                if t:
                    return self.resolve_type(t, {"repo": c["repo"], "file": c["file"], "lang": self._lang_of(c)})
        return []

    # ------------------------------------------------------------ 호출 결과 타입
    def ret_classes(self, idx: int) -> list[dict]:
        """호출 idx 의 결과 값 타입."""
        if idx in self.ret_memo:
            return self.ret_memo[idx]
        self.ret_memo[idx] = []
        g = self.g
        call = g.calls[idx]
        caller = g.funcs.get(call["caller"])
        out: list[dict] = []
        if caller is None:
            return out
        if caller["lang"] == "go":
            self.ret_memo[idx] = self.golang.result(idx)[0]
            return self.ret_memo[idx]
        if call["kind"] == "new":
            out = self.resolve_type(call["name"], caller)
        else:
            targets = self.resolve(idx)[0]
            for t in targets:
                tf = g.funcs.get(t)
                if tf and tf.get("ret"):
                    out += self.resolve_type(tf["ret"], tf)
            if not out and not targets:
                m = re.match(r"^(get|is)([A-Z]\w*)$", call["name"])
                if m:
                    rc = self.recv_classes(idx)[0]
                    if rc:
                        fld = m.group(2)[0].lower() + m.group(2)[1:]
                        out = self.field_type(rc, fld)
                if not out and call["recv"] == "" and call["name"][:1].isupper():
                    out = self.resolve_type(call["name"], caller)       # Python/JS: Foo() 생성
        self.ret_memo[idx] = list({id(c): c for c in out}.values())
        return self.ret_memo[idx]

    def var_classes(self, var: str, caller: dict) -> tuple[list[dict], str]:
        g = self.g
        if caller["lang"] == "go":
            got = self.golang.var(caller, var)[0]
            return got, "typed" if got else ""
        # 실제로 대입된 구체 클래스가 있으면 선언 타입(추상/인터페이스)보다 우선: Base b = new Impl(); b.run() → Impl.run
        news = [a for a in caller["assigns"].get(var, []) if not a.get("dead")]
        if news and all(re.match(r"^\s*new\s+[\w.$]+\s*[(<]", a.get("text", "")) for a in news):
            out = []
            for a in news:
                cn = re.match(r"^\s*new\s+([\w.$]+)", a["text"]).group(1).split(".")[-1]
                out += self.resolve_type(cn, caller) or []
            out = list({id(c): c for c in out}.values())
            if out:
                return out, "typed"
        t = caller["local_types"].get(var) or caller["param_types"].get(var)
        if t and t not in ("var", "val", "auto", "let", "const"):
            rc = self.resolve_type(t, caller)
            if rc:
                return rc, "typed"
        for a in caller["assigns"].get(var, [])[-2:]:
            if a.get("from_cid"):
                ci = self.cid_index.get((caller["repo"], caller["file"], a["from_cid"]))
                if ci is not None:
                    rc = self.ret_classes(ci)
                    if rc:
                        return rc, "assign_return"
        own = self.own_class(caller)
        if own:
            fc = self.field_type(own, var)
            if fc:
                return fc, "typed"
        return [], ""

    def recv_classes(self, idx: int) -> tuple[list[dict], str]:
        g = self.g
        call = g.calls[idx]
        caller = g.funcs.get(call["caller"])
        if caller is None:
            return [], ""
        if call.get("as"):                                   # ((Calm) o).inner.work(x): 적힌 형이 곧 타입이다
            _pkg, t, *rest = call["as"]
            cur = self.resolve_type(t, caller)
            for s in rest:
                cur = self.field_type(cur, s) if cur else []
            return (cur, "field_chain" if rest else "typed") if cur else ([], "")
        if call.get("recv_cid"):
            ci = self.cid_index.get((caller["repo"], caller["file"], call["recv_cid"]))
            if ci is not None and ci != idx:
                rc = self.ret_classes(ci)
                return (rc, "chain_return") if rc else ([], "")
        recv = (call.get("on") or call["recv"]).strip()
        r0 = recv
        for pfx in ("this.", "self.", "$this->", "$this?->"):
            if r0.startswith(pfx):
                r0 = r0[len(pfx):]
                break
        r0 = r0.replace("?->", ".").replace("->", ".").replace("?.", ".").lstrip("$")
        segs = r0.split(".")
        jvm = caller["lang"] in ("java", "kotlin")
        if not r0 or not all(s and not s[0].isdigit() and (s.replace("$", "_") if jvm else s).isidentifier() and s.isascii() for s in segs):
            return [], ""
        from_this = recv != r0 and r0 == recv.split(".", 1)[-1].split("->", 1)[-1]
        if from_this and caller["cls"]:
            cur = self.own_class(caller)
            how = "typed"
        else:
            cur, how = self.var_classes(segs[0], caller)
            if not cur and (segs[0][:1].isupper() or caller["lang"] == "php" and recv[:1] != "$"):                # PHP: jf::CurrentUser() 의 jf 는 소문자여도 클래스다
                cur = self.resolve_type(segs[0], caller)
                how = "static_class" if len(segs) == 1 else "field_chain"
            used = 1
            if not cur and jvm and len(segs) > 1 and segs[0][:1].islower():
                # com.x.Foo.bar() · com.x.Foo.INSTANCE.bar(): 가장 긴 앞부분이 클래스 전체 경로인 것
                for k in range(len(segs), 1, -1):
                    cur = self.closest(self.by_fqcn.get(".".join(segs[:k]), []), caller)[:3]
                    if cur:
                        how, used = "static_class" if k == len(segs) else "field_chain", k
                        break
            segs = segs[used:]
            if not cur:
                return [], ""
        for s in segs:
            cur = self.field_type(cur, s)
            how = "field_chain"
            if not cur:
                return [], ""
        return cur, how

    # ------------------------------------------------------------ 저장소 밖의 타입 (자바·코틀린·PHP)
    def _outside(self, t: str, ctx: dict) -> bool:
        """이 타입은 저장소에 코드가 없는 라이브러리 클래스가 확실한가"""
        if not t.isidentifier() or t in _NOT_A_CLASS or self.resolve_type(t, ctx):
            return False
        same = self.g.classes_by_name.get(t, [])
        if ctx["lang"] == "php":                             # 타입 매개변수가 없는 언어: 저장소에 없으면 밖의 클래스다
            return not same
        fs = self.file_scope(ctx)
        if t in (fs.get("tvars") or ()):                     # class Box<Entity> 의 Entity 는 타입 매개변수다
            return False
        imp = (fs.get("imports") or {}).get(t) or {}
        full = imp.get("fqcn") or (fs.get("full_types") or {}).get(t)
        if full:                                             # 안쪽 클래스(import com.x.Outer.Inner)는 색인에 com.x.Inner 로 있다
            return not any(c.get("package") and full.startswith(c["package"] + ".") for c in same)
        # 가져온 적이 없는 이름: 언어가 기본으로 주는 클래스거나 java.util.* 로 가져온 것이다. 둘 다 아니면 빠진 소스일 수 있다
        return not same and (t in _BUILT_IN or not t.isupper() and any(w.startswith(_LIBS) for w in fs.get("wildcards") or []))

    def _foreign(self, mod: str) -> bool:
        """저장소에 없는 패키지인가. 맨 앞 이름과 같은 파일도 폴더도 없을 때만 그렇다고 본다 (설정을 못 읽은 별칭일 수 있다)"""
        if self._here is None:
            self._here = {p.split(".")[0] for files in self.g.repo_files.values() for f in files for p in f.split("/")}
        first = mod.split("/")[0].split(".")[0]
        return bool(first) and (first[0].isalpha() or first[0] == "@" and len(first) > 1) and first not in self._here and \
            not any(mod == n or mod.startswith(n + "/") for n in self.npm)

    def _bought(self, repo: str, mod: str) -> bool:
        """package.json 에 버전을 적어 밖에서 받아 오는 꾸러미인가. 같은 이름의 폴더가 있어도(packages/zod) import 가 가리키는 것은 받아 온 쪽이다"""
        name = "/".join(mod.split("/")[:2 if mod[:1] == "@" else 1]).lower()
        got = self.libs.js(repo).get(name) if name[:1] not in ("", ".", "/") else None
        return bool(got) and not any(v.startswith(("workspace:", "file:", "link:", "portal:", "../", "./")) for v in got) and not any(name == n.lower() for n in self.npm)

    def _by_name_only(self, f: dict) -> bool:
        """이름으로만 부르는 함수인가: 내보내지도, 객체에 담지도, 어디에 넘기지도 않은 함수는 x.f() 로 부를 수 없다"""
        if f["id"] not in self._called:
            nm, ok, told = f["name"], bool(f["name"]) and f["name"].isidentifier(), False
            for no, l in enumerate(self.g._file_lines(f["repo"], f["file"]) or [], 1) if ok else ():
                i = l.find(nm)
                while i >= 0 and ok:
                    j = i + len(nm)
                    if not (l[i - 1:i].isalnum() or l[i - 1:i] in ("_", "$")) and not (l[j:j + 1].isalnum() or l[j:j + 1] in ("_", "$")):
                        head, tail = l[:i].split(), l[j:].lstrip()
                        if head[-1:] and head[-1] in ("function", "function*", "const", "let", "var"):
                            ok, told = "export" not in head, told or no == f["line"]
                        else:
                            ok = tail[:1] == "(" and no != f["line"] and l[i - 1:i] != "."
                    i = l.find(nm, j)
            self._called[f["id"]] = ok and told
        return self._called[f["id"]]

    def _raw_type(self, var: str, caller: dict, field: bool) -> str:
        """변수나 필드에 적힌 타입 이름 그대로"""
        t = "" if field else caller["local_types"].get(var) or caller["param_types"].get(var)
        if not t:
            t = next((c["fields"][var] for o in self.own_class(caller) for c in self._chain(o) if c["fields"].get(var)), "")
        return str(t).lstrip("?\\").rsplit("\\", 1)[-1]

    def outer_recv(self, idx: int) -> str | None:
        """수신자가 라이브러리 클래스면 그 타입 이름, 라이브러리 클래스 자체거나 그것이 인자 없이 만들어 준 값이면 "", 모르면 None.
        ESAPI.encoder().encodeForHTML(x) 나 InputStream s; s.reset() 을 이름만 같은 저장소 안 함수와 잇지 않기 위한 것이다"""
        call = self.g.calls[idx]
        caller = self.g.funcs.get(call["caller"])
        if caller is None:
            return None
        if caller["lang"] in FOLLOW:                         # axios.post(…) · requests.get(…) · req.isAuthenticated()
            recv = (call.get("on") or call["recv"]).strip()
            imp = (self.file_scope(caller).get("imports") or {}).get(recv)
            if imp and imp.get("mod") and self._foreign(imp["mod"]) or recv in _WEB and (imp or self._handed(caller, recv)):
                return ""
            if caller["lang"] in JS and (self._bought(caller["repo"], imp["mod"]) if imp and imp.get("mod") else recv in _JS_OWN and not self.g.classes.get((caller["repo"], recv))):
                return ""
            ci = self.cid_index.get((caller["repo"], caller["file"], call["recv_cid"])) if call.get("recv_cid") else None                # res.status(401).end()
            return "" if ci is not None and ci != idx and self.g.calls[ci]["name"] in _SAME_RESPONSE and self.outer_recv(ci) == "" else None
        if caller["lang"] not in ("java", "kotlin", "php"):
            return None
        if call.get("as"):                                   # ((HttpServletRequest) request).getHeader("X")
            return ("" if len(call["as"]) > 2 else call["as"][1]) if self._outside(call["as"][1], caller) else None
        if call.get("recv_cid"):
            ci = self.cid_index.get((caller["repo"], caller["file"], call["recv_cid"]))
            if ci is None or ci == idx:
                return None
            inner = self.g.calls[ci]
            if inner["kind"] == "new":
                return inner["name"] if self._outside(inner["name"], caller) else None
            return "" if not inner["args"] and self.outer_recv(ci) == "" else None          # 인자를 받으면 저장소의 타입을 돌려줄 수 있다 (getBean(X.class))
        recv = (call.get("on") or call["recv"]).strip()
        if caller["lang"] == "php" and not recv.startswith("$"):          # Mail::send(…) · \Foo\Bar::run(…)
            return "" if self._outside(recv.rsplit("\\", 1)[-1], caller) else None
        recv = recv.replace("?->", ".").replace("->", ".").replace("?.", ".").lstrip("$")
        segs = recv.removeprefix("this.").split(".")
        if not all(s.isidentifier() and s.isascii() for s in segs):
            return None
        t = self._raw_type(segs[0], caller, recv.startswith("this."))
        if t:
            return (t if len(segs) == 1 else "") if self._outside(t, caller) else None
        if caller["lang"] == "php":                          # $App 은 대문자로 시작해도 변수다
            return None
        at = next((n for n, s in enumerate(segs) if s[:1].isupper()), -1)
        if at < 0 or segs[at].isupper() and at == 0 and len(segs) == 1 and not (self.file_scope(caller).get("imports") or {}).get(segs[0]):          # 다른 파일의 상수일 수 있다
            return None
        if at:                                               # org.owasp.esapi.ESAPI.encoder()
            return "" if segs[0].islower() and segs[at] not in self.g.classes_by_name else None
        return "" if self._outside(segs[0], caller) else None

    def _outer_impls(self, t: str, name: str, caller: dict) -> list[str]:
        """저장소에 소스가 없는 인터페이스 t 를 구현한 클래스의 메서드. 다른 저장소의 것은 회사 안에서 함께 쓰는 계약(전체 이름이 같을 때)만"""
        fs = self.file_scope(caller)
        full = ((fs.get("imports") or {}).get(t) or {}).get("fqcn", "")
        out = []
        for c in self.g.implementers.get(t, []):
            if c["repo"] != caller["repo"]:
                theirs = (self.file_scope(c).get("imports") or {}).get(t) or {}
                if not full or theirs.get("fqcn") != full or full.startswith(_LIBS):
                    continue
            out += self._own_methods(c, name)
        out = list(dict.fromkeys(f for f in out if f != caller["id"]))
        return out if len(out) <= 4 else []

    def extension(self, caller: dict, name: str, classes: list) -> list:
        """C# 확장 메서드: static R F(this T x, …) 를 x.F(…) 로 부른다. 받는 쪽의 타입을 알면 그 타입이나 부모를 받는 것만"""
        g = self.g
        got = [f for f in g.by_name.get((caller["repo"], name), []) if g.funcs[f].get("ext")] if caller["lang"] == "csharp" else []
        if classes and got:
            kinds = {n for c in classes for x in self._chain(c) for n in (x["name"], *x["bases"])}
            fit = [f for f in got if g.funcs[f]["param_types"].get(g.funcs[f]["params"][0], "").split("<")[0].rstrip("?") in kinds]
            got = fit or [f for f in got if len(g.funcs[f]["param_types"].get(g.funcs[f]["params"][0], "")) == 1]                # this T x
        return got if len(got) <= 4 else []

    def _could_be(self, fn: dict, t: str) -> bool:
        """이 함수가 라이브러리 타입 t 의 메서드를 저장소에서 구현한 것일 수 있는가. 부모를 볼 수 없으면 그렇다고 본다"""
        own = self.own_class(fn)
        if not own:
            return True                                      # 코틀린 확장 함수
        key = (id(own[0]), t)
        if key not in self._could:
            bases = ((c, b.split("<", 1)[0].replace("\\", ".").rsplit(".", 1)[-1]) for c in self._chain(own[0]) for b in c["bases"])
            self._could[key] = any(b == t or b not in ("Object", "Serializable", "Cloneable", "Comparable") and
                                   not self.resolve_type(b, {"repo": c["repo"], "file": c["file"], "lang": self._lang_of(c)}) for c, b in bases), own[0]
        return self._could[key][0]

    def _hung(self, fn: dict, name: str) -> bool:
        """req.getUser = function … · Request.prototype.getUser = … 처럼 서버의 요청 객체에 붙여 둔 함수인가"""
        line = ((self.g._file_lines(fn["repo"], fn["file"]) or [])[fn["line"] - 1:fn["line"]] or [""])[0]
        head = line.split("." + name, 1)[0].split() if "." + name in line else []
        return bool(head) and head[-1].split(".")[-1].lower() in (*_WEB, "prototype")

    def _handed(self, fn: dict, name: str) -> bool:
        """이 함수나 이 함수를 감싼 함수가 name 을 매개변수로 받는가 (콜백 안에서 쓰는 바깥 함수의 res)"""
        key = (fn["id"], name)
        if key not in self._given:
            self._given[key] = name in fn["params"] or any(name in f["params"] and f["line"] <= fn["line"] and f["end_line"] >= fn["end_line"]
                                                           for f in self.g.funcs_in_file(fn["repo"], fn["file"]))
        return self._given[key]

    # ============================================================ 메인
    def resolve(self, idx: int) -> tuple[list[str], str, str, str]:
        if idx >= len(self.memo):
            self.memo += [None] * (len(self.g.calls) - len(self.memo))
        if (r := self.memo[idx]) is not None:
            return r
        if idx in self.active:
            return [], "", "", ""
        self.active.add(idx)
        if not self.active_depth and sys.getrecursionlimit() < 12000:
            sys.setrecursionlimit(12000)   # 메서드 체인 수백 단(PHP 설정 트리 빌더)은 링크마다 4프레임을 쓴다
        self.active_depth += 1
        try:
            r = self._resolve(idx)
        except RecursionError:
            if self.active_depth > 1:
                raise                      # 바깥(체인의 끝)까지 올라가서 한 번만 포기한다: 중간에서 삼키면 틀린 빈 결과가 메모된다
            self.ret_memo = {k: v for k, v in self.ret_memo.items() if v}
            r = ([], "", "", "")
        finally:
            self.active_depth -= 1
            self.active.discard(idx)
        if not r[0]:
            r = self._none.setdefault(r[1:], r)
        self.memo[idx] = r
        return r

    def _held(self, fn: dict, name: str) -> bool:
        """인자나 지역 변수에 담긴 값을 부르는가: const handler = HANDLERS[name]; handler(x). 다른 파일에 있는 이름만 같은 함수가 아니다"""
        if any(name == str(p).lstrip("*&. ").split("=")[0].split(":")[0].strip() for p in fn.get("params") or ()):
            return True
        got = [a.get("text") or "" for a in (fn.get("assigns") or {}).get(name, ()) or (self.file_scope(fn).get("assigns") or {}).get(name, ())]
        return bool(got) and not any(w in t for t in got for w in ("require(", "import(", "import_module("))

    def _resolve(self, idx: int) -> tuple[list[str], str, str, str]:
        g = self.g
        call = g.calls[idx]
        caller = g.funcs.get(call["caller"])
        if caller is None:
            return [], "", "", ""
        repo, cls, name, recv = caller["repo"], caller["cls"], call["name"], (call.get("on") or call["recv"]).strip()
        kind = call["kind"]
        if kind == "inline":
            return [call["target"]], "high", "콜백/익명 함수 정의 위치", "inline"
        if call.get("to"):
            return list(call["to"]), "high", "변수에 담아 둔 함수를 부름", "typed"
        if kind in ("shell", "output", "new"):
            return [], "", "", ""
        if kind == "include":
            a = call["args"][0] if call["args"] else None
            if a and a["literal"]:
                raw = re.sub(r"^[\"']|[\"']$", "", a["text"].split("__DIR__")[-1].strip(" '\"()"))
                target = raw.lstrip(".")
                base = target.split("/")[-1]
                # 우선순위: ① 호출 파일 기준 상대 경로와 정확히 일치 ② 경로 끝 일치 ③ 파일명만 일치 — 같은 단계는 호출 파일과
                # 가까운 디렉터리 순. (예전에는 레포 파일 set 에서 파일명 같은 것 3개를 아무거나 골라 home.php 가 여럿인
                # 레포에서 실행마다 다른 파일에 연결됐다)
                cdir = posixpath.dirname(caller["file"])
                rel = posixpath.normpath(posixpath.join(cdir, raw.lstrip("/"))) if not raw.startswith("/") else raw.lstrip("/")
                tail = "/" + target.lstrip("./")

                def _near(f):
                    return -len(posixpath.commonprefix([posixpath.dirname(f) + "/", cdir + "/"]))
                files = [f for f in g.repo_files[repo] if (repo, f) in g.file_scope]
                exact = [f for f in files if f == rel]
                ends = sorted((f for f in files if f not in exact and ("/" + f).endswith(tail)), key=lambda f: (_near(f), f))
                same = sorted((f for f in files if f not in exact and f not in ends and f.split("/")[-1] == base),
                              key=lambda f: (_near(f), f))
                picked = (exact or ends or same)[:3]
                if picked:
                    return [g.file_scope[(repo, f)] for f in picked], "medium", \
                        f"include {'경로' if exact else '파일명'} 일치: {target}", "include"
            return [], "", "", ""

        # 2. this/self/super. 부모를 부르는 말(super().x() · super.x() · parent::x() · base.X())은 자기 클래스를 건너뛰고 위에서만 찾는다
        up = recv in ("super", "parent") or recv.startswith("super(") and caller["lang"] == "python" or recv == "base" and caller["lang"] == "csharp"
        if up or recv in ("this", "self", "$this", "static", "self::class") or \
                (recv == "" and caller["lang"] in ("java", "kotlin", "swift", "csharp", "ruby")):
            if cls:
                own = self.own_class(caller)
                cands = []
                for c in (self._chain(own[0])[1 if up else 0:] if own else []):
                    cands += self._own_methods(c, name)
                    if cands:
                        break
                if cands:
                    return cands, "high", f"같은 클래스({cls}) 또는 상위 클래스의 메서드", "same_class"
            if recv == "" and caller["lang"] in ("java", "kotlin"):
                st = self.file_scope(caller).get("static_imports", {}).get(name)
                if st:
                    tgt = self.methods_of(self.closest(self.by_fqcn.get(st, []), caller), name)
                    if tgt:
                        return tgt, "high", f"static import {st}.{name}", "static_import"
            if recv not in ("", "self::class"):
                return [], "", "", ""

        if caller["lang"] == "go" and cls and recv and recv == caller.get("recv_var"):       # func (s *server) show() { s.find(r) } — 메서드는 전부 같은 폴더(패키지)에 있다
            here = posixpath.dirname(caller["file"])
            tg = [m for m in g.methods.get((repo, cls, name), []) if m != caller["id"] and posixpath.dirname(g.funcs[m]["file"]) == here]
            if tg:
                return tg, "high", f"같은 타입({cls})의 메서드", "same_class"

        if caller["lang"] == "go" and kind == "call":
            got = self.golang.call(idx, call, caller)
            if got is not None:
                return got

        there = required(name if not recv else recv) if caller["lang"] in JS else None
        if there and kind == "call":                         # require('./boats')(app) · require('./boats').register(app)
            fs = self.file_scope(caller)
            tg = self.imported.member(self.imported.imported(fs, there), name) if recv else self.imported.func(fs, there)
            if tg:
                return tg[:4], "high", f"require('{there['mod']}') 의 함수", "import_module" if recv else "import"

        # 3. 수신자 타입 / 모듈 별칭
        if recv:
            fs = self.file_scope(caller)
            imp = fs.get("imports", {}).get(recv)
            follow = caller["lang"] in FOLLOW
            if imp and imp.get("mod") and imp.get("name") == "*" and not (follow and self.imported.hidden(caller, recv) == {}):
                for r, f in self.resolve_module(caller, imp["mod"]):
                    tg = g.file_funcs.get((r, f, name), [])
                    if tg:
                        return tg, "high", f"모듈 '{imp['mod']}' ({f}) 의 함수", "import_module"
                    clsx = [c for c in self.classes_in_file.get((r, f), []) if c["name"] == name]
                    if clsx:
                        return [], "", "", ""
            if follow:
                segs = recv.replace("?.", ".").split(".")
                if all(s.isidentifier() for s in segs) and segs[0] not in ("this", "self", "cls", "super"):
                    tg = self.imported.member(self.imported.receiver(caller, segs), name)
                    if tg:
                        return tg[:4], "high", f"'{recv}' 을(를) 가져온 파일의 함수", "import_module"
            rc, how = self.recv_classes(idx)
            if rc:
                tg = self.methods_of(rc, name)
                names = ", ".join(sorted({c["name"] for c in rc}))
                if tg:
                    label = {"typed": "선언 타입", "chain_return": "앞 호출의 반환 타입", "assign_return": "대입된 호출의 반환 타입",
                             "field_chain": "필드 타입 체인", "static_class": "정적 호출 클래스"}.get(how, how)
                    pkgs = ", ".join(sorted({c.get("package", "") for c in rc if c.get("package")}))
                    return tg, "high", f"수신자 {label} {names}" + (f" ({pkgs})" if pkgs else ""), how
                if rc and any(set(c["annotations"] and [a["name"] for a in c["annotations"]]) & LOMBOK
                              or c["kind"] == "record" for c in rc) and re.match(r"^(get|set|is)[A-Z]", name):
                    return [], "", "", "lombok"
                tg = self.extension(caller, name, rc)
                return (tg, "high", f"{names} 의 확장 메서드", "extension") if tg else ([], "", "", "typed_external")
            t = self.outer_recv(idx)
            tg = self._outer_impls(t, name, caller) if t else []
            if tg:
                return tg, "medium", f"라이브러리 타입 {t} 을(를) 구현한 클래스", "typed"
            tg = self.extension(caller, name, [])
            if tg:
                return tg, "high" if len(tg) == 1 else "low", "확장 메서드", "extension"

        # 4. 수신자 없는 호출
        if recv == "":
            same = g.file_funcs.get((repo, caller["file"], name), [])
            if same:
                return same, "high", "같은 파일의 함수", "same_file"
            fs = self.file_scope(caller)
            imp = fs.get("imports", {}).get(name)
            if imp and imp.get("mod"):
                real = imp["name"] if imp["name"] not in ("default", "*") else name
                for r, f in self.resolve_module(caller, imp["mod"]):
                    tg = g.file_funcs.get((r, f, real), [])
                    if not tg and imp["name"] == "default":
                        tg = [x for x in g.file_funcs.get((r, f, name), [])]
                    if tg:
                        return tg, "high", f"import '{imp['mod']}' → {f}", "import"
                    if [c for c in self.classes_in_file.get((r, f), []) if c["name"] == real]:
                        return [], "", "", "constructor"
                tg = self.imported.func(fs, imp) if caller["lang"] in FOLLOW else []
                if tg:
                    return tg, "high", f"import '{imp['mod']}' 이 다시 내보낸 함수", "import"
                if not imp["mod"].startswith(".") and not self.resolve_module(caller, imp["mod"]):
                    return [], "", "", "import_external"

            if caller["lang"] in _LOCALS and self._held(caller, name):
                return [], "", "", "local_value"

        # 5. 이름 기반
        from .graph import COMMON_NAMES
        if len(name) <= 2:
            return [], "", "", ""
        if name in COMMON_NAMES:
            # 흔한 이름이라도 수신자 없는 함수 호출이고 레포에 그 이름의 최상위 함수가 하나뿐이면 연결 (PHP include 공통 함수 등)
            if not call.get("recv"):
                tops = [f for f in g.by_name.get((repo, name), []) if f != caller["id"] and not g.funcs[f]["cls"] and (is_test_code(caller["file"]) or not is_test_code(g.funcs[f]["file"]))]
                if len(tops) == 1:
                    return tops, "medium", f"최상위 함수 '{name}' 유일 일치 (흔한 이름)", "name_unique"
            return [], "", "", ""
        fam = _FAMILY.get(caller["lang"], caller["lang"])        # 자바 코드가 이름이 같다고 자바스크립트 함수를 부르지는 않는다
        recv = call.get("recv") or ""
        by_kind = caller["lang"] in ("php", "python", "go") and not recv or caller["lang"] == "php"
        testing = is_test_code(caller["file"]) or _aside(caller["file"])

        def fits(f):
            """수신자 없이 부르면 최상위 함수이지 어느 클래스의 메서드가 아니다. PHP 의 $x->f() 는 반대로 메서드다. 운영 코드가 테스트 코드의 함수를 부르지도 않는다"""
            d = g.funcs[f]
            return _FAMILY.get(d["lang"], d["lang"]) == fam and (not by_kind or bool(d["cls"]) == bool(recv)) and (testing or not is_test_code(d["file"]) and not _aside(d["file"]))
        pool = g.by_name.get((repo, name), [])
        key = (repo, name, len(pool), fam, by_kind, bool(recv), testing)
        if key not in self._fit:
            self._fit[key] = [f for f in pool if fits(f)]
        cands = [f for f in self._fit[key] if f != caller["id"]]
        lib = False
        near = str(((self.file_scope(caller).get("imports") or {}).get(name) or {}).get("mod") or "").startswith(".")           # ./auth 에서 가져온 것은 파일이 빠졌어도 이 저장소 것이다
        if not cands and not near and not (recv[:1].isupper() or "objects" in recv or "::" in recv):
            for r, rr in g.inventory.items():
                if rr.get("role") == "library":
                    cands += [f for f in g.by_name.get((r, name), []) if f != caller["id"] and fits(f)]
            lib = bool(cands)
        if cands and recv and fam == "js" and all(not g.funcs[f]["cls"] and (name in _VERBS or self._by_name_only(g.funcs[f])) for f in cands):          # 라우트 파일이 내보내는 POST 는 틀이 부른다
            return [], "", "", "typed_external"
        if cands and recv:
            t = self.outer_recv(idx)
            if t is not None:                                # 라이브러리 객체의 메서드다: 그 타입을 저장소에서 구현한 것만 남긴다
                web = recv.split(".")[0] in _WEB
                if (*key, lib, t, web) not in self._fit:
                    self._fit[(*key, lib, t, web)] = [f for f in (cands if lib else self._fit[key]) if t and self._could_be(g.funcs[f], t) or
                                                      not g.funcs[f]["cls"] and g.funcs[f]["lang"] == "kotlin" or web and self._hung(g.funcs[f], name)]
                cands = [f for f in self._fit[(*key, lib, t, web)] if f != caller["id"]]
                if not cands:
                    return [], "", "", "typed_external"
        if len(cands) == 1:
            return cands, "medium", ("공통 라이브러리 레포에서 " if lib else "") + f"이름 '{name}' 유일 일치", \
                "library_name" if lib else "name_unique"
        if 2 <= len(cands) <= 4:
            return cands, "low", f"이름 '{name}' 일치 후보 {len(cands)}개 (정적 해석 불가)", "name_multi"
        if len(cands) > 4:
            if getattr(g, "linking", False):
                g.unresolved.append({**{k: call[k] for k in ("caller", "name", "recv", "line", "code")}, "reason": f"후보 {len(cands)}개로 모호"})
            return [], "", "", "ambiguous"
        return [], "", "", ""
