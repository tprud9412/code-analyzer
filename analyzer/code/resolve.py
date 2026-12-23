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

import posixpath
import re
import sys
from collections import defaultdict

LOMBOK = {"Data", "Getter", "Setter", "Value", "Builder", "AllArgsConstructor", "Entity", "Getter_", "Setter_"}
JS_EXT = ["", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", "/index.ts", "/index.tsx", "/index.js", "/index.jsx"]


class Resolver:
    def __init__(self, g):
        self.g = g
        self.memo: dict[int, tuple] = {}
        self.ret_memo: dict[int, list] = {}
        self.active: set[int] = set()
        self.active_depth = 0
        self.cid_index: dict[tuple, int] = {}
        for i, c in enumerate(g.calls):
            if c.get("cid"):
                fn = g.funcs.get(c["caller"])
                if fn:
                    self.cid_index[(fn["repo"], fn["file"], c["cid"])] = i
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

    # ============================================================ 공통
    def file_scope(self, fn: dict) -> dict:
        fid = self.g.file_scope.get((fn["repo"], fn["file"]))
        return self.g.funcs.get(fid, {}) if fid else {}

    def _exists(self, repo: str, path: str) -> bool:
        return path in self.g.repo_files.get(repo, set())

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
            out = []
            for r, base in cands:
                base = base.lstrip("./") if base.startswith("./") else base
                for ext in JS_EXT:
                    if self._exists(r, base + ext):
                        out.append((r, base + ext))
                        break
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
            f = self.py_mods.get(repo, {}).get(mod)
            if f:
                return [(repo, f)]
            hits = self.py_global.get(mod, [])
            return hits[:1] if len(hits) == 1 else []
        return []

    # ------------------------------------------------------------ 타입 해석
    def resolve_type(self, name: str, ctx: dict) -> list[dict]:
        """ctx 함수가 있는 파일 기준으로 타입 이름 → 클래스."""
        if not name:
            return []
        g = self.g
        if "." in name and ctx["lang"] in ("java", "kotlin"):
            # 전체 경로로 적은 타입 (디컴파일된 소스는 전부 이렇게 적는다)
            hit = self.by_fqcn.get(name.split("<", 1)[0].split("[", 1)[0].strip())
            if hit:
                return hit[:3]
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
                    return hit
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
        pkg = fs.get("package", "")
        if pkg:
            sep = "\\" if lang == "php" else "."
            hit = self.by_fqcn.get(pkg + sep + name)
            if hit:
                # 같은 FQCN 이 여러 파일에 있으면(파일마다 내부 클래스) 파일 이름이 클래스 이름인 것만 (최상위 클래스)
                if len(hit) > 3:
                    top = [c for c in hit if c["file"].rsplit("/", 1)[-1].split(".")[0] == name]
                    return top[:3]
                return hit
        for w in fs.get("wildcards", []):
            hit = self.by_fqcn.get(w + "." + name)
            if hit:
                return hit
        same_file = [c for c in self.classes_in_file.get((ctx["repo"], ctx["file"]), []) if c["name"] == name]
        if same_file:
            return same_file
        lst = g.classes.get((ctx["repo"], name))
        if lst:
            return lst[:3]
        lst = g.classes_by_name.get(name, [])
        return lst[:1] if len(lst) == 1 else []

    def _chain(self, cls: dict, depth=0) -> list[dict]:
        out = [cls]
        if depth > 6:
            return out
        for b in cls["bases"]:
            for bc in self.resolve_type(b, {"repo": cls["repo"], "file": cls["file"], "lang": self._lang_of(cls)})[:1]:
                if bc is not cls:
                    out += self._chain(bc, depth + 1)
        return out

    @staticmethod
    def _lang_of(cls: dict) -> str:
        f = cls["file"]
        return ("java" if f.endswith((".java", ".kt", ".kts")) else "php" if f.endswith((".php", ".inc", ".phtml"))
                else "python" if f.endswith(".py") else "typescript")

    def own_class(self, fn: dict) -> list[dict]:
        """함수가 정의된 바로 그 클래스 (같은 이름의 다른 클래스와 혼동하지 않도록 파일로 구분)."""
        if not fn.get("cls"):
            return []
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
        g = self.g
        out = []
        for cls in classes:
            for c in self._chain(cls):
                found = self._own_methods(c, mname)
                if found:
                    out += found
                    break
            # 구현체/하위 클래스
            seen, stack = set(), [cls["name"]]
            while stack:
                t = stack.pop()
                for impl in g.implementers.get(t, []):
                    k = (impl["repo"], impl["name"])
                    if k in seen:
                        continue
                    seen.add(k)
                    out += self._own_methods(impl, mname)
                    stack.append(impl["name"])
        return list(dict.fromkeys(out))

    def field_type(self, classes: list[dict], field: str) -> list[dict]:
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
        if call.get("recv_cid"):
            ci = self.cid_index.get((caller["repo"], caller["file"], call["recv_cid"]))
            if ci is not None and ci != idx:
                rc = self.ret_classes(ci)
                return (rc, "chain_return") if rc else ([], "")
        recv = call["recv"].strip()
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
            if not cur and segs[0][:1].isupper():
                cur = self.resolve_type(segs[0], caller)
                how = "static_class" if len(segs) == 1 else "field_chain"
            used = 1
            if not cur and jvm and len(segs) > 1 and segs[0][:1].islower():
                # com.x.Foo.bar() · com.x.Foo.INSTANCE.bar(): 가장 긴 앞부분이 클래스 전체 경로인 것
                for k in range(len(segs), 1, -1):
                    cur = self.by_fqcn.get(".".join(segs[:k]), [])[:3]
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

    # ============================================================ 메인
    def resolve(self, idx: int) -> tuple[list[str], str, str, str]:
        if idx in self.memo:
            return self.memo[idx]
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
        self.memo[idx] = r
        return r

    def _resolve(self, idx: int) -> tuple[list[str], str, str, str]:
        g = self.g
        call = g.calls[idx]
        caller = g.funcs.get(call["caller"])
        if caller is None:
            return [], "", "", ""
        repo, cls, name, recv = caller["repo"], caller["cls"], call["name"], call["recv"].strip()
        kind = call["kind"]
        if kind == "inline":
            return [call["target"]], "high", "콜백/익명 함수 정의 위치", "inline"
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
                import posixpath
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

        # 2. this/self/super
        if recv in ("this", "self", "$this", "super", "parent", "static", "self::class") or \
                (recv == "" and caller["lang"] in ("java", "kotlin", "swift")):
            if cls:
                own = self.own_class(caller)
                cands = []
                for c in (self._chain(own[0]) if own else []):
                    cands += self._own_methods(c, name)
                    if cands:
                        break
                if cands:
                    return cands, "high", f"같은 클래스({cls}) 또는 상위 클래스의 메서드", "same_class"
            if recv == "" and caller["lang"] in ("java", "kotlin"):
                st = self.file_scope(caller).get("static_imports", {}).get(name)
                if st:
                    tgt = self.methods_of(self.by_fqcn.get(st, []), name)
                    if tgt:
                        return tgt, "high", f"static import {st}.{name}", "static_import"
            if recv not in ("", "self::class"):
                return [], "", "", ""

        # 3. 수신자 타입 / 모듈 별칭
        if recv:
            fs = self.file_scope(caller)
            imp = fs.get("imports", {}).get(recv)
            if imp and imp.get("mod") and imp.get("name") == "*":
                for r, f in self.resolve_module(caller, imp["mod"]):
                    tg = g.file_funcs.get((r, f, name), [])
                    if tg:
                        return tg, "high", f"모듈 '{imp['mod']}' ({f}) 의 함수", "import_module"
                    clsx = [c for c in self.classes_in_file.get((r, f), []) if c["name"] == name]
                    if clsx:
                        return [], "", "", ""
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
                return [], "", "", "typed_external"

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
                if not imp["mod"].startswith(".") and not self.resolve_module(caller, imp["mod"]):
                    return [], "", "", "import_external"

        # 5. 이름 기반
        from .graph import COMMON_NAMES
        if len(name) <= 2:
            return [], "", "", ""
        if name in COMMON_NAMES:
            # 흔한 이름이라도 수신자 없는 함수 호출이고 레포에 그 이름의 최상위 함수가 하나뿐이면 연결 (PHP include 공통 함수 등)
            if not call.get("recv"):
                tops = [f for f in g.by_name.get((repo, name), []) if f != caller["id"] and not g.funcs[f]["cls"]]
                if len(tops) == 1:
                    return tops, "medium", f"최상위 함수 '{name}' 유일 일치 (흔한 이름)", "name_unique"
            return [], "", "", ""
        cands = [f for f in g.by_name.get((repo, name), []) if f != caller["id"]]
        lib = False
        recv = call.get("recv") or ""
        if not cands and not (recv[:1].isupper() or "objects" in recv or "::" in recv):
            fam = "js" if caller["lang"] in ("typescript", "tsx", "javascript") else caller["lang"]
            for r, rr in g.inventory.items():
                if rr.get("role") == "library":
                    cands += [f for f in g.by_name.get((r, name), [])
                              if ("js" if g.funcs[f]["lang"] in ("typescript", "tsx", "javascript") else g.funcs[f]["lang"]) == fam]
            lib = bool(cands)
        if len(cands) == 1:
            return cands, "medium", ("공통 라이브러리 레포에서 " if lib else "") + f"이름 '{name}' 유일 일치", \
                "library_name" if lib else "name_unique"
        if 2 <= len(cands) <= 4:
            return cands, "low", f"이름 '{name}' 일치 후보 {len(cands)}개 (정적 해석 불가)", "name_multi"
        if len(cands) > 4:
            g.unresolved.append({**{k: call[k] for k in ("caller", "name", "recv", "line", "code")},
                                 "reason": f"후보 {len(cands)}개로 모호"})
            return [], "", "", "ambiguous"
        return [], "", "", ""
