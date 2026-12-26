"""Go 의 이름 풀이. 언어가 정한 규칙만 쓴다.

  F()       같은 폴더(패키지)의 함수다
  pkg.F()   가져온 패키지의 함수다. go.mod 의 module 이름으로 저장소의 어느 폴더인지, 바깥 라이브러리인지가 정해진다
  x.F()     x 의 타입에 달린 메서드다. 타입은 인자 · 지역 변수 · 구조체 필드 · 앞 호출의 반환 타입에 적혀 있다.
            인터페이스면 그 메서드를 모두 가진 타입이 받는다

이름만 보고 이으면 handler.List 와 admin.List 가 서로 섞이고, 라이브러리의 db.Find() 가 저장소의 Find() 로 이어진다."""
from __future__ import annotations

import posixpath
from collections import Counter, defaultdict

from ..common import is_test_code

_MANY = 4                         # 인터페이스를 채우는 타입이 이보다 많으면 어느 것인지 모른다
_NATIVE = frozenset(("string", "bool", "byte", "rune", "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64", "uintptr",
                     "float32", "float64", "complex64", "complex128", "error", "any", "interface{}", "struct{}"))
UNKNOWN: tuple = ([], False)      # 타입을 모른다
OUTSIDE: tuple = ([], True)       # 저장소에 없는 타입이 확실하다


def type_name(text: str) -> tuple[str, str]:
    """적힌 타입 → (이름, 패키지 별칭): []*open.Boat → ("Boat", "open")"""
    t = text.strip().lstrip("*[]& ")
    if not t.startswith(("map[", "func(", "chan ")):
        t = t.split("[")[0]                                  # Repo[Boat]
    q, _dot, n = t.rpartition(".")
    return n, q if q.isidentifier() else ""


class GoNames:
    def __init__(self, res):
        self.res, self.g = res, res.g
        self.home: dict[str, list] = defaultdict(list)       # 가져올 때 쓰는 경로 → [(레포, 폴더)]
        self.mods: dict[tuple, str] = {}                     # (레포, 폴더) → 그 폴더가 든 module 이름
        self.parts: dict[tuple, list] = defaultdict(list)    # (레포, 폴더, 타입 이름) → 파일마다 나뉜 조각
        self.tops: dict[tuple, list] = defaultdict(list)     # (레포, 폴더) → 파일들의 맨 위
        self._around: dict[str, list] = {}
        self._fits: dict[tuple, list] = {}
        self._chains: dict[tuple, list] = {}
        for (repo, file), fid in self.g.file_scope.items():
            if file.endswith(".go"):
                self.tops[(repo, posixpath.dirname(file))].append(self.g.funcs[fid])
        for lst in self.g.classes.values():
            for c in lst:
                if c["file"].endswith(".go"):
                    self.parts[(c["repo"], posixpath.dirname(c["file"]), c["name"])].append(c)
        self._homes()

    # ------------------------------------------------------------ 패키지
    def _homes(self) -> None:
        for (repo, d) in self.tops:
            at = d
            while True:
                name = self._module(repo, at)
                if name or not at:
                    break
                at = posixpath.dirname(at)
            if not name:
                name, at = self._guess(repo), ""
            self.mods[(repo, d)] = name
            if name:
                self.home["/".join(filter(None, (name, d[len(at):].strip("/"))))].append((repo, d))

    def _module(self, repo: str, d: str) -> str:
        """이 폴더의 go.mod 에 적힌 module 이름"""
        for line in self.g._file_lines(repo, posixpath.join(d, "go.mod")):
            w = line.split()
            if w[:1] == ["module"] and len(w) > 1:
                return w[1].strip('"')
        return ""

    def _guess(self, repo: str) -> str:
        """go.mod 가 없는 저장소: 가져온 경로들의 끝이 저장소의 폴더와 맞는 앞부분 (github.com/acme/shop/internal/db 와 internal/db)"""
        key = ("?", repo)
        if key not in self.mods:
            dirs, seen = {d for r, d in self.tops if r == repo and d}, defaultdict(set)
            for (r, _d), tops in self.tops.items():
                for imp in (i for t in tops if r == repo for i in (t.get("imports") or {}).values()):
                    for d in dirs:
                        if imp.get("pkg", "").endswith("/" + d):
                            seen[imp["pkg"][:-len(d) - 1]].add(d)
            best = Counter({k: len(v) for k, v in seen.items()}).most_common(2)
            self.mods[key] = best[0][0] if best and (len(best) == 1 or best[0][1] > best[1][1]) else ""
        return self.mods[key]

    def dirs(self, fn: dict, path: str) -> list | None:
        """가져온 경로가 가리키는 폴더들. []: 저장소에 없는 라이브러리. None: 모른다"""
        got = self.home.get(path)
        if got:
            return [x for x in got if x[0] == fn["repo"]] or got
        return [] if self.mods.get((fn["repo"], posixpath.dirname(fn["file"]))) else None

    def package(self, fn: dict, name: str) -> dict | None:
        """이 파일이 가져온 패키지의 이름인가 (같은 이름의 변수로 가려지지 않았을 때만)"""
        imp = (self.res.file_scope(fn).get("imports") or {}).get(name)
        return imp if imp and imp.get("pkg") and not self.hidden(fn, name) else None

    def around(self, fn: dict) -> list:
        """이 함수와, 이 함수를 감싼 함수들 (안쪽부터)"""
        if fn["id"] not in self._around:
            self._around[fn["id"]] = [fn] if fn["kind"] == "file" else sorted(
                (f for f in self.g.funcs_in_file(fn["repo"], fn["file"]) if f["kind"] != "file" and f["line"] <= fn["line"] and f.get("end_line", 0) >= fn.get("end_line", 0)),
                key=lambda f: (f is not fn, f.get("end_line", 0) - f["line"]))
        return self._around[fn["id"]]

    def hidden(self, fn: dict, name: str) -> bool:
        return any(name in f["params"] or name in f["assigns"] or name in f["local_types"] or name == f.get("recv_var") for f in self.around(fn))

    def funcs(self, fn: dict, homes: list, name: str) -> list:
        """폴더들에 있는 최상위 함수"""
        testing = is_test_code(fn["file"])
        return [x for repo, d in homes for x in self.g.by_name.get((repo, name), []) for f in [self.g.funcs[x]]
                if not f["cls"] and f["lang"] == "go" and posixpath.dirname(f["file"]) == d and (testing or not is_test_code(f["file"]))]

    # ------------------------------------------------------------ 타입
    def named(self, fn: dict, name: str, q: str = "") -> tuple:
        """이 파일에 적힌 타입 이름 → (클래스 조각들, 저장소에 없는 타입이 확실한가)"""
        if not name or name in _NATIVE or not name.isidentifier():
            return UNKNOWN
        homes = [(fn["repo"], posixpath.dirname(fn["file"]))]
        if q:
            imp = (self.res.file_scope(fn).get("imports") or {}).get(q)
            homes = self.dirs(fn, imp["pkg"]) if imp and imp.get("pkg") else None
            if homes is None:
                return UNKNOWN
            if not homes:
                return OUTSIDE
        return [c for repo, d in homes for c in self.parts.get((repo, d, name), [])], False

    def _made(self, fn: dict, assigns: list, depth: int) -> tuple:
        """x := pkg.New() 의 x"""
        for a in reversed(assigns):
            i = self.res.cid_index.get((fn["repo"], fn["file"], a.get("from_cid") or ""))
            if i is not None:
                return self.result(i, depth + 1)
        return UNKNOWN

    def var(self, fn: dict, name: str, depth: int = 0) -> tuple:
        """변수의 타입"""
        for f in self.around(fn):
            if name == f.get("recv_var"):
                return self.parts.get((f["repo"], posixpath.dirname(f["file"]), f["cls"]), []), False
            t = f["local_types"].get(name) or f["param_types"].get(name)
            if t:
                return self.named(f, t, (f.get("quals") or {}).get(name, ""))
            if name in f["params"] or name in f["assigns"]:
                return self._made(f, f["assigns"].get(name) or [], depth)
        return self._global([(fn["repo"], posixpath.dirname(fn["file"]))], name, depth)

    def _global(self, homes: list, name: str, depth: int) -> tuple:
        """패키지 맨 위의 변수: var DB = store.New()"""
        for h in homes:
            for top in self.tops.get(h, []):
                v = (top.get("pkg_vars") or {}).get(name)
                if v:
                    return self.named(top, v[0], v[1]) if v[0] else self._made(top, [{"from_cid": v[2]}], depth)
        return UNKNOWN

    def result(self, i: int, depth: int = 0) -> tuple:
        """호출이 돌려주는 값의 타입 (여러 개면 첫 번째)"""
        if depth > 6:
            return UNKNOWN
        targets, _conf, _why, how = self.res.resolve(i)
        out = []
        for t in targets:
            f = self.g.funcs.get(t) or {}
            cls, gone = self.named(f, f.get("ret") or "", (f.get("quals") or {}).get("", ""))
            if gone and not out:
                return OUTSIDE
            out += cls
        # 라이브러리가 돌려준 값은 라이브러리의 타입이다. 다만 함수나 만든 것을 넘기면 그것을 그대로 돌려주는 것일 수 있다 (lo.Must(NewStore()))
        return (out, False) if out or how != "typed_external" or any("(" in a["text"] for a in self.g.calls[i]["args"]) else OUTSIDE

    def fields(self, classes: list, name: str) -> tuple:
        """구조체의 필드 타입. 끼워 넣은 구조체의 필드도 제 것처럼 쓴다"""
        for c in (c for cs in self._chain(classes, 4) for c in cs):
            t = c["fields"].get(name)
            if t:
                return self.named(self._at(c), t, (c.get("quals") or {}).get(name, ""))
        return UNKNOWN

    def _ups(self, classes: list, seen: set) -> tuple:
        """바로 끼워 넣은 타입들 → (타입마다 조각들, 저장소 밖의 타입도 끼워 넣었는가).
        한 번 본 타입은 빼고 준다: 서로를 끼워 넣은 구조체가 있으면 갈래가 겹마다 곱으로 는다"""
        out, gone = [], False
        for c in classes:
            for b in c["bases"]:
                got, far = self.named(self._at(c), b, (c.get("quals") or {}).get(b, ""))
                gone = gone or far
                if got and id(got[0]) not in seen:
                    seen.add(id(got[0]))
                    out.append(got)
        return out, gone

    def _chain(self, classes: list, deep: int) -> list:
        """제 타입, 끼워 넣은 타입, 그 타입에 끼워 넣은 타입 … deep 겹까지. Go 처럼 얕은 겹이 먼저다"""
        if not classes:
            return []
        key = (id(classes[0]), len(classes), deep)
        if key not in self._chains:
            out, level, seen = [classes], [classes], {id(classes[0])}
            for _ in range(deep):
                level = [x for cs in level for x in self._ups(cs, seen)[0]]
                out += level
            self._chains[key] = out
        return self._chains[key]

    def _at(self, c: dict) -> dict:
        """클래스를 적은 파일의 맨 위"""
        return self.res.file_scope(c)

    def recv(self, fn: dict, text: str, cid: str = "", depth: int = 0) -> tuple:
        """수신자 글 → 타입: s.store · pkg.DB · NewBoat(db) · c"""
        i = self.res.cid_index.get((fn["repo"], fn["file"], cid)) if cid else None
        if i is not None:
            return self.result(i, depth + 1)
        segs = text.strip().lstrip("&*(").rstrip(")").split(".")
        if not all(s.isidentifier() for s in segs):
            return UNKNOWN
        imp = self.package(fn, segs[0])
        if imp:
            homes = self.dirs(fn, imp["pkg"])
            if homes == []:
                return OUTSIDE
            got, segs = self._global(homes, segs[1], depth) if homes and len(segs) > 1 else UNKNOWN, segs[1:]
        else:
            got = self.var(fn, segs[0], depth)
        for s in segs[1:]:
            if not got[0]:
                break                                        # 바깥 타입의 필드는 바깥 타입으로 본다
            got = self.fields(got[0], s)
        return got

    # ------------------------------------------------------------ 메서드
    def _own(self, classes: list, name: str) -> list:
        return [m for c in classes for m in self.res._own_methods(c, name)]

    def methods(self, classes: list, name: str) -> tuple:
        """타입에 달린 메서드 → (함수들, 저장소 밖의 타입을 끼워 넣어 거기서 온 것일 수 있는가)"""
        level, seen, gone = [classes], set(), False
        for depth in range(6):
            up = []
            for cs in level:
                got, wants = self._own(cs, name), self.wants(cs)
                if not got and name in wants:
                    got = self.fitting(cs, wants, name)
                    if not got and depth:
                        continue
                    return got, False
                if got:
                    return got, False
                more, far = self._ups(cs, seen)
                up, gone = up + more, gone or far
            level = up
        return [], gone

    def wants(self, classes: list, depth: int = 0) -> frozenset:
        """인터페이스가 바라는 메서드들 (끼워 넣은 인터페이스의 것까지)"""
        out = {m for c in classes for m in c.get("wants") or ()}
        for c in classes if depth < 4 else ():
            if c["kind"] == "interface":
                for b in c["bases"]:
                    out |= self.wants(self.named(self._at(c), b, (c.get("quals") or {}).get(b, ""))[0], depth + 1)
        return frozenset(out)

    def has(self, classes: list, name: str) -> bool:
        """이 이름의 메서드를 가졌는가: 제 것 · 끼워 넣은 구조체의 것 · 끼워 넣은 인터페이스가 바라는 것"""
        return any(self._own(cs, name) or name in self.wants(cs) for cs in self._chain(classes, 3))

    def fitting(self, classes: list, wants: frozenset, name: str) -> list:
        """인터페이스의 메서드를 모두 가진 타입들의 그 메서드. 시험에 쓰는 흉내(mock)는 뺀다"""
        repo = classes[0]["repo"]
        key = (repo, wants, name)
        if key not in self._fits:
            out = []
            for (r, _d, _n), cs in self.parts.items():
                if r != repo or cs[0]["kind"] == "interface" or not (got := self._own(cs, name)):
                    continue
                if all(self.has(cs, w) for w in wants):
                    out += [m for m in got if not is_test_code(self.g.funcs[m]["file"]) and "mock" not in (self.g.funcs[m]["file"] + cs[0]["name"]).lower()]
            self._fits[key] = out if len(out) <= _MANY else []
        return self._fits[key]

    # ------------------------------------------------------------ 부르는 자리
    def call(self, i: int, call: dict, fn: dict) -> tuple | None:
        """→ (함수들, 확신, 까닭, 종류). None: 이 규칙으로는 모른다"""
        name, recv = call["name"], call["recv"].strip()
        got = self.find(fn, recv, name, call.get("recv_cid") or "", call.get("as"))
        if got is None:
            return None
        ids, why, how = got
        return (ids, "high" if len(ids) == 1 or how != "typed" else "medium", why, how) if ids else ([], "", "", how)

    def find(self, fn: dict, recv: str, name: str, cid: str = "", said: list | None = None) -> tuple | None:
        """said: 형을 적어 부른 것 x.(*store.Calm).Work(q) → ["store", "Calm"]"""
        if not recv:
            if self.hidden(fn, name):
                return [], "", ""                            # 변수에 담아 둔 함수
            homes = [(fn["repo"], posixpath.dirname(fn["file"]))]
            homes += [h for w in self.res.file_scope(fn).get("wildcards") or [] for h in self.dirs(fn, w) or []]           # import . "harbor/util"
            return self.funcs(fn, homes, name), "같은 패키지의 함수", "same_file"
        imp = self.package(fn, recv) if recv.isidentifier() else None
        if imp:
            homes = self.dirs(fn, imp["pkg"])
            if homes is None:
                return None
            return self.funcs(fn, homes, name), f"패키지 '{imp['pkg']}' 의 함수", "import_module" if homes else "typed_external"
        if said:
            cls, gone = self.named(fn, said[1], said[0])
            for s in said[2:]:
                cls, gone = self.fields(cls, s) if cls else (cls, gone)
        else:
            cls, gone = self.recv(fn, recv, cid)
        if not cls:
            return ([], "", "typed_external") if gone else None
        ids, out = self.methods(cls, name)
        return ids, f"수신자 타입 {cls[0]['name']} 의 메서드", "typed" if ids else "typed_external" if out else ""

    def ref(self, fn: dict, text: str) -> list:
        """부르지 않고 이름만 적은 것: r.GET("/x", h.List) 의 h.List · handler.New(db).List"""
        head, name = text.strip().rpartition(".")[::2]
        if not name.isidentifier():
            return []
        if "(" in head:                                      # 만든 자리에서 바로: boat.NewHandler(svc).List
            cls = [c for f in self.ref(fn, head.split("(")[0]) for t in [self.g.funcs[f]] for c in self.named(t, t.get("ret") or "", (t.get("quals") or {}).get("", ""))[0]]
            return self.methods(cls, name)[0] if cls else []
        got = self.find(fn, head, name)
        return got[0] if got else []

    # ------------------------------------------------------------ 라우트에 적은 것
    def handler(self, fn: dict, text: str, made: bool) -> list | None:
        """라우트에 적은 것이 실제로 돌리는 함수. made: 부른 것(boat.List(svc))이라 그것이 돌려주는 함수나 값이 처리한다. None: 처리 함수를 받아 감싸는 것이다"""
        if text.endswith("{}"):                              # &BoatHandler{db: db}
            n, q = type_name(text[:-2])
            return self.methods(self.named(fn, n, q)[0], "ServeHTTP")[0]
        ids = self.ref(fn, text)
        if not made:
            return ids or self.methods(self.recv(fn, text)[0], "ServeHTTP")[0]
        for i in ids:
            f = self.g.funcs[i]
            if any(t.endswith(("Handler", "HandlerFunc")) or t and not t.isidentifier() for t in f["param_types"].values()):
                return None
            got = self.g._factory_returned(i)
            return [got] if got else self.methods(self.named(f, f.get("ret") or "", (f.get("quals") or {}).get("", ""))[0], "ServeHTTP")[0]
        return []

    def ware(self, fn: dict, name: str) -> list:
        """미들웨어로 적은 이름이 돌리는 함수. func@12 는 그 줄에 바로 적은 익명 함수다"""
        if name.startswith("func@"):
            return [f["id"] for f in self.g.funcs_in_file(fn["repo"], fn["file"]) if f["kind"] == "anon" and f["line"] == int(name[5:])][:1]
        return self.ref(fn, name)
