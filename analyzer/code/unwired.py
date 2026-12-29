"""만들어 놓고 아무도 쓰지 않는 검사.

  읽는 코드가 없는 표시      @LoginRequired 를 직접 만들어 붙였는데 이 이름을 읽는 인터셉터 · AOP 가 없다
  실행할 때 안 보이는 표시    @Retention(RUNTIME) 이 없어 getAnnotation 이 늘 null 을 돌려준다
  등록하지 않은 클래스        로그인 인터셉터 · 필터를 만들었는데 등록하는 자리가 없다

'없다' 는 저장소를 전부 뒤져 그 이름이 표시 · import · 주석 · 시험 코드 말고는 한 번도 나오지 않을 때만 말한다."""
from __future__ import annotations

import re
from collections import defaultdict

from ..common import read_raw, read_source, walk_files
from . import sinks as S
from .pathrules import blank

_CODE = (".java", ".kt", ".groovy", ".scala", ".cs")
_CONF = (".xml", ".yml", ".yaml", ".properties", ".gradle", ".kts", ".config", ".factories", ".imports")
_TEST = re.compile(r"(?i)(^|/)(tests?|[\w.-]*\.tests?|testFixtures|androidTest)/")
# 표시의 정의에 붙어도 뜻이 달라지지 않는 것. 이것 말고 다른 것(@PreAuthorize · @NameBinding · @Constraint)이 붙어 있으면 그것을 읽는 쪽이 따로 있다
_META = {"Target", "Retention", "Documented", "Inherited", "Repeatable", "Native", "Deprecated", "MustBeDocumented", "AttributeUsage", "SuppressWarnings", "Serializable"}
_FILTER = {"Filter", "OncePerRequestFilter", "GenericFilterBean", "HttpFilter"}
_ARGS = {"HandlerMethodArgumentResolver"}
_INTER = {"HandlerInterceptor", "HandlerInterceptorAdapter", "AsyncHandlerInterceptor"}
_BEAN = {"Component", "Service", "Configuration", "WebFilter", "Provider", "Named", "Repository", "ManagedBean"}
_PLACE = ("addInterceptor", "FilterRegistrationBean", "addFilter", "MappedInterceptor")


def _ev(kind, detail, c, **kw) -> dict:
    return {"kind": kind, "detail": detail, "file": c["file"], "line": c["line"], "repo": c["repo"], "code": "", **kw}


def _bases(c: dict) -> set:
    return {b.split("<")[0].split(".")[-1] for b in c.get("bases") or []}


def _short(c: dict) -> str:
    """[LoginRequired] 의 클래스 이름은 LoginRequiredAttribute 다"""
    return c["name"].removesuffix("Attribute") if c["file"].endswith(".cs") else c["name"]


def _is_mark(c: dict) -> bool:
    return c["kind"] == "annotation" or c["file"].endswith(".cs") and _bases(c) == {"Attribute"}


class Unwired:
    def __init__(self, g, sv, off):
        self.g, self.sv, self.off = g, sv, off
        self._said, self._lone, self._marks, self._defs = None, {}, set(), None
        self.loops = set()                                   # 무엇을 등록하는지 읽지 못한 레포 (interceptors.forEach(registry::addInterceptor))

    # ------------------------------------------------------------------ 이름이 어디에 적혀 있는가
    def _names(self) -> dict:
        """살펴볼 이름 → 정의된 파일들"""
        out = defaultdict(set)
        for lst in self.g.classes.values():
            for c in lst:
                mark = _is_mark(c) and (S.auth_like(_short(c)) or S.public_like(_short(c)))
                if mark or c["file"].endswith((".java", ".kt")) and _bases(c) & (_FILTER | _INTER | _ARGS):
                    out[_short(c)].add((c["repo"], c["file"]))
                    self._marks |= {_short(c)} if mark else set()
        return out

    def said(self, name: str) -> list:
        """표시 · import · 주석 · 시험 코드 말고 이 이름이 적힌 자리들 [(줄, (레포, 파일))]"""
        if self._said is None:
            self._said, names = defaultdict(list), self._names()
            raw = {n: n.encode() for n in names}
            for repo in self.g.repo_files if names else ():
                if not any(f.endswith(_CODE) for f in self.g.repo_files[repo]):
                    continue
                for p in walk_files(self.g.root / repo):
                    rel = p.relative_to(self.g.root / repo).as_posix()
                    if not (p.name.lower().endswith(_CODE + _CONF) or "META-INF/" in rel) or _TEST.search(rel):
                        continue
                    try:
                        data = read_raw(p)
                    except OSError:
                        continue
                    hit = [n for n in names if raw[n] in data]
                    if hit:
                        self._read(repo, rel, read_source(p), hit, names)
        return self._said[name]

    def _read(self, repo: str, rel: str, text: str, hit: list, names: dict) -> None:
        code = rel.endswith(_CODE)
        for line in (blank(text) if code else text).split("\n"):
            s = line.strip()
            if code and s.startswith(("import ", "using ", "package ", "namespace ")):
                continue
            for n in hit:
                home = (repo, rel) in names[n]
                i = -1 if home and n not in self._marks else line.find(n)          # 인터셉터 자신의 파일에는 로거나 생성자로 제 이름이 적혀 있다
                while i >= 0:
                    if self._means(line, i, n, rel, home):
                        self._said[n].append((s, (repo, rel)))
                    i = line.find(n, i + len(n))

    @staticmethod
    def _means(line: str, i: int, n: str, rel: str, home: bool) -> bool:
        """line 의 i 번째에 적힌 이름이 그것을 쓰는 것인가 (붙인 표시나 정의면 아니다). home = 그 표시를 정의한 파일"""
        j, cs = i + len(n), rel.endswith(".cs")
        if cs and line.startswith("Attribute", j):
            j += 9
        if line[j:j + 1].isalnum() or line[j:j + 1] == "_" or i and (line[i - 1].isalnum() or line[i - 1] == "_"):
            return False                                     # 더 긴 다른 이름의 일부
        k = i
        while k and (line[k - 1].isalnum() or line[k - 1] in "_."):
            k -= 1
        before = line[:k].rstrip()
        if before.endswith(("@", "@interface", "class")) or before.endswith(":") and before[:-1].rpartition("@")[2].isalpha() and "@" in before:
            return before.endswith("class") and not home     # @LoginRequired · @field:LoginRequired · @interface LoginRequired
        if cs and line.lstrip().startswith("[") and "typeof" not in before and "]" in line[j:]:
            return False                                     # [LoginRequired] · [HttpGet, LoginRequired("x")]
        return not (home and line[j:].lstrip().startswith("(") and not before.endswith(("new", "=", "(", ",", "return")))      # 자기 생성자

    # ------------------------------------------------------------------ 붙였지만 읽는 코드가 없는 표시
    def mark(self, repo: str, file: str, name: str) -> dict | None:
        """이 이름의 표시를 직접 만들었으면 그 정의 (하나로 정해질 때만)"""
        if self._defs is None:
            self._defs = defaultdict(list)
            for lst in self.g.classes.values():
                for c in lst:
                    if _is_mark(c):
                        self._defs[_short(c)].append(c)
        got = self._defs.get(name.removesuffix("Attribute") if file.endswith(".cs") else name, [])
        own = [c for c in got if c["repo"] == repo]          # 없으면 공용 저장소에 정의한 것
        got = [c for c in own if self.sv.same(repo, c["file"], file)] or own or got
        return got[0] if len(got) == 1 else None

    @staticmethod
    def hidden(c: dict) -> bool:
        """실행할 때 보이지 않는 표시인가 (자바의 기본은 CLASS 까지만 남긴다. 코틀린은 RUNTIME 이 기본이다)"""
        return c["file"].endswith(".java") and "RUNTIME" not in str(next((a for a in c.get("annotations") or [] if a["name"] == "Retention"), None))

    def unread(self, repo: str, file: str, name: str) -> dict | None:
        """직접 만든 표시(@LoginRequired · [LoginRequired])를 읽는 코드가 없으면 그 까닭"""
        c = self.mark(repo, file, name)
        if c is None or any(a["name"] not in _META for a in c.get("annotations") or []):
            return None
        cs, lines = file.endswith(".cs"), self.said(_short(c))
        mark = f"[{name}]" if cs else f"@{name}"
        if not lines:
            return _ev("mark-unread", f"{mark} 는 직접 만든 표시인데 이 이름을 읽는 코드(인터셉터 · 필터 · AOP)가 어디에도 없다 — 붙여도 아무 일도 일어나지 않는다", c)
        if self.hidden(c) and all(name + ".class" in x for x, _ in lines):
            return _ev("mark-unread", f"{mark} 의 정의에 @Retention(RetentionPolicy.RUNTIME) 이 없다 — 실행할 때는 이 표시가 보이지 않아 찾는 코드가 늘 '없음' 을 받는다", c)
        return None

    def readers(self, c: dict) -> set:
        """이 표시를 읽는 파일들"""
        return {at for _, at in self.said(_short(c))}

    # ------------------------------------------------------------------ 만들었지만 등록하지 않은 인터셉터 · 필터
    def unplaced(self, repo: str, file: str) -> list:
        """이 서비스에 있는 로그인 인터셉터 · 필터 가운데 등록하는 자리가 없는 것"""
        if repo not in self._lone:
            out = self._lone[repo] = []
            for (r, n), lst in self.g.classes.items():
                for c in lst if r == repo else ():
                    inter, filt = _bases(c) & _INTER, _bases(c) & _FILTER
                    if not c["file"].endswith((".java", ".kt")) or not (inter or filt) or _TEST.search(c["file"]) or repo in self.loops or \
                            filt and {a["name"] for a in c.get("annotations") or []} & _BEAN or not self.off.is_gate(repo, c["file"], n) or \
                            any(w in "\n".join(self.g._file_lines(repo, c["file"]) or []) for w in _PLACE) or self.said(n):
                        continue
                    out.append(_ev("not-registered", f"{n} 이(가) 로그인을 확인하도록 만들어져 있지만 등록하는 자리가 없어 돌지 않는다 — " +
                                   ("addInterceptors 에도 XML 에도 이 이름이 없다" if inter else "빈으로도 web.xml 에도 보안 설정에도 이 이름이 없다"), c))
        return [x for x in self._lone[repo] if self.sv.same(repo, x["file"], file)]
