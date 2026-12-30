"""대시보드의 '소스' 메뉴: 분석한 폴더 전체를 편집기처럼 본다 (폴더 트리 · 파일 · 전체 검색 · 정의로 이동 · 사용처).

분석에서 뺀 파일(라이브러리·설정·문서)도 보여 준다. 읽기만 하고, 분석한 폴더(root) 밖의 파일은 열지 않는다.
레포 하나만 골라 분석했으면 root 는 그 상위 폴더이므로 고른 레포(only)만 보인다.
정의·사용처는 먼저 분석기의 호출 관계로 찾고, 없으면 이름이 같은 함수·클래스와 글자 일치로 찾는다 (어느 쪽인지 화면에 적는다).
"""
from __future__ import annotations

import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .appunpack import strip_jadx
from .common import decode, nfc, walk
from .libnames import gone_package

HIDE = {".git", ".svn", ".hg", "__pycache__", "__MACOSX", ".DS_Store"}
MAX_FILE = 4 * 1024 * 1024
MAX_FILES = 300_000
KEEP_BYTES = 256 * 1024 * 1024      # 검색용으로 메모리에 담아 두는 양 (두 번째 검색부터 디스크를 읽지 않는다)
RENAMED = "renamed from: "


def _decode(raw: bytes) -> str:
    return decode(raw).removeprefix("\ufeff")


def _is_word(ch: str) -> bool:
    return ch.isalnum() or ch in "_$"


def _has_word(line: str, q: str) -> bool:
    i = line.find(q)
    while i >= 0:
        j = i + len(q)
        if (i == 0 or not _is_word(line[i - 1])) and (j >= len(line) or not _is_word(line[j])):
            return True
        i = line.find(q, i + 1)
    return False


def _has_file(d) -> bool:
    """파일이 하나라도 든 폴더인가"""
    try:
        with os.scandir(d) as it:
            rows = [e for e in it if e.name not in HIDE and not e.name.startswith("._")]
        return any(not e.is_dir(follow_symlinks=False) for e in rows) or any(_has_file(e.path) for e in rows)
    except OSError:
        return True                                            # 열지 못하는 폴더는 숨기지 않는다


def _nameless(d) -> bool:
    """안의 폴더도 모두 짧은 이름인가 (a/b/X.java). kr/co/bank 처럼 안에 이름이 남은 폴더가 있으면 그 위의 짧은 이름도 본디 것이다"""
    with os.scandir(d) as it:
        rows = [e for e in it if e.is_dir()]
    return all(gone_package(strip_jadx(e.name)) and _nameless(e.path) for e in rows)


def _made_up(name: str) -> bool:
    """앱을 풀며 새로 지은 클래스 이름인가 (C0123a · AbstractC0123a · InterfaceC0123a)"""
    for head in ("Abstract", "Interface", "Enum"):
        name = name.removeprefix(head)
    return name[:1] == "C" and name[1:5].isdigit()


def renamed(lines: list[str]) -> dict[int, str]:
    """jadx 가 풀어 준 이름의 원래 이름: 정의한 줄 번호 → 원래 이름 (주석은 정의 바로 위에 붙는다)"""
    out = {}
    for i, l in enumerate(lines):
        at = l.find(RENAMED)
        if at < 0:
            continue
        orig = l[at + len(RENAMED):].split(",")[0].split("*/")[0].strip()
        for j in range(i + 1, min(i + 8, len(lines))):
            t = lines[j].strip()
            if t and not t.startswith(("@", "/*", "*", "//")):
                if orig:
                    out[j + 1] = orig
                break
    return out


class SourceView:
    def __init__(self, root: Path, g, candidates=(), only: str = ""):
        self.root, self.g, self.only = Path(root).resolve(), g, only
        self.by_file: dict[str, list] = {}
        self.by_name: dict[str, list] = {}
        self.classes: dict[str, list] = {}
        self.repos = sorted({f["repo"] for f in g.funcs.values()} | set(getattr(g, "aliases", None) or {}), key=len, reverse=True)
        for fid, f in g.funcs.items():
            if f.get("kind") == "file" or f["name"] == "<file>":
                continue
            p = self._norm(f["repo"] + "/" + f["file"])
            self.by_file.setdefault(p, []).append(fid)
            self.by_name.setdefault(f["name"].split(".")[-1], []).append(fid)
            if f.get("cls"):
                c = self.classes.setdefault(f["cls"].replace("$", ".").split(".")[-1], [])
                if len(c) < 200 and p not in c:
                    c.append(p)
        self.sinks: dict[str, dict] = {}
        for s in g.sinks:
            self.sinks.setdefault(self._norm(s["repo"] + "/" + s["file"]), {})[s["line"]] = s["cat"]
        self.marks: dict[str, list] = {}
        self.set_candidates(candidates)
        self._files: list[str] | None = None
        self.partial = False
        self._keep: dict[str, tuple] = {}
        self._kept, self._lock = 0, threading.Lock()

    @staticmethod
    def _norm(p: str) -> str:
        return "/".join(x for x in p.replace("\\", "/").split("/") if x not in ("", "."))

    def set_candidates(self, cands) -> None:
        self.n_cands, marks = len(cands), {}
        for c in cands:
            marks.setdefault(self._norm(f"{c.get('repo') or ''}/{c.get('file') or ''}"), []).append(
                {"line": c.get("line") or 1, "key": c.get("key"), "title": c.get("title") or c.get("cat"), "priority": c.get("priority")})
        self.marks = marks

    def path(self, rel: str) -> Path:
        p = (self.root / self._norm(rel)).resolve() if ".." not in rel.replace("\\", "/").split("/") else None
        if p is None or p != self.root and self.root not in p.parents:
            raise ValueError("허용되지 않은 경로")
        if self.only and p != self.root and p != (one := (self.root / self.only).resolve()) and one not in p.parents:
            raise ValueError("분석한 레포 밖입니다")
        return p

    def split(self, rel: str) -> tuple[str, str]:
        for r in self.repos:
            n = self._norm(r)
            if not n:
                return r, rel
            if rel.startswith(n + "/"):
                return r, rel[len(n) + 1:]
        return "", rel

    # ------------------------------------------------------------- 트리 · 파일 찾기
    def _erased(self, d: Path, dirs: list[str]) -> list[str]:
        """푼 앱의 하위 폴더 가운데 원래 이름이 지워진 패키지 (a1 · ca). 폴더 이름에 뜻이 없다"""
        app = next((p for p in (d, *d.parents) if self.root in (p, *p.parents) and (p / "APP_UNPACK.json").is_file()), None)
        at = d.relative_to(app).parts if app else ()
        if at[:1] == ("sources",):
            at = at[1:]
        elif at[:2] == ("vendor", "java"):
            at = at[3:] if at[2:3] == ("_obf",) else at[2:]
        else:
            return []
        try:
            info = json.loads((app / "APP_UNPACK.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        gone = (info.get("names_clues") or {}).get("unnamed")
        if gone is not None:                                   # 새로 지은 이름이 본디 있던 이름과 같을 수 있다: me 와 me.zhanghai
            return [n for n in dirs if ".".join(map(strip_jadx, (*at, n))) in gone and _nameless(d / n)]
        if at or not info.get("deobfuscated"):
            return []
        return [n for n in dirs if gone_package(strip_jadx(n)) and _nameless(d / n)]          # 목록을 남기지 않던 때 푼 앱: 맨 위의 짧은 폴더

    def tree(self, rel: str) -> dict:
        """폴더 하나의 안. 빈 폴더는 뺀다. loose: 이름이 지워진 패키지들의 클래스만 모은 것"""
        d = self.path(rel)
        if not d.is_dir():
            raise ValueError("폴더 없음")
        base, dirs, files = self._norm(rel), [], []
        with os.scandir(d) as it:
            for e in it:
                if e.name in HIDE or e.name.startswith("._") or self.only and d == self.root and nfc(e.name) != self.only:
                    continue
                try:
                    (dirs if e.is_dir() else files).append(nfc(e.name))
                except OSError:
                    continue
        pre = base + "/" if base else ""
        count: dict[str, int] = {}
        for p, ms in self.marks.items():
            if p.startswith(pre):
                k = p[len(pre):].split("/")[0]
                count[k] = count.get(k, 0) + len(ms)
        key = lambda n: (n.lower(), n)
        dirs = [n for n in dirs if _has_file(d / n)]
        gone = self._erased(d, dirs)
        out = {"path": base, "name": self.root.name, "dirs": [{"name": n, "marks": count.get(n, 0)} for n in sorted(set(dirs) - set(gone), key=key)],
               "files": [{"name": n, "marks": count.get(n, 0)} for n in sorted(files, key=key)][:5000], "more": max(0, len(files) - 5000)}
        if gone:
            rows = [(f, Path(dp).relative_to(d).as_posix() + "/" + f) for n in gone for dp, _dn, fn in walk(d / n) for f in fn if f not in HIDE]
            rows.sort(key=lambda r: (_made_up(r[0]), r[0].lower(), r[1]))
            out["loose"] = {"packs": len(gone), "marks": sum(count.get(n, 0) for n in gone), "more": max(0, len(rows) - 5000),
                            "files": [{"name": f, "path": p, "marks": len(self.marks.get(pre + p, ()))} for f, p in rows[:5000]]}
        return out

    def files(self) -> list[str]:
        if self._files is None:
            out = []
            for dp, dn, fn in walk(self.root / self.only):
                dn[:] = sorted(x for x in dn if x not in HIDE)
                rel = Path(dp).relative_to(self.root).as_posix()
                out += [(n if rel == "." else rel + "/" + n) for n in sorted(fn) if n != ".DS_Store"]
                if len(out) >= MAX_FILES:
                    self.partial = True
                    break
            self._files = out[:MAX_FILES]
        return self._files

    def find_file(self, q: str, limit: int = 60) -> list[str]:
        words = q.lower().split()
        if not words:
            return []
        hits = [f for f in self.files() if all(w in f.lower() for w in words)]
        last = words[-1]
        code = (".java", ".kt", ".js", ".ts", ".tsx", ".jsx", ".py", ".php", ".go", ".rb", ".cs", ".c", ".cpp", ".swift", ".m", ".vue")
        hits.sort(key=lambda f: (not f.endswith(code), not f.rsplit("/", 1)[-1].lower().startswith(last), last not in f.rsplit("/", 1)[-1].lower(), "/vendor/" in "/" + f, len(f)))
        return hits[:limit]

    # ------------------------------------------------------------- 파일 하나
    def read(self, rel: str) -> str | None:
        p = self.path(rel)
        if not p.is_file():
            raise ValueError("파일 없음")
        with open(p, "rb") as fh:
            raw = fh.read(MAX_FILE + 1)
        return None if b"\0" in raw[:8000] else _decode(raw[:MAX_FILE])

    def label(self, fid: str) -> str:
        f = self.g.funcs[fid]
        return (f["cls"] + "." if f.get("cls") else "") + f["name"]

    def _def(self, fid: str) -> dict:
        f = self.g.funcs[fid]
        return {"id": fid, "label": self.label(fid), "path": self._norm(f["repo"] + "/" + f["file"]), "line": f["line"]}

    def file(self, rel: str) -> dict:
        rel = self._norm(rel)
        text = self.read(rel)
        repo, file = self.split(rel)
        out = {"path": rel, "repo": repo, "file": file, "size": self.path(rel).stat().st_size, "binary": text is None}
        if text is None:
            return out
        lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        fids = sorted(self.by_file.get(rel, []), key=lambda f: self.g.funcs[f]["line"])
        return {**out, "lines": lines, "cut": out["size"] > MAX_FILE, "sinks": self.sinks.get(rel, {}), "marks": self.marks.get(rel, []),
                "renamed": renamed(lines),
                "functions": [{"id": f, "label": self.label(f), "line": self.g.funcs[f]["line"], "end_line": self.g.funcs[f].get("end_line"),
                               "entry": f in self.g.entries, "callers": len(self.g.rev.get(f, []))} for f in fids]}

    # ------------------------------------------------------------- 검색 · 정의 · 사용처
    def _text(self, rel: str) -> str | None:
        """검색할 글 (글자 파일이 아니거나 너무 크면 None). 파일이 바뀌면 다시 읽는다"""
        try:
            p = self.root / rel
            st = p.stat()
            key = (st.st_mtime_ns, st.st_size)
            old = self._keep.get(rel)
            if old and old[0] == key:
                return old[1]
            if st.st_size > MAX_FILE or p.is_symlink():
                return None
            raw = p.read_bytes()
        except OSError:
            return None
        text = None if b"\0" in raw[:8000] else _decode(raw)
        size = len(raw) if text is not None else 0
        with self._lock:
            if self._kept + size <= KEEP_BYTES:
                self._kept += size
                self._keep[rel] = (key, text)
        return text

    def grep(self, q: str, case: bool = False, word: bool = False, under: str = "", limit: int = 500, seconds: float = 20.0) -> dict:
        out, t0, n = [], time.time(), 0
        if len(q.strip()) < 2:
            return {"rows": [], "files": 0, "stopped": ""}
        want, stopped = q if case else q.lower(), ""
        under = under.strip().lower()
        todo = [f for f in self.files() if not under or under in f.lower()]
        with ThreadPoolExecutor(8) as ex:
            for at in range(0, len(todo), 400):
                if time.time() - t0 > seconds:
                    stopped = "time"
                    break
                for rel, text in zip(todo[at:at + 400], ex.map(self._text, todo[at:at + 400])):
                    if text is None:
                        continue
                    n += 1
                    if want not in (text if case else text.lower()):
                        continue
                    for i, l in enumerate(text.replace("\r\n", "\n").replace("\r", "\n").split("\n"), 1):
                        hay = l if case else l.lower()
                        if want in hay and (not word or _has_word(hay, want)):
                            cut = max(0, hay.find(want) - 80)
                            out.append({"path": rel, "line": i, "code": l[cut:cut + 240].strip()})
                            if len(out) >= limit:
                                return {"rows": out, "files": n, "stopped": "limit"}
        return {"rows": out, "files": n, "stopped": stopped}

    def definition(self, name: str, rel: str = "", line: int = 0) -> dict:
        """그 줄의 호출이 이어진 함수 → 이름이 같은 함수 → 이름이 같은 클래스·파일"""
        g, rel, short = self.g, self._norm(rel), name.replace("$", ".").split(".")[-1]
        repo, file = self.split(rel)
        hits = []
        for fid in self.by_file.get(rel, []):
            hits += [e["dst"] for e in g.fwd.get(fid, []) if e.get("line") == line and e.get("file") == file and e["dst"] in g.funcs
                     and short in (g.funcs[e["dst"]]["name"].split(".")[-1], (g.funcs[e["dst"]].get("cls") or "").replace("$", ".").split(".")[-1])]
        if hits:
            return {"how": "graph", "rows": [self._def(f) for f in dict.fromkeys(hits)]}
        near = lambda p: (p != rel, not (repo and p.startswith(self._norm(repo) + "/")), "/vendor/" in "/" + p, p)
        rows = [self._def(f) for f in self.by_name.get(short, [])[:2000]]
        if rows:
            return {"how": "name", "rows": sorted(rows, key=lambda r: near(r["path"]))[:100]}
        paths = list(self.classes.get(short, []))
        paths += [p for p in self.files() if p.rsplit("/", 1)[-1].rsplit(".", 1)[0] == short and p not in paths][:50]
        rows = []
        for p in sorted(paths, key=near)[:30]:
            try:
                ls = (self.read(p) or "").splitlines()
            except (ValueError, OSError):
                continue
            at = next((i for i, l in enumerate(ls, 1) if _has_word(l, short) and any(_has_word(l, k) for k in ("class", "interface", "enum", "object", "struct", "trait", "type", "record"))
                       and not l.strip().startswith(("*", "//", "/*"))), 1)
            rows.append({"id": None, "label": short, "path": p, "line": at})
        return {"how": "class", "rows": rows}

    def usages(self, name: str, rel: str = "", line: int = 0) -> dict:
        """호출 관계로 이어진 자리(정의가 하나로 정해질 때) + 낱말이 같은 자리"""
        d, calls = self.definition(name, rel, line), []
        here = next((f for f in self.by_file.get(self._norm(rel), []) if self.g.funcs[f]["line"] == line), None)
        same = [r for r in d["rows"] if r["path"] == self._norm(rel) and r["line"] == line]
        fids = [here] if here else [r["id"] for r in (same or d["rows"]) if r["id"]] if d["how"] == "graph" or len(d["rows"]) == 1 or same else []
        for fid in fids:
            for e in self.g.rev.get(fid, [])[:300]:
                src = self.g.funcs.get(e["src"])
                if src:
                    calls.append({"path": self._norm(src["repo"] + "/" + (e.get("file") or src["file"])), "line": e.get("line") or src["line"],
                                  "code": (e.get("code") or "")[:200], "fn": self.label(e["src"]), "confidence": e.get("confidence")})
        return {"name": name, "calls": calls, "text": self.grep(name, case=True, word=True, limit=300, seconds=12)}
