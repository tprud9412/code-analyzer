"""분석 대상 레포 찾기.

다음 중 하나면 레포로 본다 (상위 폴더가 이미 레포면 그 안은 보지 않음):
  - .git 폴더가 있음 (git clone)
  - 빌드/배포 파일이 있음 (zip 다운로드 등 .git 이 없는 경우)
그 옆의 다른 폴더(SQL 만, 설정만 있는 것 등)도 레포로 본다. 하나도 없으면 바로 아래 폴더 각각을 레포로 본다.

고른 폴더 자신이 레포일 수도 있다. 같은 소스면 git 으로 받았든 zip 으로 받았든 결과가 같아야 하므로, .git 이 없어도 빌드 파일이나
소스가 맨 위에 바로 있으면 폴더 전체를 레포 하나로 본다 (아래에 .git 레포가 있으면 레포들을 담은 폴더다).
"""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

from .common import SKIP_DIRS, left_out, nfc, read_text, walk

MARKERS = {
    "pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "package.json", "composer.json", "go.mod",
    "requirements.txt", "pyproject.toml", "setup.py", "Pipfile", "Dockerfile", ".gitlab-ci.yml", "Jenkinsfile", "go.work", "pnpm-workspace.yaml",
    "Chart.yaml", "Cargo.toml", "Gemfile", "index.php", "artisan", "manage.py",
    "APP_UNPACK.json",          # cli app 이 푼 모바일 앱 폴더 (안의 assets/package.json 따위로 쪼개지지 않게)
}
# 폴더에 바로 들어 있으면 그 폴더가 곧 소스다. 옛 PHP·JSP·ASP 사이트에는 빌드 파일이 없다
SOURCE = {".php", ".phtml", ".jsp", ".jspx", ".asp", ".aspx", ".ashx", ".asmx", ".cshtml", ".java", ".kt", ".groovy", ".scala", ".cs", ".vb", ".go", ".rb", ".ru",
          ".ts", ".tsx", ".mts", ".cts", ".jsx", ".vue", ".svelte", ".swift", ".dart", ".rs", ".c", ".cc", ".cpp", ".cxx", ".c++", ".m", ".mm", ".sol"}
# 레포들을 받거나 돌리는 스크립트로 상위 폴더에도 흔히 놓인다: 아래에서 레포를 못 찾았을 때만 소스로 친다
SCRIPT = {".py", ".js", ".mjs", ".cjs"}
SHELL = {".sh", ".bash", ".ps1", ".bat", ".cmd", ".sql", ".pl"}
LAYOUT = {"src", "WEB-INF", "WebContent", "webapp"}          # 레포 이름으로는 쓰지 않는 하위 폴더
TOP = {".gitignore", ".gitattributes", ".gitmodules", ".github", "LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "COPYING"}     # zip 으로 받아도 레포의 맨 위에 남는 것
DEPTH = 6


def _ext(name: str) -> str:
    return os.path.splitext(name)[1].lower()


COMPOSE = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")


def _builds_here(p: Path, names: set[str]) -> bool:
    """compose 파일이 바로 아래 폴더들을 빌드한다 (build: ./api): 서비스 여럿을 담은 프로젝트의 맨 위다"""
    for f in COMPOSE:
        if f in names:
            for l in (read_text(p / f) or "").split("\n"):
                k, _, v = l.strip().partition(":")
                d = v.strip().strip("\"'").removeprefix("./").split("/")[0]
                if k in ("build", "context") and d in names and d != ".":
                    return True
    return False


def unpacked(p: Path, names: set[str]) -> bool:
    """다른 도구(jadx · 압축 풀기)로 푼 앱 폴더: 안의 sources 와 resources 를 레포 둘로 나누지 않는다"""
    return {"sources", "resources"} <= names and (p / "resources" / "AndroidManifest.xml").is_file() or "Payload" in names and any((p / "Payload").glob("*.app"))


def _is_repo(p: Path, names: set[str]) -> str:
    if ".git" in names:
        return "git"
    if unpacked(p, names):
        return "marker"
    if names & MARKERS:
        return "marker"
    if any(n.endswith((".csproj", ".sln", ".fsproj", ".vbproj")) for n in names):     # .NET 프로젝트
        return "marker"
    return ""


def find_repos(root: Path, with_kind: bool = False):
    root = Path(root)
    out: dict[Path, str] = {}
    loose: list[Path] = []                  # 빌드 파일은 없지만 그 자체가 레포로 보이는 폴더
    code: set[Path] = set()                 # 안쪽 어딘가에 소스가 있는 폴더
    top = False                             # 맨 위 폴더가 레포들을 담은 폴더로는 보이지 않는다
    for dirpath, dirnames, filenames in walk(root):
        p, names = Path(dirpath), set(dirnames) | set(filenames)
        depth = len(p.relative_to(root).parts)
        if "analyzer.db" in names and p != root:            # 우리가 만든 결과 폴더
            dirnames[:] = []
            continue
        kind = _is_repo(p, names)
        if kind == "git" or kind and p != root:
            out[p] = kind
            dirnames[:] = []
            continue
        exts = {_ext(f) for f in filenames}
        if kind or exts & SOURCE or names & TOP or _builds_here(p, names):
            loose.append(p)
        if p == root:
            top = bool(kind or exts & (SOURCE | SCRIPT) or names & (LAYOUT | TOP | {"index.html", "index.htm"}))
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        if exts & (SOURCE | SCRIPT | SHELL) or depth >= DEPTH and dirnames:
            code |= {p, *p.parents}
        if depth >= DEPTH:
            dirnames[:] = []
    git = {a for p, k in out.items() if k == "git" for a in p.parents}
    for d in loose:                         # 하위 폴더만 레포로 잡혀 나머지가 빠지는 것을 막는다 (바깥 폴더부터 온다)
        inside = [p for p in out if d in p.parents]
        if inside and d not in git:
            for p in inside:
                del out[p]
            out[d] = "marker" if d == root else "folder"
    if not out and top:
        out[root] = "folder"
    if root in out:
        pass
    elif not out:
        if root.is_dir():
            out = {d: "folder" for d in _dirs(root)}
    else:                                   # 레포가 있는 폴더의 다른 하위 폴더: 빌드 파일이 없어도(SQL 만, 설정만 있는 레포 등) 레포로 본다
        near = {p.parent for p in out}
        above = {a for p in out for a in p.parents if a == root or root in a.parents}
        for a in above:
            for d in _dirs(a):
                if d not in out and d not in above and (a in near or d in code):
                    out[d] = "folder"
    got = sorted(out.items(), key=lambda x: str(x[0]))
    return got if with_kind else [p for p, _ in got]


def _dirs(d: Path) -> list[Path]:
    got = (d / nfc(x) for x in os.listdir(d) if not x.startswith(".") and x not in SKIP_DIRS)
    return sorted(p for p in got if p.is_dir() and not (p / "analyzer.db").is_file())


def outside(root: Path, repos: list[Path]) -> list[str]:
    """어느 레포에도 들지 않아 분석에서 빠지는 소스 파일 (레포들을 담은 폴더에 바로 놓인 것)"""
    root, mine, out = Path(root), set(repos), []
    if root in mine:
        return []
    for a in sorted({root} | {a for p in mine for a in p.parents if root in a.parents}):
        out += [(a / f).relative_to(root).as_posix() for f in sorted(map(nfc, os.listdir(a)))
                if _ext(f) in SOURCE | SCRIPT | SHELL and not f.startswith("._") and (a / f).is_file()]
    return out


# ----------------------------------------------------------------------------- 레포 하나만 고르기
def single(root: Path, only: str | None = None) -> tuple[Path, str | None]:
    """고른 폴더가 레포 하나면 (상위 폴더, 그 레포만 고르는 필터). 결과의 경로가 늘 '레포 이름/파일' 꼴이 되게 한다"""
    root = Path(root).resolve()
    if only or root.parent == root or find_repos(root) != [root]:
        return root, only
    return root.parent, f"^{re.escape(root.name)}$"


def one(only: str | None) -> str:
    """single 이 만든 필터가 가리키는 레포 이름. 다른 필터면 빈 문자열"""
    t, out, i = only or "", [], 1
    if len(t) < 3 or t[0] != "^" or t[-1] != "$":
        return ""
    while i < len(t) - 1:
        if t[i] == "\\" and i + 1 < len(t) - 1 and not t[i + 1].isalnum():
            i += 1                                          # 이스케이프한 글자
        elif t[i] in "\\^$.|?*+()[]{}/":
            return ""
        out.append(t[i])
        i += 1
    return "".join(out)


def select(root: Path, only: str | None = None) -> list[Path]:
    """분석할 레포들. 레포 하나만 골랐으면 상위 폴더의 다른 폴더는 훑지 않는다 (남의 프로젝트일 수 있고, 다운로드 폴더처럼 클 수 있다)"""
    root, name = Path(root), one(only)
    if name and (root / name).is_dir() and find_repos(root / name) == [root / name]:
        return [root / name]
    got = find_repos(root)
    if only:
        rx = re.compile(only)
        got = [r for r in got if rx.search(r.relative_to(root).as_posix())]
    return got


def repo_fingerprint(repo: Path) -> str:
    """.git 이 없는 레포의 캐시 키: 소스 파일 경로/크기/수정시각 해시."""
    h = hashlib.sha1()
    for dirpath, dirnames, filenames in walk(repo):
        rel = os.path.relpath(dirpath, repo).replace(os.sep, "/")
        dirnames[:] = sorted(d for d in dirnames if not left_out(rel, dirpath, d))
        for f in sorted(filenames):
            try:
                st = os.stat(os.path.join(dirpath, f))
            except OSError:
                continue
            h.update(f"{os.path.relpath(os.path.join(dirpath, f), repo)}|{st.st_size}|{int(st.st_mtime)}".encode())
    return "fs:" + h.hexdigest()[:20]
