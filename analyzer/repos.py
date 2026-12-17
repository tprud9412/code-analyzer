"""분석 대상 레포 찾기.

다음 중 하나면 레포로 본다 (상위 폴더가 이미 레포면 그 안은 보지 않음):
  - .git 폴더가 있음 (git clone)
  - 빌드/배포 파일이 있음 (zip 다운로드 등 .git 이 없는 경우)
루트 바로 아래 폴더들이 모두 위 조건을 못 맞추면, 루트 바로 아래 폴더 각각을 레포로 본다.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

from .common import SKIP_DIRS

MARKERS = {
    "pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "package.json", "composer.json", "go.mod",
    "requirements.txt", "pyproject.toml", "setup.py", "Pipfile", "Dockerfile", ".gitlab-ci.yml", "Jenkinsfile",
    "Chart.yaml", "Cargo.toml", "Gemfile", "index.php", "artisan", "manage.py",
    "APP_UNPACK.json",          # cli app 이 푼 모바일 앱 폴더 (안의 assets/package.json 따위로 쪼개지지 않게)
}


def _is_repo(d: Path, names: set[str]) -> str:
    if ".git" in names:
        return "git"
    if names & MARKERS:
        return "marker"
    if any(n.endswith((".csproj", ".sln", ".fsproj", ".vbproj")) for n in names):     # .NET 프로젝트
        return "marker"
    return ""


def find_repos(root: Path, with_kind: bool = False):
    root = Path(root)
    out: list[tuple[Path, str]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        p = Path(dirpath)
        names = set(dirnames) | set(filenames)
        kind = _is_repo(p, names) if p != root else ("git" if ".git" in names else "")
        if kind:
            out.append((p, kind))
            dirnames[:] = []
            continue
        depth = len(p.relative_to(root).parts)
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".") and depth < 6]
    if not out and root.is_dir():
        out = [(d, "folder") for d in sorted(root.iterdir()) if d.is_dir() and not d.name.startswith(".")]
    else:
        # 같은 폴더 안에 레포가 있으면, 빌드 파일이 없는 형제 폴더(SQL만, 설정만 있는 레포 등)도 레포로 본다
        found = {p for p, _ in out}
        parents = {p.parent for p in found if p != root}
        for par in parents:
            for d in par.iterdir():
                if d.is_dir() and d not in found and not d.name.startswith(".") and d.name not in SKIP_DIRS \
                        and not any(f.is_relative_to(d) for f in found):
                    out.append((d, "folder"))
    out.sort(key=lambda x: str(x[0]))
    return out if with_kind else [p for p, _ in out]


def repo_fingerprint(repo: Path) -> str:
    """.git 이 없는 레포의 캐시 키: 소스 파일 경로/크기/수정시각 해시."""
    h = hashlib.sha1()
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for f in sorted(filenames):
            try:
                st = os.stat(os.path.join(dirpath, f))
            except OSError:
                continue
            h.update(f"{os.path.relpath(os.path.join(dirpath, f), repo)}|{st.st_size}|{int(st.st_mtime)}".encode())
    return "fs:" + h.hexdigest()[:20]
