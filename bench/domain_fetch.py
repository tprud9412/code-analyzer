"""분야별 세트의 취약한 판(pre)과 고친 판(post)을 받는다. 받은 코드는 실행하지 않는다 (훅·심볼릭 링크 끔).

usage: python domain_fetch.py <세트 폴더> [--jobs 4] [--only pre|post]

용량을 아끼려고 그림·영상·노트북·문서·잠금 파일은 받지 않고, 받은 뒤 .git 을 빈 폴더로 바꾼다
(분석기는 .git 폴더로 저장소의 경계를 안다). 이미 받은 것은 건너뛴다.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

NOT = ("*.png *.jpg *.jpeg *.gif *.webp *.svg *.ico *.bmp *.mp4 *.webm *.mov *.mp3 *.wav *.ogg *.flac *.pdf *.ipynb *.zip *.gz *.tgz *.bz2 *.7z *.jar *.war *.exe *.dll *.so *.dylib *.a *.bin *.wasm *.onnx *.pt *.pth *.safetensors *.gguf "
       "*.woff *.woff2 *.ttf *.otf *.eot *.map *.csv *.tsv *.parquet *.po *.mo *.pot *.snap *.min.js *.min.css package-lock.json yarn.lock pnpm-lock.yaml poetry.lock uv.lock Cargo.lock composer.lock").split()
DIRS = "/docs/ /doc/ /website/ /documentation/ node_modules/ __snapshots__/ /changelog/".split()
GIT = ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.longpaths=true", "-c", "core.symlinks=false", "-c", "core.autocrlf=false", "-c", "advice.detachedHead=false", "-c", "protocol.version=2"]


def drop(p: Path) -> None:
    def force(fn, q, _e):
        try:
            os.chmod(q, stat.S_IWRITE)
            fn(q)
        except OSError:
            pass
    shutil.rmtree(p, onerror=force)


def fetch(repo: str, sha: str, dest: Path) -> str:
    done = dest / ".git" / "fetched"
    if done.exists():
        return "있음"
    if dest.exists():
        drop(dest)
    dest.mkdir(parents=True)

    def run(*a, limit=900):
        r = subprocess.run([*GIT, *a], cwd=dest, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=limit, env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"})
        if r.returncode:
            raise RuntimeError(f"{a[0]}: {r.stderr.strip()[-160:]}")
    try:
        run("init", "-q")
        run("remote", "add", "origin", f"https://github.com/{repo}.git")
        run("config", "extensions.partialClone", "origin")
        run("sparse-checkout", "set", "--no-cone", "/*", *(f"!{x}" for x in (*NOT, *DIRS)))
        run("fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", sha)
        run("checkout", "-q", "FETCH_HEAD")
    except (RuntimeError, subprocess.TimeoutExpired) as e:
        return f"실패 {str(e)[:200]}"
    drop(dest / ".git")
    (dest / ".git").mkdir(exist_ok=True)
    done.write_text(f"{repo} {sha}\n", encoding="utf-8")
    return "받음"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("set")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--only", choices=("pre", "post"))
    a = ap.parse_args()
    d = Path(a.set)
    plan = json.loads((d / "fetch_plan.json").read_text(encoding="utf-8"))
    todo = [(side, p) for p in plan for side in ("pre", "post") if a.only in (None, side)]
    with ThreadPoolExecutor(a.jobs) as ex:
        for (side, p), got in zip(todo, ex.map(lambda t: fetch(t[1]["repo"], t[1][t[0]], d / t[0] / "grp" / t[1]["cve"]), todo)):
            print(f"{side:4} {p['cve']:20} {p['repo']:45} {got}", flush=True)


if __name__ == "__main__":
    main()
