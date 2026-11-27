"""GitLab 그룹의 모든 프로젝트를 clone 또는 pull 한다.

토큰은 GITLAB_TOKEN 환경변수에서만 읽고, .git/config 에 남지 않도록
URL이 아니라 http.extraHeader 로 전달한다.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import requests


def list_projects(base_url: str, group: str, token: str, include_archived: bool = False) -> list[dict]:
    session = requests.Session()
    session.headers["PRIVATE-TOKEN"] = token
    url = f"{base_url.rstrip('/')}/api/v4/groups/{requests.utils.quote(group, safe='')}/projects"
    params = {"include_subgroups": "true", "per_page": 100, "page": 1, "simple": "true"}
    if not include_archived:
        params["archived"] = "false"
    projects = []
    while True:
        resp = session.get(url, params=params, timeout=30)
        resp.raise_for_status()
        projects.extend(resp.json())
        nxt = resp.headers.get("X-Next-Page")
        if not nxt:
            break
        params["page"] = int(nxt)
    return projects


def _auth_header(token: str) -> str:
    raw = base64.b64encode(f"oauth2:{token}".encode()).decode()
    return f"Authorization: Basic {raw}"


def _git(args: list[str], token: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    cmd = ["git", "-c", f"http.extraHeader={_auth_header(token)}", "-c", "core.longpaths=true", *args]
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace")


def sync_project(project: dict, dest_root: Path, token: str) -> dict:
    rel = project["path_with_namespace"]
    dest = dest_root / rel
    if (dest / ".git").exists():
        r = _git(["pull", "--ff-only", "--quiet"], token, cwd=dest)
        action = "pull"
    else:
        dest.parent.mkdir(parents=True, exist_ok=True)
        r = _git(["clone", "--quiet", project["http_url_to_repo"], str(dest)], token)
        action = "clone"
    head = ""
    if (dest / ".git").exists():
        h = subprocess.run(["git", "rev-parse", "HEAD"], cwd=dest, capture_output=True, text=True)
        head = h.stdout.strip() if h.returncode == 0 else ""
    return {
        "project": rel,
        "action": action,
        "ok": r.returncode == 0,
        "error": r.stderr.strip()[-500:] if r.returncode else "",
        "commit": head,
    }


def fetch_all(base_url: str, group: str, dest_root: Path, workers: int = 8) -> list[dict]:
    token = os.environ.get("GITLAB_TOKEN")
    if not token:
        raise SystemExit("GITLAB_TOKEN 환경변수를 설정하세요 (read_api, read_repository 권한).")
    projects = list_projects(base_url, group, token)
    print(f"[fetch] {len(projects)}개 프로젝트 발견")
    dest_root.mkdir(parents=True, exist_ok=True)
    results = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(sync_project, p, dest_root, token): p for p in projects}
        for i, fut in enumerate(as_completed(futures), 1):
            res = fut.result()
            results.append(res)
            mark = "OK " if res["ok"] else "ERR"
            print(f"[fetch] {i}/{len(projects)} {mark} {res['action']:5} {res['project']}")
    (dest_root / "_projects.json").write_text(
        json.dumps({"projects": projects, "sync": results}, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    failed = [r for r in results if not r["ok"]]
    if failed:
        print(f"[fetch] 실패 {len(failed)}건, 자세한 내용은 _projects.json 참고")
    return results
