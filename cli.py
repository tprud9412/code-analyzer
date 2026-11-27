"""code-analyzer CLI

  python cli.py fetch     --gitlab https://gitlab.example.com --group mygroup --dest ./repos
  python cli.py inventory --root ./repos --out ./output
  python cli.py gateway   --root ./repos --out ./output
  python cli.py analyze   --root ./repos --out ./output          # 콜그래프 + sink 역추적 + report.html
  python cli.py trace     --root ./repos group/repo/src/A.java:120 # 특정 위치를 sink로 보고 역추적
  python cli.py all       --gitlab ... --group ... --dest ./repos --out ./output
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(errors="replace")
    except Exception:  # noqa: BLE001
        pass

from analyzer import fetch, gateway, inventory  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description="멀티 레포 서비스 연결/보안 분석기")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add_fetch(p):
        p.add_argument("--gitlab", default=os.environ.get("GITLAB_URL"), help="GitLab 주소 (또는 GITLAB_URL)")
        p.add_argument("--group", default=os.environ.get("GITLAB_GROUP"), help="그룹 경로 (또는 GITLAB_GROUP)")
        p.add_argument("--dest", default="./repos", type=Path)

    def add_scan(p, root_arg=True):
        if root_arg:
            p.add_argument("--root", default="./repos", type=Path)
        p.add_argument("--out", default="./output", type=Path)
        p.add_argument("--workers", default=max(2, (os.cpu_count() or 4) - 1), type=int)
        p.add_argument("--aliases", type=Path, help="서비스 이름 → 레포 수동 매핑 YAML (기본: rules/aliases.yml, <폴더>/aliases.yml)")

    p = sub.add_parser("fetch", help="GitLab 그룹 전체 clone/pull")
    add_fetch(p)
    p.add_argument("--workers", default=8, type=int)
    add_scan(sub.add_parser("inventory", help="레포별 언어/프레임워크/역할 탐지"))
    add_scan(sub.add_parser("gateway", help="게이트웨이/Ingress/nginx 라우트 추출"))
    p = sub.add_parser("analyze", help="콜그래프 + sink 역추적 + report.html")
    add_scan(p)
    p.add_argument("folder", nargs="?", type=Path, help="레포들이 들어 있는 폴더 (--root 대신)")
    p.add_argument("--only", help="레포 경로 정규식 (일부만 분석)")
    p = sub.add_parser("serve", help="로컬 웹 대시보드 (127.0.0.1 전용)")
    p.add_argument("folder", nargs="?", type=Path, help="시작하면서 바로 분석할 폴더 (선택)")
    p.add_argument("--out", default="./output", type=Path)
    p.add_argument("--port", default=8800, type=int)
    p.add_argument("--workers", default=max(2, (os.cpu_count() or 4) - 1), type=int)
    p.add_argument("--load", help="시작하면서 불러올 지난 분석 id")
    p.add_argument("--no-browser", action="store_true", help="브라우저 자동 열기 안 함")
    p.add_argument("--aliases", type=Path, help="서비스 이름 → 레포 수동 매핑 YAML")
    p = sub.add_parser("trace", help="지정 위치(repo/file:line)를 sink로 보고 역추적")
    add_scan(p)
    p.add_argument("locations", nargs="+")
    p = sub.add_parser("all", help="fetch + inventory + gateway + analyze")
    add_fetch(p)
    add_scan(p, root_arg=False)

    args = ap.parse_args()
    if getattr(args, "aliases", None):
        from analyzer.code import run as run_mod
        if not args.aliases.exists():
            ap.error(f"--aliases 파일이 없습니다: {args.aliases}")
        run_mod.ALIAS_EXTRA.append(args.aliases.resolve())
    if args.cmd in ("fetch", "all"):
        if not args.gitlab or not args.group:
            ap.error("--gitlab 과 --group (또는 GITLAB_URL/GITLAB_GROUP) 이 필요합니다")
        fetch.fetch_all(args.gitlab, args.group, args.dest, 8 if args.cmd == "all" else args.workers)
    if args.cmd == "serve":
        from analyzer.server import serve
        serve(args.out, args.port, args.workers, not args.no_browser, args.folder, args.load)
        return
    root = (args.dest if args.cmd == "all" else (getattr(args, "folder", None) or getattr(args, "root", None)))
    if args.cmd in ("inventory", "all"):
        inventory.run_inventory(root.resolve(), args.out, args.workers)
    if args.cmd in ("gateway", "all"):
        gateway.run_gateway(root.resolve(), args.out)
    if args.cmd in ("analyze", "all"):
        from analyzer.code.run import analyze
        analyze(root, args.out, args.workers, getattr(args, "only", None))
    if args.cmd == "trace":
        from analyzer.code.run import trace
        trace(root, args.out, args.locations, args.workers)


if __name__ == "__main__":
    main()
