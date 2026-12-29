"""code-analyzer CLI

  python cli.py fetch     --gitlab https://gitlab.example.com --group mygroup --dest ./repos
  python cli.py inventory --root ./repos --out ./output
  python cli.py gateway   --root ./repos --out ./output
  python cli.py analyze   --root ./repos --out ./output          # 콜그래프 + sink 역추적 + report.html
  python cli.py trace     --root ./repos group/repo/src/A.java:120 # 특정 위치를 sink로 보고 역추적
  python cli.py all       --gitlab ... --group ... --dest ./repos --out ./output
  python cli.py analyze   ./repos --out ./output2 --baseline ./output   # 분석 후 이전 회차와 비교 → output2/delta/ 에 신규만
  python cli.py diff      ./output ./output2 --out ./delta              # 이미 있는 두 결과 비교 → 신규 취약점만 내보내기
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

from analyzer import fetch, gateway, inventory, repos  # noqa: E402


def recorded(run, fn) -> None:
    """작업을 돌리고 끝남·실패·중단을 작업 기록(대시보드 '지난 분석')에 남긴다"""
    if run is None:
        return fn()
    run.tee()
    try:
        fn()
    except KeyboardInterrupt:
        run.finish("stopped", "사용자가 중단함")
        raise
    except SystemExit as e:
        run.finish("failed" if e.code else "done", e.code if isinstance(e.code, str) else "")
        raise
    except BaseException as e:
        run.finish("failed", f"{type(e).__name__}: {e}")
        raise
    run.finish("done")


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="멀티 레포 서비스 연결/보안 분석기")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add_fetch(p):
        p.add_argument("--gitlab", default=os.environ.get("GITLAB_URL"), help="GitLab 주소 (또는 GITLAB_URL)")
        p.add_argument("--group", default=os.environ.get("GITLAB_GROUP"), help="그룹 경로 (또는 GITLAB_GROUP)")
        p.add_argument("--dest", default="./repos", type=Path)
        p.add_argument("--archived", action="store_true", help="보관된(archived) 프로젝트도 받는다")
        p.add_argument("--ca-file", default=os.environ.get("GITLAB_CA_FILE", ""), help="사내 인증서(CA) 파일 PEM (또는 GITLAB_CA_FILE). 이 PC 에 등록된 인증서는 지정하지 않아도 된다")
        p.add_argument("--no-verify-tls", action="store_true", help="인증서를 확인하지 않는다 (가짜 서버에 토큰이 넘어갈 수 있으니 꼭 필요할 때만)")
        p.add_argument("--report", type=Path, help="프로젝트마다 받은 결과를 적을 CSV 파일")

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
    p.add_argument("folder", nargs="?", type=Path, help="레포들이 들어 있는 폴더, 또는 레포 하나 (--root 대신)")
    p.add_argument("--only", help="레포 경로 정규식 (일부만 분석)")
    p.add_argument("--name", default="", help="지난 분석 목록에 보일 이름 (기본: 폴더 이름)")
    p.add_argument("--baseline", type=Path, help="이전 회차 분석 결과 폴더: 끝나면 비교해 신규 취약점만 <out>/delta/ 에 따로 저장")
    p = sub.add_parser("diff", help="이전/현재 분석 결과를 취약점 지문으로 비교해 신규만 추출 (줄 번호·코드 diff 아님)")
    p.add_argument("base", type=Path, help="이전 회차 결과 폴더 (candidates.json 이 있는 곳)")
    p.add_argument("current", type=Path, help="현재 회차 결과 폴더")
    p.add_argument("--out", type=Path, default=Path("./delta"), help="내보낼 폴더 (new_candidates.json, new.csv, new.sarif, delta.json)")
    p.add_argument("--mode", default="new", choices=["new", "new_only", "changed", "all"],
                   help="new=신규+코드가 바뀐 것(기본), new_only=완전 신규만, changed=코드가 바뀐 것만, all=전체에 상태 표시")
    p = sub.add_parser("serve", help="로컬 웹 대시보드 (127.0.0.1 전용)")
    p.description = "적지 않은 옵션은 대시보드의 '설정 > 대시보드 켜기' 에 저장해 둔 값을 쓴다 (없으면 괄호 안의 기본값)"
    p.add_argument("folder", nargs="?", type=Path, help="시작하면서 바로 분석할 폴더 (선택)")
    p.add_argument("--out", type=Path, help="결과를 둘 폴더 (./output)")
    p.add_argument("--port", type=int, help="포트 (8800)")
    p.add_argument("--workers", type=int, help="동시 작업 수 (CPU 수 - 1)")
    p.add_argument("--load", help="시작하면서 불러올 지난 분석 id")
    p.add_argument("--browser", action=argparse.BooleanOptionalAction, help="브라우저를 자동으로 연다 (연다)")
    p.add_argument("--token", action=argparse.BooleanOptionalAction, help="접근 토큰이 든 주소로만 열리게 한다. 이 PC 에 다른 사람도 함께 로그인할 때 (쓰지 않음)")
    p.add_argument("--aliases", type=Path, help="서비스 이름 → 레포 수동 매핑 YAML")
    p = sub.add_parser("trace", help="지정 위치(repo/file:line)를 sink로 보고 역추적")
    add_scan(p)
    p.add_argument("locations", nargs="+")
    p = sub.add_parser("app", help="모바일 앱 파일(.apk .xapk .aab .ipa)을 풀어서(디컴파일) 분석")
    p.add_argument("files", nargs="+", type=Path, help="앱 파일 또는 앱 파일이 든 폴더 (여러 개 가능)")
    p.add_argument("--out", default="./output", type=Path)
    p.add_argument("--workers", default=max(2, (os.cpu_count() or 4) - 1), type=int)
    p.add_argument("--src", type=Path, help="푼 소스를 둘 폴더 (기본: <out>/app_src)")
    p.add_argument("--get-tools", action="store_true", help="jadx 가 없으면 github.com 에서 공식 배포본을 ~/.code-analyzer/tools 에 받는다 (배포 파일을 vendor/ 에 넣어 두면 이 옵션 없이 그것을 쓴다)")
    p.add_argument("--unpack-only", action="store_true", help="풀기만 하고 분석은 하지 않는다")
    p.add_argument("--names", type=Path, help="앱을 만든 쪽이 가진 이름 대응표(안드로이드: R8·ProGuard 의 mapping.txt, iOS: dSYM 폴더나 그것을 묶은 zip). 이름을 원래대로 되돌린다. 앱 파일 옆에 두어도 된다")
    p.add_argument("--name", default="", help="지난 분석 목록에 보일 이름 (기본: 앱 파일 이름)")
    p = sub.add_parser("all", help="fetch + inventory + gateway + analyze")
    add_fetch(p)
    add_scan(p, root_arg=False)
    p.add_argument("--name", default="", help="지난 분석 목록에 보일 이름 (기본: 그룹 이름)")

    return ap


def main() -> None:
    ap = parser()
    args = ap.parse_args()
    if args.cmd == "serve":
        from analyzer import startup
        startup.fill(args)
    if getattr(args, "aliases", None):
        from analyzer.code import run as run_mod
        if not args.aliases.exists():
            ap.error(f"--aliases 파일이 없습니다: {args.aliases}")
        run_mod.ALIAS_EXTRA.append(args.aliases.resolve())
    if args.cmd in ("fetch", "all"):
        if not args.gitlab:
            ap.error("--gitlab 과 --group (또는 GITLAB_URL/GITLAB_GROUP) 이 필요합니다")
        got = fetch.fetch_all(args.gitlab, args.group or "", args.dest, 8 if args.cmd == "all" else args.workers, args.archived,
                              args.ca_file, not args.no_verify_tls, args.report)
    if args.cmd == "diff":
        from analyzer.delta import write_delta
        s = write_delta(args.base, args.current, args.out, args.mode)
        print(f"[diff] 이전 {s['base_total']:,} → 현재 {s['total']:,} : 신규 {s['new']:,} · 코드 변경 {s['changed']:,} · "
              f"동일 {s['same']:,} · 해소 {s['gone']:,}  → {args.out} 에 {s['exported']:,}건 내보냄")
        return
    if args.cmd == "app":
        from analyzer import appunpack, history
        src = (args.src or (args.out / "app_src")).resolve()
        src.mkdir(parents=True, exist_ok=True)
        files = []
        if args.names and not args.names.exists():
            ap.error(f"--names 파일이 없습니다: {args.names}")
        for f in args.files:        # 폴더를 주면 그 안의 앱 파일 전부
            files += sorted(x for x in f.iterdir() if x.suffix.lower() in (".apk", ".xapk", ".apks", ".aab", ".ipa")) if f.is_dir() else [f]

        def run_app():
            done, why = 0, ""
            for f in files:
                try:
                    dest, info = appunpack.unpack(f, src, args.workers, args.get_tools, names=args.names)
                except appunpack.UnpackError as e:
                    why = f". {e}"
                    if len(files) > 1:
                        print(f"[app] {f.name}: {e}")
                    continue
                done += 1
                print(f"[app] {f.name} → {dest}")
                for ln in appunpack.describe(info):
                    print("[app]   " + ln)
            if not done:
                sys.exit("[app] 푼 앱이 없습니다" + why)         # 대시보드는 이 줄을 실패한 까닭으로 보여 준다
            if not args.unpack_only:
                from analyzer.code.run import analyze
                analyze(src, args.out, args.workers, None)

        name = args.name or (files[0].stem + (f"_외{len(files) - 1}" if len(files) > 1 else "")) if files else "app"
        recorded(history.start("app", args.out, src, None, name, analyzed=not args.unpack_only), run_app)
        return
    if args.cmd == "serve":
        from analyzer.server import serve
        serve(args.out, args.port, args.workers, args.browser, args.folder, args.load, args.token)
        return
    root = (args.dest if args.cmd == "all" else (getattr(args, "folder", None) or getattr(args, "root", None)))
    only, picked = getattr(args, "only", None), None
    if args.cmd == "all":           # 받을 폴더에 예전에 받은 다른 그룹이 있어도 이번에 받은 것만 분석한다
        only, rest = fetch.only_regex(got, root)
        if rest:
            picked = repos.select(root.resolve(), only)
            print(f"[주의] 받을 폴더에 이번에 받지 않은 레포 {len(rest)}개가 있어 빼고 분석합니다: {', '.join(rest[:5])}{' …' if len(rest) > 5 else ''} "
                  f"(함께 보려면 이 폴더를 '소스 폴더'로 분석하세요: {root})")
    label = root.resolve().name if root else ""
    if args.cmd in ("inventory", "gateway", "analyze"):         # 레포 하나를 줬다: 상위 폴더에서 그 레포만
        root, only = repos.single(root, only)
        picked = repos.select(root, only) if repos.one(only) else None
    if args.cmd in ("inventory", "all"):
        inventory.run_inventory(root.resolve(), args.out, args.workers, picked)
    if args.cmd in ("gateway", "all"):
        gateway.run_gateway(root.resolve(), args.out, picked)
    if args.cmd in ("analyze", "all"):
        from analyzer import history
        from analyzer.code.run import analyze
        name = getattr(args, "name", "") or (f"GitLab {fetch.target(args.gitlab, args.group)[1]}" if args.cmd == "all" else label)
        recorded(history.start(args.cmd, args.out, root, only, name), lambda: analyze(root, args.out, args.workers, only))
        if getattr(args, "baseline", None):
            from analyzer.delta import write_delta
            s = write_delta(args.baseline, args.out, args.out / "delta")
            print(f"[delta] 이전 회차 대비 신규 {s['new']:,} · 코드 변경 {s['changed']:,} · 동일 {s['same']:,} · 해소 {s['gone']:,}"
                  f" → {args.out / 'delta'}")
    if args.cmd == "trace":
        from analyzer.code.run import trace
        trace(root, args.out, args.locations, args.workers)


if __name__ == "__main__":
    main()
