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

from analyzer import fetch, gateway, inventory  # noqa: E402


def run_appdyn(args, ap) -> int:
    from analyzer import appdyn, appunpack
    try:
        dev = None
        if args.run or args.restore:
            adb = appdyn.find_adb()
            if not adb:
                raise appdyn.DynError("adb 가 없습니다. Android SDK Platform-Tools 를 설치하고 PATH 에 두거나 환경변수 ADB 로 지정하세요.")
            dev = appdyn.Device(adb, args.serial)
            dev.select()
        if args.restore:
            appdyn.restore_proxy(dev)
            print("[appdyn] 기기 프록시 설정을 해제했습니다")
            return 0
        if not args.target:
            ap.error("푼 앱 폴더나 .apk 를 지정하세요")
        dest = args.target
        if dest.is_file():
            src = (args.out / "app_src").resolve()
            src.mkdir(parents=True, exist_ok=True)
            dest, _ = appunpack.unpack(dest, src, 4, args.get_tools)
        if not args.run:
            _, plan = appdyn.write_plan(dest)
            print(f"[appdyn] 점검 계획 {len(plan)}개 → {dest / 'APP_DYNAMIC_PLAN.md'}")
            return 0
        marks = args.marker_file.read_text(encoding="utf-8").split("\n") if args.marker_file else []
        r = appdyn.execute(dest, dev, args.install, markers=[m.strip() for m in marks if m.strip()], active=args.active, net=args.net, wait=args.wait)
        n = {k: sum(1 for x in r["results"] if x["status"] == k) for k in (appdyn.OK, appdyn.HUMAN, appdyn.BLOCKED, appdyn.SKIP)}
        print("[appdyn] " + " · ".join(f"{k} {v}" for k, v in n.items()) + f" → {dest / 'APP_DYNAMIC.md'}")
        return 0
    except (appdyn.DynError, appunpack.UnpackError) as e:
        print(f"[appdyn] {e}")
        return 1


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
    p.add_argument("--baseline", type=Path, help="이전 회차 분석 결과 폴더: 끝나면 비교해 신규 취약점만 <out>/delta/ 에 따로 저장")
    p = sub.add_parser("diff", help="이전/현재 분석 결과를 취약점 지문으로 비교해 신규만 추출 (줄 번호·코드 diff 아님)")
    p.add_argument("base", type=Path, help="이전 회차 결과 폴더 (candidates.json 이 있는 곳)")
    p.add_argument("current", type=Path, help="현재 회차 결과 폴더")
    p.add_argument("--out", type=Path, default=Path("./delta"), help="내보낼 폴더 (new_candidates.json, new.csv, new.sarif, delta.json)")
    p.add_argument("--mode", default="new", choices=["new", "new_only", "changed", "all"],
                   help="new=신규+코드가 바뀐 것(기본), new_only=완전 신규만, changed=코드가 바뀐 것만, all=전체에 상태 표시")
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
    p = sub.add_parser("app", help="모바일 앱 파일(.apk .xapk .aab .ipa)을 풀어서(디컴파일) 분석")
    p.add_argument("files", nargs="+", type=Path, help="앱 파일 또는 앱 파일이 든 폴더 (여러 개 가능)")
    p.add_argument("--out", default="./output", type=Path)
    p.add_argument("--workers", default=max(2, (os.cpu_count() or 4) - 1), type=int)
    p.add_argument("--src", type=Path, help="푼 소스를 둘 폴더 (기본: <out>/app_src)")
    p.add_argument("--get-tools", action="store_true", help="jadx 가 없으면 공식 배포본을 ~/.code-analyzer/tools 에 받는다")
    p.add_argument("--unpack-only", action="store_true", help="풀기만 하고 분석은 하지 않는다")
    p = sub.add_parser("appdyn", help="Android 앱 동적 점검: 푼 앱의 공격 표면을 기기에서 실행해 확인 (계획만 만들 때는 기기 불필요)")
    p.add_argument("target", nargs="?", type=Path, help="푼 앱 폴더(APP_SURFACE.json 이 있는 곳) 또는 .apk")
    p.add_argument("--out", default="./output", type=Path, help=".apk 를 줄 때 풀어 둘 곳 (<out>/app_src)")
    p.add_argument("--run", action="store_true", help="연결된 기기에서 실행한다 (없으면 계획만 만든다). 점검 권한이 있는 앱만")
    p.add_argument("--install", type=Path, help="먼저 설치할 apk")
    p.add_argument("--serial", default="", help="기기가 여러 대일 때 고를 기기")
    p.add_argument("--active", action="store_true", help="서비스 시작·방송처럼 앱 상태를 바꿀 수 있는 동작도 실행")
    p.add_argument("--net", action="store_true", help="통신 점검 (실행 중에 기기 프록시를 바꾸고 끝나면 되돌린다)")
    p.add_argument("--marker-file", type=Path, help="앱에 입력해 둔 시험 계정 값(한 줄에 하나). 저장소·로그에서 이 값을 찾는다")
    p.add_argument("--wait", type=float, default=3.0, help="화면마다 기다릴 초")
    p.add_argument("--get-tools", action="store_true", help="jadx 가 없으면 받는다")
    p.add_argument("--restore", action="store_true", help="기기 프록시 설정만 되돌리고 끝낸다 (통신 점검이 중간에 끊겼을 때)")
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
    if args.cmd == "diff":
        from analyzer.delta import write_delta
        s = write_delta(args.base, args.current, args.out, args.mode)
        print(f"[diff] 이전 {s['base_total']:,} → 현재 {s['total']:,} : 신규 {s['new']:,} · 코드 변경 {s['changed']:,} · "
              f"동일 {s['same']:,} · 해소 {s['gone']:,}  → {args.out} 에 {s['exported']:,}건 내보냄")
        return
    if args.cmd == "app":
        from analyzer import appunpack
        src = (args.src or (args.out / "app_src")).resolve()
        src.mkdir(parents=True, exist_ok=True)
        done = 0
        files = []
        for f in args.files:        # 폴더를 주면 그 안의 앱 파일 전부
            files += sorted(x for x in f.iterdir() if x.suffix.lower() in (".apk", ".xapk", ".apks", ".aab", ".ipa")) if f.is_dir() else [f]
        for f in files:
            try:
                dest, info = appunpack.unpack(f, src, args.workers, args.get_tools)
            except appunpack.UnpackError as e:
                print(f"[app] {f.name}: {e}")
                continue
            done += 1
            print(f"[app] {f.name} → {dest}")
            for ln in appunpack.describe(info):
                print("[app]   " + ln)
            if (dest / "APP_SURFACE.json").exists() and info.get("kind") != "ipa":
                from analyzer import appdyn
                try:
                    _, plan = appdyn.write_plan(dest)
                    print(f"[app]   동적 점검 계획 {len(plan)}개 → {dest / 'APP_DYNAMIC_PLAN.md'} (기기에서 실행: cli.py appdyn \"{dest}\" --run)")
                except appdyn.DynError as e:
                    print(f"[app]   동적 점검 계획 없음: {e}")
        if not done:
            sys.exit(1)
        if not args.unpack_only:
            from analyzer.code.run import analyze
            analyze(src, args.out, args.workers, None)
        return
    if args.cmd == "appdyn":
        sys.exit(run_appdyn(args, ap))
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
