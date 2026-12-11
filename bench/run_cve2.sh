#!/bin/sh
# 신규 CVE 61건(cve2): 저장소 하나씩 별도 프로세스로 분석 (메모리 절약, 저장소당 15분 제한) → 결과 병합 → 채점
# usage: [CA=<분석기 폴더>] sh run_cve2.sh <tag>   (결과: bench_out/c2_<tag>_{pre,post}, c2_<tag>.txt)
# venv 런처(python.exe)는 실제 인터프리터를 자식으로 띄우므로 timeout 이 런처만 죽인다 → 기본 인터프리터를 직접 실행
# 경로 설정: 환경변수로 덮어쓸 수 있다 (CA_BENCH=벤치 작업폴더, CA=분석기 사본, PYBASE=기본 인터프리터)
BENCH=$(cd "$(dirname "$0")" && pwd)            # 저장소의 bench/ (채점기·도우미 스크립트)
S="${CA_BENCH:-H:/ca-bench}"                    # 벤치 데이터·결과 폴더 (저장소 밖)
CA="${CA:-$(cd "$BENCH/.." && pwd)}"            # 분석을 돌릴 분석기 폴더 (기본: 이 저장소)
V="${V:-$CA/.venv/Scripts/python.exe}"
[ -x "$V" ] || V="$BENCH/../.venv/Scripts/python.exe"          # 개발 사본에 venv 가 없으면 저장소 venv 를 쓴다
PYBASE="${PYBASE:-C:/Users/성세경/AppData/Local/Programs/Python/Python312/python.exe}"
SITE="${SITE:-$CA/.venv/Lib/site-packages}"
[ -d "$SITE" ] || SITE="$BENCH/../.venv/Lib/site-packages"
T=${1:-r0}
# 다른 세트(cve3 등): SET=cve3 PFX=c3 TRUTH=<truth.json> EVAL=eval_cve3.py
SET="${SET:-cve2}"; PFX="${PFX:-c2}"; TRUTH="${TRUTH:-$BENCH/cve2/truth.json}"; EVAL="${EVAL:-eval_cve2.py}"
cd "$CA"
for side in pre post; do
  mkdir -p "$S/bench_out/${PFX}_parts/$T/$side"
  for d in "$S/$SET/$side/grp"/*/; do
    c=$(basename "$d")
    o="$S/bench_out/${PFX}_parts/$T/$side/$c"
    [ -f "$o/candidates.json" ] && continue
    # 남은 메모리가 MINFREE_KB(기본 2GB)보다 적으면 늘어날 때까지 기다렸다가 진행 (중단하지 않음)
    while [ "$(awk '/MemFree/{print $2}' /proc/meminfo)" -lt "${MINFREE_KB:-2000000}" ]; do sleep 30; done
    PYTHONPATH="$SITE" timeout -s KILL 900 "$PYBASE" cli.py analyze "$S/$SET/$side" --only "grp/$c\$" --out "$o" --workers 1 \
      > "$o.log" 2>&1 || echo "FAIL $side $c"
    # 저장소 추출이 예외로 끝나면 0건으로 '정상 종료' 한다 — 진행 표시("[analyze]   3/10")가 아닌 줄이 실패 알림이다
    grep -a -q -E '^\[analyze\]   [^0-9]' "$o.log" && echo "FAIL(extract) $side $c"
    rm -rf "$o/graph.snapshot.pkl" "$o/graph.snapshot.sig" "$o/cache" "$o/ai" "$o/report_data" "$o/report.html" "$o/trace_ckpt.sqlite" "$o/logic_ckpt.sqlite" "$o/analyzer.db" "$o/analyzer.db-wal" "$o/analyzer.db-shm" "$o/results.sarif" "$o/dast_targets_all.json" "$o/dashboard_state.pkl"
    echo "done $side $c"
  done
  "$V" "$BENCH/az_merge.py" "$S/bench_out/${PFX}_parts/$T/$side" "$S/bench_out/${PFX}_${T}_$side"
done
"$V" -I "$BENCH/$EVAL" --truth "$TRUTH" --pre "$S/bench_out/${PFX}_${T}_pre" --post "$S/bench_out/${PFX}_${T}_post" \
  --json "$S/${PFX}_$T.json" > "$S/${PFX}_$T.txt" 2>&1
echo "=== $SET $T 끝"
