#!/bin/sh
# 신규 CVE 61건(cve2): 저장소 하나씩 별도 프로세스로 분석 (메모리 절약, 저장소당 15분 제한) → 결과 병합 → 채점
# usage: [CA=<분석기 폴더>] sh run_cve2.sh <tag>   (결과: bench_out/c2_<tag>_{pre,post}, c2_<tag>.txt)
S="${CA_BENCH:-C:/Users/B-USER/ca-bench}"
V="$S/venv/Scripts/python.exe"
# venv 런처(python.exe)는 실제 인터프리터를 자식으로 띄우므로 timeout 이 런처만 죽인다 → 기본 인터프리터를 직접 실행
PYBASE="${PYBASE:-C:/Users/B-USER/.pyenv/pyenv-win/versions/3.12.10/python.exe}"
SITE="$S/venv/Lib/site-packages"
T=${1:-r0}
cd "${CA:-$(cd "$(dirname "$0")/.." && pwd)}"
for side in pre post; do
  mkdir -p "$S/bench_out/c2_parts/$T/$side"
  for d in "$S/cve2/$side/grp"/*/; do
    c=$(basename "$d")
    o="$S/bench_out/c2_parts/$T/$side/$c"
    [ -f "$o/candidates.json" ] && continue
    # 남은 메모리가 MINFREE_KB(기본 2GB)보다 적으면 늘어날 때까지 기다렸다가 진행 (중단하지 않음)
    while [ "$(awk '/MemFree/{print $2}' /proc/meminfo)" -lt "${MINFREE_KB:-2000000}" ]; do sleep 30; done
    PYTHONPATH="$SITE" timeout -s KILL 900 "$PYBASE" cli.py analyze "$S/cve2/$side" --only "grp/$c\$" --out "$o" --workers 1 \
      > "$o.log" 2>&1 || echo "FAIL $side $c"
    rm -rf "$o/graph.snapshot.pkl" "$o/graph.snapshot.sig" "$o/cache" "$o/ai" "$o/report_data" "$o/report.html" "$o/trace_ckpt.sqlite" "$o/logic_ckpt.sqlite" "$o/analyzer.db" "$o/analyzer.db-wal" "$o/analyzer.db-shm" "$o/results.sarif" "$o/dast_targets_all.json" "$o/dashboard_state.pkl"
    echo "done $side $c"
  done
  "$V" "$S/az_merge.py" "$S/bench_out/c2_parts/$T/$side" "$S/bench_out/c2_${T}_$side"
done
"$V" -I "$S/eval_cve2.py" --truth "$S/cve2/truth.json" --pre "$S/bench_out/c2_${T}_pre" --post "$S/bench_out/c2_${T}_post" \
  --json "$S/c2_$T.json" > "$S/c2_$T.txt" 2>&1
echo "=== cve2 $T 끝"
