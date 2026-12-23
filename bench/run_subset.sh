#!/bin/sh
export CA_NO_HISTORY=1      # 벤치 실행은 작업 기록(대시보드)에 남기지 않는다
# cve2 일부만 분석·채점 (규칙 반복 개발용). 전체 실행(run_cve2.sh) 과 part 캐시를 공유하지 않는 별도 태그를 쓴다.
# usage: [CA=<분석기 폴더>] sh run_subset.sh <tag> <CVE-id...>
#        [CA=...] CAT=PROTO_POLLUTION sh run_subset.sh <tag>      # 정답표의 fix_pattern 으로 묶어서
# 결과: $S/bench_out/c2_<tag>_{pre,post}, $S/c2_<tag>.txt
# 경로 설정: 환경변수로 덮어쓸 수 있다 (CA_BENCH=벤치 작업폴더, CA=분석기 사본, PYBASE=기본 인터프리터)
BENCH=$(cd "$(dirname "$0")" && pwd)
S="${CA_BENCH:-H:/ca-bench}"
CA="${CA:-$(cd "$BENCH/.." && pwd)}"
V="${V:-$CA/.venv/Scripts/python.exe}"
[ -x "$V" ] || V="$BENCH/../.venv/Scripts/python.exe"          # 개발 사본에 venv 가 없으면 저장소 venv 를 쓴다
PYBASE="${PYBASE:-C:/Users/성세경/AppData/Local/Programs/Python/Python312/python.exe}"
SITE="${SITE:-$CA/.venv/Lib/site-packages}"
[ -d "$SITE" ] || SITE="$BENCH/../.venv/Lib/site-packages"
T=${1:?태그 필요}; shift
CVES="$*"
[ -n "$CVES" ] && [ -n "$CAT" ] && { echo "CVE 목록과 CAT 중 하나만"; exit 2; }
if [ -z "$CVES" ]; then
  [ -n "$CAT" ] || { echo "CVE 목록이나 CAT 이 필요하다"; exit 2; }
  CVES=$("$V" -c "
import json,sys
pat=sys.argv[1]
print(' '.join(t['cve'] for t in json.load(open(sys.argv[2],encoding='utf-8')) if t.get('fix_pattern')==pat))
" "$CAT" "$BENCH/cve2/truth.json")
  [ -n "$CVES" ] || { echo "CAT=$CAT 에 해당하는 CVE 없음"; exit 2; }
fi
echo "대상 $(echo "$CVES" | wc -w)건: $CVES"
cd "$CA"
for side in pre post; do
  mkdir -p "$S/bench_out/c2_parts/$T/$side"
  for c in $CVES; do
    [ -d "$S/cve2/$side/grp/$c" ] || { echo "소스 없음 $side $c"; continue; }
    o="$S/bench_out/c2_parts/$T/$side/$c"
    [ -f "$o/candidates.json" ] && continue
    while [ "$(awk '/MemFree/{print $2}' /proc/meminfo)" -lt "${MINFREE_KB:-2000000}" ]; do sleep 30; done
    PYTHONPATH="$SITE" PYTHONIOENCODING=utf-8 timeout -s KILL 900 "$PYBASE" cli.py analyze "$S/cve2/$side" --only "grp/$c\$" --out "$o" --workers 1 \
      > "$o.log" 2>&1 || echo "FAIL $side $c"
    rm -rf "$o/graph.snapshot.pkl" "$o/graph.snapshot.sig" "$o/cache" "$o/ai" "$o/report_data" "$o/report.html" "$o/trace_ckpt.sqlite" "$o/logic_ckpt.sqlite" "$o/analyzer.db" "$o/analyzer.db-wal" "$o/analyzer.db-shm" "$o/results.sarif" "$o/dast_targets_all.json" "$o/dashboard_state.pkl"
    echo "done $side $c"
  done
  "$V" "$BENCH/az_merge.py" "$S/bench_out/c2_parts/$T/$side" "$S/bench_out/c2_${T}_$side"
done
"$V" -I "$BENCH/eval_cve2.py" --truth "$BENCH/cve2/truth.json" --pre "$S/bench_out/c2_${T}_pre" --post "$S/bench_out/c2_${T}_post" \
  --json "$S/c2_$T.json" > "$S/c2_$T.txt" 2>&1
echo "=== subset $T 끝 → $S/c2_$T.txt"
