#!/bin/sh
export CA_NO_HISTORY=1      # 벤치 실행은 작업 기록(대시보드)에 남기지 않는다
# 점수 회귀: 기준(ca_push) vs 개발본($DEV) — 정답표 기반 점수 비교
# 경로 설정: 환경변수로 덮어쓸 수 있다 (CA_BENCH=벤치 작업폴더, CA=분석기 사본, PYBASE=기본 인터프리터)
BENCH=$(cd "$(dirname "$0")" && pwd)            # 저장소의 bench/ (채점기·도우미 스크립트)
S="${CA_BENCH:-H:/ca-bench}"                    # 벤치 데이터·결과 폴더 (저장소 밖)
CA="${CA:-$(cd "$BENCH/.." && pwd)}"            # 분석을 돌릴 분석기 폴더 (기본: 이 저장소)
V="${V:-$CA/.venv/Scripts/python.exe}"
[ -x "$V" ] || V="$BENCH/../.venv/Scripts/python.exe"          # 개발 사본에 venv 가 없으면 저장소 venv 를 쓴다
PYBASE="${PYBASE:-C:/Users/성세경/AppData/Local/Programs/Python/Python312/python.exe}"
SITE="${SITE:-$CA/.venv/Lib/site-packages}"
[ -d "$SITE" ] || SITE="$BENCH/../.venv/Lib/site-packages"
export PYTHONIOENCODING=utf-8
DEV=${DEV:-ca_dev18}
D="${DATA:-$BENCH}"                            # 회귀 벤치 소스 (저장소 bench/ 에 들어 있다)
run() { # side bench src
  if [ $1 = base ]; then d="$S/ca_push"; else d="$S/$DEV"; fi
  o="$S/bench_out/sc_${1}_$2"; rm -rf "$o"
  while [ "$(awk '/MemFree/{print $2}' /proc/meminfo)" -lt "${MINFREE_KB:-2000000}" ]; do sleep 30; done
  (cd "$d" && "$V" cli.py analyze "$3" --out "$o" --workers 1 > "$o.log" 2>&1); grep -q Traceback "$o.log" && echo "TRACEBACK $1 $2"
  grep -a -E '^\[analyze\]   실패' "$o.log" | sed "s/^/추출 실패 $1 $2: /"
}
score() { # side bench
  o="$S/bench_out/sc_${1}_$2"
  case $2 in
    real) "$V" "$BENCH/eval_real.py" "$o" 2>&1 | grep -E "^\[|FP|전체|총" ;;   # 앱별 점수 줄을 보인다 (끝 세 줄만 보면 한 앱이 통째로 빠져도 모른다)
    real2|real3) n=${2#real}; "$V" "$BENCH/eval_r$n.py" "$o" 2>&1 | grep -E "전체|MISS" | tail -3 ;;
    real4|real5|real6|real7|real8) n=${2#real}; "$V" "$BENCH/eval_r$n.py" "$o" 2>&1 | grep -E "전체|점수|MISS|FP" | tail -3 ;;
    r10) "$V" "$BENCH/eval_strict.py" juliet "$o" "$D/r10" 2>&1 | tail -3 ;;
    vnseed) "$V" "$BENCH/eval_strict.py" seeds "$o" "$D/vnseed/grp/vulnerable-node/sast/seeds" 2>&1 | tail -3 ;;
    owjava) "$V" "$BENCH/owasp_score.py" "$D/ext/BenchmarkJava/expectedresults-1.2.csv" "$o" 2>&1 | grep -E "전체|overall|TOTAL|평균" | tail -3 ;;
    owpy) "$V" "$BENCH/owasp_score.py" "$D/ext/BenchmarkPython/expectedresults-0.1.csv" "$o" 2>&1 | grep -E "전체|overall|TOTAL|평균" | tail -3 ;;
  esac
}
for b in ${BENCHES:-real real2 real3 real4 real5 real6 real7 real8 r10 vnseed owjava owpy}; do
  src="$D/$b"; [ $b = owjava ] && src="$D/owasp/java"; [ $b = owpy ] && src="$D/owasp/py"
  [ -n "$NOBASE" ] || run base $b "$src"
  run dev $b "$src"
  echo "== $b"; echo "  base: $(score base $b | tr '\n' ' ')"; echo "  dev : $(score dev $b | tr '\n' ' ')"
  o="$S/bench_out/sc_dev_$b"; rm -rf "$o/graph.snapshot.pkl" "$o/graph.snapshot.sig" "$o/cache" "$o/ai" "$o/report_data" "$o/report.html" "$o/trace_ckpt.sqlite" "$o/logic_ckpt.sqlite" "$o/analyzer.db" "$o/analyzer.db-wal" "$o/analyzer.db-shm" "$o/dast_targets_all.json" "$o/dashboard_state.pkl"
done
