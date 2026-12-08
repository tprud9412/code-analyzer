#!/bin/sh
# 점수 회귀: 기준(ca_push) vs 개발본($DEV) — 정답표 기반 점수 비교
S="${CA_BENCH:-C:/Users/B-USER/ca-bench}"; V="$S/venv/Scripts/python.exe"
export PYTHONIOENCODING=utf-8
DEV=${DEV:-ca_dev18}
run() { # side bench src
  if [ $1 = base ]; then d="$S/ca_push"; else d="$S/$DEV"; fi
  o="$S/bench_out/sc_${1}_$2"; rm -rf "$o"
  while [ "$(awk '/MemFree/{print $2}' /proc/meminfo)" -lt "${MINFREE_KB:-2000000}" ]; do sleep 30; done
  (cd "$d" && "$V" cli.py analyze "$3" --out "$o" --workers 1 > "$o.log" 2>&1); grep -q Traceback "$o.log" && echo "TRACEBACK $1 $2"
}
score() { # side bench
  o="$S/bench_out/sc_${1}_$2"
  case $2 in
    real) "$V" "$S/eval_real.py" "$o" 2>&1 | grep -E "MISS|FP|전체|총" | tail -3 ;;
    real2|real3) n=${2#real}; "$V" "$S/eval_r$n.py" "$o" 2>&1 | grep -E "전체|MISS" | tail -3 ;;
    real4|real5|real6|real7|real8) n=${2#real}; "$V" "$S/eval_r$n.py" "$o" 2>&1 | grep -E "전체|점수|MISS|FP" | tail -3 ;;
    r10) "$V" "$S/eval_strict.py" juliet "$o" "$S/r10" 2>&1 | tail -3 ;;
    vnseed) "$V" "$S/eval_strict.py" seeds "$o" "$S/vnseed/grp/vulnerable-node/sast/seeds" 2>&1 | tail -3 ;;
    owjava) "$V" "$S/owasp_score.py" "$S/ext/BenchmarkJava/expectedresults-1.2.csv" "$o" 2>&1 | grep -E "전체|overall|TOTAL|평균" | tail -3 ;;
    owpy) "$V" "$S/owasp_score.py" "$S/ext/BenchmarkPython/expectedresults-0.1.csv" "$o" 2>&1 | grep -E "전체|overall|TOTAL|평균" | tail -3 ;;
  esac
}
for b in ${BENCHES:-real real2 real3 real4 real5 real6 real7 real8 r10 vnseed owjava owpy}; do
  src="$S/$b"; [ $b = owjava ] && src="$S/owasp/java"; [ $b = owpy ] && src="$S/owasp/py"
  [ -n "$NOBASE" ] || run base $b "$src"
  run dev $b "$src"
  echo "== $b"; echo "  base: $(score base $b | tr '\n' ' ')"; echo "  dev : $(score dev $b | tr '\n' ' ')"
  o="$S/bench_out/sc_dev_$b"; rm -rf "$o/graph.snapshot.pkl" "$o/graph.snapshot.sig" "$o/cache" "$o/ai" "$o/report_data" "$o/report.html" "$o/trace_ckpt.sqlite" "$o/logic_ckpt.sqlite" "$o/analyzer.db" "$o/analyzer.db-wal" "$o/analyzer.db-shm" "$o/dast_targets_all.json" "$o/dashboard_state.pkl"
done
