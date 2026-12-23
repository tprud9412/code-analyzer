#!/bin/sh
export CA_NO_HISTORY=1      # 벤치 실행은 작업 기록(대시보드)에 남기지 않는다
# 전체 회귀: 단위테스트, 합성 벤치, OWASP Java/Python, adv/mobile 픽스처, 실전 프로젝트
S="${CA_BENCH:-C:/Users/B-USER/ca-bench}"
V="$S/venv/Scripts/python.exe"
cd "${CA:-$(cd "$(dirname "$0")/.." && pwd)}"
export PYTHONIOENCODING=utf-8
echo "== tests"; for t in tests/rules_test.py tests/review_test.py tests/redos_test.py; do "$V" $t 2>&1 | tail -1; done
echo "== bench"; "$V" "$S/bench.py" all 2>&1 | tail -11
for b in java py; do "$V" cli.py analyze "$S/owasp/$b" --out "$S/bench_out/ow$b" --workers 2 > /dev/null 2>&1; done
echo "== owasp java"; "$V" "$S/owasp_score.py" "$S/ext/BenchmarkJava/expectedresults-1.2.csv" "$S/bench_out/owjava" 2>&1 | grep -E "^  [a-z]|전체|overall|TOTAL|평균" | tail -14
echo "== owasp py"; "$V" "$S/owasp_score.py" "$S/ext/BenchmarkPython/expectedresults-0.1.csv" "$S/bench_out/owpy" 2>&1 | grep -E "^  [a-z]|전체|overall|TOTAL|평균" | tail -14
for f in adv mobile; do "$V" cli.py analyze "$S/audit-$f/root" --out "$S/bench_out/$f" --workers 2 > /dev/null 2>&1; echo "== $f"; "$V" "$S/mark_check.py" "$S/audit-$f/root" "$S/bench_out/$f" 2>&1 | grep -E "취약|탐지|오탐|MISS|FAIL"; done
echo "== regex variants"; "$V" "$S/regex_generalize.py" 2>&1 | head -8
