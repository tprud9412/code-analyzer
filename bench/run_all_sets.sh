#!/bin/sh
# CVE 세트 전부를 차례로 돌린다 (끝난 저장소는 건너뛰므로 끊겨도 같은 명령으로 이어서 한다).
# usage: CA=<분석기 사본> sh run_all_sets.sh <tag> [세트 번호…]      (기본: 2 8 3 4 5 6 7 — 작은 것부터)
# 메모리가 모자라면 기다리고, 분석 중에 위험 수준으로 내려가면 그 저장소만 멈췄다가 다시 한다 (run_cve2.sh 참고).
# 진행: $S/all_<tag>.log   끝: 마지막 줄 "FIN"   멈추기: $S/all_<tag>.stop 파일을 만들면 지금 세트가 끝난 뒤 멈춘다.
BENCH=$(cd "$(dirname "$0")" && pwd)
S="${CA_BENCH:-H:/ca-bench}"
T=${1:?태그 필요}; shift
SETS="${*:-2 8 3 4 5 6 7}"
L="$S/all_$T.log"
export PYTHONIOENCODING=utf-8 CA_CLONE_SIGS="${CA_CLONE_SIGS:-off}"
for n in $SETS; do
  [ -f "$S/all_$T.stop" ] && { echo "STOP 요청으로 멈춤 $(date +%m-%d_%H:%M)" >> "$L"; exit 0; }
  echo "### cve$n $(date +%m-%d_%H:%M)" >> "$L"
  if [ "$n" = 2 ]; then
    sh "$BENCH/run_cve2.sh" "$T" >> "$L" 2>&1
  else
    SET=cve$n PFX=c$n TRUTH="$BENCH/cve$n/truth.json" EVAL=eval_cve3.py sh "$BENCH/run_cve2.sh" "$T" >> "$L" 2>&1
  fi
done
echo "FIN $(date +%m-%d_%H:%M)" >> "$L"
