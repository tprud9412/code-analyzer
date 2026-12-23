#!/bin/sh
export CA_NO_HISTORY=1      # 벤치 실행은 작업 기록(대시보드)에 남기지 않는다
# usage: CA=<dir> sh t1.sh <CVE-id...> : pre/post 하나씩 분석 → PROTO/AUTH 결과 요약
# 경로 설정: 환경변수로 덮어쓸 수 있다 (CA_BENCH=벤치 작업폴더, CA=분석기 사본, PYBASE=기본 인터프리터)
BENCH=$(cd "$(dirname "$0")" && pwd)            # 저장소의 bench/ (채점기·도우미 스크립트)
S="${CA_BENCH:-H:/ca-bench}"                    # 벤치 데이터·결과 폴더 (저장소 밖)
CA="${CA:-$(cd "$BENCH/.." && pwd)}"            # 분석을 돌릴 분석기 폴더 (기본: 이 저장소)
V="${V:-$CA/.venv/Scripts/python.exe}"
[ -x "$V" ] || V="$BENCH/../.venv/Scripts/python.exe"          # 개발 사본에 venv 가 없으면 저장소 venv 를 쓴다
PYBASE="${PYBASE:-C:/Users/성세경/AppData/Local/Programs/Python/Python312/python.exe}"
SITE="${SITE:-$CA/.venv/Lib/site-packages}"
[ -d "$SITE" ] || SITE="$BENCH/../.venv/Lib/site-packages"
cd "$CA"
for c in "$@"; do for side in pre post; do
  o="$S/tmp_t1/$c-$side"; rm -rf "${o:?}"; mkdir -p "$o"
  while [ "$(awk '/MemFree/{print $2}' /proc/meminfo)" -lt 2000000 ]; do sleep 30; done
  PYTHONPATH="$SITE" PYTHONIOENCODING=utf-8 timeout -s KILL 900 "$PYBASE" cli.py analyze "$S/cve2/$side" --only "grp/$c\$" --out "$o" --workers 1 > "$o.log" 2>&1 || echo "FAIL $c $side"
  echo "## $c $side"; "$PYBASE" "$BENCH/t1_sum.py" "$o" "${RULES:-proto,stapler,unawaited}"
  [ -n "$KEEP" ] || rm -rf "${o:?}"
done; done
