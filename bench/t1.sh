#!/bin/sh
# usage: CA=<dir> sh t1.sh <CVE-id...> : pre/post 하나씩 분석 → PROTO/AUTH 결과 요약
S="${CA_BENCH:-C:/Users/B-USER/ca-bench}"; PYBASE="${PYBASE:-C:/Users/B-USER/.pyenv/pyenv-win/versions/3.12.10/python.exe}"; SITE="$S/venv/Lib/site-packages"
cd "${CA:-$(cd "$(dirname "$0")/.." && pwd)}"
for c in "$@"; do for side in pre post; do
  o="$S/tmp_t1/$c-$side"; rm -rf "${o:?}"; mkdir -p "$o"
  while [ "$(awk '/MemFree/{print $2}' /proc/meminfo)" -lt 2000000 ]; do sleep 30; done
  PYTHONPATH="$SITE" PYTHONIOENCODING=utf-8 timeout -s KILL 900 "$PYBASE" cli.py analyze "$S/cve2/$side" --only "grp/$c\$" --out "$o" --workers 1 > "$o.log" 2>&1 || echo "FAIL $c $side"
  echo "## $c $side"; "$PYBASE" "$S/t1_sum.py" "$o" "${RULES:-proto,stapler,unawaited}"
  [ -n "$KEEP" ] || rm -rf "${o:?}"
done; done
