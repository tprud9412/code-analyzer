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
    # 메모리 지키기 (16GB 기기에서 몇 시간짜리 실행이 끊기지 않게):
    #   시작 전: 남은 메모리가 MINFREE_KB(기본 2.5GB)보다 적으면 늘어날 때까지 기다린다.
    #   분석 중: 남은 메모리가 CRIT_KB(기본 700MB) 밑으로 내려가면 그 저장소 분석을 멈추고(프로세스 트리 종료) 기다렸다가 처음부터 다시 한다.
    #   같은 저장소에서 세 번 멈추면 건너뛰고 "SKIP(mem)" 로 남긴다. 저장소당 시간 제한은 15분.
    tries=0
    while :; do
      n=0
      while [ "$(awk '/MemFree/{print $2}' /proc/meminfo)" -lt "${MINFREE_KB:-2500000}" ]; do
        [ $((n % 20)) = 0 ] && echo "WAIT(mem) $side $c $(date +%H:%M) free=$(awk '/MemFree/{print int($2/1024)}' /proc/meminfo)MB"
        n=$((n + 1)); sleep 30
      done
      PYTHONPATH="$SITE" "$PYBASE" cli.py analyze "$S/$SET/$side" --only "grp/$c\$" --out "$o" --workers 1 > "$o.log" 2>&1 &
      pid=$!; t=0; why=""
      while kill -0 $pid 2>/dev/null; do
        sleep 5; t=$((t + 5))
        if [ "$(awk '/MemFree/{print $2}' /proc/meminfo)" -lt "${CRIT_KB:-700000}" ]; then why=mem; fi
        if [ $t -ge 900 ]; then why=time; fi
        if [ -n "$why" ]; then
          w=$(cat /proc/$pid/winpid 2>/dev/null)
          [ -n "$w" ] && taskkill //PID "$w" //T //F > /dev/null 2>&1
          kill -9 $pid 2>/dev/null
          break
        fi
      done
      wait $pid; rc=$?
      if [ "$why" = mem ]; then
        tries=$((tries + 1))
        if [ $tries -ge 3 ]; then echo "SKIP(mem) $side $c"; break; fi
        echo "PAUSE(mem) $side $c $(date +%H:%M) — 메모리가 돌아오면 다시 한다 ($tries/3)"; sleep 60; continue
      fi
      { [ "$why" = time ] || [ $rc != 0 ]; } && echo "FAIL $side $c"
      break
    done
    [ "$why" = mem ] && continue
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
