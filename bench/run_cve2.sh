#!/bin/sh
export CA_NO_HISTORY=1      # 벤치 실행은 작업 기록(대시보드)에 남기지 않는다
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
# JOBS: 동시에 돌릴 저장소 수 (기본 3, 16GB 기기에서 5는 과했다). 하나를 띄울 때마다 메모리가 MINFREE_KB 이상인지 보고, 자리를 잡도록 STAGGER 초 뒤에 다음 것을 띄운다.
# LIST: 이 파일에 적힌 저장소만 돌린다 (한 줄에 하나) — 바꾼 규칙이 닿는 저장소만 먼저 볼 때
# SIDES: "pre" 만 주면 취약한 판만 돌린다 — 고친 판(post)은 맞힌 저장소만 LIST 로 따로 돌리면 시간이 절반이다
JOBS="${JOBS:-3}"; STAGGER="${STAGGER:-8}"; SIDES="${SIDES:-pre post}"
free_kb() { awk '/MemFree/{print $2}' /proc/meminfo; }
LOCK="$S/bench_out/.memkill_$$"; rmdir "$LOCK" 2>/dev/null
run_one() { # side repo
  side=$1; c=$2; o="$S/bench_out/${PFX}_parts/$T/$side/$c"
  # 메모리 지키기 (16GB 기기에서 몇 시간짜리 실행이 끊기지 않게):
  #   시작 전: 남은 메모리가 MINFREE_KB(기본 2.5GB)보다 적으면 늘어날 때까지 기다린다.
  #   분석 중: 남은 메모리가 CRIT_KB(기본 700MB) 밑으로 내려가면 돌던 것 중 하나만 멈추고(프로세스 트리 종료) 기다렸다가 처음부터 다시 한다.
  #   같은 저장소에서 세 번 멈추면 건너뛰고 "SKIP(mem)" 로 남긴다. 저장소당 시간 제한은 15분.
  tries=0
  while :; do
    n=0
    while [ "$(free_kb)" -lt "${MINFREE_KB:-2500000}" ]; do
      [ $((n % 20)) = 0 ] && echo "WAIT(mem) $side $c $(date +%H:%M) free=$(($(free_kb) / 1024))MB"
      n=$((n + 1)); sleep 30
    done
    PYTHONPATH="$SITE" "$PYBASE" cli.py analyze "$S/$SET/$side" --only "grp/$c\$" --out "$o" --workers 1 > "$o.log" 2>&1 &
    pid=$!; t0=$(date +%s); why=""
    while kill -0 $pid 2>/dev/null; do
      sleep 1
      if [ "$(free_kb)" -lt "${CRIT_KB:-700000}" ] && mkdir "$LOCK" 2>/dev/null; then why=mem; fi
      if [ $(($(date +%s) - t0)) -ge "${LIMIT:-900}" ]; then why=time; fi
      if [ -n "$why" ]; then
        w=$(cat /proc/$pid/winpid 2>/dev/null)
        [ -n "$w" ] && taskkill //PID "$w" //T //F > /dev/null 2>&1
        kill -9 $pid 2>/dev/null
        break
      fi
    done
    wait $pid; rc=$?
    if [ "$why" = mem ]; then
      tries=$((tries + 1)); sleep 15; rmdir "$LOCK" 2>/dev/null       # 메모리가 풀린 뒤에야 다음 것이 멈출 수 있다
      if [ $tries -ge 3 ]; then echo "SKIP(mem) $side $c"; return; fi
      echo "PAUSE(mem) $side $c $(date +%H:%M) — 메모리가 돌아오면 다시 한다 ($tries/3)"; sleep 45; continue
    fi
    { [ "$why" = time ] || [ $rc != 0 ]; } && echo "FAIL $side $c"
    break
  done
  # 저장소 추출이 예외로 끝나면 0건으로 '정상 종료' 한다 — 진행 표시("[analyze]   3/10")가 아닌 줄이 실패 알림이다
  grep -a -q -E '^\[analyze\]   [^0-9]' "$o.log" && echo "FAIL(extract) $side $c"
  # KEEP_SNAP=1: 그래프를 남겨 규칙만 다시 돌려 볼 수 있게 한다 (abuse_replay.py)
  [ -n "$KEEP_SNAP" ] || rm -rf "$o/graph.snapshot.pkl" "$o/graph.snapshot.sig"
  rm -rf "$o/cache" "$o/ai" "$o/report_data" "$o/report.html" "$o/trace_ckpt.sqlite" "$o/logic_ckpt.sqlite" "$o/analyzer.db" "$o/analyzer.db-wal" "$o/analyzer.db-shm" "$o/results.sarif" "$o/dast_targets_all.json" "$o/dashboard_state.pkl"
  echo "done $side $c"
}
for side in $SIDES; do
  mkdir -p "$S/bench_out/${PFX}_parts/$T/$side"
  for d in "$S/$SET/$side/grp"/*/; do
    c=$(basename "$d")
    [ -f "$S/bench_out/${PFX}_parts/$T/$side/$c/candidates.json" ] && continue
    [ -n "$LIST" ] && ! tr -d '\r' < "$LIST" | grep -qxF "$c" && continue
    while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do wait -n; done
    [ "$(jobs -rp | wc -l)" -gt 0 ] && sleep "$STAGGER"
    run_one "$side" "$c" &
  done
  wait
  [ -n "$LIST" ] && continue
  "$V" "$BENCH/az_merge.py" "$S/bench_out/${PFX}_parts/$T/$side" "$S/bench_out/${PFX}_${T}_$side"
done
[ -n "$LIST" ] && { echo "=== $SET $T 일부만 끝"; exit 0; }
post=""; [ "$SIDES" = pre ] || post="--post $S/bench_out/${PFX}_${T}_post"
"$V" -I "$BENCH/$EVAL" --truth "$TRUTH" --pre "$S/bench_out/${PFX}_${T}_pre" $post \
  --json "$S/${PFX}_$T.json" > "$S/${PFX}_$T.txt" 2>&1
# 합친 결과로 채점까지 끝났으면 저장소별 폴더는 쓸 데가 없다 (기록 *.log 는 남긴다). 더 볼 것이 있으면 KEEP_PARTS=1
[ -s "$S/${PFX}_$T.json" ] && [ -z "$KEEP_SNAP$KEEP_PARTS" ] && rm -rf "$S/bench_out/${PFX}_parts/$T"/pre/*/ "$S/bench_out/${PFX}_parts/$T"/post/*/
echo "=== $SET $T 끝"
