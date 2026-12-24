#!/usr/bin/env sh
# 대시보드 실행 (Linux/macOS). 인자는 그대로 cli.py serve 에 전달된다.
#   sh run.sh                  → 브라우저가 열림, "새 분석" 에서 폴더 지정
#   sh run.sh /work/repos      → 시작하면서 바로 분석
#   sh run.sh --port 8900 /work/repos
#   sh run.sh --no-token       → 접근 토큰 없이 http://127.0.0.1:8800 만으로 열기
set -e
cd "$(dirname "$0")"
[ -x .venv/bin/python ] || { echo "먼저 sh install.sh 를 실행하세요."; exit 1; }
PYTHONIOENCODING=utf-8 exec .venv/bin/python cli.py serve "$@"
