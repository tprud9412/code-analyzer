#!/usr/bin/env sh
# 오프라인 설치 (macOS / Linux). 인터넷 접속 없이 vendor/wheels 만 사용한다.
#   sh install.sh                      (Python 3.10~3.14 를 자동으로 찾음)
#   PYTHON=/opt/homebrew/bin/python3.12 sh install.sh   (직접 지정)
set -e
cd "$(dirname "$0")"

ok_py() { "$1" -c 'import sys; sys.exit(0 if (3,10) <= sys.version_info[:2] <= (3,14) else 1)' 2>/dev/null; }

PY=""
for c in ${PYTHON:-} python3.13 python3.12 python3.11 python3.14 python3.10 python3 \
         /opt/homebrew/bin/python3 /usr/local/bin/python3; do
  if command -v "$c" >/dev/null 2>&1 && ok_py "$c"; then PY=$(command -v "$c"); break; fi
done
if [ -z "$PY" ]; then
  echo "Python 3.10~3.14 를 찾지 못했습니다. (macOS 기본 /usr/bin/python3 는 3.9 라 사용 불가)"
  echo "python.org 설치 파일 또는 사내 배포 Python 을 설치한 뒤 다시 실행하거나,"
  echo "PYTHON=/경로/python3.12 sh install.sh 처럼 직접 지정하세요."
  exit 1
fi
echo "사용할 Python: $PY ($("$PY" -c 'import sys,platform; print(sys.version.split()[0], platform.machine())'))"

# 이전에 다른 버전으로 만든 .venv 면 다시 만든다
if [ -d .venv ] && ! ok_py .venv/bin/python; then rm -rf .venv; fi
[ -d .venv ] || "$PY" -m venv .venv
.venv/bin/python -m pip install -q --no-index --find-links vendor/wheels -r requirements.txt
.venv/bin/python cli.py --help >/dev/null
chmod +x run.sh .githooks/pre-commit 2>/dev/null || true
# 커밋 전 키/토큰 검사 켜기 (git 으로 받은 경우)
if [ -d .git ] && command -v git >/dev/null 2>&1; then git config core.hooksPath .githooks || true; fi     # 개발 도구가 없는 맥에서는 git 이 실패한다
echo "설치 완료."
echo "  확인: .venv/bin/python tests/e2e.py   (마지막 줄 '통과')"
echo "  실행: sh run.sh ~/work/repos"
