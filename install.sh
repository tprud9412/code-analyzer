#!/usr/bin/env sh
# 오프라인 설치 (Linux/macOS). 인터넷 접속 없이 vendor/wheels 만 사용한다.
set -e
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
$PY -c "import sys; assert sys.version_info >= (3,10), 'Python 3.10 이상 필요: ' + sys.version"
[ -d .venv ] || $PY -m venv .venv
.venv/bin/python -m pip install --no-index --find-links vendor/wheels -r requirements.txt
.venv/bin/python cli.py --help >/dev/null
echo "설치 완료. 실행: .venv/bin/python cli.py analyze --root ./repos --out ./output"
