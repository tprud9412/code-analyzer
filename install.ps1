# 오프라인 설치 (Windows). 인터넷 접속 없이 vendor/wheels 만 사용한다.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$py = if (Get-Command py -ErrorAction SilentlyContinue) { "py" } else { "python" }
& $py -c "import sys; assert sys.version_info >= (3,10), 'Python 3.10 이상 필요: ' + sys.version"
if (-not (Test-Path .venv)) { & $py -m venv .venv }
& .\.venv\Scripts\python.exe -m pip install --no-index --find-links vendor\wheels -r requirements.txt
& .\.venv\Scripts\python.exe cli.py --help | Out-Null
Write-Host "설치 완료. 실행: .\.venv\Scripts\python.exe cli.py analyze --root .\repos --out .\output"
