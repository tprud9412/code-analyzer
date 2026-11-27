# 대시보드 실행 (Windows). 인자는 그대로 cli.py serve 에 전달된다.
#   .\run.ps1                       → 브라우저가 열림, "분석 실행" 탭에서 폴더 지정
#   .\run.ps1 D:\work\repos         → 시작하면서 바로 분석
#   .\run.ps1 -Port 8900 D:\repos   → 포트 변경
param([int]$Port = 8800, [Parameter(ValueFromRemainingArguments = $true)] $Rest)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (-not (Test-Path .\.venv\Scripts\python.exe)) { Write-Host "먼저 .\install.ps1 을 실행하세요."; exit 1 }
$env:PYTHONIOENCODING = "utf-8"
& .\.venv\Scripts\python.exe cli.py serve --port $Port @Rest
