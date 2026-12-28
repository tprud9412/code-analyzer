# 대시보드 실행 (Windows). 인자는 그대로 cli.py serve 에 전달된다.
#   .\run.ps1                       → 브라우저가 열림, "새 분석" 에서 폴더 지정
#   .\run.ps1 D:\work\repos         → 시작하면서 바로 분석
#   .\run.ps1 -Port 8900 D:\repos   → 포트 변경
#   .\run.ps1 --token               → 접근 토큰이 든 주소로만 열리게 (한 PC 를 여러 사람이 쓸 때)
[CmdletBinding(PositionalBinding = $false)]   # 없으면 폴더 이름을 -Port 값으로 받아들인다
param([int]$Port, [Parameter(ValueFromRemainingArguments = $true)] $Rest)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (-not (Test-Path .\.venv\Scripts\python.exe)) { Write-Host "먼저 .\install.ps1 을 실행하세요."; exit 1 }
$env:PYTHONIOENCODING = "utf-8"
$At = if ($Port) { "--port", $Port } else { @() }      # 적지 않으면 설정 화면에서 저장한 포트
& .\.venv\Scripts\python.exe cli.py serve @At @Rest
