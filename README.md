# code-analyzer

여러 레포로 나뉜 서비스의 소스를 정적 분석해서
**위험 함수(sink) → 호출 체인 역추적 → 진입점 → 게이트웨이/Ingress → 외부** 경로를
단계마다 근거(파일:라인, 코드, 연결 이유, 신뢰도)와 함께 보여주는 도구. LLM 을 사용하지 않는다.

지원 언어: Java, PHP, Python, TypeScript, JavaScript (Node), Go, Kotlin, Swift, C#, Ruby, C/C++, 셸 스크립트

## 빠른 시작 (macOS)

**준비물**: Python 3.10~3.14, git. 인터넷은 필요 없다.

> macOS 에 기본으로 있는 `/usr/bin/python3` 는 3.9 라 쓸 수 없다. python.org 설치 파일이나 Homebrew Python, 사내 배포 Python 을 쓴다.
> `install.sh` 가 `python3.13`, `python3.12`, … , `/opt/homebrew/bin/python3` 순서로 알아서 찾는다.
> Apple Silicon(M1~)과 Intel Mac 모두 지원한다.

```bash
# 1. 받기 (처음 한 번)
git clone https://github.com/<계정>/code-analyzer.git ~/tools/code-analyzer
cd ~/tools/code-analyzer

# 2. 설치 (오프라인, vendor/wheels 사용)
sh install.sh
#   Python 을 직접 지정할 때: PYTHON=/opt/homebrew/bin/python3.12 sh install.sh

# 3. 동작 확인 (마지막 줄이 "통과" 면 정상)
.venv/bin/python tests/e2e.py

# 4. 대시보드 실행
sh run.sh ~/work/repos
```

- `~/work/repos` 는 **레포 폴더들이 들어 있는 상위 폴더**다(레포 하나를 골라도 된다). 폴더 없이 `sh run.sh` 만 실행하면 화면의 "새 분석" 에서 고를 수 있다 (홈 폴더부터 탐색).
- 실행하면 기본 브라우저가 열린다. 안 열리면 `http://127.0.0.1:8800` 을 직접 연다. 다른 PC 와 다른 웹사이트에서는 열리지 않는다.
  한 PC 에 여러 사람이 함께 로그인한다면 `sh run.sh --token` 으로 켠다. 터미널에 찍힌 `http://127.0.0.1:8800/?t=...` 주소를 아는 사람만 열 수 있다.
- 포트 변경: `sh run.sh --port 8900 ~/work/repos`
- 지난 결과만 보기: `sh run.sh --load <분석 id>`
- 종료: 터미널에서 `Ctrl+C`.
- **레포를 `~/Desktop`, `~/Documents`, `~/Downloads` 에 두지 않는다.** macOS 개인정보 보호 때문에 터미널 권한이 없으면 폴더가 비어 보이거나 일부 파일을 못 읽는다. 꼭 거기 둬야 한다면 시스템 설정 → 개인정보 보호 및 보안 → 전체 디스크 접근 권한에서 터미널을 허용한다.
- 레포가 아주 많으면 처음 분석은 오래 걸린다. 두 번째부터는 바뀐 레포만 다시 파싱한다 (`output/cache/`).

**업데이트**

```bash
cd ~/tools/code-analyzer
git pull
sh install.sh          # 패키지가 바뀐 경우에만 필요하다. 다시 실행해도 문제없다.
```

`git pull` 이 히스토리 충돌로 실패하면 폴더를 지우고 다시 clone 한다. 그 전에 `output/` 과 `rules/*.yml` 을 백업한다.

**문제가 있을 때 보낼 것**: 터미널의 `[coverage]` 줄, 해석률 화면에서 해석률이 낮은 레포 몇 개와 "자주 놓친 이름", 대시보드 오류 메시지.
소스 코드나 report.html 자체는 보내지 않는다.

Windows 에서는 `.\install.ps1` 으로 설치하고 `.\run.ps1 D:\work\repos` 로 실행한다.

## 설치 (오프라인)

필요한 Python 패키지는 전부 `vendor/wheels/`에 들어 있다 (macOS arm64·Intel / Linux x86_64 / Windows, Python 3.10~3.14).
웹 화면도 시각화 라이브러리를 내장하고 있어 외부 리소스를 불러오지 않는다.

```bash
sh install.sh                                   # macOS / Linux
.venv/bin/python tests/e2e.py                   # 통합 테스트 (모두 OK 면 정상)
.venv/bin/python tests/review_test.py           # AI 검증 흐름 테스트 (가짜 LLM 서버 사용, 실제 LLM 불필요)
.venv/bin/python tests/rules_test.py            # 룰 단위 테스트
.venv/bin/python tests/review_pack_test.py      # 검토 팩 (skills/ — 표준 라이브러리만 쓴다. find_sinks_test · find_checks_test · skills_test 도 같다)
.venv/bin/python tests/gui_test.py              # 대시보드 화면 시험 (Edge/Chrome 필요. 화면·AI·GitLab 연결을 이 PC 안의 가짜 서버로 실제로 눌러 본다)
for t in tests/*_test.py; do case $t in *gui_test*) ;; *) .venv/bin/python $t || echo "실패: $t";; esac; done   # 화면 시험만 빼고 전부 (차례로 10분쯤)
```
```powershell
.\install.ps1                                   # Windows
.\.venv\Scripts\python.exe tests\e2e.py
```

### 내부망(인터넷 없는 PC)에 들여놓기

설치와 분석은 인터넷 없이 된다. pip 은 `vendor/wheels/` 만 보고 (`--no-index`), 분석기는 실행 중에 외부로 접속하지 않는다.
하나만 예외다: 안드로이드 앱을 푸는 jadx 는 `--get-tools` 를 붙였을 때 github.com 에서 받는다. 막힌 곳에서는 아래처럼 파일을 넣어 간다.

**들고 들어갈 것**

| 무엇 | 비고 |
|---|---|
| 이 저장소 폴더 전체 | 외부 PC 에서 `git clone` 한 폴더를 그대로, 또는 GitHub 의 "Download ZIP". `vendor/wheels/` 가 반드시 포함돼야 한다 |
| Python 3.10~3.14 설치 파일 | 내부망 PC 에 Python 이 없을 때만. python.org 의 Windows 설치 파일(.exe) / macOS 패키지(.pkg), 또는 사내 배포본 |
| (선택) git | 없어도 된다. 없으면 커밋 전 키 검사 훅만 켜지지 않는다 |
| (안드로이드 앱 파일을 볼 때만) Java 11 이상, [jadx-1.5.7.zip](https://github.com/skylot/jadx/releases/download/v1.5.7/jadx-1.5.7.zip) (71MB) | 받은 zip 을 그대로 `vendor/` 에 넣는다. 처음 쓸 때 알아서 푼다(푼 폴더째 넣어도 된다). 다른 판이거나 깨진 zip 이면 쓰지 않고 알려 준다. IPA 만 볼 때는 둘 다 필요 없다 |

용량을 줄이려면 `bench/` (약 140MB, 회귀 벤치 데이터) 는 빼도 된다 — 분석에는 쓰이지 않는다. `.venv/`, `output/`, `repos/` 는 옮기지 않는다 (PC 마다 새로 만든다).

**내부망 PC 에서**

```powershell
# Windows (PowerShell)
.\install.ps1
.\.venv\Scripts\python.exe tests\wheels_test.py     # 필요한 wheel 이 다 있는지 (네트워크 사용 안 함)
.\.venv\Scripts\python.exe tests\e2e.py             # 마지막 줄 "통과"
.\run.ps1 D:\work\repos
```
```bash
# macOS / Linux
sh install.sh
.venv/bin/python tests/wheels_test.py
.venv/bin/python tests/e2e.py
sh run.sh ~/work/repos
```

- PowerShell 이 스크립트 실행을 막으면: `powershell -ExecutionPolicy Bypass -File .\install.ps1`
- 지원 플랫폼: Windows x64, macOS (Apple Silicon·Intel), Linux x86_64 (glibc 2.17 이상). **Linux ARM64 와 Alpine(musl) 용 wheel 은 들어 있지 않다.**
- 컴파일러·Node 는 필요 없다. Java 는 안드로이드 앱 파일을 풀 때만 쓴다. 분석 대상 소스를 빌드하지 않는다.
- github.com 이 열려 있으면 jadx 를 넣어 가지 않아도 된다. `--get-tools`(대시보드는 앱 파일 화면의 체크 상자)가 github.com 과 파일 서버 `release-assets.githubusercontent.com` 에서 받는다. `api.github.com` 은 쓰지 않는다.
- AI 검증(선택 기능)만 LLM 주소가 필요하다. 내부망에 LLM 이 없으면 쓰지 않으면 되고, 나머지 기능은 그대로 동작한다. 키는 `~/.code-analyzer/settings.env` 에만 둔다.

**패키지를 추가·갱신할 때 (인터넷 되는 PC 에서)**

`requirements.txt` 에 패키지를 추가했으면 wheel 도 같이 넣어야 내부망 설치가 된다. 플랫폼별로 받는다:

```bash
for plat in win_amd64 macosx_11_0_arm64 macosx_10_9_x86_64 manylinux2014_x86_64 manylinux_2_28_x86_64; do
  python -m pip download --no-deps --only-binary=:all: --platform $plat --python-version 3.12 --implementation cp       -d vendor/wheels "<패키지>"
done
python tests/wheels_test.py        # 빠진 플랫폼·Python 버전이 있으면 FAIL 로 알려 준다
```

`abi3` 가 아닌 패키지(PyYAML, orjson, tree-sitter 본체)는 `--python-version` 을 3.10~3.14 로 바꿔 가며 각각 받는다.

## 사용법

### 1) 웹 대시보드 (권장)

```bash
sh run.sh                     # 브라우저가 열림 → "새 분석" 에서 폴더 지정
sh run.sh ~/work/repos        # 시작하면서 바로 분석
# 같은 동작: .venv/bin/python cli.py serve ~/work/repos
```

- `127.0.0.1` 에만 바인딩되고 `http://127.0.0.1:8800` 으로 연다 (다른 PC/다른 사이트에서 접근 불가). 한 PC 를 여러 사람이 함께 쓴다면 `--token` 으로 켠다: 콘솔에 나온 토큰 URL 로만 열린다.
- 포트 · 결과 폴더 · 토큰처럼 켤 때 쓰는 값은 설정 → **대시보드 켜기** 에 저장해 두면 다음부터 적지 않아도 된다. 명령줄에 적은 것이 먼저다.
- 분석 결과는 `output/runs/<id>/`에 저장되고, "지난 분석"에서 다시 불러올 수 있다.
- 파싱 결과는 `output/cache/`에 레포별로 캐시된다 (git 커밋 또는 파일 변경 기준). 바뀐 레포만 다시 파싱한다.

| 메뉴 | 하는 일 |
|---|---|
| 홈 | 불러온 분석의 요약(먼저 볼 것, 종류·레포별 건수, 분석이 못 본 곳). 불러온 것이 없으면 시작 화면 |
| **새 분석** | 소스 폴더 / 모바일 앱 파일(끌어다 놓기) / GitLab 그룹. 명령줄의 옵션이 모두 아래 **옵션** 에 있다 |
| 지난 분석 | 대시보드와 명령줄에서 돌린 분석 전부. 열기, 멈춘 분석 이어서 하기, 결과 파일·로그 |
| **검토 대상** | 코드가 뽑은 후보 전체 + AI 가 추가로 찾은 후보. P1~P3 로 나눠 보기, AI 검증·재검증·추가 후보 찾기, CSV·JSON·SARIF 내보내기, 직접 판정 |
| 경로 그래프 | `외부 → 라우트 → 진입점 → … → SINK` 체인 + 그래프 + 근거 코드 |
| 소스 | 폴더 전체를 편집기처럼 보기, 정의·사용처, "이 줄 역추적" |
| **앱 점검표** | 모바일 앱을 분석했을 때만 나온다. 점검 항목마다 상태 · 근거 · 직접 볼 것 (아래 2-1) |
| 서비스 맵 | 레포 간 라우팅 / HTTP / 메시지 연결, 시스템 묶음, AI 구조 분석과 연결 보정 |
| 진단 | 진입점·인증 / 사각지대 / 해석률 / 미해결 호출 / 룰 후보 |
| **도구** | 아래 표 |
| 설정 | AI 사용 켜기/끄기, LiteLLM 연결, 대시보드 켜기, 결과 가져오기, 호출 관계 보정 목록 |
| AI에게 질문 | 어느 화면에서든 지금 보는 것을 기준으로 자유 질문 (오른쪽 패널) |

작업 중에는 아래쪽에 단계·로그·**중지**가 나온다. 작업은 한 번에 하나만 돈다. 단축키: `/` 검색, `j`/`k` 다음·이전 후보.

명령줄의 명령과 **옵션은 모두 화면에도 있다**. 칸에 마우스를 올리면 명령줄의 어느 옵션인지 나온다.

| 명령 | 화면 |
|---|---|
| `analyze` | 새 분석 → 소스 폴더 |
| `app` | 새 분석 → 모바일 앱 파일 |
| `fetch` · `all` | 새 분석 → GitLab 그룹 ("받은 뒤 바로 분석"을 끄면 `fetch`) |
| `diff` | 도구 → 회차 비교 |
| `trace` | 도구 → 위치 역추적, 소스 → 이 줄 역추적 |
| `inventory` · `gateway` | 도구 → 레포 목록 · 라우트 목록 |
| `serve` | 설정 → 대시보드 켜기 (다음에 켤 때부터) |
| `skills/review_pack.py` · `feature_pack.py` · `search.py` | 도구 → 검토 팩 · 남용·업무 흐름 · 모바일 앱(`--kinds app`) · 점검 지식 |
| `skills/cross_check.py` · `save_review.py` | 도구 → AI 답 맞춰 보기 · AI 결과 넣기 |
| `skills/find_sinks.py` · `find_validators.py` · `find_memory.py` | 도구 → 위험 동작 자리 · 검증 함수 · C/C++ 메모리 자리 |

도구는 명령줄과 같은 프로그램을 실행하므로 결과가 같다. 결과는 `output/tools/<id>/` 에 남고, "결과를 둘 폴더"를 정하면 그 폴더에 쓴다. GitLab 토큰은 그 작업에만 쓰고 저장하지 않는다.

### 2) 명령행

```bash
.venv/bin/python cli.py analyze ~/work/repos            # → output/report.html + output/report_data/ (오프라인, 대시보드와 같은 화면)
.venv/bin/python cli.py analyze ~/work/repos --only "order|user"
.venv/bin/python cli.py trace --root ~/work/repos grp/order/src/main/java/x/OrderDao.java:42
.venv/bin/python cli.py analyze ~/work/repos --name "주문 시스템 1차"      # 지난 분석 목록에 보일 이름
.venv/bin/python cli.py fetch --gitlab https://gitlab.example.com --group my-group   # GITLAB_TOKEN 환경변수 필요
```

GitLab 옵션: `--archived`(보관된 프로젝트도), `--ca-file 사내CA.pem`(PC 에 등록된 인증서는 지정하지 않아도 된다), `--no-verify-tls`(꼭 필요할 때만),
`--report 결과.csv`(프로젝트마다 받은 결과와 못 받은 이유), `--workers`. 하위 그룹까지 받고, 일부를 못 받아도 나머지는 계속 받는다.
받은 뒤 분석까지 한 번에 하려면 `all` 을 쓴다. 대시보드에서는 새 분석 → GitLab 그룹에서 같은 옵션을 고른다.

레포 인식: `.git` 이 있거나 빌드 파일(pom.xml, package.json, composer.json, requirements.txt …)이 있는 폴더,
그리고 그 형제 폴더(SQL 만 있는 레포, 설정만 있는 레포 등). zip 으로 받은 폴더도 된다.
**레포들이 들어 있는 상위 폴더**를 지정하고, 레포 하나만 볼 때는 그 레포 폴더를 바로 지정해도 된다(명령줄·대시보드 모두).
같은 소스면 git 으로 받았든 zip 으로 받았든 결과가 같다. 레포 밖에 따로 놓인 소스 파일이 있으면 분석하지 않는다고 알려 준다.

### 2-1) 모바일 앱 파일 분석 (.apk .xapk .aab .ipa)

소스가 없고 앱 파일만 있을 때, 풀어서(디컴파일) 같은 분석을 돌린다.

```bash
python cli.py app 앱.apk --get-tools            # jadx 가 없으면 github.com 에서 받아 온다 (처음 한 번, ~/.code-analyzer/tools)
python cli.py app a.apk b.ipa --out ./output    # 여러 개 한꺼번에. 푼 소스는 <out>/app_src/<이름>/
python cli.py app 앱.apk --unpack-only          # 풀기만
python cli.py app ./apps폴더 --out ./output     # 폴더 안의 앱 파일 전부
python cli.py app 앱.apk --names mapping.txt    # 난독화된 이름을 원래 이름으로 (앱을 만든 쪽이 가진 대응표)
python cli.py app 앱.ipa --names 앱.app.dSYM.zip  # iOS 는 dSYM 이 대응표다
```

| | 하는 일 | 못 하는 일 |
|---|---|---|
| Android | jadx 로 dex → Java 복원, AndroidManifest·리소스 복원, `lib/*.so` 보호 기법 점검, assets 의 웹 페이지·JS 번들 분석. 라이브러리(androidx 등 알려진 패키지 + 앱을 참조하지 않는 제3자 패키지)와 번역 리소스는 `vendor/` 로 옮겨 분석에서 뺀다. **난독화된 앱**은 짧은 이름을 겹치지 않는 이름으로 풀어 복원하고(원래 이름은 주석), 이름이 바뀐 라이브러리를 패키지 단위로 갈라낸다. **공격 표면 목록**(`APP_SURFACE.md`): 공개 컴포넌트와 보호 권한, 딥링크(스킴×호스트×경로 조합, 열어 보는 adb 명령), 코드로 등록한 리시버, 암묵 Intent, JS 인터페이스, 네트워크 보안 설정. 매니페스트의 공개 여부가 진입점의 외부/내부 판정에 쓰인다. **보안성 검토 점검표**(같은 파일 안): 클립보드·로그 노출, 클라이언트 쪽 비교, 자체 암호화, 생체 인증, 호스트 이름 검증, 키보드 캐시·화면 캡처, 서명 방식, 보호 기법을 `보임 / 없음 / 판단 불가 / 문제 / 양호` 로 적는다 — 디컴파일한 코드에서 본 것이며 실행해서 확인한 것이 아니다 | 문자열을 암호화해 둔 앱은 주소·파라미터 이름·키 값이 보이지 않는다 — 호출 관계와 값의 흐름만 분석되고, 그 사실과 호출 수를 출력한다(DxShield 6.9 는 스스로 풀어서 읽는다. 아래 "보호 솔루션"). 패커로 dex 를 숨긴 앱은 Java 가 복원되지 않는다(매니페스트에 있는데 복원되지 않은 클래스를 출력). Flutter(Dart)·Xamarin·Hermes 바이트코드는 읽지 못한다(그 사실을 출력한다) |
| iOS | 압축 풀기, 바이너리 plist → XML, 코드 서명에서 entitlements 추출, Info.plist(ATS·URL 스킴·유니버설 링크) 점검, Mach-O 보호 기법, 실행 파일의 문자열·셀렉터에서 입력 처리 메서드·위험 함수·평문 주소·내장 키 추출, 내장 웹 번들 분석. **기계어(arm64)를 Swift 꼴의 코드로 되짚어** 클래스마다 한 파일로 적고(`sources/`), 그 코드를 Swift 규칙으로 분석한다. 공개 라이브러리는 `vendor/ios/` 로 빼 둔다 | 되짚은 코드는 원본 소스가 아니다: 지역 변수 이름은 새로 짓고, 배포용 빌드에서 지워진 Swift 함수 이름은 `sub_주소` 로 적는다(Objective-C 이름은 남는다. dSYM 이 있으면 모두 되찾는다). **App Store 에서 받은 앱은 암호화돼 있어 읽지 못한다** — 푸는 열쇠가 기기 안에 있으므로 앱을 만든 쪽이 빌드한 ipa 가 필요하다 |

명령줄로 돌린 작업(`app` · `analyze` · `all`)도 대시보드 **지난 분석** 에 나온다. `--out` 이 대시보드와 달라도 된다. 진행 중·실패·중단도 표시하고, 화면 출력은 `로그` 링크로 본다.

**앱에서 찾는 것** — 앱 코드에만 보는 규칙이다. 앱에 함께 든 외부 라이브러리의 코드는 뺀다.

| 갈래 | 찾는 문제 |
|---|---|
| 암호 열쇠 | 앱에 적힌 열쇠, 기기 번호처럼 누구나 아는 값으로 만든 열쇠, 암호화하지 않고 저장한 열쇠, 매번 같은 IV, 짧은 열쇠, 비밀번호로 열쇠를 만드는 약한 방법, 예측되는 난수, 앱에 함께 넣은 개인 열쇠 파일(`.p12` · `.jks` · `.bks` · `.pem`) |
| 생체 인증 · 앱 잠금 | 성공 신호만 믿고 넘어가는 지문 · 얼굴 인증, 인증하지 않아도 쓸 수 있는 열쇠, 약한 생체 인증 허용, 비밀번호나 코드가 맞는지 앱 혼자 정하는 것 |
| 저장 · 유출 | 토큰 · 비밀번호 · 카드 번호를 설정 파일이나 데이터베이스(SQLite · Room · Realm · CoreData · Couchbase Lite)에 그대로 저장, 다른 앱이 읽는 곳에 저장, 느슨한 키체인 · 파일 보호, 로그 · 오류 수집 도구 · 알림 · 클립보드 · 문자 · 주소로 나가는 비밀값 |
| 딥링크 · 다른 앱 | 링크나 다른 앱이 보낸 값으로 여는 화면 · 주소 · 파일, 보호 없이 공개한 화면 · 서비스 · 리시버 · 프로바이더, 서비스가 다른 앱에 내주는 메서드(AIDL · Messenger), 건네받은 파일의 이름을 그대로 쓰는 저장 |
| 웹뷰 | 어느 페이지든 부를 수 있는 앱 기능, 묻지 않고 내주는 권한, 파일 접근, 안전 브라우징 끄기 |
| 통신 | 서버의 인증서나 이름을 확인하지 않는 코드 |
| 배포판에 남은 것 | 개발 · 검증 서버 주소, 디버그 · 백업 설정 |

**앱 점검표** — [OWASP MASWE](https://mas.owasp.org/MASWE/)(모바일 앱에서 생기는 약점 목록, 78가지)의 항목마다 상태를 적는다. 대시보드 메뉴 **앱 점검표**와 정적 리포트에 나오고, 결과 폴더의 `APP_CHECKLIST.md` · `app_checklist.json` 도 같은 내용이다.
jadx 같은 다른 도구로 이미 푼 폴더(`sources/` 와 `resources/AndroidManifest.xml`, 또는 `Payload/*.app`)를 `analyze` 로 분석해도 나온다.

| 상태 | 뜻 |
|---|---|
| 문제 | 코드에서 문제를 찾았다. 근거를 누르면 그 후보와 소스로 간다 |
| 방어 없음 | 있어야 할 방어(화면 캡처 막기 · 인증서 고정 · 루팅 확인 …)가 앱 코드에 보이지 않는다 |
| 확인 | 약한 신호만 있거나, 방어가 외부 라이브러리에만 있다 |
| 직접 확인 | 코드 모양만으로 정할 수 없다. 무엇을 볼지 적혀 있다 |
| 판단 불가 | 보호 솔루션 때문에, 또는 앱의 로직이 Flutter · Hermes · .NET 파일에 있어 코드를 읽지 못했다 |
| 방어 있음 | 막는 코드가 보인다. 정말 막는지는 앱을 실행해 보아야 안다 |
| 양호 | 지켜야 할 설정이 지켜져 있다 |
| 나온 것 없음 | 찾지 못했다. 문제가 없다는 증명은 아니다 |

**AI 로 마저 보기** — 규칙으로 정할 수 없는 것(이 링크로 송금 화면까지 가는지, 지문을 건너뛸 수 있는지 …)은 볼 코드를 갈래별로 묶어 AI 에게 묻는다.

- Claude Code: `/ca-mobile 앱.apk` 한 번으로 풀기 → 분석 → 묶기 → 따로 검토 → 다시 검토 → 갈린 것 합의까지 한다(`.claude/skills/ca-mobile/`).
- 다른 AI 도구: 대시보드 **도구 → 모바일 앱** 이나 `python skills/feature_pack.py <푼 소스> --analysis <결과> --out <폴더> --kinds app` 으로 자료를 만들고, 파일 하나를 AI 하나에 준다. 답을 받은 뒤는 `skills/REVIEW.md`.
- 정하지 못했던 항목의 답은 점검표의 그 줄에, 나머지는 검토 대상과 **AI 분석 기록** 에 나타난다.

앱을 실행해야 아는 것(탐지를 정말 막는지, 서버가 다시 확인하는지)은 여기서 정하지 않고 `직접 확인` 으로 남긴다.

**소스 메뉴** — 분석한 폴더 전체를 편집기처럼 본다(디컴파일한 앱도 같다). 분석에서 뺀 라이브러리·리소스·설정 파일까지 나온다.

| 하고 싶은 것 | 방법 |
|---|---|
| 파일 이름으로 열기 / 전체 검색 | `Ctrl+P` / `Ctrl+Shift+F` (XML·주석·원래 이름도 찾는다) |
| 정의로 이동 / 사용처 | `Ctrl+클릭` 또는 `F12` / `Shift+F12` — 분석기가 이은 호출과, 글자만 같은 곳을 나눠 보여 준다 |
| 파일 안 찾기 / 줄 이동 / 이전 위치 | `Ctrl+F` / `Ctrl+G` / `Alt+←` |
| 난독화가 풀린 앱의 원래 이름 | 정의한 줄 옆과 함수 목록에 함께 표시 |
| 검토 대상으로 가기 | 줄 번호의 주황 표시를 누른다 (빨간 표시는 위험한 함수를 부르는 줄) |
| 이 줄까지 입력이 오는지 | 줄을 고르고 **이 줄 역추적** · 함수는 **호출 그래프** |

정적 리포트(report.html)에는 전체 소스가 들어 있지 않아 이 메뉴가 없다.
기록은 `~/.code-analyzer/runs/` 에 있다(경로·상태·건수와 화면 출력). 같은 `--out` 으로 다시 돌리면 앞 회차는 기록과 건수만 남고 불러올 수 없으므로, 둘 다 보려면 `--out` 을 다르게 준다.
남기지 않으려면 `CA_NO_HISTORY=1`.

필요한 것: Android 는 Java 11 이상과 jadx(외부 도구, Apache-2.0). iOS 는 추가 도구 없음. 앱 안의 코드는 실행하지 않는다.
jadx 는 `--get-tools` 로 받거나, 인터넷이 막힌 곳이면 zip 을 `vendor/` 에 넣어 두면 된다(위 "내부망에 들여놓기").

큰 앱: 통째로 올려 두고 풀려면 dex 1MB 당 메모리가 70MB 쯤 든다. 그만큼 비어 있지 않으면 다 푼 클래스를 내려놓아 가며 **끝까지** 푼다(시간만 더 걸린다. dex 100MB 앱을 2.9GB 로 풀어도 빠지는 클래스가 없었다).
풀지 못한 클래스가 있으면 몇 개인지와 까닭을 알린다. 쓸 메모리를 직접 정하려면 `JAVA_OPTS=-Xmx<값>`. dex 100MB 급 앱은 풀기 5~10분(30초마다 어디까지 했는지 적는다), 분석 약 8분(코어 12개 PC).
분석에 드는 메모리는 읽은 기록(`output/cache` 의 파일 크기)의 네다섯 배다: 함수 16만 개인 앱은 3~4GB, 37만 개인 앱은 8~9GB. 모자랄 것 같으면 시작할 때 화면에 알린다. 그때는 다른 프로그램을 닫고 같은 명령으로 다시 실행하면 읽어 둔 것부터 이어서 한다.
iOS 의 기계어를 되짚을 때 함수 하나가 30초를 넘기면 그 함수만 그만두고 넘어간다. 어느 함수인지는 화면과 결과 요약에 적는다.

**난독화된 이름 되찾기** — 짧은 이름이 25% 이상이면 자동으로 한다.

| 가진 것 | 되찾는 것 |
|---|---|
| 대응표 `mapping.txt` (앱을 만든 쪽이 빌드할 때 나온다) | 모든 이름. `--names`(대시보드는 새 분석 → 앱 파일 → 이름 대응표)로 주거나, 앱 옆에 `mapping.txt` · `<앱 이름>.mapping.txt` 로 둔다. AAB 는 안에 든 것을 쓴다. 다른 빌드의 대응표면 쓰지 않고 까닭을 알려 준다 |
| 아무것도 없음 | 앱에 글자로 남은 단서(소스 파일 이름 · 코루틴 표식 · Kotlin 메타데이터)와 함께 싣는 공개 라이브러리 이름 사전(AndroidX · Kotlin · OkHttp · Retrofit …)으로 찾은 만큼. 원래 이름을 단정할 수 없는 클래스는 `Wallet_r` 처럼 파일 이름 뒤에 지금 이름을 붙이고, 단서가 없는 것은 `C0123a` 로 둔다 |

패키지(폴더) 이름도 되돌린다. 단서가 없는 패키지는 난독화 도구가 이름을 매긴 차례를 보고, 원래 들어 있던 곳 아래로 옮긴다(`ca` → `com.shop.ui.ca`).
그래도 모르는 패키지(`a1`, `b`)는 폴더 이름에 뜻이 없으므로, 소스 메뉴에서 폴더 대신 **이름이 지워진 패키지의 클래스** 한 묶음으로 클래스만 보여 준다.

앱에 남지 않은 이름은 어떤 도구로도 되살릴 수 없다. 전부 원래 이름으로 보려면 대응표가 있어야 한다.

**보호 솔루션과 가려 둔 글자** — 풀 때 자동으로 되돌린다. 앱 파일만 읽어서 하고, 앱을 실행하거나 고치지 않는다.

| 되돌리는 것 | 어떻게 |
|---|---|
| FxShield · DxShield(NSHC)가 암호로 바꾼 글자와 숫자 | 앱에 숨겨 둔 표를 풀어 원래 값을 그 자리에 적는다 |
| 그 보호 솔루션이 빼서 숨겨 둔 클래스 | 앱에 숨겨 둔 dex 를 풀어 함께 디컴파일한다 |
| 앱이나 라이브러리가 스스로 가려 둔 글자: `a("\u0010=…")` | 쓸 때마다 푸는 작은 메서드를 앱에서 찾아 그대로 셈하고, 부르는 자리에 결과를 적는다. 난독화 도구가 무엇인지는 가리지 않는다. 넣는 값이 실행 중에 정해지거나 네이티브 코드로 푸는 것은 그대로 둔다 |
| Kotlin 이 클래스마다 압축해 붙여 둔 기록: `@kotlin.Metadata(d1 = {"\u0000…"})` | 풀어서 한 줄 설명으로 바꾼다: `/* 코틀린 기록: 받는 값 userId, token · 함수 login(id, pin) */`. 원래 이름이 그대로 들어 있어 이름이 지워진 클래스를 읽을 때 도움이 된다 |

실제 앱에서 벗겨 본 엔진 판은 6.9.10 · 6.9.19 · 6.10.5 · 6.11.10 이다. 판이 달라 벗기지 못했거나 처음 보는 보호 기능이 켜져 있으면 결과 요약에 그렇게 적고 원래 파일로 진행한다. **점검을 승인받은 앱에만 쓴다.**

다음은 풀지 않고 **한계로 적는다**.

| 결과에 나오는 문구 | 뜻 |
|---|---|
| `문자열 암호화됨: <메서드> 호출 N곳` | 위 방법으로 되돌리지 못한 앱(네이티브 코드로 풀거나 열쇠가 실행 중에 정해진다). 주소·파라미터 이름·키 값은 안 보이고 호출 관계와 값의 흐름만 분석된다 |
| `클래스마다 문자열 복호화 메서드` | 클래스마다 바이트 배열과 복호화 메서드를 둔 방식. 위와 같다 |
| `매니페스트의 클래스 N개는 dex 에 정의 자체가 없습니다` | 보호 솔루션이 코드를 빼서 암호화해 두고 실행 중에 올린다. 디컴파일 실패가 아니라 파일 안에 평문 코드가 없다 |
| `매니페스트의 클래스 N개는 이름만 남아 있습니다` | 그 클래스의 코드도, 그것을 쓰는 코드도 앱에 없다. 이 빌드에서 뺀 기능이라 볼 것이 없다 |
| `앱 Java 파일 N개 중 M개에서 메서드 K개의 본문을 읽지 못했습니다` | dex 안의 바이트코드를 뒤섞어 두고 실행 중에 되돌리는 방식. 클래스·메서드 이름과 구조만 보이고 그 메서드의 로직은 없다 |
| `패커/보호 솔루션 흔적: …` | 알려진 보호 솔루션의 라이브러리가 들어 있다 |

이런 앱은 보호 솔루션을 적용하기 전 빌드를 받아 분석한다.

### 3) 회차 비교 — 신규 취약점만 보기

같은 레포를 다시 분석하면(코드에 기능이 추가되었거나 분석기가 고도화된 뒤) 이미 본 취약점까지 전부 다시 나온다.
이전 회차와 **취약점 지문**으로 비교해 새로 생긴 것만 골라 볼 수 있다. 줄 번호나 코드 diff 로 비교하지 않으므로
기능 추가로 줄이 밀리거나 분석기의 설명 문구가 바뀌어도 같은 취약점은 빠진다.

- 지문: 종류 · 범주 · 규칙 · 레포 · 파일 · 함수 이름 · 진입점(메서드+경로) · 근거 코드 줄(공백 제거 해시)
- 상태: **신규**(이전에 없음) · **코드 변경**(같은 함수·같은 종류인데 근거 코드가 바뀜) · 동일(제외) · 해소(이전에만 있음)

```bash
.venv/bin/python cli.py analyze ~/work/repos --out output-2 --baseline output-1   # 분석 후 output-2/delta/ 에 신규만
.venv/bin/python cli.py diff output-1 output-2 --out delta                         # 이미 있는 두 결과 비교
#   delta/new_candidates.json · new.csv · new.sarif · gone_candidates.json · delta.json(건수)
#   --mode new(신규+코드 변경, 기본) | new_only | changed | all
```

대시보드 **검토 대상** 화면에서는 `비교 기준`에 이전 회차를 고르면 목록이 신규(+코드 변경)로 줄고,
내보내기(CSV/JSON/SARIF)도 지금 보이는 신규 목록만 나간다(CSV 에 `delta` 열 추가).

## 검토 대상과 AI 검증

이 도구의 목표는 **놓치지 않는 기초 데이터**를 만드는 것이다. 코드는 후보를 넓게 모으고 근거를 정리하며,
최종 판단은 AI(또는 사람)가 그 근거를 따라가며 내린다. 후보는 우선순위(P1~P3)로 정렬할 뿐 버리지 않는다.

| 후보 종류 | 코드가 모으는 것 |
|---|---|
| 주입/위험 함수 | sink 역추적 결과 전부 (끊긴 체인, sanitizer 처리 포함) |
| 템플릿 출력 | JSP `<%= %>`/EL, Thymeleaf `th:utext`, Blade `{!! !!}`, Jinja `\|safe`, Vue `v-html`, EJS `<%-`, FreeMarker 등 |
| 인증·인가 | **모든 진입점**: 인증 근거, 외부 입력(경로/쿼리/본문/헤더), 식별자 입력, 로그인 사용자 사용, 소유자 비교(비교하는 값까지 요청이 보낸 것이면 확인으로 치지 않고, 둘 다 비어 있으면 통과하는 비교를 가려낸다. 앞에 건 Express · Koa · Hono · Fastify 미들웨어가 하는 비교도 읽는다. 비교가 있어도 지나갈 수 있으면 — 답만 보내고 멈추지 않거나, 요청에 값을 더 보내면 건너뛰거나, 먼저 고치고 나중에 보면 — 그 까닭을 적는다), 도달하는 데이터 조회/변경, 역할 검사, 같은 기능을 하는 다른 진입점과의 보호 차이 |
| 필드 추가 요청 | 요청 객체 전체 바인딩(`@RequestBody`, `req.body`, `$request->all()` 등) → 복사/저장까지 가는 경로, DTO 필드, 제외 필드(`@JsonIgnore`, READ_ONLY), **프론트가 실제로 보내는 필드와의 차이** |
| 클라이언트 상태값 | `verified`, `step`, `status` 같은 요청 값으로 분기하는 코드 |
| 단계 우회 / 단계 흐름 | 결제·승인·환불 같은 상태 변경 전 확인이 안 보이는 진입점, 세션 값으로 이어지는 앞/뒤 단계 |

인증·인가 판단(실제로 남의 데이터에 접근되는지 등)은 코드로 단정하지 않는다. 코드는 사실만 모으고, AI 가 이 부분에 집중해서 확인한다.
후보마다 **요청 템플릿**(Burp 에 붙여넣기용, 추가 필드/다른 사용자 id 포함)이 붙는다.

### 사각지대 화면

정적 분석이 못 본 곳: 지원 안 되는 언어 파일(Kotlin, Go, JSP 스크립틀릿 등), 건너뛴 파일, 연결 못 한 호출,
대상을 모르는 HTTP 호출, 대상 미확인 라우트, 라우트에 없는 진입점. 이 목록은 AI/사람이 따로 확인해야 하는 범위다.

### AI 연결 (선택)

"설정" 화면에서 한다. **"AI 사용"을 켜기 전에는 AI 작업이 실행되지 않고 코드가 밖으로 나가지 않는다** (기본 꺼짐).
꺼져 있거나 설정이 없으면 코드 분석 결과만 사용한다.

1. **주소**: LiteLLM 주소 (예: `http://litellm.사내:4000`, `/v1` 은 있어도 없어도 됨)
2. **API 키**: LiteLLM 에서 발급한 키
3. **모델**: LiteLLM 에 등록된 모델 이름 (연결 확인 후 목록에서 고를 수 있음)
4. **연결 확인**: 서버 응답 → 키/모델 목록 → 대화 호출 → 도구 호출(function calling) 지원 여부를 차례로 확인 (AI 사용이 꺼져 있어도 확인 가능)
5. **AI 사용** 켜기 → **저장**

**API 키 보관**: 설정은 도구 폴더(git 작업 폴더)가 아니라 **사용자 홈의 `~/.code-analyzer/settings.env`** 에 저장된다
(권한 600, 화면에는 키가 가려져 표시됨). git 폴더 밖이라 커밋에 섞일 수 없다. 예전 버전이 도구 폴더에 만든 `.env` 는 자동으로 홈으로 옮기고 지운다.
추가로 `install.sh` / `install.ps1` 이 **커밋 전 검사**(`.githooks/pre-commit`)를 켠다: `*.env`, 키 파일, `output/`, 그리고
`sk-…`, `Bearer …`, `LLM_API_KEY=값`, `glpat-…` 같은 값이 들어간 커밋은 막힌다. 위치를 바꾸려면 `CPA_SETTINGS=/경로/settings.env`.

사내 인증서 문제가 있으면 고급 설정에서 CA 파일을 지정하거나 TLS 검증을 끈다.
모델이 function calling 을 지원하지 않으면 자동으로 JSON 텍스트 방식으로 바꿔서 동작한다.

### AI 전체 분석 (멀티 에이전트)

검토 대상 화면의 **AI 전체 분석** 버튼 (체크한 후보가 있으면 그 레포만, 없으면 전체 레포).

1. **모듈 분할**: 빌드 매니페스트(pom.xml, build.gradle(.kts), package.json, composer.json, pyproject.toml, go.mod ...)가 있는 폴더를 모듈로 보고 모듈 단위로 진행 (모듈별 커버리지 기록)
2. **오케스트레이터**: 모듈의 진입점·노출·인증·OpenAPI 스펙·코드 후보·사각지대를 보고 가설 생성 + 우선순위(1~10) + 담당 배정.
   코드가 뽑은 P1/P2 후보 중 가설에 빠진 것은 자동으로 추가 (놓치지 않기)
3. **스페셜리스트 (병렬)**: 인젝션 / 인증·인가 / 설정·암호 / 로직·동시성·DoS 전문 에이전트가 코드를 직접 따라가며 확인한 것만 보고.
   보고에는 DAST 용 요청 템플릿, **도달 핵심 조건**(함수 경계마다 통과해야 하는 조건), 페이로드 힌트가 들어간다
4. **이중 검증 (합의)**: 증명 담당(A)과 반증 담당(B)이 서로의 결과를 모른 채 독립 검증. 자세한 규칙은 아래 "한 번의 답으로 끝내지 않는다".
   유형별 체크리스트(SQLI/CMDI/PATH/SSRF/…)와, 인증·인가 후보에는 **요청이 지나는 문**(아래)을 함께 준다
5. **합산**: 같은 지점의 발견 병합, 유형·노출·인증·합의 결과로 심각도(critical~low)와 P1~P3 정규화
6. **판정 메모리**: 합의되거나 사람이 근거와 함께 판정한 오탐/확정은 메모리에 남아 다음 검증 때 "참고"로만 제공 (자동 제외하지 않음 → 미탐 방지)

설정 화면: 검증 B 모델(다른 모델이면 독립성 ↑), 동시 실행 수, 이중 검증 켜기/끄기, 갈렸을 때 서로 확인하는 횟수, 이중 검증을 껐을 때 기각을 한 번 더 볼 범위.
`~/.code-analyzer/settings.env` 에서는 `LLM_CONSENSUS`(기본 true), `LLM_ROUNDS`(기본 1, 0~3), `LLM_APPEAL`(기본 `p1`, `all`/`off`),
`LLM_CACHE`(같은 요청 응답 재사용, 기본 켜짐), `LLM_BUDGET_TOKENS`(작업 1회 토큰 한도, 0=무제한).

#### 한 번의 답으로 끝내지 않는다

기각이 맞을 때도, 틀릴 때도 있다. 그래서 확정도 기각도 한 번의 답으로 정하지 않는다.

1. 두 담당이 서로의 결과를 모른 채 따로 본다
2. 적어 온 근거 줄을 **프로그램이 실제로 열어 확인한다**. 없는 파일·줄을 댄 확정이나 기각은 "판단 보류"로 내린다
3. 결론이 갈리면 상대가 댄 줄(실제 코드가 붙어 있다)을 확인하고 다시 답한다. 실제 줄을 새로 대지 않고 바꾼 답은 받지 않는다
4. 그래도 갈리면 세 번째 담당이 정한다. 셋 중 둘이 같은 쪽이고 근거 줄이 있을 때만 확정하고, 아니면 "동적 확인 필요"로 남긴다

한쪽이 "취약 아님"이고 다른 쪽이 "모르겠음"이면 자동으로 기각하지 않는다. 각자의 답과 바뀐 이유는 후보 상세의 판정 기록에 그대로 남는다.

#### 요청이 지나는 문 (인증·인가)

인증 여부는 처리 함수만 봐서는 알 수 없다. 앞단 프록시·게이트웨이·라우팅·서비스 설정·필터·메서드 애노테이션 중 어디서든 막히거나 뚫릴 수 있다.
인증·인가 후보에는 그 요청이 지나는 문을 바깥쪽부터 차례로 붙이고, 그 문에서 실제로 틀리기 쉬운 경우를 **해당 설정 코드 옆에** 적는다.
안내는 `skills/gates/` 에 14종이 있다: nginx·Apache, Kubernetes Ingress, 메시·API 게이트웨이(Istio·Kong·Traefik 등), Spring Cloud Gateway·Zuul, Spring Security,
서블릿 필터·인터셉터, Shiro·Sa-Token, Django·Flask·FastAPI, Express·NestJS·Next.js, Laravel·Symfony·순수 PHP, Rails, ASP.NET Core, Go, 넘겨받는 신원(헤더·IP).
회사에서 쓰는 방식은 같은 형식의 파일로 추가한다(`skills/README.md`).

### AI 작업 순서

코드가 먼저 전부 뽑고, AI 는 그 위에서 아래 세 가지를 한다. 모든 결과는 `output/analyzer.db` 에 쌓이고 재분석해도 유지된다.

| 단계 | 하는 일 |
|---|---|
| ① 추가 후보 찾기 | 레포 단위로 진입점·기존 후보·사각지대(지원 안 되는 파일, 연결 못 한 호출, 대상 모르는 HTTP 호출)를 주고, AI 가 파일을 직접 열어 보며 **코드가 놓친 후보**를 보고한다. 이미 있는 후보는 다시 보고하지 않는다. 검토 대상 목록에 "AI 발견"으로 합쳐진다 (종류 필터의 "AI 가 추가로 찾은 후보"로 따로 볼 수 있음) |
| ② 후보 검증·정제 | 후보마다 코드를 따라가며 판정 + 근거 + 확인용 요청. 중요도 조정(목록에 `P3*` 처럼 표시), 같은 문제를 가리키는 후보는 중복 표시, 호출 관계 보정 제안 |
| ③ 취약 sink 재검증 | 주입/템플릿 sink 만 하나씩, **이미 판정한 것도 다시**: sink 가 정말 위험한 사용인지 · 표시된 인자가 실제 오염되는지 · 경로의 엣지가 맞는지 · 검증이 충분한지 · 외부에서 닿는지를 항목별로 기록 |

**실행하는 곳**: 버튼은 **검토 대상**, **서비스 맵** 화면 안에 있다. 설정 화면은 연결 설정만 한다.
검토 대상 상세의 **경로 그래프 보기** / **호출 관계 보기** 로 경로·그래프·소스를 보고, 같은 자리의 **← 뒤로** 로 돌아온다.
- 목록에서 체크해서 고른 것에만 실행된다. 맨 위 "전체" 칸 = 지금 목록 전부 선택/취소 (필터를 바꿔도 선택 유지)
- 검토 대상: **AI 검증** / **재검증**(위험 함수·템플릿 후보) / **추가 후보 찾기**(체크한 후보가 있는 레포)
- 서비스 맵: 레포를 누르면 **이 레포 AI 구조 분석**, 시스템 요약에서 **시스템 단위 AI 구조 분석**
- 진행 상황은 화면 오른쪽 아래 창에 표시된다. 모서리를 끌어 크기 조절, ⤢ 로 전체 화면(Esc 로 복귀), 접기/중지 가능
- AI 가 꺼져 있으면 버튼 옆에 "AI 꺼짐 (켜기)" 가 표시되고 실행되지 않는다

**AI 판정에 남는 것** (목록·상세·AI 분석 기록이 같은 모양이다)

| 칸 | 내용 |
|---|---|
| 요약 | 무엇을 하면 무슨 일이 생기는지 한두 문장. 코드 위치나 함수 이름은 넣지 않는다 |
| 들어가는 길 | 화면이 있으면 메뉴 순서(`마이페이지 > 쿠폰함 > 사용하기`). 화면을 찾지 못하면 직접 보낼 요청을 준다 |
| Burp 요청 | 실제 메서드·주소·필요 헤더·본문 구조를 맞춘 HTTP 원문. 대상 주소를 적고 `{{SESSION}}` 같은 자리만 바꾸면 Repeater 에 붙여넣어 보낼 수 있다 |
| 코드 위치 | 파일과 줄을 역할(입력·검사·동작)과 함께 따로 모은 목록 |
| 자세한 설명 | 코드 위치와 함께 따라가는 설명 |

### AI 구조 분석 (레포 관계 / 호출 구조)

레포마다 정적 분석이 찾은 연결(부르는 곳/불리는 곳, 라우트), 대상을 못 찾은 HTTP 호출과 라우트, 설정의 주소·토픽,
레포 안 폴더 간 호출 흐름을 AI 에 주고, AI 가 설정·코드를 직접 열어 보며:
- 역할, 레포 간 관계(부름/불림/공유, 방식, 근거, 확인/추정), 내부 호출 구조를 정리 → 서비스 맵 레포 상세에 표시
- 빠지거나 틀린 연결을 보정 제안: **서비스 이름 → 레포**(대상 모르는 호출/라우트 해결), **레포 간 연결**, **함수 호출 추가/삭제**
- 제안은 승인 전까지 반영되지 않는다. 승인 후 재분석하면 라우트 연결·외부 노출·시스템 묶음·취약점 경로가 다시 계산된다
  (그래프에는 보라색 점선으로 표시)

### 내보내기 (동적 검증 도구용)

검토 대상 화면의 **CSV**, **JSON**, **SARIF** 버튼. 체크한 것만, 체크가 없으면 지금 목록 전체를 내려받는다.
항목: key, 종류, 유형, 레포/파일/라인/함수, 메서드·경로·외부 경로, 노출·인증, 외부 입력(이름/위치/식별자 여부),
추가 필드(프론트가 안 보내는 필드)·민감 필드, 코드가 찾은 사실, 확인할 질문, **요청 템플릿**, 근거, AI/사람 판정과 근거, AI 가 제안한 확인 요청.
DAST 연동용으로 **경로**(외부 입력 → … → 위험 지점, 단계별 파일/라인/코드/값 흐름), 위험 지점(유형/규칙/코드/도달 판정),
`dast` 블록(메서드·경로·파라미터 위치·페이로드 종류·확인 기준(oracle)·인증 필요 여부·도달 핵심 조건)이 들어간다.
분석할 때마다 전체 목록이 `output/runs/<id>/candidates.json`, `candidates.csv`, **`results.sarif`** 로도 저장된다.

`candidates.json` 은 먼저 볼 것만 담는다 (`review_rank` 순서, 같은 함수의 같은 유형은 `also` 로 합침). 근거가 약한 것은 지우지 않고 옆 파일에 둔다:
`candidates_low.json` (동시성 추정·설정 위생·영향 낮은 유형 등, `tier_reason` 에 이유) 과 `authz_inventory.json` (특이 근거 없는 진입점 — 인가 전수 점검용).
C/C++·셸 스크립트·ELF/PE 바이너리도 분석한다 (바이너리는 보호 기법·위험 함수 가져오기 수준).

**SARIF 2.1.0** (OASIS 표준, GitHub code scanning 호환): 규칙별 CWE 태그·`security-severity`·`precision`,
결과마다 경로(`codeFlows`, 외부 입력 → 위험 지점 순서), 진입점·라우트(`relatedLocations`), `partialFingerprints`(중복 제거/기준선),
sanitizer·합의 오탐은 `suppressions`, 사용자 정의 속성 `x-exposure` / `x-auth` / `x-llm`(합의 결과) / `x-dast`(요청 템플릿).

### DAST 연동 데이터 (`dast_targets.json`)

분석할 때마다 출력 폴더에 **`dast_targets.json`** (P1·P2) 과 **`dast_targets_all.json`** (P3 전수 점검 포함) 이 만들어진다.
소스 없이 이 파일과 DAST 쪽 환경 설정(대상 주소·계정)만으로 동적 검증을 돌릴 수 있게 만든 형식이다 (`schema: code-analyzer/dast-targets@1`).

| 필드 | 내용 |
|---|---|
| `login[]` | 자동으로 찾은 로그인 요청 (경로·메서드·아이디/비밀번호 필드, 값은 `{{account.username}}` / `{{account.password}}`) |
| `accounts_needed` | 필요한 계정 역할 (`user_a`, `user_b`(IDOR 용 다른 사용자), `admin`) |
| `targets[].request` | 보낼 요청: 정규화된 경로(`/patients/{pid}`), 메서드, `path_params`/`query`/`form`/`json`/`headers`/`cookies`/`files`, GraphQL 이면 `graphql.query_template` |
| `targets[].auth` | 인증 필요 여부, 역할, 어느 계정으로 보낼지(`as`), 로그인 요청 자체인지(`login_request`) |
| `targets[].test` | `injection`: 주입 지점 + 페이로드 + oracle / `authz`: 두 계정 시나리오 / `mass_assignment`: 추가 필드 / `race`: 동시 요청 수 |
| `payloads[].oracle[]` | 기계 판정: `time_delay`(ms), `body_contains`/`body_regex`(기준 응답엔 없어야), `header_regex`(Location 등), `boolean_diff`(참/거짓 쌍), `oob_interaction`, `login_as`, `stored_check`(수동), `diff_vs_baseline` |
| `payloads[].unsafe` | 서비스에 영향 줄 수 있음 (ReDoS·동시 요청 등) — 운영에서는 끈다 |
| `targets[].evidence` | 외부 입력 → sink 파일/라인/코드 (DAST 결과를 소스 위치로 되돌려 보고) |
| `raw_request` | 사람이 보거나 Burp Repeater 에 붙일 원문 요청 |

자리표시자: `{{BASE_URL}}` `{{HOST}}` `{{OOB_URL}}` `{{OOB_HOST}}` `{{TARGET_PORT}}` `{{account.*}}` `{{session.<역할>}}`
`{{JWT_NONE:user_b}}`(서명 없는 위조 토큰) — 모두 DAST 쪽에서 채운다. **계정 비밀번호·토큰 같은 비밀값은 파일에 들어가지 않는다.**

DAST 쪽 권장 순서: 읽기 위주 주입 시험 → 인가 시험 → 상태를 바꾸는 시험(대량 할당·삭제·동시 요청)을 마지막에
(앞 시험이 계정 권한을 바꾸면 뒤 시험이 오염된다). 대량 할당은 보내기 **전**에도 확인 요청을 해서 전후가 바뀐 경우만 확정한다.
참조 구현은 `examples/dast_runner.py` (이 파일만 읽어 로그인·페이로드 전송·oracle 판정·OOB 수신까지 하는 최소 실행기).

### AI 에게 질문 (채팅)

화면 오른쪽 위 **💬 AI에게 질문** (또는 후보/취약점 상세의 "💬 질문" 버튼). 지금 보고 있는 것을 기준으로 바로 물어볼 수 있다.

- **끌어다 놓기로 첨부**: 검토 대상 / 취약점 경로 / 탐색 목록의 항목을 질문 창(또는 "💬 AI에게 질문" 버튼)으로 끌어다 놓으면 첨부된다.
  여러 개(최대 10개)를 함께 붙여 "이것들 관계 설명해줘"처럼 물어볼 수 있다. 상세 화면의 "💬 질문에 첨부", 질문 창의 "📎 지금 보는 것 첨부"로도 붙인다.
  첨부 없이 보내면 전체를 대상으로 묻는다. 보낸 뒤 첨부는 비워진다 (같은 대화의 이전 내용은 AI 가 기억)
- 질문은 자유롭게 쓴다 (예: "이 API 뭐야?", "이거 검증해봐", "비슷한 거 더 찾아봐")
- AI 는 코드 읽기·검색, 호출자/피호출자, 진입점 프로필, 라우트, 후보 검색, 레포 요약 도구로 **직접 확인하고** 답한다 (확인 과정이 🔎 로 표시됨)
- 답 속의 `레포/파일:라인` 은 눌러서 소스를 열 수 있고, `[후보 key]` 는 눌러서 그 후보로 이동한다
- 대화는 **탭**으로 나뉜다. "＋"(또는 새 대화)로 새 탭을 열고, 예전 대화 탭을 눌러 오갈 수 있다. 탭의 ✕ 로 지운다.
  대화는 `output/analyzer.db` 에 저장되어 서버를 다시 켜도 남는다. 패널은 왼쪽 가장자리를 끌어 너비 조절, ⤢ 전체 화면, Esc 닫기
- **대화 결과는 데이터로 남는다**: "검증해봐/확인해봐" → 해당 후보에 판정·근거·확인 요청 저장 (목록에 "· 채팅" 배지),
  "찾아봐" → 새로 찾은 것은 검토 대상에 후보로 추가, 연결이 빠지거나 틀렸으면 보정 제안으로 저장. 저장된 것은 대화에 💾 로 표시된다
- **실시간 동기화**: 채팅·AI 작업·가져오기·직접 판정 어디서 바뀌든 열려 있는 목록/상세/서비스 맵이 자동으로 갱신된다
- 질문과 답은 `output/analyzer.db` 에 남는다

### 호출 관계 보정

AI 가 "리플렉션/DI 로 호출되는데 엣지가 없음", "엉뚱한 클래스로 연결됨", "스케줄러가 부르는 진입점" 등을 찾으면
보정 제안(`proposed`)으로 남긴다. **사람이 승인한 보정만** 다음 분석부터 그래프에 반영되고, 경로와 판정이 다시 계산된다.
"승인된 보정 반영해서 재분석" 버튼으로 바로 다시 돌릴 수 있다. 직접 추가도 된다.

### 내 AI 로 따로 검증하기

분석할 때마다 `output/runs/<id>/ai/` 에 AI 용 데이터가 만들어진다 (설명: `AI_GUIDE.md`).

| 파일 | 내용 |
|---|---|
| `candidates.jsonl` | 후보 1줄 1건 (근거, 질문, 요청 템플릿, 코드 조각) |
| `entries.jsonl` | 모든 진입점의 인증/입력/데이터 접근/세션 요약 |
| `functions.jsonl`, `edges.jsonl` | 함수와 호출 관계 전체 (연결 근거, 신뢰도 포함) |
| `unresolved.jsonl`, `blindspots.json` | 끊긴 곳과 못 본 곳 |

같은 내용은 `output/analyzer.db` 에도 있다 (아래 "저장소").

Claude Code 에서는 `/ca-review <소스 폴더>` 한 번으로 분석 → 검토 팩 → 묶음마다 독립 검토 → 두 번째 검토 → 갈린 것 합의까지 한다(`.claude/skills/ca-review/`). 모바일 앱은 `/ca-mobile <앱 파일>`.
다른 AI 도구를 쓰면 `skills/review_pack.py` 로 팩을 만들고 답을 받은 뒤 `python skills/cross_check.py <팩>` 을 끝날 때까지 다시 부른다(`skills/REVIEW.md`).

스킬(`skills/`)로 한 AI 분석은 대시보드 밖에서 해도 **AI 분석 기록** 화면에 저절로 나타난다: 검토 팩 폴더에 AI 가 쓴 `answers_*.json`(합의까지 했으면 `final.json`)을 대시보드가 읽고,
팩 없이 분석했으면 `python skills/save_review.py <결과.json> --src <소스 폴더>` 로 남긴다. 그 소스를 불러오면 해당 후보에 판정이 붙는다(사람이 내린 판정은 바꾸지 않는다).
호출 관계 보정까지 담은 `verdicts.jsonl` 은 "설정" → "판정 파일 넣기" 로 반영한다.
검토 대상 화면의 "프롬프트 복사"는 후보 하나를 다른 AI 에 바로 붙여넣을 수 있는 형태로 복사한다.

## 저장소 (SQLite)

분석 결과와 검증 기록은 모두 **`output/analyzer.db`** (SQLite, 표준 라이브러리만 사용) 한 파일에 저장된다.
설정 화면 "저장소" 카드에서 위치와 건수를 볼 수 있다. 예전 버전의 `output/review/*.jsonl`, `chats/*.json` 은 처음 열 때 자동으로 옮겨진다.

| 표 / 뷰 | 내용 |
|---|---|
| `runs` | 분석 회차 (폴더, 필터, 시각, 요약 통계) |
| `candidates` | 회차별 검토 후보 (종류, 유형, 위치, 메서드·경로, 노출, 인증, 전체 JSON) |
| `findings` | 회차별 취약점 경로 (판정, 유형, 위치, 연결된 후보 key, 전체 JSON) |
| `records` | 판정·보정·AI 후보·레포 메모 기록 (이력 전부) |
| `chats` | AI 대화 |
| `v_latest_candidates` | **최근 회차 후보 + 현재 판정** — 동적 검증 도구는 이 뷰만 읽으면 된다 |
| `v_verdicts`, `v_corrections`, `v_ai_candidates`, `v_repo_notes` | 현재 판정 / 보정 상태 / AI 후보 / 레포 메모 |

```bash
sqlite3 output/analyzer.db "SELECT key, type, cat, method, path, repo, file, line, review_verdict FROM v_latest_candidates"
```

API 키는 이 DB 에 넣지 않는다 (`~/.code-analyzer/settings.env`). DB 에는 코드 조각이 들어 있으므로 `output/` 과 함께 git 에 올리지 않는다.

## 별도 레포로 나뉜 구성 (게이트웨이, 배포 설정, 별개 시스템)

- **게이트웨이/nginx/Ingress 가 별도 레포**여도 된다. 모든 레포에서 라우팅 설정을 찾고, 라우트 대상 이름을 서비스 레포에 연결한다.
  연결 근거: 레포 이름, `spring.application.name`, package.json 이름, k8s Service/Deployment 이름, helm 차트 이름, 컨테이너 이미지 이름.
- **Java 코드로 정의한 게이트웨이 라우트**(`RouteLocatorBuilder` 의 `.route(r -> r.path(..).filters(f -> f.stripPrefix(n)).uri(..))`)도 읽는다.
- **배포 설정 레포**(k8s 매니페스트, helm values, docker-compose)의 워크로드 환경변수는 해당 서비스 레포의 설정값으로 합쳐진다.
  서비스 코드의 `${X}`, `process.env.X`, `@Value("${x}")` 가 다른 레포에 정의된 URL 로 해석된다.
- **코드가 없는 레포**(k8s/Helm/Terraform/Jenkinsfile/Kong 설정, SQL, 셸 스크립트, 문서, 정적 리소스만 있는 레포)도 `inventory.csv` 에
  내용 유형(`primary_language` = `Kubernetes YAML`·`Helm`·`Terraform`·`Jenkinsfile`·`Kong 설정`·`SQL`·`Shell`·`문서`·`정적 리소스`…,
  `content_types` = 유형별 파일 수)과 역할(`infra`·`ci`·`gateway`·`database`·`scripts`·`config`·`docs`·`static`)로 표시된다.
  이 레포들은 진입점이 없는 것이 정상이라 사각지대 경고에서 빠진다.
- **대상 미확인 라우트**: 대상 레포를 못 찾은 라우트는 조용히 빠지지 않고 `unmatched_routes.csv` 와 서비스 맵 패널에 사유(IP 주소, 템플릿 값, 이름 없음)와 비슷한 이름 후보로 나온다.
- **수동 매핑** `aliases.yml`: `rules/aliases.yml`, 분석 폴더의 `aliases.yml`, 또는 `--aliases 파일` (`rules/aliases.yml.example` 참고)
  ```yaml
  inventory-api: py-api               # lb://inventory-api → py-api 레포
  "10.0.1.15:8080": legacy-web
  ```
- **시스템 묶음**: 라우팅·HTTP·메시지·라이브러리 호출·프로시저·배포 설정으로 연결된 레포끼리 자동으로 묶는다 (`systems.csv`).
  아무 연결도 없는 레포는 **독립**으로 표시한다 (별도 시스템, 임시/폐기 프로젝트, 또는 아직 못 찾은 연결).

## 판정

| 판정 | 의미 |
|---|---|
| 외부 노출 도달 | 게이트웨이/Ingress/nginx 라우트가 진입점을 덮음. 내부 API라도 외부 노출 서비스가 HTTP/메시지로 중계하면 포함 |
| 프론트 호출 | 프론트엔드 코드가 그 API를 호출 |
| PHP 직접접근 | 최상위 실행 코드가 있는 .php 파일 |
| 내부 전용 | 진입점까지 도달했지만 외부 라우트도, 이를 부르는 다른 서비스도 못 찾음 |
| 끊긴 체인 | 호출자를 못 찾음 (미사용, DI/리플렉션, 마이그레이션 중 끊김, 미지원 패턴) |
| sanitizer 처리 | 모든 경로에서 값이 sanitizer 를 거침 (점수 낮음, 근거는 그대로 표시) |

**인증 판정**: 근거 위치와 코드를 함께 표시하고 점수에 반영한다.

| 판정 | 뜻 |
|---|---|
| 인증 필요 | 아래 근거 중 하나가 이 진입점에 적용됨 |
| 인증 추정 | 인증 관련 상위 클래스·전역 등록 필터·로그인 사용자 주입 등 간접 근거 |
| 인증 없음(공개) | `@PermitAll`/`AllowAnonymous`/`permitAll()`/`anon`/`withoutMiddleware` 등 명시적 공개 |
| 인증 미적용(공개 추정) | 레포에 인증 장치는 있지만 이 라우트에는 하나도 안 걸림 (Express·Flask/FastAPI·Laravel·Rails·Go·NestJS·ASP.NET — 라우트 단위 적용을 모두 보는 프레임워크) |
| 인증 장치 없음 | 레포 전체에서 인증 구현(보안 설정·필터·미들웨어·가드·데코레이터·로그인 검사)을 못 찾음 — 게이트웨이/외부 프록시 인증 여부 확인 |
| 해당 없음 | HTTP 가 아닌 진입점(메시지 소비자·모바일 컴포넌트·배치), 테스트/예제 코드, 직접 실행되지 않는 PHP 포함 파일(`defined('BASEPATH') or exit`, MVC 앱의 뷰/언어/설정 파일) |
| 인증 미확인 | 위 어디에도 해당하지 않음 (인증 장치는 있으나 적용 여부를 정할 수 없음) |

`인증 미적용`·`인증 장치 없음`·`해당 없음`은 화면 구분용이며 점수는 `인증 미확인`과 같게 매긴다.

| 근거 | 예 |
|---|---|
| 어노테이션/데코레이터 | `@PreAuthorize`, `@Secured`, `@RolesAllowed`, `@PermitAll`, Sa-Token `@SaCheckLogin`/`@SaCheckRole`, `@Anonymous`/`@PassToken`/`@IgnoreAuth`, NestJS `@UseGuards`, `@login_required`, FastAPI `Depends(get_current_user)`, DRF `permission_classes`, JAX-RS 이름 바인딩 필터 어노테이션 |
| 보안 설정 경로 규칙 | Spring Security `requestMatchers(..).permitAll()` / `anyRequest().authenticated()`, `<intercept-url>`, `security="none"`, Apache Shiro `filterChainDefinitionMap.put("/api/**", "authc")`·`shiro.ini [urls]`, web.xml `<security-constraint>`, Quarkus/Micronaut/Symfony/CI4 설정, ASP.NET `FallbackPolicy`·`AuthorizeFilter`·`MapControllers().RequireAuthorization()` |
| 필터/인터셉터 | `addInterceptor(..).addPathPatterns/excludePathPatterns` (상수 경로 포함, 경로 지정 없으면 전체), `<mvc:interceptor>`, web.xml 인증 필터, `FilterRegistrationBean.addUrlPatterns`, `@WebFilter`, JAX-RS `ContainerRequestFilter` |
| 미들웨어 | Express 라우트 미들웨어(`router.route(..).post(validateToken, h)` 포함), `router.use(auth)`, Fastify `preHandler` · `onRequest`, 주소 옆에 바로 적은 함수, Laravel `->middleware('auth'/'admin'/'can:..'/'verified')`, 그룹, 생성자 |
| 생성자/초기화 훅 | `__construct`/`__init__`/`beforeAction` 에서 인증 호출(`$this->api->auth()`) 또는 로그인 확인 후 거부 |
| 본문 첫머리 검사 | `if (!session/user) return 401/redirect('login')`, `if (cannot('view', ..)) abort(403)`, `if request.user.is_anonymous: return HttpResponseForbidden()`, `StpUtil.checkLogin()` |
| 게이트웨이 | SCG 필터/default-filters, Kong jwt/key-auth/oauth2 플러그인, nginx `auth_request`/`auth_basic` |
| 추정 | 인증 관련 상위 클래스, 전역 등록 인증 필터(`@Component OncePerRequestFilter`), 레거시 PHP 세션 체크 include |

## 값 흐름과 sanitizer

sink 인자 → 함수 내 대입식 → 파라미터 → 호출부 인자 순으로 거꾸로 따라간다.
- 호출부가 상수만 넘기면 그 경로는 제외
- `request.getParameter`, `$_GET`, `req.body`, `request.args` 등을 만나면 "외부입력 확인"
- sanitizer 를 거친 변수는 해당 카테고리에 한해 제외 (다른 변수는 계속 추적)
  - 숫자 변환: `Integer.parseInt`, `(int)`, `intval`, `int()`, `parseInt`, `Number` …
  - SQL: `mysqli_real_escape_string`, `PDO::quote`, `ESAPI.encodeForSQL`, `mysql.escape` …
  - 명령: `escapeshellarg`, `shlex.quote` … / HTML: `htmlspecialchars`, `escapeHtml4`, `DOMPurify.sanitize` …
  - 경로: `basename`, `FilenameUtils.getName`, `secure_filename` …

## 호출 대상 해석 (LSP 없이)

tree-sitter 로 구문 트리를 만들고, 그 위의 해석은 직접 구현했다. 빌드나 의존성 설치가 필요 없다.

| 순서 | 방법 | 신뢰도 |
|---|---|---|
| 1 | this/self/super → 같은 클래스·상위 클래스 | high |
| 2 | 수신자의 **선언 타입**(필드/파라미터/지역변수) → **import / package / namespace** 로 정확한 클래스 결정 (같은 이름 클래스가 여러 개여도 구분) | high |
| 3 | **체인 호출** `a.getB().doC()` → `getB()` 의 반환 타입 / `x = repo.find()` → 대입된 호출의 반환 타입 / `var` | high |
| 4 | **필드 체인** `this.a.b.c()`, **Lombok/record getter** → 필드 타입 | high |
| 5 | 인터페이스/상위 타입 → 구현체·하위 클래스 메서드 | high |
| 6 | 수신자 없는 호출 → 같은 파일 → **import 된 함수** (TS 상대경로·tsconfig paths·내부 npm 패키지, Python 절대/상대 import, Java static import) | high |
| 7 | 모듈 별칭 `import * as m`, `require()`, Python `import x` → 모듈의 함수 | high |
| 8 | 이름이 레포 안에서 유일 / 공통 라이브러리 레포에서 유일 | medium |
| 9 | 이름 일치 후보 2~4개 | low (그래프 점선) |

**해석률 리포트** (`해석률` 화면, `output/coverage.csv`): 레포·언어별로
연결된 내부 호출 비율, high/medium/low 비율, 미해석 수, 끊긴 체인 비율, **자주 놓친 함수 이름**을 보여준다.
외부 라이브러리 호출(String, List, axios …)은 분모에서 제외한다. 해석률이 낮은 레포는 결과를 더 의심하고 보강 대상으로 삼는다.

## 지원 범위

- **진입점**: Spring MVC, JAX-RS, Servlet(web.xml), Struts 1/2, Spring XML URL 매핑, FastAPI/Flask, Django urls, DRF,
  Express/Koa, NestJS, Laravel, CodeIgniter, 레거시 PHP 파일, 메시지 소비자
- **서비스 간**: Feign, RestTemplate, WebClient, axios/fetch, requests/httpx, curl/Guzzle
  (`@Value("${..}")`, `process.env`, application.yml, .env 로 호스트 해석)
- **메시지/이벤트**: Kafka, RabbitMQ, JMS, Spring Event, Guava EventBus, Celery, Node EventEmitter, kafkajs, amqplib
- **외부 경계**: Spring Cloud Gateway(yml/properties/Java DSL, StripPrefix/RewritePath), Zuul, nginx(upstream, proxy_pass URI), Kong, k8s Ingress/LB
- **SQL**
  - Java: JDBC, JdbcTemplate/JdbcClient, JPA/Hibernate, jOOQ, QueryDSL template, MyBatis XML `${}`·어노테이션 `${}`·Provider, iBatis `$var$`
  - Python: DB-API cursor, SQLAlchemy `text()`, Django `raw/extra/RawSQL`, Peewee, Pony, asyncpg/databases, pandas `read_sql`, psycopg `sql.SQL`
  - Node: mysql/mysql2/pg/mssql, Sequelize `query/literal`, TypeORM `query`/QueryBuilder 문자열, Knex `raw/*Raw`, Prisma `$queryRawUnsafe`, sqlite3
  - PHP: mysqli/PDO, Doctrine DBAL/DQL/QueryBuilder, Eloquent `*Raw`/`DB::`, CodeIgniter, Yii, WordPress `$wpdb`
  - NoSQL: MongoDB `$where`, 요청 객체를 그대로 넣는 쿼리
  - **저장 프로시저**: `.sql` 등의 프로시저/함수 정의 파싱 → 코드의 `CALL/EXEC/withProcedureName/callproc/{call ..}`/MyBatis CALLABLE 과 연결,
    프로시저 내부 동적 SQL(`EXEC(@sql)`, `sp_executesql`, `EXECUTE IMMEDIATE`, `PREPARE FROM`, plpgsql `EXECUTE`)을 sink 로 보고 파라미터 흐름 추적
- **기타 sink**: 명령 실행, eval/템플릿, 리플렉션/동적 로딩, SSRF, 파일 경로, include, 역직렬화(Jackson 다형성/SnakeYAML/Hessian/phar 포함),
  리다이렉트, 직접 출력 XSS, XXE, XPath, LDAP, JNDI, 응답 헤더, 프로토타입 오염(키가 외부 값인 대입, 재귀 병합 함수 + 같은 레포의 가젯 목록)
- **서비스 거부**: 외부 값이 배열 크기/반복/대기/페이지 크기/정규식을 정하는 곳, 중첩 수량자 정규식(ReDoS)
- **서비스 남용**: 문자·메일·인증 요청 발송, 로그인·인증번호 확인, 쿠폰·이벤트 참여에 횟수 제한이나 중복 방지가 보이지 않는 곳. 게이트웨이·WAF·DB 스키마의 제한은 보지 못하므로 운영 설정과 함께 확인한다.
  규칙만으로는 많이 놓친다 — `python skills/feature_pack.py <소스> --analysis <결과> --out <폴더>` 로 관련 기능을 뽑아 AI 에게 묻는 것을 권한다.
  여러 요청으로 이어지는 처리(로그인→2단계 인증, 주문→결제→완료)의 뒷 단계와, 세션 대신 거래번호·요청 헤더·클라이언트 상태값에 기대는 자리도 같은 자료에 종류별로 실린다
- **경쟁 조건 / 트랜잭션**: 잔액·재고·쿠폰·횟수 같은 한정 자원을 읽고-계산하고-저장하는데 잠금(FOR UPDATE, @Version, 원자적 UPDATE, Redis 락 등)이 없는 곳,
  여러 쓰기가 하나의 트랜잭션으로 묶이지 않은 곳, 파일 확인 후 사용(TOCTOU)
- **보안 설정**: CSRF 끄기, CORS `*`, TLS 검증 끄기, 약한 해시/암호/난수, 쿠키 Secure/HttpOnly, 하드코딩 비밀, JWT 검증 누락·alg none, 디버그 모드, 신뢰 경계(세션에 외부 값)
- **모바일 / 기타 언어**: Kotlin(Spring Kotlin, Android), Swift(iOS, Vapor).
  Android Intent/딥링크·iOS URL 스킴/유니버설 링크/WebView 메시지 핸들러를 외부 입력 진입점으로 보고,
  WebView(loadUrl/loadHTMLString/evaluateJavaScript/addJavascriptInterface), SQLite(rawQuery/sqlite3_exec), 파일, URLSession, NSKeyedUnarchiver, Keychain/UserDefaults 비밀 저장 등을 점검.
  앱 코드에는 암호 열쇠 · 생체 인증 · 앱 잠금 · 저장 · 웹뷰 · 인증서 · 파일 공유 규칙 29가지를 더 본다 (2-1 의 표)
- **빌드·설정 파일**: Makefile(원격 스크립트 실행, `$(shell)` 변수 주입), Gradle(.kts)(평문 저장소, TLS 끄기, 릴리스 디버그), AndroidManifest(exported, cleartext, backup, 딥링크),
  Info.plist(ATS 해제, URL 스킴), 하드코딩 비밀값
- **OpenAPI/Swagger**: 스펙 파일을 자동 수집해 코드 진입점과 비교 (스펙에만 있는 API = 사각지대, 코드에만 있는 API = 문서 없는 API). AI 분석 범위 참고로도 사용

### 정밀도 (오탐 줄이기)

- 상수 조건 분기 제거(if/삼항/switch), 컬렉션 키·인덱스 추적(map.get("k"), list.get(i)), 반드시 실행되는 재대입이 덮어쓴 이전 값 제외(직선 코드 흐름 민감)
- 함수 요약: 호출된 함수의 반환값이 어떤 파라미터에서 오는지 계산해, 반환에 안 쓰이는 인자·상수만 반환하는 함수의 오염은 버림
- 같은 파일의 내부 클래스 우선 해석, Java 패키지 경로 조각·필드 이름은 변수로 보지 않음
- 검증 인식: 허용 목록/정규식/타입 검사 후 종료, 차단 목록(`'../' in x`, 따옴표 차단), 파생 변수 검사(`urlparse(x).netloc`),
  DTO 필드 검증(@IsInt/@Pattern 등, 게터 포함), 고정 경로 라우트의 `request.path`
- 사용자 정의 검증 함수: 이름이 분명한 것(escape_for_html, secure_filename 등)은 "추정"으로 표시, 그 밖의 것은 AI 가 구현을 읽고
  "검증 함수 등록"을 제안 → 승인하면 다음 분석부터 정적 분석이 인식
- 벤치마크 (TPR = 실제 취약점 탐지율, FPR = 안전 코드 오탐률)
  - OWASP Benchmark Java 1.2 (2,740 케이스): TPR 100% / FPR 0% (카테고리 평균 점수 100, 공개된 SonarQube 결과 33.3)
  - OWASP Benchmark Python 0.1 (1,230 케이스): TPR 100% / FPR 0% (점수 100, 공개된 Bandit 결과 −2.1)
  - 고급 유형 세트(SSTI 엔진별 / 역직렬화 / DoS / 경쟁 조건·트랜잭션 / 프로토타입 오염 / 설정): 취약 43/43, 안전 코드 오탐 0/5
  - 모바일(Kotlin/Swift/Android/iOS) 세트: 11/11, 오탐 0

## 룰 추가 (rules/*.yml)

`rules/custom.yml.example` 참고. 종류: `sink`(기본) / `sanitizer` / `auth` / `public`

```yaml
- id: my-db-exec            # 자체 DB 유틸을 sink 로
  cat: SQLI
  sev: critical
  fam: java                 # java / php / python / js
  names: [executeRawSql]
  recv: "(?i)dbutil"
  args: [0]
- type: sanitizer           # 자체 검증 함수
  id: my-sql-safe
  fam: java
  names: [safeSql]
  cats: [SQLI]
- type: auth                # 자체 인증 미들웨어/어노테이션/인터셉터 이름
  names: [checkMember, MemberOnly]
```

"룰 후보" 화면에 나오는 YAML 을 그대로 붙여넣어도 된다.

## 대규모 분석 (레포 수백 개)

레포 간 연결(서비스 호출·게이트웨이 매핑)을 보려면 모든 레포를 한 그래프로 올려야 하므로 레포를 나눠 돌리지 않는다. 대신:

- **캐시는 줄 단위(JSONL)**: `out/cache/*.jsonl` 을 한 줄씩 읽으며 바로 정리해, 큰 캐시 파일 하나를 통째로 파싱할 때의 순간 메모리 급증이 없다 (192MB 기준 최고 1.8GB → 0.5GB).
- **GC**: 캐시를 읽는 동안 GC 를 멈추고, 끝나면 `gc.freeze()` 로 읽은 객체를 순환 참조 검사에서 뺀다 (읽은 데이터에는 순환 참조가 없음).
- **문자열 공유**: 수백만 번 반복되는 함수 ID·파일·레포 이름을 하나의 객체로 공유한다.
- **orjson**: `vendor/wheels` 에 포함 — 설치되어 있으면 자동으로 쓴다.
- **압축/번들 JS 제외**: 5KB 이상이면서 줄이 매우 긴 JS 는 분석하지 않는다 (사각지대 화면에 사유와 함께 표시).
- **이어서 하기**: 같은 `--out` 으로 다시 실행하면 레포 캐시·그래프 스냅샷(`graph.snapshot.pkl`)·역추적 저장분(`trace_ckpt.sqlite`, sink 500개 단위)을 재사용해 멈춘 곳부터 이어서 한다. 대시보드는 "이어서 분석" 버튼 / 미완료 분석의 "이어서" 버튼. 소스·설정·승인된 보정, 또는 그래프를 만드는 분석기 코드가 바뀌면 자동으로 새로 만든다. 보고서·인가 분석·DAST·대시보드 코드만 바뀐 업데이트는 그래프를 다시 만들지 않는다 (`CA_GRAPH_SNAPSHOT=0`, `CA_TRACE_CKPT=0` 으로 끔).
- **보고서 파일**: `report.html` 은 화면과 요약만 담고, 큰 데이터(취약점 경로·후보 근거·탐색 그래프·코드 조각)는 옆의 `report_data/` 폴더에 gzip 조각으로 나눠 둔다. 브라우저는 해당 화면을 열 때만 그 조각을 읽는다(파일을 더블클릭해 열어도 동작). 전달할 때는 두 개를 함께 보낸다. 한 파일이 꼭 필요하면 `CA_REPORT_SINGLE=1`. 최신 Chrome/Edge/Firefox 필요(DecompressionStream).
- **나눠 읽기**: 소스가 300개를 넘는 저장소는 파일을 묶음으로 잘라 여럿이 함께 읽는다(동시 수는 `--workers`). 앱은 저장소 하나라 전에는 코어 하나만 일했다.
- **읽은 소스는 끝날 때까지 들고 있는다**(300MB 까지): 단계마다 같은 파일을 다시 열지 않는다.
- **오래 걸리는 자리는 넘어간다**: 파일 하나를 읽는 데 120초, 함수 하나에 규칙을 돌리는 데 60초를 넘기면 그 자리만 건너뛰고 사각지대 화면에 적는다. 컴퓨터가 실제로 일한 시간으로 재므로 절전이나 다른 프로그램 때문에 늦어진 것은 세지 않는다.
- **멈춤 진단**: 분석이 오래 걸리면 10분마다 그 순간의 실행 위치를 `out/hang_trace.txt` 에 기록한다 (`CA_WATCHDOG_SEC=초`, `0` 이면 끔). 명령줄과 대시보드 모두 남긴다.

## 알려진 한계

- Express `app.use('/prefix', router)` 마운트 prefix 는 경로에 합치지 않음
- 필드를 거쳐 흐르는 값(this.x)은 도달성만 추적 (신뢰도 low)
- 리플렉션·완전 동적 URL·DB 에서 읽은 설정은 연결 불가 → "끊긴 체인"으로 표시
- 인증은 정적 근거만 본다. 런타임에만 정해지는 정책(외부 IAM, 동적 ACL)은 "미확인"으로 남는다
- 호출 해석: 제네릭 타입 인자(`List<User>` 의 원소), 오버로딩 구분(같은 이름은 모두 연결), `@Qualifier` 로 구현체 선택,
  동적 언어에서 타입 힌트 없는 반환값은 정밀하게 못 본다
- 값 흐름: 컬렉션/객체 필드를 거치는 흐름, 별칭 분석은 근사치 (놓치기보다 과잉 보고 쪽)

## 주의

- `repos/`, `output/`은 커밋 금지 (`.gitignore`). report.html·report_data/ 와 대시보드에는 분석 대상 코드가 들어 있다.
- 문제 보고 시에는 에러 메시지와 마스킹한 일부만 공유한다.
- AI 검증을 켜면 후보의 근거와 관련 코드가 **설정한 LLM 서버로 전송**된다. 사내 승인된 LiteLLM 주소만 넣는다.
  `ai/` 내보내기 데이터도 소스 코드를 포함하므로 외부 서비스에 올리지 않는다.
- API 키는 `~/.code-analyzer/settings.env` (git 폴더 밖)에만 저장된다. `output/analyzer.db`(분석·판정·보정·대화)도 git 에 올라가지 않는다.
