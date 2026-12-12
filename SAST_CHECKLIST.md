# SAST 고도화 체크리스트

AIxCC 결선 팀의 비AI 정적 분석 기법과 논문 기법을 조사해 적용할 항목을 적는다. 상태는 사실대로 쓴다:
`[x]` 구현·테스트 통과·전체 회귀 실행으로 확인 / `[~]` 구현·테스트 통과, 전체 회귀 실행 대기 / `[ ]` 미착수 / `[-]` 검토 후 적용하지 않음(이유).

측정 도구 (`H:/ca-bench`): `rule_prec.py` 분류별 정답 적중표 · `tier_eval.py` 후보만으로 채점하는 가정 평가 · `rank_eval.py` 정답이 대기열 몇 번째인지.

## 가. 검토 대기열 줄이기 · 순위

| # | 항목 | 출처 | 상태 | 측정 |
|---|---|---|---|---|
| A1 | 근거 없는 진입점별 기본 인가 확인을 목록(`authz_inventory.json`)으로 분리 | 자체 측정 | [~] | 후보 -20%, 정답 손실 0 |
| A2 | 근거 약한 분류를 `candidates_low.json` 으로 (동시성 추정, 영향 낮은 유형, 설정 위생, 이웃 비교뿐인 인가 의심) | 자체 측정 | [~] | A1 포함 -30~40%, 정답 손실 0 (동시성·설정 위생은 정답표에 유형이 없어 미측정) |
| A3 | 같은 함수·같은 유형 후보 묶기 (`also`) | AIxCC 4위·6위 팀 중복 제거, Kremenek 상관 순위 | [~] | -7~11%, 정답 손실 0 |
| A4 | 통계 순위: 저장소 안에서 드물게 걸리는 규칙을 앞에 | z-ranking (Kremenek & Engler) | [~] | 상위 5건 안 정답: cve2 22→42/53, cve3 6→10/14, cve4 6→8/11 |
| A5 | 구조 근거 탐지(형제와 다른 권한 검사 누락 등)를 맨 앞에 | RoleCast 계열 | [~] | A4 에 포함 |
| A6 | 저장소 안 빈발 규칙을 잘라내기 | z-ranking 꼬리 자르기 | [-] | cve3·cve4 에서 정답 1건씩 손실 → 순위로만 사용 |
| A7 | "호출자 없음"을 통째로/부분으로 뒤로 미루기 | 도달성 필터 | [-] | 어떤 하위 묶음도 정답 손실 (Team Atlanta 도 삭제 대신 등급만 씀) |
| A8 | 여러 신호 가중 합산 점수 (도달성 등급·드묾·diff·변형 일치) | Shellphish·Lacrosse | [~] | 검토 순서(`review_rank`)가 구조 근거·저장소 내 드묾·심각도·입력원·우선순위·점수를 차례로 쓰는 다중 신호 정렬. 가중 합산은 하지 않음 — `rank_eval.py` 로 변형 10여 개를 비교했고, 같은 세 세트에 가중치를 더 맞추면 과적합. cve5·cve6 에서 재확인 필요 |
| A9 | 호출자 없는 함수의 매개변수 입력원을 표시하고, 매개변수·외부 입력에서 온 값을 필드·출처 미확인 값보다 앞에 | CodeQL "library input" | [~] | 평균 순위 소폭 개선 (cve3 10.9→9.8, cve4 17.1→15.4), 상위 5건 수는 같음 |
| A10 | 과거 이력으로 규칙 범주 가중 (고쳐진 경고 비율) | Kim & Ernst 2007 | [-] | 적용 안 함: 입력이 소스 스냅샷이라 git 이력이 보장되지 않음 (벤치 체크아웃도 얕은 복제) |

## 나. 탐지 정밀도 · 재현율

| # | 항목 | 출처 | 상태 | 비고 |
|---|---|---|---|---|
| B1 | 상수·비공격자 인자 sink 제외 | Team Atlanta §5.5.1 | [x] | 기존 구현. 점검: cve2 결과 5,429건 중 인자가 전부 상수인 것 0건 |
| B2 | 도달성은 삭제가 아닌 등급 (강한/약한 간선) | Team Atlanta §9.1 | [x] | 기존 판정·신뢰도. 간선 종류별 등급을 순위에 반영하는 것은 A8 |
| B3 | 변경분(diff) 범위 분석 | Theori, Team Atlanta, Facebook | [x] | 기존 delta 모드 |
| B4 | 형제 일관성으로 권한 검사 누락 탐지 | RoleCast | [x] | 기존 구조 규칙 (cve2 에 과적합된 부분 있음 — 다른 세트 기여 1건) |
| B5 | 프로토타입 오염 객체 조회 패턴 | ObjLupAnsys, ODGen | [x] | 기존 js-proto-* |
| B6 | 과거 CVE 패치 서명으로 변형 찾기 (취약 서명 일치 + 패치 서명 불일치) | VUDDY, MVP | [~] | `clones.py` + 서명 252개(cve2~4 패치에서: JS/TS 100, Python 98, PHP 26, Java 18, Go 10). 필수 취약 줄 전부 포함 + 패치 줄 없음 + 유사도 0.5. 자기 일치 252/252, 자기 패치본 불일치 252/252. 다른 저장소 23개 교차 검사: 오탐 0, 실제 포크 복제 1쌍(tinypool↔piscina). **cve2~4 에서는 출처 함수에 걸리므로(암기) 벤치는 `CA_CLONE_SIGS=off` 로 돌릴 것.** 재현율은 표본이 1쌍뿐이라 알 수 없음. 추가만 있는 패치 155개는 서명 불가 |
| B7 | 보안 패치 주변 불완전 수정 탐지 | Li & Paxson | [-] | 적용 안 함: A10 과 같은 이유 (git 이력 필요) |
| B8 | API 반환값·인자 검사의 다수결 일탈 | Engler, APISan, Crix | [~] | C/C++: 저장소 안에서 10곳 이상이 반환값을 쓰는 함수를 1~2곳(10% 이하)만 버릴 때 보고 (`c-deviant-unchecked-return`). 픽스처로만 확인 — 실제 C 저장소에서의 오탐률은 미측정. 인자 검사 일탈은 미착수 |
| B9 | 흐름 동시 출현으로 taint 명세 추론 | Seldon, Merlin | [-] | 적용 안 함: 수천 저장소 규모의 말뭉치가 있어야 추론이 됨. 저장소 하나 안에서는 래퍼 후보(`wrapper_candidates.csv`)가 같은 역할 |
| B10 | taint 종류별 sanitizer (SQL 이스케이프는 XSS 를 못 막음) | Psalm | [x] | 기존 구현 (sanitizer 마다 막는 범주 지정). 점검 중 Go `filepath.Clean` 을 검증으로 잘못 보던 것 발견 → 루트를 붙인 관용구만 인정하도록 수정 [~] |
| B11 | 할당·복사 전 정수 오버플로 (C/C++) | KINT | [~] | `c-alloc-mul` (입력에서 온 곱셈 크기, 외부 입력 확인 시에만) |
| B12 | 조건 지배(가드) 인식 규칙 | Joern CPG | [x] | 기존 `_guarded` — 부분 |
| B13 | Java 역직렬화 가젯 체인 탐색 | Tabby | [-] | 적용 안 함: 가젯 체인은 의존성 jar 의 바이트코드가 있어야 의미가 있음 — 소스만 받는 분석기 범위 밖 |
| B14 | 취약 의존성의 심벌 단위 도달성 | govulncheck | [-] | 적용 안 함: 심벌 단위 취약점 DB 가 Go(govulncheck) 외에는 없고, 오프라인 분석기에 권고 DB 를 싣는 것은 범위 밖 |

## 다. 언어 지원

| # | 항목 | 상태 | 비고 |
|---|---|---|---|
| C1 | C/C++ 추출기 + 명령 실행·포맷 문자열·오버플로·해제 후 사용 | [~] | 실제 C 취약점 대조는 아직 없음 (노이즈만 확인: 440개 파일에서 후보 2건) |
| C2 | 셸·PowerShell·배치 스크립트 | [~] | |
| C3 | 바이너리(ELF·PE·Mach-O) 보호 기법·위험 임포트·내장 비밀 | [~] | 바이너리당 요약 1건 |
| C4 | Go: 바인딩된 쿼리 빌더·json/xml Unmarshal·filepath.Clean 오탐 제거, Location 헤더·LDAP 필터·net.Dial·GORM 조각(이어 붙임/Sprintf) 추가 | [~] | 세 세트에서 Go 후보 약 1,000건 중 정답 1건이었음 |
| C5 | PHP·Java·Go·C/C++ 중심 CVE 검증 세트 | [ ] | 기존 세트는 JS·Python 비중이 큼 (cve2~5 의 Java 25건, PHP 35건, Go 20건, C/C++ 0건) |

## 라. 2차 조사 결과 (각 팀 공개 저장소·논문 원문 확인)

AIxCC 팀 가운데 정적 분석만으로 후보를 거른 곳은 없었다. Shellphish 만 비AI 함수 순위기(CodeSwipe: 신호별 가중치의 단순 합)를 두었고,
Theori 의 비AI 필터는 "저장소 밖 파일 제외" 하나뿐, Trail of Bits·42-b3yond-6ug 는 정적 후보 단계가 없다. Lacrosse 는 공개 자료 없음.

| # | 항목 | 출처 | 상태 | 비고 |
|---|---|---|---|---|
| D1 | 신호별 가중치 합산 점수, 테스트 경로는 0점 | Shellphish CodeSwipe | [-] | 테스트·예제 경로를 뒤로 미루는 변형을 재 봤으나 개선 없음(cve4 는 악화). A4 의 드묾 순위가 대신함 |
| D2 | 규칙 가중치를 심각도가 아니라 노이즈로 정함 (로그 인젝션 0.5 등) | CodeSwipe | [~] | A4 가 저장소별 통계로 같은 일을 함. 로그 인젝션은 이미 최하위 |
| D3 | 한 함수에서 같은 규칙은 한 번만 | CodeSwipe | [~] | A3 |
| D4 | 변경분 분석 시 기준 리비전 결과를 빼기 | CodeSwipe | [x] | 기존 delta 모드 (new/gone) |
| D5 | 경계 diff: 변경으로 새로 도달 가능해진 함수·sink 에 가중 | Shellphish DiffGuy | [~] | 회차 비교에서 코드는 같아도 도달 불가→외부 도달, 인증 필요→공개로 바뀐 후보를 '변경'으로 올리고 이유(`delta_reason`)를 붙임. 단위 테스트만 — 실제 커밋 쌍으로는 미검증 |
| D6 | C 구조 후보: `i <= sizeof(arr)` 한 칸 넘침, 고정 스택 배열을 루프에서 인덱싱, 할당 후 루프 | Shellphish | [~] | `i <= sizeof(지역 배열)` 반복 조건만 적용 (c-loop-le-sizeof). 나머지 둘은 근거 수치가 없고 그쪽 가중치도 낮아 보류 |
| D7 | Java sink 보강: 정규식 주입(String.matches/replaceAll/split), 네이티브 라이브러리 로드, EL 주입(Validator·buildConstraintViolationWithTemplate·ExpressionFactory), new BigDecimal, Socket.connect, Files.lines/createTemp/readSymbolicLink, FileChannel.open, executeLargeUpdate/executeBatch, createNativeQuery, SAXParser.parse, Context.lookupLink, readUnshared | Team Atlanta sink 목록 | [~] | 대조 결과 59개 변형 중 대부분 이미 있음. 빠진 소켓 주소(InetSocketAddress/Socket)·Batik 입력 추가. new BigDecimal 은 영향 낮아 제외 |
| D8 | 호출 그래프 간선 복구: 메서드 참조 인자, 추상 메서드→하위 구현, C 구조체 필드 함수 포인터 | Team Atlanta | [x] | Java 는 기존 해석기가 이미 처리 (메서드 참조·람다·인터페이스 구현으로 이어지는 흐름을 픽스처로 확인). C 구조체 필드 함수 포인터는 미지원 |
| D9 | 저장소 밖(벤더) 파일 결과 제외 | Theori | [x] | 기존 (node_modules·vendor 등 제외) |
| D10 | 웹 메서드의 권한 검사 누락 (전이 호출에 checkPermission 없음) | Jenkins 보안 팩 | [x] | 기존 jenkins-stapler-missing-permission (세 세트에서 13건 중 13건 정답) |
| D11 | 민감 연산(필드 접근 집합) 앞의 검사 함수 규칙 추론 | AutoISES | [-] | 적용 안 함: 형제 진입점·같은 헬퍼 호출 비교(B4, 헬퍼 인가 일탈)가 같은 신호를 이미 냄. 필드 접근 집합 단위로 넓히면 근거 약한 인가 의심이 늘어남 — 그 부류는 이번에 저우선으로 내린 것 |
| D12 | 이웃 함수와 조건식 비교로 빠진 검사 찾기 | Chucky | [~] | Java 는 기존 `_deviant_guard_sinks`(같은 형태의 공개 메서드 중 가드 누락)가 대응. 다른 언어·조건식 단위 비교는 미구현 |
| D13 | 같은 인터페이스 구현들의 경로 조건 히스토그램 일탈 | Juxta | [-] | 적용 안 함: 원 논문 오탐률 83%. 정확도 우선 원칙에 맞지 않음 |
| D14 | PHP: SQL 스키마·WHERE 절로 소유권 검사 누락(IDOR) 찾기 | BolaRay | [~] | 축소판 구현 (`php-missing-owner-check`): 저장소 안에서 소유자 열로 거르는 테이블을 요청 id 만으로 읽기·수정·삭제하는 진입점. 전에는 이 유형을 전혀 못 잡았음(픽스처로 확인). 한계: 진입 함수 안의 SQL 문자열만 — 모델·ORM 을 거치면 못 봄, 스키마(.sql) 파일 미사용. 실제 저장소 오탐률 미측정 |
| D15 | Java: 사용자 소유 테이블 추론 + 소유자 검사 누락 | MOCGuard | [~] | 식별자만으로 조회·삭제하는 Spring 진입점은 기존 인가 분석이 이미 잡음(픽스처 확인). 소유자를 조건에 넣은 파생 질의(`findByIdAndOwner`)를 오탐으로 잡던 것을 고침. 테이블 소유 추론(엔티티 필드 기반)은 미구현 |
| D16 | 라이브러리 입력원: 매개변수 이름이 cmd/command 면 명령 sink 에서 제외 | CodeQL | [~] | D17 과 합쳐 구현: 호출자 없는 함수 + 이름이 cmd/command/code/template 류 → 저우선. 가정 평가 정답 손실 0, 후보 -30~60 |
| D17 | 매개변수 이름이 그 sink 에 "당연한" 이름이면 뒤로 (code: fn/callback, path: file/path) | Fluffy | [~] | 명령·코드·템플릿에만 적용 (경로는 제외) |
| D18 | 입력원 종류 태그(원격/파일/환경변수/DB)와 기본값 원격만 | CodeQL threat model | [~] | 입력원이 명령행 인자·환경변수뿐인 흐름은 저우선 (C/C++·셸 제외). 가정 평가: 세 세트 정답 손실 0, 후보 −74. 파일·DB 입력원 태그는 미착수 |
| D19 | sink 추론 | InspectJS | [-] | 핵심이 기계학습 |
| D20 | 취약 코드 클론: 필수 취약 줄 포함 + 패치 줄 없음 + 유사도 0.5 | MOVERY | [~] | B6 에 포함 (필수 줄 + 패치 줄 + 유사도 0.5) |
| D21 | 쓰이지 않는 재사용 함수의 CVE 는 제외 | V1SCAN | [-] | 적용 안 함: B14 와 같은 이유 |
| D22 | 클론 단계 필터 (5줄 미만 제외 → 토큰 Jaccard → AST 유사도 → 패치 줄) | FIRE | [~] | B6 에 포함 (5줄 미만 제외 → 토큰 Jaccard 0.4 → 줄 유사도). AST 유사도 단계는 생략 — 식별자를 추상화하지 않는 정확 일치라 필요 없었음 |
| D23 | 취약점 유발 커밋 찾기 | V-SZZ | [-] | 스냅샷 분석에는 쓸 곳이 없음 |
| D24 | 이력 기반 "실행 가능 경고" 특징 | Golden features | [-] | 원 결과가 데이터 누출이었음 (누출 제거 시 F1 0.31) → A10 도 같은 이유로 보류 |
| D25 | 키워드식 C 스캐너의 한계 (Flawfinder 경고의 76% 무관) | 측정 논문 | [x] | 반영: C 규칙은 문맥 확인된 것만 |
| D26 | 키워드 규칙의 Node.js 정밀도 0.1% | 측정 논문 | [x] | 반영: 값 추적 없는 규칙은 뒤로 |
| D27 | Go: AST 만 보는 규칙(셸 호출·파일 열기)은 입력원 확인 시에만 | gosec, golangci-lint 기본 제외 | [x] | go-file 은 입력원 필수, go-exec 는 상수 명령 제외 |
| D28 | PHP 문맥 규칙: 따옴표 이스케이프는 따옴표 없는 SQL 자리에서 무효 / ENT_QUOTES 없는 htmlspecialchars 는 작은따옴표 속성에서 무효 / href·이벤트 속성에서는 엔티티 인코딩 무효 | RIPS | [~] | URL 속성(href/src/action)에 요청 값을 HTML 이스케이프만 해서 출력 → 추가(php-url-attr-escaped). 따옴표 없는 SQL 자리는 기존 ESCAPE_ONLY. ENT_QUOTES 는 PHP 8.1 부터 기본값이라 제외 |
| D29 | 앱 단위 "빠진 보호" 1건씩 (CSRF·보안 헤더·요청 제한) | njsscan | [-] | 적용 안 함: 명시적으로 끈 보호(helmet 옵션 false 등)는 이미 탐지. '없음' 을 앱 단위로 보고하는 것은 정답 세트로 측정할 수 없고 검토 비용만 늘림 (정확도 우선 원칙) |
| D30 | 원격·무인증·코드 실행 유형 우선 | EPSS | [~] | A4 의 심각도 단계가 대응 |
| D31 | 언어별 권고 분포로 규칙 우선순위: Go 는 인가(약 28%)·DoS, PHP 는 XSS 31%·SQLi·CSRF·인가, Java 는 XSS·역직렬화·인가·XXE, npm 은 XSS·경로·프로토타입 오염 | GitHub 권고 DB 집계 | [~] | PHP: WordPress AJAX 처리기의 권한 확인 누락 탐지 추가(wp-ajax-missing-capability), CMS 권한 함수(current_user_can·authorise·require_capability 등)를 인가 분석이 인식하게 함 — 전에는 전혀 몰랐음. 권한 확인을 한 줄마다 후보를 내던 규칙 제거. Go 인가·DoS, Java 는 미착수 |
| D32 | 바이너리: RPATH/RUNPATH, FORTIFY 비율 | checksec | [~] | RPATH/RUNPATH 상대·임시 경로 추가 (합성 테스트 없음 — 테스트 ELF 생성기가 동적 문자열을 못 만듦). FORTIFY 는 기존 |
| D33 | 바이너리 임포트 동시 출현: srand+rand+time, access+open, chroot(chdir 없음), setuid 계열+system | cwe_checker | [~] | setuid 계열+system/popen, chroot(chdir 없음) 추가. srand+rand, access+open 은 너무 흔해 제외 |
| D34 | 바이너리 메모리 오류 검사 (디스어셈블 필요) | cwe_checker, BinAbsInspector | [-] | 명령어 해석기가 필요 — 순수 헤더 파싱 범위를 넘음. 필요 시 외부 도구 결과(SARIF) 가져오기로 |
| D35 | C 소스: 권한 내리기 호출(setuid/setgid/chroot 등) 반환값 무시 | cwe_checker CWE-252 목록 | [~] | c-priv-drop-unchecked (결과를 버린 문장일 때만) |

확인하지 못한 것: MACE(원문 접근 불가), Lacrosse(공개 자료 없음), FindSecBugs 탐지기별 오탐률, clang-analyzer 검사기별 오탐률, Progpilot/Phan.

## 마. cve6 미탐 분석·언어별 픽스처에서 나온 것 (dev70, 전체 실행 전)

cve6 은 이 항목들을 만들 때 미탐 사례를 읽었으므로, 아래 E3·E4 가 잡는 두 CVE(65482, 129235)는 더 이상 '본 적 없는' 사례가 아니다.

| # | 항목 | 근거 | 상태 | 비고 |
|---|---|---|---|---|
| E1 | NoSQL 주입: 입력원이 경로 매개변수뿐이면 저우선 | Express 라우터는 항상 문자열 | [~] | 가정 평가 손실 0 (후보 −3) |
| E2 | SQL 조건 문자열의 소유자 열 + 로그인 사용자 값 → 소유자 범위 제한으로 인정 (Go `uid := …` 지역 변수 포함) | gin+gorm 픽스처의 오탐 | [~] | `owner_frameworks_test.py` (Go·Node·Laravel) |
| E3 | 라이브러리 공개 메서드가 매개변수를 보호 설정 없는 XML 파서로 파싱 → 호출 경로가 없어도 후보 | XDocReport CVE-2025-65482 | [~] | 기존 산출물 기준 추가 후보: cve2 +2, cve3 +1, cve4 +4, cve6 +14 (추정) |
| E4 | 조건문 안에서만 살균한 재대입을 '살균됨' 으로 보던 버그 (사용 위치가 함수 최상위일 때) | Kubeshark CVE-2026-129235 | [~] | Go·Python·JS 공통. 후보가 늘 수 있음 — 전체 실행으로 확인 필요 |

분석했지만 손대지 않은 미탐: 검증 함수 자체의 논리 결함(TYPO3 sanitizeLocalUrl, SAML2 서명 검증, croc 덮어쓰기 확인, OpenFGA 시간 초과), 이미 부분 방어가 있는 역직렬화·XXE(Karaf, AssertJ), 식별자를 그대로 SQL 에 넣는 질의 빌더(Flight — 거의 모든 빌더가 그렇게 생겨 오탐이 큼).
