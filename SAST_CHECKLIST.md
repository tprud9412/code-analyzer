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
| A8 | 여러 신호 가중 합산 점수 (도달성 등급·드묾·diff·변형 일치) | Shellphish·Lacrosse | [ ] | A4 위에 신호 추가하며 `rank_eval.py` 로 맞춤 |
| A9 | 호출자 없는 함수의 매개변수 입력원을 표시하고, 매개변수·외부 입력에서 온 값을 필드·출처 미확인 값보다 앞에 | CodeQL "library input" | [~] | 평균 순위 소폭 개선 (cve3 10.9→9.8, cve4 17.1→15.4), 상위 5건 수는 같음 |
| A10 | 과거 이력으로 규칙 범주 가중 (고쳐진 경고 비율) | Kim & Ernst 2007 | [ ] | git 이력 필요 |

## 나. 탐지 정밀도 · 재현율

| # | 항목 | 출처 | 상태 | 비고 |
|---|---|---|---|---|
| B1 | 상수·비공격자 인자 sink 제외 | Team Atlanta §5.5.1 | [x] | 기존 구현. 점검: cve2 결과 5,429건 중 인자가 전부 상수인 것 0건 |
| B2 | 도달성은 삭제가 아닌 등급 (강한/약한 간선) | Team Atlanta §9.1 | [x] | 기존 판정·신뢰도. 간선 종류별 등급을 순위에 반영하는 것은 A8 |
| B3 | 변경분(diff) 범위 분석 | Theori, Team Atlanta, Facebook | [x] | 기존 delta 모드 |
| B4 | 형제 일관성으로 권한 검사 누락 탐지 | RoleCast | [x] | 기존 구조 규칙 (cve2 에 과적합된 부분 있음 — 다른 세트 기여 1건) |
| B5 | 프로토타입 오염 객체 조회 패턴 | ObjLupAnsys, ODGen | [x] | 기존 js-proto-* |
| B6 | 과거 CVE 패치 서명으로 변형 찾기 (취약 서명 일치 + 패치 서명 불일치) | VUDDY, MVP | [ ] | 패치 말뭉치 필요 — cve2~5 정답 커밋으로 시작 가능 |
| B7 | 보안 패치 주변 불완전 수정 탐지 | Li & Paxson | [ ] | git 이력 필요 |
| B8 | API 반환값·인자 검사의 다수결 일탈 | Engler, APISan, Crix | [ ] | C/C++ 에 우선 |
| B9 | 흐름 동시 출현으로 taint 명세 추론 | Seldon, Merlin | [ ] | 래퍼 후보(`wrapper_candidates.csv`)가 일부 대응 |
| B10 | taint 종류별 sanitizer (SQL 이스케이프는 XSS 를 못 막음) | Psalm | [x] | 기존 구현 (sanitizer 마다 막는 범주 지정). 점검 중 Go `filepath.Clean` 을 검증으로 잘못 보던 것 발견 → 루트를 붙인 관용구만 인정하도록 수정 [~] |
| B11 | 할당·복사 전 정수 오버플로 (C/C++) | KINT | [~] | `c-alloc-mul` (입력에서 온 곱셈 크기, 외부 입력 확인 시에만) |
| B12 | 조건 지배(가드) 인식 규칙 | Joern CPG | [x] | 기존 `_guarded` — 부분 |
| B13 | Java 역직렬화 가젯 체인 탐색 | Tabby | [ ] | 의존성 jar 필요 — 소스만으로는 제한적 |
| B14 | 취약 의존성의 심벌 단위 도달성 | govulncheck | [ ] | |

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
| D5 | 경계 diff: 변경으로 새로 도달 가능해진 함수·sink 에 가중 | Shellphish DiffGuy | [ ] | delta 모드 확장 |
| D6 | C 구조 후보: `i <= sizeof(arr)` 한 칸 넘침, 고정 스택 배열을 루프에서 인덱싱, 할당 후 루프 | Shellphish | [~] | `i <= sizeof(지역 배열)` 반복 조건만 적용 (c-loop-le-sizeof). 나머지 둘은 근거 수치가 없고 그쪽 가중치도 낮아 보류 |
| D7 | Java sink 보강: 정규식 주입(String.matches/replaceAll/split), 네이티브 라이브러리 로드, EL 주입(Validator·buildConstraintViolationWithTemplate·ExpressionFactory), new BigDecimal, Socket.connect, Files.lines/createTemp/readSymbolicLink, FileChannel.open, executeLargeUpdate/executeBatch, createNativeQuery, SAXParser.parse, Context.lookupLink, readUnshared | Team Atlanta sink 목록 | [~] | 대조 결과 59개 변형 중 대부분 이미 있음. 빠진 소켓 주소(InetSocketAddress/Socket)·Batik 입력 추가. new BigDecimal 은 영향 낮아 제외 |
| D8 | 호출 그래프 간선 복구: 메서드 참조 인자, 추상 메서드→하위 구현, C 구조체 필드 함수 포인터 | Team Atlanta | [x] | Java 는 기존 해석기가 이미 처리 (메서드 참조·람다·인터페이스 구현으로 이어지는 흐름을 픽스처로 확인). C 구조체 필드 함수 포인터는 미지원 |
| D9 | 저장소 밖(벤더) 파일 결과 제외 | Theori | [x] | 기존 (node_modules·vendor 등 제외) |
| D10 | 웹 메서드의 권한 검사 누락 (전이 호출에 checkPermission 없음) | Jenkins 보안 팩 | [x] | 기존 jenkins-stapler-missing-permission (세 세트에서 13건 중 13건 정답) |
| D11 | 민감 연산(필드 접근 집합) 앞의 검사 함수 규칙 추론 | AutoISES | [ ] | 큼 — B4 가 일부 대응 |
| D12 | 이웃 함수와 조건식 비교로 빠진 검사 찾기 | Chucky | [ ] | |
| D13 | 같은 인터페이스 구현들의 경로 조건 히스토그램 일탈 | Juxta | [ ] | 큼. 원 논문 오탐률 83% (상위에 정탐 집중) |
| D14 | PHP: SQL 스키마·WHERE 절로 소유권 검사 누락(IDOR) 찾기 | BolaRay | [ ] | 큼. 정탐 193 / 오탐 54 |
| D15 | Java: 사용자 소유 테이블 추론 + 소유자 검사 누락 | MOCGuard | [ ] | 큼 |
| D16 | 라이브러리 입력원: 매개변수 이름이 cmd/command 면 명령 sink 에서 제외 | CodeQL | [~] | D17 과 합쳐 구현: 호출자 없는 함수 + 이름이 cmd/command/code/template 류 → 저우선. 가정 평가 정답 손실 0, 후보 -30~60 |
| D17 | 매개변수 이름이 그 sink 에 "당연한" 이름이면 뒤로 (code: fn/callback, path: file/path) | Fluffy | [~] | 명령·코드·템플릿에만 적용 (경로는 제외) |
| D18 | 입력원 종류 태그(원격/파일/환경변수/DB)와 기본값 원격만 | CodeQL threat model | [ ] | |
| D19 | sink 추론 | InspectJS | [-] | 핵심이 기계학습 |
| D20 | 취약 코드 클론: 필수 취약 줄 포함 + 패치 줄 없음 + 유사도 0.5 | MOVERY | [ ] | B6 과 같이. 정밀도·재현율 96% |
| D21 | 쓰이지 않는 재사용 함수의 CVE 는 제외 | V1SCAN | [ ] | B14 와 같이 |
| D22 | 클론 단계 필터 (5줄 미만 제외 → 토큰 Jaccard → AST 유사도 → 패치 줄) | FIRE | [ ] | B6 과 같이 |
| D23 | 취약점 유발 커밋 찾기 | V-SZZ | [-] | 스냅샷 분석에는 쓸 곳이 없음 |
| D24 | 이력 기반 "실행 가능 경고" 특징 | Golden features | [-] | 원 결과가 데이터 누출이었음 (누출 제거 시 F1 0.31) → A10 도 같은 이유로 보류 |
| D25 | 키워드식 C 스캐너의 한계 (Flawfinder 경고의 76% 무관) | 측정 논문 | [x] | 반영: C 규칙은 문맥 확인된 것만 |
| D26 | 키워드 규칙의 Node.js 정밀도 0.1% | 측정 논문 | [x] | 반영: 값 추적 없는 규칙은 뒤로 |
| D27 | Go: AST 만 보는 규칙(셸 호출·파일 열기)은 입력원 확인 시에만 | gosec, golangci-lint 기본 제외 | [x] | go-file 은 입력원 필수, go-exec 는 상수 명령 제외 |
| D28 | PHP 문맥 규칙: 따옴표 이스케이프는 따옴표 없는 SQL 자리에서 무효 / ENT_QUOTES 없는 htmlspecialchars 는 작은따옴표 속성에서 무효 / href·이벤트 속성에서는 엔티티 인코딩 무효 | RIPS | [~] | URL 속성(href/src/action)에 요청 값을 HTML 이스케이프만 해서 출력 → 추가(php-url-attr-escaped). 따옴표 없는 SQL 자리는 기존 ESCAPE_ONLY. ENT_QUOTES 는 PHP 8.1 부터 기본값이라 제외 |
| D29 | 앱 단위 "빠진 보호" 1건씩 (CSRF·보안 헤더·요청 제한) | njsscan | [ ] | 저우선 파일로 |
| D30 | 원격·무인증·코드 실행 유형 우선 | EPSS | [~] | A4 의 심각도 단계가 대응 |
| D31 | 언어별 권고 분포로 규칙 우선순위: Go 는 인가(약 28%)·DoS, PHP 는 XSS 31%·SQLi·CSRF·인가, Java 는 XSS·역직렬화·인가·XXE, npm 은 XSS·경로·프로토타입 오염 | GitHub 권고 DB 집계 | [~] | PHP: WordPress AJAX 처리기의 권한 확인 누락 탐지 추가(wp-ajax-missing-capability), CMS 권한 함수(current_user_can·authorise·require_capability 등)를 인가 분석이 인식하게 함 — 전에는 전혀 몰랐음. 권한 확인을 한 줄마다 후보를 내던 규칙 제거. Go 인가·DoS, Java 는 미착수 |
| D32 | 바이너리: RPATH/RUNPATH, FORTIFY 비율 | checksec | [~] | RPATH/RUNPATH 상대·임시 경로 추가 (합성 테스트 없음 — 테스트 ELF 생성기가 동적 문자열을 못 만듦). FORTIFY 는 기존 |
| D33 | 바이너리 임포트 동시 출현: srand+rand+time, access+open, chroot(chdir 없음), setuid 계열+system | cwe_checker | [~] | setuid 계열+system/popen, chroot(chdir 없음) 추가. srand+rand, access+open 은 너무 흔해 제외 |
| D34 | 바이너리 메모리 오류 검사 (디스어셈블 필요) | cwe_checker, BinAbsInspector | [-] | 명령어 해석기가 필요 — 순수 헤더 파싱 범위를 넘음. 필요 시 외부 도구 결과(SARIF) 가져오기로 |
| D35 | C 소스: 권한 내리기 호출(setuid/setgid/chroot 등) 반환값 무시 | cwe_checker CWE-252 목록 | [~] | c-priv-drop-unchecked (결과를 버린 문장일 때만) |

확인하지 못한 것: MACE(원문 접근 불가), Lacrosse(공개 자료 없음), FindSecBugs 탐지기별 오탐률, clang-analyzer 검사기별 오탐률, Progpilot/Phan.
