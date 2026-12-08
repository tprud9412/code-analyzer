# code-analyzer 작업 인수인계 (2026-12-08)

정적 분석기(code-analyzer) 고도화 작업을 다른 PC 에서 이어 가기 위한 문서.
이 PC 는 동적 점검 도구 작업으로 전환한다.

---

## 1. 지금 상태 요약

| 항목 | 값 |
|---|---|
| 최신 커밋 | 이 문서를 포함한 커밋 (`git log -1`) |
| 검증 완료 버전 | `f39f6ec` (dev34) — cve2 61건 엄격 일치 **22/61**, 회귀 12종 전부 동일 |
| 검증 중이던 버전 | 이 커밋의 `graph.py` (dev35, Jenkins Stapler 규칙 확장) — **cve2 전체·회귀 미완료** |
| cve2 점수 추이 | c0 9 → d30 15 → d31 18 → d32 20 → d34 22 (/61) |

**dev35 변경 (검증 필요)**: `_stapler_perm_sinks`
- 도우미 추적을 같은 클래스 → 저장소 전체(이름이 유일한 Java 메서드) 2단계까지 확장
- 전역 설정 조회(`_ST_CFG`: GlobalConfiguration, `XxxConfiguration.get()`, getDescriptorByType, ExtensionList.lookup,
  `new XDescriptor().getX`)를 민감 작업으로 추가
- 소규모 확인: CVE-2026-57299 / 57286 / 57285 pre 탐지, post 깨끗. 57300 은 미탐(아래 참고)
- **이어 할 일**: cve2 전체(d35)와 회귀 12종을 돌려 22/61 이상이고 회귀 동일인지 확인. 떨어지면 이 변경만 되돌린다.

---

## 2. 이번 작업에서 추가한 규칙 (커밋별)

| 커밋 | 규칙 (rule id) | 근거 |
|---|---|---|
| 3dda075 | `js-proto-lookup-target`, `jenkins-stapler-missing-permission`, 비동기 권한 검사 미-await, stored SQLi/CMDi(2차 인젝션) | ObjLupAnsys (CCS'21), Jenkins 보안 지침, no-misused-promises |
| cffb3cf | `js-proto-nested-assign` 외 PP 쓰기 확장 (`(x as T)` 제거, `Object.assign(X,{[k]:v})`, 같은 파일 도우미 가드, test-e2e 디렉터리 제외) | CodeQL prototype-polluting-assignment |
| 4066642 | `optional-signature-check` (서명이 있을 때만 검증, 없으면 통과 — fail-open), `sibling-missing-authz` (같은 클래스 형제 메서드 대부분은 권한 검사, 혼자 없음) | CWE-347, Engler et al. SOSP'01 "Bugs as Deviant Behavior" |
| f39f6ec | `empty-list-authz-bypass` (목록 항목별 권한 검사 → 빈 목록이면 공허하게 통과 + 필터도 빠짐), sibling 규칙 보강 (항목별 has*Privilege 필터·최상위 ctx 위임 검사를 가드로 인정, 한 분기에만 있는 검사는 '지배하지 않음'으로 보고) | CWE-863, 가드 지배(dominance) |
| (이 커밋) | Stapler 규칙 저장소 전체 2단계 도우미 + 전역 설정 조회 | Jenkins 권고 "설정된 X 목록 열거" 유형 |

---

## 3. 다른 PC 준비

### 3.1 저장소
```bash
git clone https://github.com/tprud9412/code-analyzer.git
cd code-analyzer
sh install.sh            # Windows: install.ps1
.venv/bin/python tests/e2e.py
```

### 3.2 AI 키 (선택)
- 키는 **절대 git 에 올리지 않는다.** `~/.code-analyzer/settings.env` 에만 둔다 (새 PC 에서 직접 다시 입력).
- pre-commit 훅이 키 패턴을 막는다. `--no-verify` 금지.

### 3.3 벤치 작업 폴더 (`ca-bench`)
벤치 데이터는 저장소 밖 별도 폴더에 둔다 (예전 경로: `C:\Users\B-USER\ca-bench`). `%TEMP%` 아래는 자동 정리로 망가지니 쓰지 않는다.

**저장소에 넣은 것** (`bench/`, 공개 CVE 기반이라 커밋 가능):
- `run_cve2.sh` — cve2 61건 pre/post 분석 + 채점 (중단 후 재실행하면 이어서 함)
- `eval_cve2.py` — 엄격 채점 (후보 줄이 정답 함수 범위 안 / 함수 이름 일치 / hunk 근처)
- `t1.sh`, `t1_sum.py` — CVE 몇 건만 빠르게 pre/post 분석해서 특정 규칙 결과만 출력
- `cve2_collect*.py`, `cve2_size.py`, `cve2_meta.py`, `cve2_fetch.py`, `cve2_truth_build.py`, `mk_cve2_truth.py` — cve2 데이터 수집·정답 생성 (gh CLI 필요)
- `cve2/truth.json`, `cve2/sized.json` — 정답표
- `score_cmp2.sh` — 회귀 12종 비교 실행기
- `eval_strict.py`, `owasp_score.py` — 공개 벤치(Juliet r10, vulnerable-node seeds, OWASP Benchmark) 채점

**저장소에 넣지 않은 것 (직접 복사 필요)**:
- `real`, `real2` … `real8` 벤치 소스와 채점기 `eval_real.py`, `eval_r2.py` … `eval_r8.py` — 내부 코드/경로가 들어 있을 수 있어 git 에 올리지 않음
- `r10`, `vnseed`, `owasp/`, `ext/` (공개 벤치 데이터), `cve2/pre`, `cve2/post` (CVE 소스 체크아웃 — `cve2_fetch.py` 로 다시 받을 수 있음)
- `ca_push` (회귀 기준본 = 비교 기준 분석기 사본), `venv`

복사하지 말 것: `bench_out/` (결과물, 수백 GB 까지 쌓임), `ca_dev*` (개발 사본), `tmp_t1/`.

스크립트 맨 위의 경로 변수(`S=`, `PYBASE=`, `V=`)를 새 PC 경로로 바꾼다.

---

## 4. 작업 절차 (반복)

1. 미탐 CVE 의 정답(`cve2/truth.json`)과 pre/post 코드를 읽고, **논문·공식 룰셋 근거가 있는 일반 규칙**을 만든다. 벤치 채점기 특성에 맞춘 꼼수 금지.
2. 실행 중인 벤치가 쓰는 사본은 건드리지 않는다. 새 사본 `ca_devNN` 을 만들어 거기에 `graph.py` 를 복사.
3. 빠른 확인: `CA=<ca-bench>/ca_devNN RULES=<규칙 일부 이름> sh t1.sh CVE-...` → pre 탐지 / post 깨끗 확인.
4. 전체: `CA=<ca-bench>/ca_devNN sh run_cve2.sh dNN` → `c2_dNN.txt` (cp949: `iconv -f cp949 -t utf-8`) 를 이전 결과와 diff.
   - 분석 로그에 `[graph] 함수 0 /` 이 있으면 메모리 부족으로 추출 실패한 것 → 그 part 를 지우고 다시 실행.
5. 회귀: `NOBASE=1 DEV=ca_devNN sh score_cmp2.sh > regNN.txt` → 12종 모두 base 와 dev 가 같아야 함.
6. 새 규칙이 cve2 전체에서 몇 군데 나오는지 세서 오탐(정밀도) 확인.
7. 통과하면 저장소 `graph.py` 커밋·푸시, 이전 `bench_out/c2_parts/<tag>` 와 이전 `ca_devNN` 삭제.

### 지켜야 할 규칙
- 새 정규식은 `analyzer/code/redos.py` 의 `analyze()` 결과 `kind` 가 **SAFE** 여야 한다. POLY/BAIL 이면 문자열 로직으로 대체. 기존 POLY 정규식 텍스트는 바꾸지 말고 별도 SAFE 정규식을 추가 (`tests/redos_test.py`).
- 분석은 병렬로 돌리지 않는다 (메모리). 메모리가 부족하면 기다렸다가 하나씩 다시.
- 삭제는 이름을 지정한 디렉터리만 (`rm -rf "${o:?}"` 식 가드).
- `repos/`, `output/`, `rules/*.yml` 커밋 금지. `report.html`, `report_data` 에는 내부 코드가 들어가므로 대시보드는 127.0.0.1 전용.
- 런타임 다운로드 추가는 사전 확인.
- 테스트: `PYTHONIOENCODING=utf-8` 필수 (없으면 review_test 가 cp949 문제로 실패 — 코드 문제 아님).

---

## 5. 남은 미탐 (cve2, d34 기준)과 메모

**AUTH (Java)**
- 59955 / 59954 apollo — access key 인증 우회 (appId 파싱·비정규 비교). 정규화 불일치 계열 규칙 후보.
- 56091 shiro-guice — 경로 정규화(trailing slash) 불일치로 필터 체인 우회.
- 111764 a2a-java — 기본 TaskAuthorizationProvider 가 fail-open (기본 구현이 항상 허용).
- 85058 moquette — publishWill 에 권한 검사 누락 (다른 publish 경로는 검사 → sibling 규칙 확장 여지).
- 40995 spring-ws — X.509 인증이 계정 상태 검사(UserDetailsChecker) 생략.
- 57300 Jenkins MCP — 형제 @Tool 메서드도 대부분 검사가 없어 일반 규칙으로 근거 부족 (보류).
- 55548 은 탐지되지만 정답 줄은 익명 클래스 `onTuple` 안 — 우리 규칙은 바깥 `exportPackets` 의 검사 줄을 지적.

**AUTH (Python)**
- 77243 / 77244 mcp-atlassian — 릴리스 전체 diff 라 정답에 실제 취약 파일(OpaqueTokenVerifier)이 없음 (채점기 한계, 보류).
- 123816 pyload — check_apikey 캐시로 인증 우회.
- 116677 openwisp — CRL REST API 조직 범위 미적용 (IDOR).
- 69138 / 69139 djangocms — 관리자 changelist 에서 권한 범위 필터 누락.
- 77318 jupyter-mcp, 114135 jupyter_server, 111058 mercury — 인증 없는 관리/커널 라우트.
- 55485 piccolo — 세션 토큰 노출 (필터 허용 필드).
- 107841 pacioli, 57176 social-core vend — 매우 특수.

**PROTO_POLLUTION (JS)**: 104848/104849, 102992, 71553, 48714, 45302, 104183, 48170, 8657, 116674, 54639, 63402
- 54737 defaults-deep 은 정답 function_spans 가 비어 있어 우리 탐지(187–241줄)가 miss 로 채점됨 (채점기 한계, 손대지 않음).
- 보류 메모: apostrophe(상속 속성으로 차단 목록 우회), scim-patch(정답이 경로 분리 함수), parse-nested-form-data / stream-json(너무 특수).

**SECOND_ORDER_INJECTION**: 54348, 52763 (PHP), 75506 (Go)

**기타 회귀 벤치에 남은 MISS** (base 도 동일, 오래된 것):
- real7: PHP fail-open 인증 (password 파라미터 누락 시 통과) — 형태가 달라 optional-signature 규칙과 별도 필요
- real8: implode IN 절 SQLi, 업로드 확장자 검증 우회

---

## 6. 새 작업 PC 세팅 기록 (2026-12-08)

작업 PC 이전 완료. 아래는 이 PC 의 실제 상태.

| 항목 | 값 |
|---|---|
| 저장소 | `H:\업무자료\code-analyzer` (main, `98ad91f`) |
| venv | `.venv` (Python 3.12, `install.ps1` 오프라인 설치) |
| 기본 인터프리터(PYBASE) | `C:\Users\성세경\AppData\Local\Programs\Python\Python312\python.exe` |
| 벤치 작업 폴더 | `H:\ca-bench` (H: 여유 400GB) |
| 검증 | `tests/e2e.py` 통과, delta/redos/review/rules 테스트 전부 통과, 대시보드 기동 확인 |
| gh CLI | 2.96.0, `tprud9412` 로그인됨 |
| AI 키 | 미설정 (`~/.code-analyzer/settings.env` 없음 — 필요할 때 직접 입력) |

### 6.1 벤치 스크립트 경로 처리 변경
전 PC 경로(`C:/Users/B-USER/...`)가 하드코딩돼 있던 것을 환경변수 + 스크립트 위치 기준으로 바꿨다
(`run_cve2.sh`, `t1.sh`, `score_cmp2.sh`).

- `BENCH` = 저장소 `bench/` (스크립트 위치에서 자동 계산) — 채점기·도우미 `.py` 는 여기서 쓴다
- `S` = `${CA_BENCH:-H:/ca-bench}` — 벤치 데이터·결과
- `CA` = `${CA:-<저장소 루트>}` — 분석을 돌릴 분석기 사본 (`ca_devNN` 지정 시 그대로 동작)
- `V` = `$CA/.venv/Scripts/python.exe`, `SITE` = `$CA/.venv/Lib/site-packages` (ca-bench 에 별도 venv 를 두지 않는다)
- `PYBASE` 는 기본값이 이 PC 경로. 다른 PC 에서는 `PYBASE=... sh run_cve2.sh` 로 넘긴다.

### 6.2 복구한 것 / 새로 넣은 것
- `bench/az_merge.py` — 저장소에 없어서 재작성 (part 별 `candidates.json`/`findings.json` 을 이어 붙이는 것뿐.
  `eval_cve2.py` 가 읽는 두 파일만 다룬다). **run_cve2.sh 가 이게 없으면 채점 단계에서 멈춘다.**
- `bench/mk_fetch_plan.py` — `cve2/truth.json` 의 `repo_url`/`pre_sha`/`post_sha` 로 `fetch_plan.json` 재생성
  (61/61 복구, gh API 호출 없음). 전 PC 의 `cve2/fetch_plan.json` 이 저장소에 없어서 추가.
- `bench/cve2_fetch.py` — 받는 위치를 `CVE2_DIR` 또는 `CA_BENCH` 로 지정 가능하게 수정.
  (전에는 스크립트 옆 `cve2/` 에 받아서, 저장소 `bench/` 안으로 CVE 소스가 들어가게 돼 있었다 — `.gitignore` 에도 안 걸린다.)

### 6.3 cve2 벤치 재구성 절차 (이 PC)
```sh
cd /h/업무자료/code-analyzer/bench
CA_BENCH=H:/ca-bench python mk_fetch_plan.py     # fetch_plan.json 생성
CA_BENCH=H:/ca-bench python cve2_fetch.py        # pre/post 61건씩 얕게 체크아웃
sh run_cve2.sh d35                               # 전체 분석 + 채점 → H:/ca-bench/c2_d35.txt
RULES=stapler sh t1.sh CVE-2026-57299            # 규칙 단위 빠른 확인
```

### 6.4 아직 없는 것 (전 PC 에서 복사 필요)
- **회귀 12종 중 8종 불가**: `real`, `real2`~`real8` 벤치 소스와 채점기 `eval_real.py`, `eval_r2.py`~`eval_r8.py`
  (내부 코드라 git 에 없음). 없으면 `score_cmp2.sh` 는 `r10`, `vnseed`, `owjava`, `owpy` 4종만 돌 수 있다.
- **공개 벤치 데이터 미다운로드**: `r10`(Juliet), `vnseed`(vulnerable-node seeds), `owasp/java`, `owasp/py`, `ext/BenchmarkJava`, `ext/BenchmarkPython`.
- `ca_push` (회귀 기준본 분석기 사본) — 없으면 `NOBASE=1` 로 dev 쪽만 돌리고 전 PC 결과표와 비교해야 한다.

→ 이 네 가지가 없으면 **dev35 의 회귀 검증(= 지금 1순위 작업)을 전 PC 와 동일한 기준으로는 끝낼 수 없다.**
