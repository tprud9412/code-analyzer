# code-analyzer 작업 인수인계 (2026-12-08)

정적 분석기(code-analyzer) 고도화 작업을 다른 PC 에서 이어 가기 위한 문서.
이 PC 는 동적 점검 도구 작업으로 전환한다.

---

## 1. 지금 상태 요약

| 항목 | 값 |
|---|---|
| 최신 커밋 | `git log -1` |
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

### 3.3 벤치 (`bench/` — 전부 저장소에 포함)
저장소의 `bench/` 에 벤치 데이터·채점기·실행 스크립트가 모두 들어 있다 (약 140MB, private 저장소).

| 경로 | 내용 |
|---|---|
| `bench/real`, `real2` … `real8` | 회귀 벤치 소스 (취약 실습 앱 묶음) + 채점기 `eval_real.py`, `eval_r2.py` … `eval_r8.py` |
| `bench/r10`, `bench/vnseed` | Juliet 부분집합, vulnerable-node seeds (`eval_strict.py`) |
| `bench/owasp/{java,py}`, `bench/ext/Benchmark{Java,Python}` | OWASP Benchmark 소스와 정답 CSV (`owasp_score.py`) |
| `bench/cve2/` | cve2 정답표(`truth.json`), 메타데이터 |
| `run_cve2.sh`, `eval_cve2.py` | cve2 61건 pre/post 분석 + 엄격 채점 (중단 후 재실행하면 이어서 함) |
| `score_cmp2.sh` | 회귀 12종 비교 |
| `t1.sh`, `t1_sum.py` | CVE 몇 건만 빠르게 pre/post 분석해서 특정 규칙 결과만 출력 |
| `cve2_*.py`, `mk_cve2_truth.py` | cve2 데이터 수집·정답 생성 (gh CLI 필요) |

**새 PC 에서 할 일**
1. 벤치용 파이썬 가상환경: `cd bench && python -m venv venv && venv/Scripts/pip install -r ../requirements.txt`
   (스크립트는 `$CA_BENCH/venv` 의 파이썬과 site-packages 를 쓴다)
2. 회귀 기준 분석기 `ca_push` = 커밋 `b5f3c50` (graph.py 기준 일치):
   `git worktree add bench/ca_push b5f3c50`
3. cve2 CVE 소스(pre/post, 약 2.2GB)는 저장소에 없음 → `cd bench && python cve2_fetch.py` 로 다시 받는다 (`cve2/pre/grp/<CVE>`, `cve2/post/grp/<CVE>`).
4. 환경 변수: `CA_BENCH=<저장소>/bench`, `PYBASE=<파이썬 경로>` (없으면 예전 PC 경로가 기본값). `CA=` 를 안 주면 저장소 루트의 분석기를 쓴다.
5. 개발 사본은 `bench/ca_devNN` 에 만든다 (`.gitignore` 로 제외됨). 결과물 `bench/bench_out/`, `tmp_t1/`, `*.log`, `c2_*`, `reg*.txt` 도 제외됨.

**참고**
- 원래 PC 의 `real*` 안에 있던 중첩 `.git` 은 빼고 올렸다.
- 취약 앱 안의 `.env` 등 일부 파일은 기존 `.gitignore` 규칙(`*.env`, `.vscode/` 등) 때문에 빠졌다. 채점에 영향이 보이면 확인할 것.
- pre-commit 훅의 키 패턴 검사는 `bench/` 만 제외한다 (취약 앱의 가짜 키·JWT 때문). 분석기 코드는 그대로 검사한다.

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

---

## 7. 규칙 고도화 1차 (2026-12-08, d37)

### 7.1 기준선 확정 — dev35 검증 완료
`c2_d35` 전체 실행 결과 **25/61 (41%)**. 문서 1장의 "검증 중이던 버전(dev35, Stapler 규칙 확장)" 은
d34(22/61)보다 +3 이므로 **통과**다. 1장의 미결 과제는 이것으로 해소.

| 지표 | d35 (기준선) | d37 (이 커밋) |
|---|---|---|
| strict | 25/61 (41%) | **31/61 (51%)** |
| loose | 27/61 (44%) | 33/61 |
| 수정 후에도 남음 | 11 | 12 (114135 만 추가 — 근거는 아래) |
| 정답 파일 적중(후보 기준) | 248/5012 (4.9%) | 269/5117 (5.3%) |

`reg_guard.py c2_d35.json c2_d37.json --allow-still CVE-2026-114135` → **놓침 0건**.

### 7.2 새로 잡은 6건과 규칙

| CVE | 패키지 | 원인 | 변경 |
|---|---|---|---|
| 104848 | tinypool | 가젯을 **읽는 줄**에 보고 (고칠 곳은 합치는 줄) | proto-gadget 보고 위치를 `this.options = {...}` 줄로, 읽는 위치는 evidence |
| 102992 | piscina | 동일 | 동일 |
| 63402 | i18next | `prop in target` 은 상속 속성도 참 → 공유 내장 객체 오염. 기존 merge 규칙은 `__proto__` 차단을 보고 제외 | `js-proto-inherited-descend` |
| 104183 | stream-json | 파서 상태 필드 `this.current[this.key]` — 기존 규칙은 재귀 병합/경로 걷기 기원을 요구 | `js-proto-field-state-key` |
| 116674 | systeminformation | 모듈 전역 `const _network = {}` 를 인터페이스 이름 키로 씀 | `js-proto-global-state-key` (보고 위치 = 선언 줄) |
| 114135 | jupyter-server | **Tornado 미지원** → 진입점 0개 → 인가 후보 0개 | Tornado 라우트 표 지원 + `dup-route-missing-authz` |

- **Tornado 라우트 표**: `default_handlers = [(r"/x", XHandler), …]` 형태(Jupyter 생태계 표준)를 못 읽어서
  해당 저장소는 진입점이 전부 미식별이었다. jupyter-server 진입점 0 → 46개, 인가 후보 0 → 45개.
  `url()/URLSpec()/Rule(PathMatches())` 등록도 함께 인식. `@tornado.web.authenticated` 는 auth.py 에 이미 있었다.
- **`dup-route-missing-authz`**: 같은 (메서드, 경로) 를 구현하는 핸들러 클래스가 둘 이상이고 일부만 인가 검사 →
  인증만 있는 쪽은 "로그인했으면 통과" 가 되어 다른 구현의 권한 검사가 우회된다. 보고 위치는 누락된 쪽 **클래스 선언 줄**.
- **번들 중복 억제**: `src/` 원본에도 같은 규칙·같은 함수 이름으로 있는 PROTO sink 는 빌드 산출물
  (루트 `*.js`, `dist/` 등) 쪽을 버린다. i18next 에서 중복 후보 39개 제거. 원본에 없는 발견은 남기므로 탐지 손실 없음.
- `js-proto-inherited-descend` 는 라이브러리 자체 결함이라 trace 의 '외부 입력 없이도 보고' 목록에 넣었다
  (redos-pattern·proto-gadget 과 같은 취급).

### 7.3 114135 가 post 에도 남는 이유 (의도된 동작)
상류 수정이 gateway 핸들러에 인가를 추가한 게 아니라 **모듈을 deprecated 처리**했다
(`warnings.warn(... will not be supported in Jupyter Server 3.0)`). 결함은 post 에도 그대로 있으므로
계속 지적되는 것이 맞다. `reg_guard --allow-still CVE-2026-114135` 로 예외 처리.

### 7.4 채점 지표 해석 주의 — `bench/post_still_why.py`
"수정 후에도 남음" 은 오탐 지표로 쓰기 전에 분류해야 한다. eval_cve2 의 hit() 은 변경 hunk ±10 줄만
걸려도 적중으로 세기 때문에, 상류가 릴리스 규모 diff 를 올린 저장소는 정답 post 범위가 파일 대부분을
덮어 무관한 줄까지 "남음" 으로 집계된다 (axios CVE-2026-67316 / 101909 이 그 경우).
`post_still_why.py --post <폴더> [--cve ...]` 가 function / name / hunk 로 분류해 준다.

### 7.5 작업 원칙 (회귀 금지를 지키는 방법)
- **새 탐지 규칙은 가산적** — 후보를 추가만 하므로 기존 정탐을 잃을 수 없다. 여기까지 변경은 전부 이쪽.
- **가드 인식 개선은 감산적** — 후보를 지우므로 정탐을 잃을 수 있다. 반드시 전체 실행 + `reg_guard` 로 확인.

보류한 감산적 개선 2건 (손실 0 확인 전에는 넣지 않는다):
- toml 114142: pre 에도 `createTable()` 이 `Object.create(null)` 을 반환한다. 널 프로토타입 팩토리를
  인식하면 정밀도는 오르지만 **기존 정탐이 미탐이 된다.**
- praisonai 61442/61440: 수정이 추가한 `validate_issue_refs_in_workspace(workspace_id, …)` 를 범위 검증으로
  인식하면 post 잔존 2건이 사라지지만, 다른 CVE 의 pre 에 유사 호출이 있으면 정탐을 잃는다.

### 7.6 벤치 도구 추가
- `bench/run_subset.sh` — CVE 일부만 분석·채점 (`CAT=PROTO_POLLUTION` 로 묶음 지정 가능). 전체 실행이 2~3시간이라 필수.
- `bench/reg_guard.py` — 두 채점 결과를 비교해 놓친 CVE·새로 생긴 post 잔존·정밀도 변화를 보고, 회귀면 exit 1.
- `bench/az_merge.py`, `bench/mk_fetch_plan.py` — 6장 참고.
- 개발 사본에 `.venv` 가 없으면 저장소 venv 를 쓰도록 모든 벤치 스크립트에 폴백 추가
  (`CA=<ca_devNN>` 로 돌릴 때 전부 FAIL 나던 문제).

---

## 8. 규칙 고도화 2차 (2026-12-08, d41) — 31/61 → 38/61

`reg_guard.py c2_d37.json c2_d41.json --allow-still CVE-2026-48713` → **놓침 0건**.

| 지표 | d37 | d41 |
|---|---|---|
| strict | 31/61 (51%) | **38/61 (62%)** |
| loose | 33/61 | 40/61 (66%) |
| java | 8/15 | 13/15 (87%) |
| js | 12/23 | 17/23 (74%) |
| python | 6/19 | 7/19 (37%) |
| 정답 파일 적중(후보) | 5.3% | 5.7% |
| 정답 파일 밖 후보 | 4848 | 4880 (+32) |

### 8.1 새로 잡은 7건

| CVE | 패키지 | 규칙 | 근거 |
|---|---|---|---|
| 111764 | a2a-java | `optional-authz-provider` | CWE-636 fail-open |
| 85058 | moquette | `helper-sibling-missing-authz` | CWE-862 · 일탈 동작 |
| 59954 / 59955 | apollo | `auth-path-parsed-identity` | CWE-289 |
| 56091 | shiro-guice | `resolver-normalization-mismatch` | CWE-41 경로 동등성 |
| 71553 | apostrophe | `js-proto-inherited-walk` | CWE-1321 |
| 48714 | i18next-http-middleware | 같은 규칙 (`js-proto-inherited-walk`) | 추가 작업 없이 커버 |

- **`optional-authz-provider`** — `if (P != null && !P.check(...)) 거부` 형태. 공급자가 주입되지 않으면 거부
  분기가 실행되지 않아 무검사 통과. 기존 `optional-signature-check` 는 python/js 의 요청 서명만 다뤘다.
  a2a-java 에서 5곳 탐지, 정답 파일 외 1건(`SimpleRequestContextBuilder`)도 같은 결함의 실제 사례였다.
- **`helper-sibling-missing-authz`** — 같은 클래스에서 같은 내부 헬퍼를 부르는 메서드 3개 이상 중 60% 이상·2개
  이상이 권한 필드로 검사하는데 한쪽만 안 함. 기존 `sibling-missing-authz` 는 '같은 시그니처 공개 API 5개 이상'
  을 요구해 이 형태를 놓쳤다.
- **`auth-path-parsed-identity`** — 인증 필터가 `getServletPath()` 를 `substringBetween` 으로 잘라 주체 식별자를
  만들고 같은 클래스가 그 식별자로 비밀키를 찾는 경우. 핸들러가 해석한 값과 달라질 수 있다.
  파싱 결과를 형식 검증(`validate*`/`isValid*`)에 통과시키면 제외 — apollo 수정이 그 형태라 post 가 깨끗해진다.
- **`resolver-normalization-mismatch`** — 같은 인터페이스를 구현하는 경로 매칭기 중 일부만 정규화
  (끝 슬래시 제거·소문자화·디코딩). 정규화하지 않는 구현에서 `/admin/` 같은 변형이 체인에 안 걸려 필터를 건너뛴다.
- **`js-proto-inherited-walk`** — 분할한 경로 세그먼트로 `o = o[p]` 를 걸어 내려가면서 own 속성 확인이 없는 함수.
  **차단 목록이 있는 함수만** 대상으로 한다 = 작성자가 경로를 신뢰하지 않는데도 상속 속성을 탄 경우
  (차단 목록이 아예 없는 경로 걷기는 기존 `js-proto-key-assign` 이 담당). 같은 파일의 own 확인 도우미
  (`ownProperty(o, p)` 류)를 부르면 제외 — 이게 없을 때 apostrophe post 가 남았다.
  7장의 `js-proto-inherited-descend`(for-in + `k in target`) 와 같은 원인의 다른 형태다.

### 8.2 CVE-2026-48713 이 post 에도 남는 이유 (의도된 동작)
i18next-fs-backend 의 수정은 `UNSAFE_KEYS.indexOf(key) > -1` **차단 목록만** 추가했고 own 속성 확인은 없다.
`getLastOfPath` 는 여전히 `object = object[key]` 로 상속 속성을 타므로, `toString` 같은 세그먼트로
`Object.prototype.toString`(프로세스 공유 함수 객체)에 도달해 `obj[k] = newValue` 로 그 속성을 덮어쓸 수 있다.
apostrophe 가 `ownProperty` 로 고친 것과 같은 약점이 남아 있다 → **불완전한 수정을 올바르게 지적한 것**이라
`--allow-still CVE-2026-48713` 로 예외 처리했다. (오탐으로 처리해 규칙을 약화시키면 안 된다.)

### 8.3 다음 단계 (우선순위 순)

1. **같은 저장소의 DB/명령 래퍼를 sink 로 자동 승격** — 실제 코드베이스 재현율의 가장 큰 공백.
   지금은 `wrapper_candidates.csv` 로 수동 규칙 YAML 만 제안한다. 예: yeswiki CVE-2026-52763 은
   `$this->dbService->loadAll('... $minDate ...')` 가 sink 로 인식되지 않아 미탐 (froxlor 54348 도 같은 계열).
   정밀도 위험이 가장 크므로 전체 실행 + `reg_guard` 로 노이즈 증가를 반드시 측정한다.
2. **`reduce` 경로 걷기를 기원으로 인정** — jsondiffpatch CVE-2026-8657 은 쓰기가
   `(parent as Record<string, unknown>)[last] = clone(value)` 인데 컨테이너를 만드는 `get()` 이
   `parts.reduce((acc, key) => acc[key])` 형태라 기존 '경로 걷기 기원'(`cur = cur[k]` 루프) 판정에 안 걸린다.
3. **django admin 객체 수준 인가** — djangocms-moderation CVE-2026-69139 는 이미 loose 로 탐지된다.
   후보를 admin 메서드(`changelist_view` 등)에 귀속시키면 STRICT 가 될 가능성이 있다.
4. 남은 PROTO: 104849(파라미터 구조분해 가젯 — `withNullPrototype(options)` 수정),
   45302(키가 `pathPart.path` 점 표기라 키 변수 판정에서 빠짐), 54639(후보가 400·412줄, 정답은 435~590).

---

## 9. 규칙 고도화 3차 (2026-12-09, d42) — 38/61 → 40/61

`reg_guard.py c2_d41.json c2_d42.json` → **놓침 0건, 노이즈 증가 0건**.

| CVE | 패키지 | 규칙 | 근거 |
|---|---|---|---|
| 116677 | openwisp-controller | `view-queryset-bypass` | CWE-639 |
| 40995 | spring-ws | `auth-provider-no-account-check` | CWE-287 |

- **`view-queryset-bypass`** — Django/DRF 클래스 기반 뷰의 핸들러가 `self.get_object()` 대신 모델 매니저로
  직접 조회(`get_object_or_404(Ca, pk=kwargs["pk"])`) 하면 클래스에 걸린 조직·소유자 범위 필터
  (`get_queryset`/믹스인)가 적용되지 않는다. 같은 파일이 `get_object`/`get_queryset` 를 쓰는 경우에만 본다
  = 프레임워크 범위 필터를 쓰는 코드베이스에서 혼자 벗어난 경우. openwisp 에서 후보 1건만 생성.
- **`auth-provider-no-account-check`** — `AuthenticationProvider` 구현이 `UserDetails` 로 인증 토큰을 만들면서
  계정 상태(비활성·잠김·만료)를 확인하지 않음. Spring Security 의 pre/postAuthenticationChecks
  (`UserDetailsChecker`) 계약을 어긴 것으로, 정지된 계정이 인증을 통과한다.

### 9.1 점수 추이 정리

| 태그 | strict | loose | java | js | python | 비고 |
|---|---|---|---|---|---|---|
| d34 | 22/61 | - | - | - | - | 문서 1장 기준 |
| d35 | 25/61 (41%) | 27/61 | 8/15 | 10/23 | 6/19 | 기준선 (dev35 검증 통과) |
| d37 | 31/61 (51%) | 33/61 | 8/15 | 12/23 | 6/19 | 커밋 `7b6e76d` |
| d41 | 38/61 (62%) | 40/61 | 13/15 | 17/23 | 7/19 | 커밋 `85bba7d` |
| d42 | **40/61 (66%)** | 42/61 | 14/15 | 17/23 | 8/19 | 이 커밋 |

남은 미탐 21건 중 **구조적으로 채점 불가 4건**(54737·77243·77244·55548)을 빼면 실질 17건이다.

---

## 10. 시도했지만 폐기한 접근 (2026-12-09) — 반복하지 말 것

### 10.1 도우미 함수 sink 자동 승격 — 폐기 (정밀도 붕괴)
8.3 의 1순위였던 "같은 저장소의 DB/명령 래퍼를 sink 로 자동 승격" 을 구현해 측정했다. **채택하지 않았다.**

구현: sink 의 인자가 그 함수의 파라미터를 그대로 받으면 그 함수를 래퍼로 보고, 호출 지점에 같은 범주의
sink 를 추가 (`require_source=True`). `loadAll → query → mysqli_query` 같은 체인을 위해 고정점까지 반복.

yeswiki CVE-2026-52763 한 저장소 측정값:

| 구성 | 전이 sink | 비상수 인자 sink 비율 | 후보 수 | 52763 탐지 |
|---|---|---|---|---|
| 없음 (기준) | - | 2.x% | 446 | miss |
| 1단계 | 562 (래퍼 77종) | 9.3% | 661 | miss |
| 고정점 반복 | 3,265 (래퍼 365종) | **18.1%** | 2,339 | miss |
| DB·실행 이름으로 제한 + 반복 | 457 (래퍼 37종) | 9.0% | 1,374 | miss |

정상 범위가 0.5~4% 인데 9~18% 가 됐고 후보가 3~5배로 늘었는데 **재현율 증가는 0** 이다.
`wrapper_candidates.csv` 로 수동 규칙을 제안하는 기존 설계가 옳다는 것이 수치로 확인됐다.
다시 시도하려면 "호출자가 외부 입력을 넘기는 호출 지점만" 처럼 범위를 훨씬 더 좁혀야 하고,
저장소 하나가 아니라 cve2 전체 + `reg_guard` 로 노이즈를 먼저 측정해야 한다.

(참고로 52763 이 안 잡힌 직접 원인은 따로 있다: `loadAll` 이 승격 목록에 들어가고 호출 인자도
비상수로 판정되는데 `PageManager.php:196` 에 sink 가 생기지 않는다. 승격을 다시 볼 일이 있으면
그 지점부터 확인한다.)

### 10.2 reduce 경로 걷기 규칙 — 폐기 (이득 1건, 제약 과다)
8.3 의 2순위. `parts.reduce((acc, key) => acc[key])` 로 얻은 부모에 `parts.pop()` 키로 쓰는 형태
(jsondiffpatch CVE-2026-8657). 규칙을 만들었지만 발화하지 않았고, 키 출처 판정에 필요한 정규식
(`\b(\w+) ?= ?[\w$.]+\.(?:pop|shift)\(\)`) 이 redos POLY 라 문자열 로직으로 다시 써야 한다.
이득이 1건이라 보류했다. 다시 할 때는 `_pp_keyvars` 에 pop/shift 출처를 **문자열 스캔으로** 추가하는 쪽이 낫다.

### 10.3 감산적 개선 2건 — 여전히 보류
7.5 와 동일 (toml 114142 널 프로토타입 팩토리, praisonai 61442/61440 범위 검증 인식).
둘 다 정밀도는 오르지만 기존 정탐을 잃을 수 있다.

### 10.4 지금 상태에서 남은 미탐 21건 분류

| 분류 | CVE | 비고 |
|---|---|---|
| 구조적 채점 불가 (4) | 54737, 77243, 77244, 55548 | 정답표 자체 한계 — 규칙으로 올릴 수 없다 |
| PROTO 잔여 (4) | 8657, 54639, 104849, 45302 | 10.2 · 104849 는 파라미터 구조분해 가젯 |
| 2차 인젝션 (3) | 52763, 54348, 75506 | 10.1 과 연결 (자체 DAO·셸 도우미) |
| Python 인가 (8) | 77318, 69138, 69139, 123816, 61435, 55485, 107841, 57176 | 69139 는 loose, admin 메서드 귀속이 열쇠 |
| Java (2) | 57300, 111058 | 57300 은 형제도 전부 미검사라 일반 근거 부족 (1장 참고) |

실질 공략 가능 17건. 90% (55/61) 는 정답표 한계 4건을 빼도 51/57 이 필요해 현실적이지 않다.

---

## 11. 규칙 고도화 4차 (2026-12-09, d45) — 40/61 → 42/61, 노이즈 −687

`reg_guard.py c2_d42.json c2_d45.json` → **놓침 0건**.

| 지표 | d42 | d45 |
|---|---|---|
| strict | 40/61 (66%) | **42/61 (69%)** |
| 정답 파일 적중(후보) | 5.7% | **6.7%** |
| 정답 파일 밖 후보 | 4,880 | **4,193 (−687)** |
| 수정 후에도 남음 | 13/40 | 13/42 (31%) |

### 11.1 정밀도: 로직 검토에서 테스트류 경로 제외
(지금은 `common.trial` · `common.unshipped` 한곳에 있다 → 63 절.) 인젝션 규칙은 `_NONPROD_PATH` 로 테스트·예제를 빼지만 `logic.py` 의 인가 검토는 걸러내지 않았다.
cve2 전체 측정: 접근통제 후보 3,519건 중 **비운영 경로 958건(27.2%)** — 인젝션은 0.6%.

그중 **테스트류만** 제외한다 (`tests/`, `__tests__/`, `spec/`, `fixtures/`, `testdata/`, `.test.`, `.spec.` 등).
**예제·문서 경로(`examples/`, `docs_src/`)는 제외하지 않는다** — CVE-2026-116684 mcp 의 비-baseline 적중이
`examples/stories/...` 에 있어서 함께 빼면 정탐을 잃는다. 정답표 전수 확인 결과 테스트류 경로에만
정답이 있는 CVE 는 없어 이 필터로 잃는 정탐은 없다 (`bench/check_truth_testpaths.py` 로 재확인 가능).

실측: CVE-2026-107728 후보 563 → 5건, CVE-2026-111764 82 → 21건, 세 건 모두 정탐 유지.

### 11.2 새로 잡은 2건

| CVE | 패키지 | 규칙 | 근거 |
|---|---|---|---|
| 104849 | tinypool | `js-proto-destructure-gadget` | Silent Spring (USENIX Sec'23) |
| 69139 | djangocms-moderation | `view-queryset-bypass` 확장 | CWE-639 |

- **`js-proto-destructure-gadget`** — 기본값이 있는 옵션 파라미터를 구조분해해 실행 관련 키
  (`filename`/`runtime`/`execArgv`/`env`/`shell`/`cwd` …)를 꺼내는 경우. 기본값이 있다는 것은 호출자가
  생략할 수 있다는 뜻이고, 그때 구조분해는 오염된 프로토타입에서 값을 상속받는다.
  기존 `proto-gadget` 은 '객체 리터럴로 합친 옵션을 읽는' 형태만 다뤘다.
  구조분해 탐지 정규식은 전부 POLY 라 줄 단위 문자열 스캔으로 구현했다.
- **`view-queryset-bypass` 확장** — 핸들러 이름 목록에 Django admin 뷰 메서드
  (`changelist_view`, `changeform_view`, `change_view`, `add_view`, `delete_view`, `history_view` …)를 추가.
  69139 는 이미 loose 였고 후보가 admin 메서드에 귀속되지 않아 STRICT 가 안 됐다.
  함께 **`request.user` 가 본문에 쓰이면 제외**하도록 보강 (요청자와 대조하는 객체 수준 검사가 있으면
  범위 필터를 안 써도 인가는 된 것이다) → 69139 post 가 깨끗해졌다.

### 11.3 '수정 후에도 남음' 13건 전수 분류 (오탐 지표의 실체)

이 지표를 오탐률로 바로 쓰면 안 된다. 13건을 모두 확인한 결과:

| 분류 | 건수 | CVE | 판단 |
|---|---|---|---|
| 상류가 결함을 고치지 않음 | 4 | 114135(모듈 deprecated), 48713·53609(차단목록만 추가, own 검사 없음), 54639(같은 약점을 새 유틸 `convertTokenData` 로 이동 — post 파일에 가드 전무) | **계속 지적이 맞다** |
| 채점 한계 | 3 | 67316·101909(axios: post diff 가 릴리스 규모라 정답 post 범위가 파일 대부분을 덮는다), 55548(정답 줄이 익명 클래스 내부) | 규칙 문제가 아니다 |
| 실제 오탐 (고칠 대상) | 6 | 61440·61442, 43976, 114142, 116684, 52771 | 다음 작업 |

→ 이 지표의 현실적 하한은 7/42(17%) 수준이다. 10% 미만으로 만들려면 위 '계속 지적이 맞는' 4건까지
규칙을 약화시켜야 하므로 하지 않는다. 대신 11.1 처럼 **측정 가능한 노이즈(비운영 경로·중복)** 를 줄인다.

---

## 12. 규칙 고도화 5차 (2026-12-10, d48) — 44/61, findings −43%

`reg_guard.py c2_d45.json c2_d48.json` → **놓침 0건, 접근통제 노이즈 증가 0건**.

| 지표 | d45 | d48 |
|---|---|---|
| strict | 42/61 (69%) | **44/61 (72%)** |
| **findings 총량** | 18,767 | **10,690 (−43%)** |
| 정답 파일 밖 후보 | 4,193 | 4,193 (±0) |
| 수정 후에도 남음 | 13/42 | 13/44 |

### 12.1 새로 잡은 2건 — `js-proto-unfiltered-path-split`
외부 문자열을 경로 세그먼트로 쪼개 돌려주는 함수에 위험 키 필터가 없는 경우. 수정 지점이 분할 함수라
(한 곳만 고치면 모든 사용처가 안전) 보고 위치도 거기로 잡는다.
CVE-2026-48170(scim-patch `resolvePaths`), CVE-2026-8657(jsondiffpatch `parsePathFromRFC6902`) — 둘 다 post 깨끗.

**처음 구현은 노이즈가 698건이었다** (정탐 2건). 조건이 '같은 파일에 계산된 쓰기가 하나라도 있으면'
이어서 `.split(` 이 흔한 만큼 다 걸렸다. 두 정탐이 공통으로 쓰는 **중첩 설정(nested set) 관용구**로 좁혔다:

- 분할 결과를 받는 변수 V 가 같은 파일에 있고,
- `V[V.length-1]` / `V.pop()` / `V.shift()` / `V.at(-1)` 로 **마지막 세그먼트**를 꺼낸 변수가
- 실제로 **계산된 속성 쓰기의 키**여야 한다.

systeminformation 은 `.split(' ')` 로 명령 출력을 파싱하지만 `shift()` 결과를 `join(' ')` 에만 쓰므로 제외된다.
결과: **698 → 2건**(둘 다 정탐). CVE-2026-116674 에 새로 생겼던 post 잔존도 사라졌다.

### 12.2 정밀도: 약한 sink 규칙에 require_source 추가
규칙별로 세어 노이즈가 어디 집중되는지 측정했다 (findings 19,465건 기준):

| 규칙 | 건수 | 외부입력 미확인 |
|---|---|---|
| `py-reflect` (REFLECT, medium) | 5,727 | 5,516 (96%) |
| `py-pathlib-probe` (PATH, low) | 1,446 | 1,437 (99%) |
| `py-path-probe` (PATH, low) | 1,139 | 1,126 (99%) |

`getattr(obj, f.name)` 이나 `os.path.exists(CONFIG_DIR)` 처럼 **인자가 내부 값이면 위험하지 않은** sink 다.
저장소에 이미 167개 규칙이 쓰는 `require_source=True` 를 이 세 개에만 추가했다 (실제 읽기·쓰기인
`py-open`/`py-pathlib` 은 그대로 둔다). REFLECT·PATH 는 채점 범주(AC_INJ_CATS)에 없어 재현율 영향이 없다.

전체 findings 18,767 → 10,690 (**−43%**), cve2 접근통제 후보는 ±0, 놓침 0.

### 12.3 노이즈 측정 도구
- `bench/rule_counts.py` — 두 실행의 규칙별 findings 수를 비교 (어떤 규칙이 노이즈를 만드는지 즉시 보인다)
- `bench/miss_why.py` — 미탐을 '정답 위치를 못 짚음' vs '짚었지만 채점 범주에서 제외' 로 분류
  (후자 5건은 대부분 우연한 위치 일치여서 범주를 바꾸는 건 채점기 꼼수다. 단 CVE-2026-61435 는
  우리 SSRF 탐지가 정답 함수를 정확히 짚었는데 advisory 제목 기준 cat=A 로 분류돼 제외되는 분류 불일치)

---

## 13. 규칙 고도화 6차 (2026-12-10, d53) — 46/61, findings −36%

`reg_guard.py c2_d48.json c2_d53.json` → **놓침 0건**.

| 지표 | d48 | d53 |
|---|---|---|
| strict | 44/61 (72%) | **46/61 (75%)** |
| findings 총량 | 10,690 | **6,851 (−36%)** |
| candidates 총량 | 16,722 | **12,612 (−25%)** |
| 정답 파일 밖 접근통제 후보 | 4,193 | 4,145 (−48) |

### 13.1 버그 수정 — 상수 평가 크래시로 파일 통째 누락
`consteval.py` 가 해시할 수 없는 원소를 담은 집합 상수(`{[1], 2}`)를 만나면 `TypeError` 로 죽었고, 그 예외가
파일 추출 전체를 중단시켜 **파일이 '파싱 실패(TypeError)' 로 분석에서 통째로 빠졌다**. cve2 에서는 1개 파일뿐이었지만
그게 CVE-2026-123816 의 정답 파일(pyLoad `src/pyload/core/api/__init__.py`, `Api.check_apikey` 가 있는 1,800줄)이었다.
평가할 수 없으면 `_UNKNOWN` 을 돌리도록 고쳤다. 사각지대 확인은 각 분석 출력의 `blindspots.json` →
`repos.<repo>.skipped` 에서 '파싱 실패' 항목을 보면 된다.

### 13.2 새로 잡은 2건

| CVE | 패키지 | 규칙 | 근거 |
|---|---|---|---|
| 123816 | pyLoad | `auth-cache-partial-key` (+13.1 버그 수정) | CWE-305 |
| 55485 | piccolo-api | `orm-secret-column-unmarked` | CWE-200/522 · 일탈 동작 |

- **`auth-cache-partial-key`** — 검증 함수가 (식별자, 비밀) 두 부분을 확인하는데 성공 결과를 식별자만으로 캐시.
  한 번 인증된 뒤에는 식별자만 맞고 비밀이 틀린 요청도 캐시 적중으로 통과한다. 판정: 같은 함수에서 이름에
  cache 가 들어간 저장소를 키 K 로 조회 + 검증 성격 호출에 K 와 다른 값을 함께 넘김 + 그 값이 캐시 키에 없음.
- **`orm-secret-column-unmarked`** — 같은 저장소가 `secret=True` 를 쓰는데(그 표시를 지원·사용하는 코드베이스)
  토큰·비밀번호 이름의 ORM 컬럼 하나만 표시가 빠져 자동 CRUD API·직렬화로 노출. piccolo 에서
  `SessionsBase.token` 이 빠져 세션 토큰이 GET /api/tables/sessions/ 로 나갔다. 같은 형태의
  `token_auth/tables.py` 의 `token` 도 잡히는데, 상류가 표시하지 않은 같은 결함이라 타당한 지적이다.

### 13.3 정밀도·노이즈 (모두 정탐 손실 0 확인)
- **PATH 규칙 10개에 `require_source`** (py-open, py-pathlib, py-file-ops, py-shutil2, py-os-path2, js-fs, js-fs2,
  php-file, go-file, java-file). 상수·설정 경로 파일 접근은 경로 조작이 아니다. e2e 의 PATH 정탐 3건
  (외부·내부 진입점 입력)은 그대로 남는다. LFI(php-include)·ReDoS·리다이렉트는 손대지 않았다.
- **분석기가 SANITIZED 로 결론 낸 sink 는 검토 후보에서 제외** (findings.json 에는 남긴다 — 감사 기록이고
  e2e 가 거기서 검사한다). d48 기준 516건. 정답 적중을 SANITIZED 에만 기대는 CVE 는 0건
  (`bench/check_sanitized_tp.py`).
- **살균 함수 제공 객체를 오염 식별자에서 제외** — `$dbService->query("... {$dbService->escape($tag)}")` 에서
  escape() 는 살균으로 잡히는데 같은 식의 `$dbService->prefixTable()` 때문에 `dbService` 가 남은 식별자로 살아
  서비스 객체를 오염원처럼 추적했다. 이제 판정이 SANITIZED 로 바뀐다 (yeswiki 52771 post 의 626줄).
- **경로 범위 자원과 같은 이름의 인가 의존성 인식** — `/workspaces/{workspace_id}/…` + `Depends(require_workspace_member)`
  를 객체 수준 인가로 본다 (IDOR 플래그 제외 · 형제 대비 권한 검사 없음 플래그 제외). 기존엔 admin/role/perm/scope
  단어만 봤다.
- **STATE_SKIP 에서 타입 생성 제외** — `issue\w*`(쿠폰 발급) 같은 동사 패턴이 `IssueService()`, `Issue()` 같은
  PascalCase 생성자까지 잡아 단순 조회 라우트가 '선행 확인 없는 상태 변경' 으로 올라왔다. Go·C# 은 메서드도
  PascalCase 라 제외하지 않는다.

### 13.4 '수정 후에도 남음' 은 13건 그대로
위 변경으로 praisonai 61440/61442 의 IDOR·형제·STATE_SKIP 플래그는 사라졌지만, 수정된 라우트에서
MASS_ASSIGN 등 다른 근거가 남아 CVE 단위 지표는 그대로다. 11.3 의 분류(상류 미수정 4 · 채점 한계 3 · 실제 오탐 6)는 유효하다.

---

## 14. 규칙 고도화 7차 (2026-12-10, d54) — 47/61, 후보 −16%

`reg_guard.py c2_d53.json c2_d54.json --allow-still CVE-2026-69138` → **놓침 0건**.

| 지표 | d53 | d54 |
|---|---|---|
| strict | 46/61 (75%) | **47/61 (77%)** |
| candidates 총량 | 12,612 | **10,629 (−16%)** |
| TEMPLATE 후보 | 3,244 | **1,257 (−61%)** |
| 정답 파일 밖 접근통제 후보 | 4,145 | 4,145 (±0) |

### 14.1 깨져 있던 semgrep 이식 템플릿 규칙 2개 수정
TEMPLATE 후보의 62%(2,008건)가 이 두 규칙이었고 표본이 전부 오탐이었다.

- `sg-py-config-1` (system-wildcard-detected): `(tar|chmod|chown|rsync)(.*?)\*` 에 시스템 호출 문맥이 없어서
  `def make_anchor(target, head, *, x)` (tar ⊂ **tar**get + 키워드 전용 인자 `*`) 와 docstring 의 `**굵게**` 에 걸렸다.
  → `os.system/os.popen/subprocess.*(` 호출 안에서만 본다.
- `sg-secret-60` (gitleaks generic-api-key): 원본의 엔트로피 조건이 이식에서 빠져 `tokenIsHan = characterIsHan;`,
  `token: CancelToken;` 같은 일반 대입에 걸렸다.
  → 값이 따옴표 문자열 · 숫자와 영문이 섞인 20자 이상 · 자리표시자(your_/example/changeme/`${…}`) 아님.

둘 다 redos SAFE. 처음 시도한 와일드카드 대체식들은 '검색 재시작' 때문에 POLY 였고, 공백 없는 토큰을
최대 4개로 제한한 형태가 SAFE 였다.

### 14.2 새로 잡은 1건 — `decl-sibling-missing-authz`
권한 검사를 메서드 본문이 아니라 선언형 목록으로 구성하는 코드에서, 같은 생성자로 만든 형제 목록의 절반 이상
(3개 이상)에 권한 술어(`user_can_*`/`has_perm` 등)가 있는데 일부만 빠진 경우.
CVE-2026-69138 djangocms-versioning: `check_revert`·`check_archive`·… 는 `user_can_change` 를 포함하는데
`check_discard`·`check_edit_redirect` 에는 없었다. cve2 전체에서 이 규칙은 4건만 발화했다.

**69138 이 post 에도 남는 이유**: 수정 후에도 `check_lock`·`check_unlock` 목록에는 사용자 권한 술어가 없다
(잠금 상태 조건만 있다). 규칙이 말하는 그대로의 상태라 `--allow-still CVE-2026-69138` 로 둔다.

### 14.3 고치지 않기로 한 오탐 (정탐과 묶여 있음)
- CVE-2026-116684 mcp: `POST /token` (OAuth 토큰 엔드포인트)을 '인증 미확인 상태로 데이터 변경' 으로 올린다.
  토큰 엔드포인트는 원래 공개 인증 흐름이라 오탐인데, 이 CVE 의 정답 위치 적중이 바로 그 후보라서
  고치면 정탐 1건을 잃는다.
- CVE-2026-114142 toml: 11.3 · 7.5 와 동일 (널 프로토타입 팩토리 인식 시 정탐 손실).

---

## 15. 규칙 고도화 8차 (2026-12-10, d56) — 48/61, 후보 −14%

`reg_guard.py c2_d54.json c2_d56.json` → **놓침 0건**.

| 지표 | d54 | d56 |
|---|---|---|
| strict | 47/61 (77%) | **48/61 (79%)** |
| candidates 총량 | 10,629 | **9,110 (−14%)** |
| 정답 파일 밖 접근통제 후보 | 4,145 | **3,853 (−292)** |
| 정답 파일 적중(후보) | 7.0% | 7.9% |

### 15.1 `bench/whatif_drop.py` — 전체 실행 없이 재현율 영향 미리 보기
`--scan` 으로 규칙마다 '외부 입력 미확인 건(또는 --verdict NO_CALLER)을 버리면' STRICT 가 몇 건 줄고 findings 가
몇 건 줄지 계산한다 (eval_cve2 의 채점 함수를 그대로 쓴다). require_source 를 붙일 규칙을 고를 때 2~3시간짜리
전체 실행 전에 먼저 본다. 근사치다 — 실제 require_source 는 trace 단계에서 동작한다.
d54 기준: `js-proto-merge` 의 NO_CALLER 를 버리면 CVE-2026-101909 를 잃는다 (건드리지 말 것).

### 15.2 정밀도
- **SSRF·리다이렉트 규칙에 `require_source`**: py-requests, py-urlopen, js-axios, js-fetch, js-location-assign.
  SSRF 는 URL 이 외부 영향 아래 있을 때만 성립한다. whatif 로 정탐 손실 0 확인 후 적용.
  **SQLI·CMDI 규칙에는 붙이지 않았다** — 저장값을 거치는 2차 인젝션은 '외부 입력 미확인' 으로 보이기 때문에
  붙이면 그 탐지가 죽는다.
- **다항(POLY) ReDoS 는 매칭 대상에 외부 입력이 닿을 때만** (규칙 id `redos-poly`, require_source + 매칭 대상 인자).
  호출 기반 두 경로가 POLY 정규식을 아무 변수에나 적용해도, 입력이 없는 `re.compile()` 만으로도 보고했다 (823건, 전부 POLY).
  지수형(EXP)은 그대로 `redos-pattern` 으로 무조건 보고한다. 정의 줄 기반 경로의 기존 POLY 정책은 그대로다.
- **require_source 버림에서 SANITIZED 제외**: SANITIZED 는 '외부 입력이 살균을 거쳐 도달' 이라 소스가 있었던 경우다.
  SSRF 규칙에 require_source 를 붙이자 e2e 의 fastapi-svc/pricing.py:13 (허용 목록을 거친 httpx.get → SANITIZED)
  기록이 사라져서 드러났다. findings.json 에는 남기고 검토 후보에는 나가지 않는다.
  부작용: 기존 require_source 규칙들의 SANITIZED 기록이 findings.json 에 다시 나타난다
  (java-log-injection +221, py-reflect +142 등). 검토 후보 수에는 영향이 없다.

### 15.3 새로 잡은 1건 — `php-implode-in-sqli`
배열을 `implode()` 로 SQL `IN (...)` 절에 그대로 이어 붙이는 패턴 (CWE-89, 2차 인젝션 포함).
CVE-2026-54348 Froxlor: `implode(", ", json_decode($this->getUserDetail('ip'), true))` (수정: `array_map('intval', …)`).
5장에 남아 있던 real8 미탐 'implode IN 절 SQLi' 와 같은 유형이다.

**첫 구현은 froxlor 한 저장소에서 64건이 나왔다.** 코드가 직접 만든 id 배열까지 걸렸기 때문이다. 원소 모양을
외부가 정할 수 있는 건 배열이 **텍스트를 풀어서 만든 것**일 때이므로 (json_decode / unserialize / explode /
요청 슈퍼글로벌 — 인라인이거나 같은 함수에서 그렇게 대입) 그 경우로 좁혔다 → 8건, 정탐 유지, post 깨끗.

---

## 16. 규칙 고도화 9차 (2026-12-11, d57) — 48/61 → 52/61, 후보 −10%, 변형 테스트·검증 세트 추가

`reg_guard.py c2_d56.json c2_d57.json` → **놓침 0건**, 새로 잡음 4건 (57300, 61435, 111058, 52763).

| 지표 | d56 | d57 |
|---|---|---|
| strict | 48/61 (79%) | **52/61 (85%)** |
| 수정 후에도 남음 | 14 | 14 |
| findings | 6,642 | 6,410 |
| 검토 후보 | 9,110 | **8,231 (−10%)** |
| 정답 파일 밖 후보 | 3,853 | 3,730 |
| 정답 파일 적중(후보) | 7.9% | 8.6% |

### 16.1 새 규칙 (가산적)
- **`auth-fail-open-unset-secret`** (Python): `if SECRET:` 블록 안에서만 요청 토큰을 비교·거부. 비밀값을 설정하지 않으면
  검사가 통째로 건너뛰어진다 (CWE-636/306). CVE-2026-61435 PraisonAI `if CALL_SERVER_TOKEN:` (수정: `if not X: raise`).
  같은 함수에 `if not X` / `X is None` 분기나 else/elif 가 있으면 fail-closed 로 본다. 모듈 상수는 설정에서 오는 값만
  (지역 변수·파라미터 제외). cve2 전체 12건 (정탐 2, 나머지도 같은 유형의 실제 선택적 인증).
- **`php-sql-raw-param`**: 파라미터를 변환·이스케이프·허용 목록 없이 SQL 문자열의 따옴표 안에 직접 끼움
  (`'$p'`, `'{$p}'`, `'" . $p . "'`). 자체 DAO 래퍼(`$db->loadAll(...)`)로 넘겨도 문자열을 만든 줄에서 잡는다.
  CVE-2026-52763 YesWiki. 10.1 에서 폐기한 '래퍼 sink 승격'(후보 3~5배)과 달리 저장소당 1~2건이다.
- **`jenkins-tool-missing-permission`**: Jenkins 플러그인의 `@Tool` 류 원격 도구 메서드가 작업 정의(파이프라인 원본
  스크립트·SCM·config·자격 증명)를 읽어 돌려주면서 권한 검사가 없음. CVE-2026-57300. Stapler 규칙과 같은 근거.
- **`py-jupyter-auth-disabled`**: Jupyter 서버를 빈 토큰/비밀번호 또는 `disable_check_xsrf=True` 로 띄움. CVE-2026-111058.
- 진입점: FastMCP `@mcp.custom_route("/p", ["PUT"])`.

### 16.2 노이즈 축소 (감산적 — whatif 로 정탐 손실 0 확인 후 전체 실행)
- **STATE_SKIP 근거에서 인프라 호출 제외** (194 → 41): 추적 트랜잭션 `setStatus()/complete()`, 검증 `verify_session()/
  verifySignature()`, `markdown()/mark_safe()`, 뮤텍스 `Unlock()`, `publishEvent()`, 응답 코드 `response.setStatus()`,
  그리고 8개 이상의 진입점이 함께 거치는 공용 도우미 안의 호출. 업무 상태 변경(`order.approve()`)은 그대로.
- **심각도 low + NO_CALLER 는 검토 후보에서 제외** (findings.json 에는 남음). java-log-injection 383건 등.
- **파일 스캔 ReDoS 다항형**: '함수 파라미터에 적용'만으로 보고하던 것을 값 추적(`redos-poly`, 외부 입력 확인)으로.
- **`py-weak-random`**: 실수 분포 함수(uniform/gauss…)와 지터·백오프·지연·확률 비교 줄 제외.
- **템플릿**: 리터럴만 넣는 `innerHTML = '…'`, `|json_encode|raw`, `|tojson|safe`, CSRF/폼 도우미, 리터럴 번역문 `_t('K')|raw`.

### 16.3 변형 테스트 `tests/variants_test.py`
새 규칙·필터마다 **변형(잡아야 함)과 닮은꼴 안전 코드(잡으면 안 됨)** 를 임시 저장소로 만들어 전체 분석을 돌린다.
파일 이름이 `bad_*` 면 그 규칙이 나와야 하고 `ok_*` 면 나오면 안 된다. 노이즈 필터를 넣다가 정탐을 죽였는지,
새 규칙이 안전한 변형까지 잡는지 여기서 먼저 걸린다. 규칙을 추가·축소할 때 반드시 사례를 같이 넣는다.

### 16.4 검증 세트 cve3 (과적합 확인용)
cve2 61건에 맞춰 규칙을 다듬어 왔으므로, 규칙이 한 번도 본 적 없는 권고로 따로 잰다.
`bench/ghsa_build.py` 가 GitHub Security Advisory 에서 유형별 최신 권고를 고른다 (조회만):
A 인증우회 · B 프로토 오염 · D 경로 조작 · E SSRF · F XSS · G 역직렬화 · H 명령/코드/템플릿 실행 · I SQLi · J XXE/리다이렉트,
51건 (`bench/cve3/truth.json`). 소스는 `CVE2_DIR=H:/ca-bench/cve3 python cve2_fetch.py`,
정답표는 `CVE_SET_DIR=H:/ca-bench/cve3 python cve2_truth_build.py`, 채점은 `eval_cve3.py` (유형별 인정 범주 확장).

    SET=cve3 PFX=c3 TRUTH=<repo>/bench/cve3/truth.json EVAL=eval_cve3.py CA=<분석기> sh run_cve2.sh <tag>

**cve3 에 맞춰 규칙을 만들지 말 것** — 미탐 원인을 분류해 '유형 단위'의 공백(예: 언어별 sink 누락)만 메운다.

### 16.5 도구 수정
- `whatif_drop.py`: 병합된 출력에서 `finding_idx` 는 레포별 번호라 후보↔finding 연결이 틀렸다 → (repo, file, line, rule) 로.
  (STRICT 계산은 findings 기준이라 15.1 의 결론은 그대로다. 후보 감소량 표시만 틀렸었다.)
- `run_cve2.sh`: `SET/PFX/TRUTH/EVAL` 환경변수로 다른 세트 실행. **실행 중에 이 스크립트를 편집하지 말 것** —
  sh 가 파일을 오프셋으로 읽어 마지막 병합·채점 단계가 깨진다 (이번에 겪음, 채점은 수동으로 다시 실행).

### 16.6 남은 미탐 9건
| 분류 | CVE |
|---|---|
| 정답표 한계 | 54737, 77243, 77244, 54639(정답 커밋이 취약 함수를 추가한 커밋), 77318(취약 경로는 잡히지만 정답 위치가 수정 지점뿐) |
| 보고 위치 불일치 | 75506 (sink 는 플랫폼별 래퍼 `executor_unix.go`, 정답은 호출 함수) |
| 저장소 고유 로직 | 107841, 57176 |
| dev58 에서 진행 | 45302 (`js-proto-lens-pair`) |

---

## 17. 규칙 고도화 10차 (2026-12-11, d58) — 52/61 → 54/61, 검증 세트(cve3) 기준선

`reg_guard.py c2_d57.json c2_d58f.json` → **놓침 0건**, 새로 잡음 2건 (45302, 77318).

| 지표 | d57 | d58 |
|---|---|---|
| strict (cve2) | 52/61 (85%) | **54/61 (89%)** |
| 수정 후에도 남음 | 14 | 14 (54건 중 13) |
| findings | 6,410 | 6,259 |
| 검토 후보 | 8,283 | 8,222 |
| 정답 파일 밖 후보 | 3,730 | 3,410 |
| 정답 파일 적중(후보) | 8.6% | 9.5% |

`c2_d58f` = d58 전체 실행 결과에 17.3 의 MCP 후보 필터(최종 후보 목록 단계의 필터)를 적용해 다시 채점한 것.
필터 자체는 부분 실행 `s58b`(116684·77243·77318·107841·8657)로 같은 결과를 확인했다. 다음 전체 실행(d59)에 포함된다.

### 17.1 검증 세트 cve3 기준선 — **cve2 수치를 그대로 믿지 말 것**
규칙이 본 적 없는 권고 51건(16.4)에서 d57 은 **strict 9/51 (18%), 그 9건 중 8건은 수정 후에도 남는다.**
cve2 의 85~89% 에는 61건에 맞춰 다듬은 몫이 섞여 있다. 미탐 42건을 유형별로 나눠 보면:

| 원인 | 건수(대략) | 예 |
|---|---|---|
| 라이브러리 내부 로직 (살균기 우회·검증 집합 누락·샌드박스 탈출) | 20+ | DOMPurify, jackson 타입 검증기, cross-spawn 이스케이프, seroval, enclave |
| 진입점/입력 지점을 몰라 버려짐 | 5 | MCP 서버 도구 핸들러 (137188, 95855 …) |
| sink 는 알지만 호출자 없는 공개 함수라 버려짐 | 3 | Laravel `Http::get($url)` 을 받는 공개 메서드 |
| sink 누락 | 5 | SSViewer::fromString, Symfony Filesystem::copy(URL), squirrel OrderBy, OGR SetAttributeFilter |
| 범주가 틀리게 보고 | 2 | Go SQL 을 `fmt.Sprintf` → SSTI 로 보고 |
| 인가 로직 (IDOR, 서브라우터 인가 누락) | 5 | django-cms, portainer |

**첫 줄은 패턴 분석기로 잡을 수 없다.** 유형 단위로 메울 수 있는 둘째~다섯째 줄만 이번(d58)과 다음(d59) 묶음에서 다뤘다.
'호출자 없는 공개 함수의 URL 파라미터' 는 되살리면 내부 API 클라이언트 호출 100건 안팎이 따라 나와 (정탐 1~2건) 하지 않았다.

**cve2 의 일부 STRICT 는 우연이다.** axios 2건(101909, 67316)은 `getTunnelingAgent()` 를 '재귀 병합 함수' 로 잘못 본 finding 이
정답 함수 안에 떨어져 채점된 것이고, 수정 후에도 그대로 나온다 (실제 수정은 옵션 처리 전반의 강화라 패턴이 없다).

### 17.2 새로 잡는 것 (가산적)
- **MCP 서버 진입점** (`frameworks.py`): TS `server.setRequestHandler(CallToolRequestSchema, …)`, `server.tool("name", schema, fn)`,
  `registerTool/registerResource/registerPrompt`, FastMCP TS `addTool({ name, execute })`; Python `@mcp.tool()`, `@server.call_tool()` 등.
  도구 인자는 클라이언트(모델·원격 호출자)가 정하므로 값 추적의 입력 지점이다. 2026 년 권고에서 MCP 서버 비중이 크다.
- **`js-proto-lens-pair`**: 같은 동적 키로 읽기와 화살표 setter 를 함께 돌려주는 렌즈/접근자 (`get: o => o[k], set: (o, v) => (o[k] = v)`).
  CVE-2026-45302. `__proto__`/constructor 가드가 있으면 넘어간다.
- **`auth-fail-open-unset-secret` 변형**: `if self._token_verifier: app.add_middleware(AuthenticationMiddleware, …)` —
  검증기가 설정됐을 때만 인증 미들웨어를 단다 (CVE-2026-77318). 블록 밖에서 같은 값을 받는 보안 미들웨어를 항상 달면 넘어간다
  (수정본이 그 형태 → post 사라짐).
- **`redirect-prefix-only-check`**: 리다이렉트 대상을 `startswith("/")` 로만 검증 (`//host` 통과, CWE-601). Python/JS/Java/PHP/Go.
  같은 함수에 `//` 확인·호스트 파싱·정규식·허용 목록이 하나라도 있으면 넘어간다. cve3 77433 (Kiwi TCMS) 유형.
- **`php-twig-dangerous-callable`**: `new TwigFilter('unserialize', 'unserialize')` — 위험 함수를 템플릿 필터로 노출. cve3 59192 유형.
- sink 보강: `pickle5`/`cloudpickle`, `ClientSession()/AsyncClient()` 수신자, `yaml_parse`(PHP).
- sanitizer `py-const-map-get`: `COLS.get(입력, "name")` — 모듈 수준 사전 리터럴로만 정의되고 다시 대입되지 않는 대문자 이름에만
  (요청 객체 별칭 `QS = request.args` 는 해당 없음 — 변형 테스트에 반례 있음).

### 17.3 노이즈 축소
- **'재귀 병합 함수' 판정 바로잡음** (`js-proto-merge` 후보 −194): 동적 키 대입 + 아무 지역 변수만 있으면 병합 함수로 봐서
  `handler()` · `load()` · `validate()` · `md5.update()` 호출까지 프로토타입 오염으로 보고했다. 이제 자기 재귀이거나
  동적 키가 for-in/for-of/forEach/Object.keys 의 반복 변수일 때만. 이름만 같은 내장 메서드(`cache.set(k, v)`, `xs.sort()`)도 제외.
- **이식 규칙 4개가 원 규칙보다 훨씬 넓었다** (Go 저장소에서만 드러남): `sg-go-ssti-1` 은 `fmt.Sprintf` 전부 → 템플릿 맥락일 때만,
  `sg-go-xss-5` 는 포맷 문자열에 HTML 태그가 있을 때만, `sg-go-ssrf-1` 은 HTTP 클라이언트 수신자만 (`rec.Header().Get` 제외),
  `sg-go-path-1` 은 외부 입력 확인 시에만.
- `php-var-func` / `php-callback`: 호출 대상을 외부가 정할 때만 (`$next($query)` 미들웨어 파이프라인 420건/저장소).
- **MCP 진입점의 목록성 후보 제외** (`candidates._mcp_inventory_noise`): MCP 는 경로별 인가 구조가 아니라서 진입점마다 만드는
  '기본 인가 확인' 과 업무 흐름 휴리스틱(STATE_SKIP/RACE/MASS_ASSIGN) 후보를 내지 않는다. 빼지 않으면 후보가 +536 늘어난다.
- `php-sql-raw-param`: 값 자리(비교 연산자·LIKE·괄호 뒤)에 끼워질 때만 — 예외 메시지의 "… where …" 문장 제외.

### 17.4 버그·성능
- **무한 루프**: `_lens_setter` 의 `while rest[:1] in "({"` — 빈 문자열은 어떤 문자열에도 `in` 이 참이라 줄 끝의 `=> {` 에서 멈췄다.
  변형 테스트(MCP 사례)가 잡았다. 문자열 스캔 루프의 종료 조건에 `rest and …` 를 반드시 넣을 것.
- **`resolve._own_methods`**: 호출마다 클래스의 메서드 전체를 훑어 구현체가 많은 PHP 저장소(janephp)에서 호출 엣지 단계만 10분 넘게 걸렸다.
  클래스별 이름 → 메서드 색인으로 (결과·순서 동일).
- 분석이 멈춘 것 같으면 `CA_WATCHDOG_SEC=40` 으로 돌려 `<out>/hang_trace.txt` 를 본다.

### 17.5 테스트
- `tests/sink_variants_test.py` (새로): 호출 단위 sink 변형 228건 (PATH/SSRF/DESER/CMDI/CODE/SSTI/XXE/REDIRECT/XSS/SQLI × 5개 언어).
- `tests/variants_test.py`: 126건으로 확장 — 요청→sink 흐름 변형(`FLOWS`), Java/Go, MCP, 프로토 병합 이름 충돌.

---

## 18. 규칙 고도화 11차 (2026-12-11, d59) — 54/61 유지, 후보 −5.7%

`reg_guard.py c2_d58f.json c2_d59.json` → **놓침 0건**, 새로 잡음 0건 (cve2 에는 해당 유형이 없다 — 효과는 cve3 로 잰다, 18.3).

| 지표 | d58 | d59 |
|---|---|---|
| strict (cve2) | 54/61 | 54/61 |
| 수정 후에도 남음 | 14 | 14 |
| findings | 6,312 | 5,747 |
| 검토 후보 | 8,222 | **7,751 (−5.7%)** |
| 정답 파일 밖 후보 | 3,410 | 3,230 |
| 정답 파일 적중(후보) | 9.5% | 10.0% |

모든 감산 항목은 `H:/ca-bench/whatif_pred.py <c2|c3> <tag> "<finding 식>"` 으로 **두 세트 모두** 정탐 손실 0 을 확인한 뒤 넣었다
(whatif_drop 의 채점 함수를 쓰되, 버릴 조건을 파이썬 식으로 준다 — 규칙 id 가 아니라 코드 모양으로 가정할 때).

### 18.1 노이즈 축소
- **설정 식별자만 끼운 SQL** (py-execute −228): `cur.execute(f"DELETE FROM {self.table}")` 처럼 끼워진 것이 `self.*table*` ·
  `schema` · `keyspace` · 대문자 상수 · `placeholders` 뿐이고 **호출자가 없을 때** 버린다 (`trace._only_config_idents`).
  테이블 이름을 요청에서 받으면 호출자·외부 입력이 있으므로 여기 오지 않는다. `where` 같은 조립 절이 섞여 있으면 그대로 보고.
- **`js-jquery-ctor`** (−126): `$(button)` · `$(e.currentTarget)` · `$(this)` 는 DOM 요소를 감싸는 것이지 HTML 해석이 아니다.
- **`py-weak-random`** (−76): 호출 줄·함수/클래스 이름에 보안 값 맥락(token·password·salt·otp·activation_code …)이 있을 때만.
  표본 추출·셔플·시뮬레이션의 `random` 은 약점이 아니다. 새 규칙 옵션 `fnctx` (호출 줄 + 함수·클래스 이름에 대한 정규식).
- **`py-return-body`** (−36): `render(request, "t.html", ctx)` · `TemplateResponse(…)` · `render_to_response(…)` · `super().get(…)`
  는 자동 이스케이프되는 템플릿 렌더링/부모 뷰 위임이라 반환값 XSS 가 아니다.
- **Blade `{!! !!}`**: 프레임워크가 만든 마크업(`csrf_field()`, `->links()`, `makePartial()`, `Form::`), 리터럴만 고르는 삼항,
  리터럴 인자 번역 호출 제외. 한 줄에 여러 개면 전부 해당해야 한다.
- **예시 비밀값**: AWS 문서의 `…EXAMPLEKEY`, `password: password` 같은 자리표시자.
- `go-http-get` 에 외부 입력 확인 (`memcached client.Get(key)`), `java-ser-utils`/`java-deser-libs` 가 `…Deserializer.deserialize()`
  (Jackson) 를 자바 직렬화로 보던 것, `sg-js-xss-10/11` (react-href-var) 가 `React.createElement` 전부를 잡던 것.

### 18.2 sink 보강 (cve3 미탐에서 찾은 유형 단위 공백)
- `ssti-php-silverstripe-source` (`SSViewer::fromString/execute_string`), `ssti-php-renderstring` (`$engine->renderString($x)`):
  편집 가능한 저장값(메일 제목·본문)을 템플릿으로 렌더링. 저장값을 거치므로 외부 입력 확인을 요구하지 않는다.
- `php-symfony-fs-copy-url`: `$filesystem->copy($url, …)` — Symfony Filesystem 은 원격 URL 도 복사한다 (SSRF).
- `go-qb-raw-fragment` (`OrderBy/GroupBy/Having/Joins`), `go-goqu-literal` (`goqu.L`): 바인딩되지 않는 절.
- `py-ogr-sql`: GDAL/OGR `SetAttributeFilter` / `ExecuteSQL` 에 조립한 문자열.

### 18.3 cve3 결과
`reg_guard.py c3_d57.json c3_d59.json` (d58+d59 누적 효과) → **놓침 0건**.

| 지표 (cve3, 51건) | d57 | d59 |
|---|---|---|
| strict | 9/51 (18%) | **14/51 (27%)** |
| 수정 후에도 남음 | 8/9 | 10/14 |
| findings | 7,432 | 5,432 (−27%) |
| 검토 후보 | 9,073 | 7,147 (−21%) |
| 정답 파일 밖 후보 | 2,531 | 2,250 |

새로 잡음 5건: 77433 (리다이렉트 접두사 검사, 수정 후 사라짐), 88990·88991 (SilverStripe 템플릿 문자열, 수정 후 사라짐),
77380 (Symfony copy SSRF), 77576 (OGR 속성 필터).

**읽는 법 — 과신 금지:**
- 이 5건은 cve3 미탐을 보고 만든 규칙이 잡은 것이다. **cve3 는 이제 '본 적 없는' 세트가 아니다.** 일반화 여부는 새 세트
  `H:/ca-bench/cve4` (같은 방식으로 뽑은 51건, cve2·cve3 제외)로 재야 한다.
- 77576 은 reg_guard 가 '수정 후에도 남는 건이 새로 생김' 으로 표시한다. 기존 탐지를 잃은 게 아니라 새 탐지가 수정본에서도
  나오는 것이다: 수정이 값을 자체 이스케이프 함수에 통과시켜 `identifier2` 로 끼우는데, 그 함수를 살균기로 알지 못한다.
- 수정 후에도 남는 10건은 대부분 '같은 sink 가 수정 뒤에도 있고 검증만 추가된' 형태다. 검증을 인식하지 못하는 한계다.
- cve3 실행 중 portainer(63415) 수정 후 쪽이 저장소당 15분 제한에 걸렸다 (d57 에서는 12분 30초). 제한을 늘려 그 건만
  다시 돌려 병합했다. 큰 저장소는 부하에 따라 제한을 넘을 수 있으니 `FAIL` 줄이 있으면 그 건만 다시 돌릴 것.

---

## 19. 규칙 고도화 12차 (2026-12-11, d60) — 54/61 유지, 후보 −3.7%, 검증 세트 cve4 추가

`reg_guard.py c2_d59.json c2_d60.json` → **놓침 0건**, 새로 잡음 0건. findings 5,747 → 5,414, 검토 후보 7,751 → **7,462**.
감산 항목은 `whatif_pred.py` 로 cve2·cve3 정탐 손실 0 을 먼저 확인했다.

- **`py-reflect`** (−202): `getattr(obj, "name", 기본값)` 은 반사가 아니다. 이제 getattr/setattr 은 속성 이름(둘째 인자),
  `__import__`/`import_module` 은 모듈 이름(첫 인자)이 외부 값일 때만. 전에는 모든 인자를 봐서 대상 객체가 요청에서 오면 보고했다.
- **`py-subprocess`** (−61): `cmd = ["git", "clone", url]; subprocess.run(cmd)` — 리스트로만 대입된 변수 + `shell=True` 없음은
  인라인 리스트와 같이 셸 해석이 없다. 대입문에 `"sh"`/`"bash"`/`"-c"`/`"cmd"`/`"powershell"` 이 보이면 그대로 보고 (변형 테스트에 반례).
  **남는 위험**: 리스트를 다른 함수에서 만들어 넘기거나 `cmd += [...]` 로 셸을 덧붙이는 경우는 대입문만 보므로 판단하지 못한다
  — 그 경우 `assigns` 에 리스트가 아닌 대입이 있어 필터가 걸리지 않고 그대로 보고된다 (안전한 쪽).
- **`js-regexp`** (−26): `regExpQuote` · `escapeRegExp` · `escapeStringRegexp` 등 이름의 이스케이프 함수를 DOS(정규식 주입) 살균기로.

### 19.1 검증 세트 cve4
`H:/ca-bench/cve4` + `bench/cve4/truth.json` — cve3 와 같은 방식(16.4)으로 뽑은 51건, cve2·cve3 권고 제외.
cve3 는 d58~d59 의 sink 보강 근거로 썼으므로 일반화 측정은 cve4 로 한다. **cve4 미탐을 보고 규칙을 고치면 cve4 도 같은 처지가 된다**
— 고친 뒤에는 다시 새 세트를 뽑아 잴 것 (`ghsa_build.py <폴더> --exclude cve2/truth.json cve3/truth.json cve4/truth.json`).

    SET=cve4 PFX=c4 TRUTH=<repo>/bench/cve4/truth.json EVAL=eval_cve3.py CA=<분석기> sh run_cve2.sh <tag>

---

## 20. cve4 기준선 (2026-12-11) — 규칙이 본 적 없는 51건에서 **12/51 (24%), 그중 11건은 수정 후에도 지적**

분석기 `d59` (커밋 `4ff2b78` 상태), `c4_d59t.json`. 이것이 지금 분석기의 일반화 수준이다. cve2 의 89% 는 개발 세트 수치다.

| 유형 | 건수 | strict |
|---|---|---|
| 인증/인가 우회 | 6 | 1 |
| 프로토타입 오염 | 3 | 0 |
| 경로 조작 | 6 | 1 |
| SSRF | 6 | 0 |
| XSS | 6 | 1 |
| 역직렬화 | 6 | 1 |
| 명령/코드 실행 | 6 | 2 |
| SQL 인젝션 | 6 | 3 |
| XXE·리다이렉트 | 6 | 3 |

- 수정 후 사라지는 것은 1건(68934)뿐이다. 나머지 11건은 같은 sink 가 수정 뒤에도 있고 검증·이스케이프만 추가된 형태 —
  분석기가 저장소 고유의 검증 함수를 살균기로 알지 못한다. **'오탐 0%' 와 가장 먼 지점이 여기다.**
- 92692 (sulu) 는 분석이 죽어서 미탐이다 (20.2 의 버그).

### 20.1 미탐 39건 분류 (수정 패치를 읽고 나눔)
| 원인 | 대략 | 예 |
|---|---|---|
| 라이브러리/프로토콜 내부 로직 | 17 | node-tar PAX 헤더, Hono css 이스케이프, msgpack5 옵션 병합, basic-ftp 파서, AdonisJS 경로 인코딩, Struts 태그, c3p0, spring-graphql, tinyhttp sendFile |
| 인가·테넌트 로직 | 6 | Istio 정책, 위임 만료 미검사, DNS 리바인딩(Host 검사 없음), 테넌트 범위 없는 조회, 대소문자 접두사 비교 |
| 검증은 있는데 약함 (우회) | 5 | `'..' in path` 만 검사, `strpos($f, 'phar://')` 대소문자, 끝이 고정되지 않은 엔드포인트 비교, 불완전한 이전 수정 |
| 진입점을 몰라 버려짐 | 2 | `mcp.tool()(fn)` 호출 형태 등록 (141546) |
| sink 누락 | 2 | pyzmq `recv_pyobj` (66455), Databricks `execute_statement` |
| 범주 불일치·채점 | 3 | docutils 는 XSS 로는 잡히나 권고 유형이 SSRF, Blade 템플릿 후보를 채점기가 세지 않음 (20.3) |
| 분석 실패 | 1 | sulu 재귀 한도 (20.2) |
| 기타(설정·버전만 바뀜) | 3 | Outstatic, OSAC, veraPDF |

위 두 줄(23건, 59%)은 패턴 분석기가 잡을 수 없다. 셋째 줄 '약한 검증' 은 `redirect-prefix-only-check` (17.2) 처럼 유형별 규칙을
만들 수는 있으나, 검증이 '있다' 는 것을 지금은 안전 신호로 쓰고 있어 설계가 반대 방향이다 — 다음 과제.

### 20.2 버그: 긴 메서드 체인에서 분석 전체가 죽음
`$b->node()->node()…` 가 250단을 넘으면 (PHP 설정 트리 빌더) 호출 대상 해석(`resolve` → `recv_classes` → `ret_classes`)이 링크마다
4프레임을 써서 파이썬 재귀 한도(1000)를 넘고, `RecursionError` 로 그 저장소 분석이 통째로 실패했다. 순환은 아니다(가드 있음).
수정(d61): 해석 진입 시 한도를 12000 으로 올리고, 그래도 넘으면 체인의 바깥에서 한 번만 잡아 그 호출을 미해결로 둔다.
`tests/deep_chain_test.py` (700단 체인 + 같은 함수의 `system($_GET[..])` 가 보고되는지).

### 20.3 채점기: 템플릿 후보
`eval_cve2.ac_items` 는 접근통제·인젝션 후보만 모아서, XSS 권고의 수정 지점이 템플릿 파일일 때 그 줄에 나온 `TEMPLATE` 후보
(Blade `{!! $post->content !!}`)를 세지 않았다. `eval_cve3.py` 에서만 TEMPLATE 후보를 더한다 (cve2 점수의 연속성 때문에 eval_cve2 는 그대로).
같은 기준으로 다시 채점: cve3 d57 9/51, d59 14/51 (변화 없음), cve4 d59 11 → 12/51 (77515, 수정 후에도 남음).

## 21. d61 — 서버가 만든 리다이렉트·리터럴 식 빌더 제외, 재귀 버그 수정

cve2 전체 실행 (d60 → d61): STRICT 54 → 54, 놓침 0, 새로 잡음 0, 수정 후에도 남음 14 → 14, 후보 7,462 → 7,390 (−1.0%).
정답 파일 적중·정답 파일 밖 후보 수는 그대로다 — 줄어든 72건은 채점 대상 밖(접근통제·인젝션 외 후보)이다.

- `redirect(url_for(...))` / `reverse` / `reverse_lazy` / `resolve_url`: 라우트 이름으로 서버가 만든 URL 은 REDIRECT 살균기로 본다
  (`py-url-for`, 수신자가 없거나 `flask`/`urls`/`shortcuts` 일 때만).
- PHP SQLI: 인자가 문자열 리터럴과 연결뿐인 식 빌더 호출(`$qb->where('a.id = :id')`)은 sink 인자로 세지 않는다 (`_php_expr_literal_only`).
- 20.2 의 재귀 버그 수정 (`resolve.py`) 과 `tests/deep_chain_test.py`.

cve4 에서의 사전 확인(what-if, d59 결과에 같은 조건 적용): 12 → 12, 잃는 정탐 없음. sulu(92692) 는 이제 분석이 끝난다 —
cve4 재실행은 d62 뒤에 한 번에 한다.

## 22. d67 — 검토 대기열을 43% 줄임, C/C++·셸·바이너리 추가, WordPress 권한 확인 누락

cve2 전체 실행 (d61 → d67): STRICT 54 → 54, 놓침 0, 새로 잡음 0, 수정 후에도 남음 14 → 14.
`candidates.json` 7,452 → 4,220 (−43%), 정답 파일 밖 후보 3,230 → 1,822, 정답 함수 적중률 5.7% → 8.5%.

**정직하게 적어 둘 것**

- 전체 실행 자체의 결과는 STRICT 56, 수정 후 잔존 16 이었다 (reg_guard 실패). 새로 잡힌 2건(CVE-2026-77243/77244)은 우연이다 —
  실제 결함은 토큰 검증기인데, 같은 파일의 업로드 함수에 붙은 "같은 내부 함수(…)를 부르는 다른 진입점에는 권한 검사가 있음" 의심이 채점에 걸렸다.
  저우선 분류의 접두어가 실제 문구와 달라(`같은 내부 함수를 부르는` ↔ `같은 내부 함수(`) 이 의심만 빠지지 않고 남았던 것이다.
  접두어를 고친 뒤의 수치(위)는 **다시 실행한 것이 아니라 d67 산출물에 고친 `_low_tier` 를 적용해 계산**했다 (`c2_d67b`). 분류는 후보별 독립 판단이라 결과는 같아야 하지만, 다음 전체 실행에서 확인할 것.
- d62 에서 "새로 잡음 2건" 으로 보였던 것도 같은 우연이다. 성과로 세지 않는다.
- 줄어든 후보는 지운 것이 아니라 옆 파일로 옮긴 것이다: `candidates_low.json` 995건, `authz_inventory.json` 1,505건 (cve2 수정 전 합계).
  저우선 중 동시성 추정(458)·설정 위생(103)은 cve2/3/4 정답에 그런 유형이 없어 **옮겨도 되는지 측정할 수 없다**.
- C/C++·셸·바이너리는 단위 픽스처로만 확인했다. 실제 CVE 세트가 없다 (GHSA 에 C 생태계가 없음).
- cve3/cve4 는 가정 평가(기존 산출물에 같은 조건)로만 봤다: 14 → 14, 11 → 11. 재실행 필요. cve5·cve6(PHP/Java/Go 47건)은 아직 한 번도 돌리지 않았다.

**바뀐 것**

- 검토 대기열 (`candidates.py`): 특이 근거 없는 진입점 인가 확인 → `authz_inventory.json`. 동시성 추정·영향 낮은 유형·설정 위생·이웃 비교뿐인 인가 의심·
  이름부터 `cmd`/`code` 인 매개변수를 실행하는 호출자 없는 함수 → `candidates_low.json` (`tier`, `tier_reason`). 같은 함수의 같은 유형은 하나로 합침(`also`).
  검토 순서 `review_rank`: 구조 규칙 → 저장소 안에서 드문 규칙 → 심각도 → 입력원. 첫 정탐이 5위 안에 드는 CVE: cve2 22 → 42/53, cve3 6 → 10/14, cve4 6 → 8/11 (가정 평가).
- 새 언어: C/C++ (`extract_native.py`, tree-sitter-c/cpp), 셸 (`shscan.py`), ELF/PE (`binscan.py`). `requirements.txt` 에 추가.
- Go: ORM 조각 SQLI, LDAP 필터, Location 헤더, net.Dial; `filepath.Clean` 은 루트를 붙인 형태일 때만 살균기. 오탐만 내던 가져온 규칙 3개 제거.
- Java: 소켓 주소 SSRF, Batik XXE. PHP: URL 속성에 HTML 이스케이프만 한 출력.
- WordPress: `wp-ajax-missing-capability` (admin-ajax 처리기가 `current_user_can()` 없이 상태 변경). `logic.ROLE_RE` 가 CMS 권한 함수를 인식.
  권한 확인을 한 줄마다 후보를 내던 `sg-php-auth-1` 제거.
- 비밀값 필터, 로그 자격증명 규칙, 객체가 아닌 매니페스트 처리.

조사와 항목별 상태는 `SAST_CHECKLIST.md`. 남은 큰 항목: 패치 서명 클론 탐지, PHP/Java 소유권 검사 추론, 이웃 함수 비교, 변경분 경계 분석, 입력원 종류 태그.

## 23. d68 — PHP 소유자 확인, 클론 탐지, C 반환값 일탈 / cve6 첫 측정 10/47

cve2 전체 실행 (d61 → d68, 클론 탐지는 끔): STRICT 54 → 54, 놓침 0, 수정 후에도 남음 14 → 14, 후보 7,452 → 4,211.
d67 대비 후보는 4,220 → 4,211 로 거의 같다 — 이번 묶음은 줄이기가 아니라 새 탐지다.

**cve6 (PHP·Java·Go 47건, 규칙이 본 적 없는 세트, d67 로 측정): STRICT 10/47 (21%)** — PHP 5/16, Go 2/15, Java 2/14, JS 1/2.
그중 7건은 수정 후에도 같은 자리를 지적한다 (취약 코드와 고친 코드를 구분하지 못함). cve2 의 54/61 은 과적합이 섞인 수치이고, 이쪽이 실제 수준에 가깝다.
놓친 37건을 읽어 보면 대부분 "방어가 있긴 한데 틀린" 검증 로직 결함이다 (IPv6 변환 주소를 놓치는 SSRF 차단, 정규화 전 경로 비교, 불충분한 이스케이프,
서명 검증 범위). 패턴 규칙으로 가릴 수 없어 `skills/` (검증 함수 목록 + 유형별 점검 지시서)로 대응한다.

- `php-missing-owner-check`: 저장소 안에서 소유자 열로 거르는 테이블을 요청 id 만으로 읽기·수정·삭제하는 PHP 진입점. 진입 함수 안의 SQL 문자열만 본다.
- Java: 소유자가 조건에 든 Spring 파생 질의(`findByIdAndOwner`)를 소유자 확인 누락으로 잡던 오탐 수정.
- `clone-known-vuln` (`clones.py`, 서명 252개): cve2~4 패치에서 만든 서명이라 **그 세트 벤치는 `CA_CLONE_SIGS=off` 로 돌린다** (켜면 암기).
  교차 저장소 23개에서 오탐 0, 실제 포크 복제 1쌍. 재현율은 알 수 없음.
- `c-deviant-unchecked-return`: 저장소의 10곳 이상이 반환값을 쓰는 함수를 1~2곳만 버릴 때. 픽스처로만 확인.
- 입력원이 명령행 인자·환경변수뿐인 흐름은 저우선 (C/C++·셸 제외). 회차 비교에 경계 변화(`delta_reason`).

정직하게: PHP 소유자 확인·C 반환값 일탈·경계 변화는 단위·픽스처 테스트만 통과했고 실제 저장소 오탐률은 재지 않았다.
C/C++ 검증 세트(cve7, 41건)는 체크아웃만 끝났고 정답 파일은 아직 없다 (`H:/ca-bench/build_cve7.py truth` → `verify`).
dev70 (조건부 살균 지배 관계 수정, Java 라이브러리 XXE, Go SQL 소유자 조건, NoSQL 경로 매개변수)은 전체 실행 전이다.

## 24. d70 — 조건부 살균 지배 관계, 라이브러리 XXE, 소유자 조건 / 스킬 모음집 / cve7 정답

cve2 전체 실행 (d68 → d70, 클론 탐지 끔): STRICT 54 → 54, 놓침 0, 수정 후에도 남음 14 → 14, 후보 4,211 → 4,213.
cve2 에서는 숫자가 움직이지 않는다 — 이번 수정은 cve6 에서 놓친 것을 읽고 찾은 일반 결함이라 효과는 cve6 재실행으로 재야 한다.

- trace: `if` 안에서만 살균한 값을 모든 경로에서 살균된 것으로 보던 결함 수정 (최상위 사용을 지배되는 것으로 취급했음).
- trace: 보호 설정 없는 XML 파서로 자기 매개변수를 파싱하는 공개·보호 메서드는 호출자가 없어도 후보로 남긴다 (라이브러리).
- logic: SQL 문자열 안의 소유자 열 조건을 소유자 확인으로 인정 (Go `:=` 포함). NoSQL 은 입력원이 경로 매개변수뿐이면 저우선.
- 위 두 trace 수정은 cve6 의 Kubeshark·XDocReport 를 읽고 만들었으므로 그 2건은 더 이상 "본 적 없는" 사례가 아니다.

`skills/` — 유형 20개·섹션 99개의 점검 지시서와 검증 함수 목록(`find_validators.py`). 측정과 한계는 `skills/README.md`.
신호를 고를 때 보지 않은 세트에서 패치된 함수가 목록에 든 비율은 11/153 (약 7%), 저장소당 목록 5개 안팎.

`bench/cve7/truth.json` — C 32건·C++ 8건. dnf5 1건은 Windows 에서 체크아웃이 안 돼 뺐다. 실행:
`SET=cve7 PFX=c7 TRUTH=H:/업무자료/code-analyzer/bench/cve7/truth.json EVAL=eval_cve3.py CA=… sh run_cve2.sh <tag>`

## 25. d71 — C/C++ 규칙 3개 / 첫 실측: cve7 5→9/40, cve5 13/51, cve6 10/47

| 세트 | 점수 | 수정 후에도 남음 | 후보 |
|---|---|---|---|
| cve7 (C 32·C++ 8, d70 → d71c) | 5/40 → 9/40 | 5 → 5 | 1,777 → 1,803 |
| cve5 (51건, d70, 첫 실행) | 13/51 | 11 | 3,849 |
| cve6 (47건, d67 → d70) | 10/47 → 10/47 | 7 | 3,646 → 3,650 |
| cve2 회귀 (d70 → d71) | 54 → 54, 놓침 0 | 14 → 14 | 변화 없음 |

- 형식 문자열: 저장소가 선언한 printf 식 가변 인자 함수에 리터럴이 아닌 형식을 **마지막 인자로** 넘김. 래퍼 이름을 적지 않고 선언
  (원형 포함)에서 위치를 얻는다. 인정 조건: 인자 이름에 fmt/format, 함수 이름에 printf, 또는 본문이 v*printf 로 넘김.
  제외: 같은 이름의 일반 함수가 저장소에 있음, 형식 표 조회 `msgs[i]`, 상수 삼항, 앞 인자가 문자열 리터럴, 래퍼가 받은 형식을 그대로 넘김.
- `c-archive-entry-path`: 압축 항목 이름 API 뒤에 같은 함수에서 파일을 만드는데 `..`·정규화 검사가 없음.
- `c-alloc-len-mul`: 문자열 길이 × sizeof(char 아님) 를 넘침 검사 없이 할당 크기로 (할당 매크로 포함, `main` 은 제외).

정직하게:
- cve7 에서 새로 잡은 4건(libexpat, OwnTracks, CVE-2022-4639, Vita3K)은 그 패치를 읽고 만든 규칙으로 잡은 것이다. 수정 후에는
  4건 모두 사라진다. 다른 저장소에서의 오탐률은 재지 않았다. 형식 문자열 후보는 40개 저장소에서 28 → 35.
- cve2 회귀는 과탐 제외 조건을 넣기 전의 d71 로 돌렸다. 이후 바꾼 것은 C/C++ 형식 문자열 경로를 좁히는 것뿐이고 cve2 에는 C 가 없다.
- cve6 의 Kubeshark 는 d67 에서 "살균됨"으로 잘못 판정된 항목이 정답 줄과 겹쳐 점수에 들었던 것이다. d70 에서 오판은 사라졌지만
  표준입력 JSON-RPC(MCP stdio) 인자를 외부 입력으로 보지 못해 후보에서 빠진다 — 남은 일.
- cve5 의 13건 중 11건, cve6 의 10건 중 7건은 수정 후에도 같은 자리를 지적한다.
- C/C++ 에서 남은 31건은 길이·수명·권한 로직이라 규칙으로 가리지 못한다 (`skills/types/memory.md` 지시서로 넘김).

## 26. d72 — PHP unserialize 의 클래스 제한 인정 / 탈락 필터 what-if

cve2 (d71 → d72): 54 → 54, 놓침 0, 14 → 14. cve5 (d70 → d72): 13 → 13, 놓침 0, **수정 후에도 남음 11 → 9**.

- `unserialize($x, ['allowed_classes' => [A::class]])` 를 방어로 인정 (`=> false` 만 인정하고 있었다). `=> true` 는 계속 잡는다.
- 규칙의 `nocode` 는 호출 첫 줄뿐 아니라 인자 텍스트에도 맞춰 본다 (여러 줄에 걸친 호출).
- cve5 의 OpenSTAManager·TYPO3 mailqueue 를 읽고 만든 수정이다.

탈락 필터 what-if (`H:/ca-bench/whatif_drop.py`): "외부 입력 미확인"으로 뺀 sink 를 분류별로 되살렸을 때 정답 hunk 에 드는 비율은
가장 높은 PATH 도 0.3~0.5% (cve5·6 에서 29/5,988, cve3·4 에서 21/8,304). 판정·규칙·호출 깊이로도 갈리지 않는다 — 필터는 유지.
cve5 에서 놓친 38건: 후보는 있으나 다른 함수 16, 탈락에만 15, 아무것도 없음 5, 저우선에만 2.

## 27. d73 — 표준입력 JSON-RPC 진입점 (전체 회귀 미실행)

**전체 실행으로 검증하지 않은 채 커밋했다** (cve3·cve4 재실행이 돌고 있어 뒤로 미룸). 단위 테스트 전부와 Kubeshark 단건만 확인.
다음 세션에서 할 일: cve2 회귀 (d72 → d73, `CA_CLONE_SIGS=off`) 와 cve6 재실행. CVE 를 잃으면 이 커밋을 되돌린다.

- `frameworks.py` `stdio_rpc()`: Go 함수가 표준입력을 Scanner/Decoder/Reader 로 읽고 JSON 을 변수로 풀어 그 변수를 넘겨 부르면,
  불린 함수를 진입점으로 등록한다 (MCP stdio 서버). 프레임워크 이름이 아니라 "읽기 → 풀기 → 넘기기" 모양으로 찾는다.
- 진입점 종류는 MCP 로 두어 경로별 인가 후보가 붙지 않는다.
- `_rpc_vars()` 는 문자열 처리다 — 같은 일을 하는 정규식이 ReDoS 검사에서 POLY 였다.
- `CACHE_VERSION` 165.
- cve6 Kubeshark (CVE-2026-129235) 를 읽고 만든 것이다. 수정 전 정답 줄 (`cmd/mcpRunner.go:904`) 이 PATH 후보로 올라오지만
  수정 후 (919행) 에도 남는다 — `O_NOFOLLOW` 와 경로 검사가 충분한지는 판단하지 못한다.

## 28. d74 — 회귀 12종 복구, K&R 추출, 셸 인용 누락 (CVE 세트 전체 실행은 진행 중)

**회귀 12종을 이 PC 에서 처음 돌렸다** (`bench/` 데이터 + 기준 `H:/ca-bench/ca_push` = b5f3c50). CVE 세트에서만 "잃은 것 0"을 확인하고 넣은
후보 감축 필터들이 실습 앱 벤치에서는 정답을 잃고 있었다: real2 -1, real4 -2, real5 -1, real6 -2, real7 -5, vnseed -1, OWASP Python 약한 난수 99 → 19.
**커밋 전에 `score_cmp2.sh` 도 돌려야 한다.**

| 벤치 | 기준 | 수정 전 | d74 |
|---|---|---|---|
| real2 / real4 | 48/61, 66/71 | 47, 64 | 48, 66 |
| real5 / real6 / real7 | 69/69, 48/67, 41/59 | 68, 46, 36 | 68, 46, 38 |
| real3 / real8 | 56/64, 41/66 | 같음 | 같음 |
| r10 / OWASP Java | 100%, 오탐 0 | 같음 | 같음 |
| vnseed / OWASP Python | 11/12, 100% | 10, 82.3% | 11, 100% |

고친 것:
- 저우선 강등 예외 (`candidates.py`): RACE 는 쓰기 근처에 SQL 상대 갱신(`SET x = x - ?`)이 있으면 대기열에 남긴다 (전체 세트 저우선 RACE 약 2,100개 중 1건만 해당).
  약한 난수는 그 문장에서 해시로 감싸거나 token·otp·salt 등에 대입되면 남긴다 (저우선 82개 중 11개).
- `py-weak-random`: 결과 변수가 같은 함수 뒤 줄에서 세션·쿠키·토큰 맥락에 쓰이면 탐지 (`_ctx_later_use`), 분포 함수 이름 복구.
- `frameworks.py` `handler_table()`: JS/TS 에서 요청 처리 함수가 같은 파일의 객체 리터럴에서 요청 값으로 함수를 골라 부르면 표의 함수가 진입점.
- `trace.py` `_declared_taint_param()`: 호출자 없는 함수라도 sink 에 닿는 매개변수 이름이 user_input·userPath·untrusted 류면 입력원으로 본다.

남은 차이 6건: real5 타인 비밀번호 변경·real7 debug 엔드포인트·real7 평문 비밀번호·real6 저장형 XSS 는 기준의 적중이 우연 (파일+유형 채점).
real7 `rand.py` (맥락 없는 난수), real6 `dsvw.py` (튜플 대입 람다), real7 역할 검사 없는 기능 (되살리면 후보 약 240개 증가라 기각) 은 실제로 놓친다.

C/C++ (cve7 의 less CVE-2022-48624 를 읽고 만듦):
- `extract_native.py`: 옛 방식(K&R) 정의의 매개변수와 자료형을 읽는다. `#if` 블록 안에서 '선언 + 블록'으로 읽히는 K&R 정의도 함수로 묶는다.
- 규칙 `c-shell-quote-deviation`: printf 식으로 조립한 명령을 popen/system (또는 감싼 함수) 에 넘기는데, 저장소의 다른 2곳 이상은 quote/escape 로
  감싸고 이 함수만 문자열 매개변수를 그대로 넣는다. less 는 수정 전에만 잡힌다.
- C-Kermit (CVE-2026-129121), MPD (CVE-2026-49128) 는 규칙 대상이 아니라 스킬 시트로 넘김.

cve3·cve4 (d59 → d72): cve3 14 → 14, cve4 11 → 15, 놓침 0. cve4 수정 후에도 남음 11 → 14.
d74 CVE 세트 (실패·시간초과 0, 놓침 0): cve2 54 → 54 (수정 후 남음 14 → 14, 정답 파일 밖 후보 1,822 그대로),
cve7 9 → 10 (less 새로 잡음, 남음 5 → 5, 후보 +15), cve6 10 → 11 (Kubeshark 새로 잡음 — 수정 후에도 남는다, 남음 7 → 7, 후보 +0).
실행은 메모리 부족 자동 중단으로 네 번 끊겨 이어 돌렸다 (`run_cve2.sh` 는 같은 태그로 다시 부르면 이어서 한다). `CACHE_VERSION` 168.

## 29. d75 · cve8 · AI 검토 팩 (2026-12-15)

**분석기 d75** (모듈 수준 리터럴 검사 인정, `safe_*_path` 도우미, `py-pathlib-any` 규칙 — 커밋 `87a1a98a`)
- cve2 54→54(노이즈 1822→1819), cve3 14→14(1606→1600), cve4 15→15(수정 후에도 남음 14→13, 노이즈 1867→1886). 잃은 CVE 없음.
- `py-pathlib-any` 는 패치를 읽은 저장소(KiCad MCP) 한 곳에서만 후보 11개를 냈다. 독립된 재현율 증거가 아니다.
- cve5·6·7 은 d75 로 다시 돌리지 않았다.

**cve8** (새 33건: Python 10, JS 8, TS 8, Go 6, PHP 1 — `bench/cve8/truth.json`)
- 분석기 적중 11/33. 그중 8건은 수정 후 코드에서도 같은 자리를 지적한다(깨끗한 적중 3건).

**AI 쪽 도구** (`skills/`)
- `find_sinks.py` — 값을 끼워 넣어 만든 SQL·명령·동적 코드·이동 대상·내려주는 파일 자리. 세부 규칙(프로젝트 이스케이프 함수, 접두어뿐인 형식 문자열,
  라우트 리다이렉트, 상수만의 경로)으로 4개 세트 8,032 → 5,905개. 정답 줄 근처 79 → 77(빠진 2개는 로그인 고정 리다이렉트, CVE 와 무관).
- `review_pack.py` — 볼 함수만 잘라 `batch_NN.md` 로 나눈다. 묶음마다 코드 아래에 번호 붙은 할 일·넣어 볼 입력·결론 규칙을 넣는다.
  넓은 묶음(표시 없는 함수)은 `--wide` 일 때만. 싣기 전 코드 정제는 증명되는 것만 버려 5% 수준(`bench/refine_guard.py` 로 정답을 버리지 않는지 확인).
- `bench/aitest.py`, `bench/sinks_dump.py` — 정답을 가린 시험 준비·채점, 자리 목록 전후 비교.

**Haiku 시험 — cve8, 정답이 든 batch 하나만 줌** (이 세트는 지시문·규칙을 만들 때 보지 않았다)
- 정답 줄이 기본 팩에 들어온 것: 분석기가 잡은 11건 중 9건, 놓친 22건 중 13건.
- 잡은 9건: 8건을 정탐으로 유지, 1건(ckan-mcp SSRF — 후보 분류가 AUTHZ)을 오탐으로 닫음.
- 놓친 13건: 5건을 짚음(mail-parser 경로 조작, async-upnp 위치 검증, OpenCVE SSRF, lightrag XSS, nuxt-og-image — 마지막은 같은 매개변수를 경로 조작으로 보고),
  1건 UNSURE(Nuxt `%2F`), 6건 놓침, 1건은 답 JSON 이 깨져 채점 못 함. 짚은 것은 보고 내용을 CVE 요약과 대조한 판단이고 패치와 줄 단위로 맞추지는 않았다.
- 판정 172개 중 TP 33 + FINDING 18(30%), UNSURE 11. 정답 묶음 밖 판정의 정확도는 확인하지 않았다.
- 전체로 보면 cve8 33건 중 "분석기 + Haiku 팩 검토" 로 남는 것은 최대 8 + 5 = 13건이다(batch 를 전부 돌렸다고 가정, 실제로는 정답 batch 만 돌림).

**앞선 회차(참고, 독립 아님)**: Sonnet 급 첫 지시문은 놓친 것 8건 중 1건, 정탐 4건 중 3건 유지. 지시문을 고친 뒤 재시험 6건 중 4건. Haiku 는 같은 사례로 정탐 4/4 유지 + MantisBT.

**남은 것**
- compose-lint: Haiku 가 "심볼릭 링크를 따라간다" 고 적고도 OK 로 닫았다 — 경로 묶음의 할 일에 링크·기준 폴더 확인을 결론 규칙으로 넣어야 한다.
- 팩에 안 들어오는 유형: 프로토타입 오염, 인증 미들웨어 논리, 웹훅 서명, 반사형 XSS. 잡는 단계 규칙이 없다.
- 코드 정제를 더 하려면 함수 밖으로 값을 따라가야 한다 — 자리들을 분석기 추적에 태우는 작업.
- subprocess 목록 호출, `loadClass`, `call_user_func_array` 세부 규칙.

## 30. 검토 팩 고도화 (2026-12-15) — 팩 적중, Haiku 시험, 한계

목표(사용자): 분석기만으로 정탐률 높고 오탐률 낮게, AI 를 쓰면 놓친 것까지 전부. 수치는 **한 번 실행으로 보장되는 값**만 성과로 친다.

**기본 팩에 정답 줄이 들어오는 비율** (cve3·4·5·8, 186건. 코드가 계산하므로 실행마다 같다. 측정: `H:/ca-bench/fx/notin.py`)

| 시점 | 팩 안 |
|---|---|
| 시작 | 108 |
| 이름 격자(find_validators) · 반복문 키 복사 · HTML 속성 · 값만으로 짠 경로 · 질의 전체가 요청 필드 | 129 |
| 줄 모양 규칙(find_checks.py) + 판단 함수에 분량 우선 배정 | 145 |
| 긴 함수를 자리 주변 창으로 나눔 · `=>` 를 대입으로 읽던 정제 버그 수정 | 150 |
| 줄 모양 규칙 4종 추가 · 캐시 키/접두어/응답 판별 이름 규칙 | 157 (84%) |

- 세트별: cve3 42/51, cve4 41/51, cve5 43/51, cve8 31/33. 모든 단계에서 새로 잃은 정답 없음.
- 마지막 이름 규칙 3종은 cve8 의 놓친 사례를 보고 만들었고 다른 세트에서는 0건 늘었다 — 일반 규칙이라 보기 어렵다.
- 남은 29건: 정답 파일 정보가 없거나 설정 파일뿐(envd, LLMKube, Sylius, c3p0), 인증·인가 논리(Fider, Pion DTLS, Algernon, Portainer, Terragrunt),
  병합·복원 함수, 역직렬화, 문자셋별 이스케이프, 출력·정화, 정렬 인자.
- 뺀 규칙: "속성값에 이어 붙이기"(760자리, 정답 0). 자리 수 대비 적중이 낮아 좁힐 것: "앞·뒷부분 비교", "직접 만든 이스케이프", HTML 속성 끼워 넣기.

**Haiku 시험** (사례마다 정답이 든 batch 하나만 검토. 저장소 전체 팩을 돌린 것이 아니다. 발견 검증은 Sonnet)

| 세트 | 분석기 정탐 유지 | 놓친 것 짚음 | 발견 정확도 |
|---|---|---|---|
| cve8, 같은 팩 두 번 | 10/10, 10/10 | 14/18, 14/18 (둘 다 짚은 것 13) | 30% (107건 중 32) |
| cve5, 한 번 (지시문을 맞추지 않은 세트) | 9/11 | 18/31 (보류 4) | 32% (133건 중 42) |

- cve8 수치는 그 세트의 실패를 보고 지시문을 고친 뒤라 실제보다 높다. cve5 가 실제 성능에 가깝다.
- 실행마다 갈리는 사례(Handlebars, GitPython)는 놓친 것으로 친다.
- 검증자(Sonnet)가 실제 CVE 인 joi·node-csv 프로토타입 오염을 "영향 없음"으로 판정했다 — 정확도는 그만큼 낮게 잡힌 값일 수 있다.
- 오탐 사유(cve5): 영향 없음 30, 원래 기능 28, 운영자만 정하는 값 17, 막는 코드 있음 10, 오독 4.
- 2차 확인(자기 발견을 세 질문으로 다시 봄)은 채택 안 함: 오탐 75 중 17 을 걸렀지만 실제 문제 3건(정답 묶음 1 포함)을 버렸다.
  "그 함수의 목적 자체인가" 질문이 SSRF 를 닫았다. 위치·출처 두 질문만 쓰면 16 거르고 1 버림 — 그 1건 원인 확인 전에는 쓰지 않는다.
- 효과가 있었던 지시: 값이 외부인지의 정의를 안내문에 둠, 인가 후보는 "누구의 데이터인가"부터, 모든 묶음 끝에 "다른 위험 동작을 훑는 마지막 단계"를 두고
  결론을 그 단계부터 봄(한 분류 절차로 보다가 같은 함수의 다른 위험을 적고도 닫던 문제), 파일 권한 항목. 효과 없었던 것: 경로 매칭 디코딩 항목, 서명 범위 항목.

**분석기가 놓친 133건의 내역** (cve3·4·5·8): 아예 못 봄 85, 자리는 찾았는데 외부 입력 미확인으로 탈락 39, 후보로 냈지만 분류가 달라 채점 제외 8, 저우선 1.
- 탈락 규칙을 풀 수는 없다: 같은 사유의 탈락 기록이 정답 한 건당 500~1,000개.
- find_sinks 자리를 분석기 결과로 승격하는 것도 근거 부족: 출처가 외부인 SQL 자리 527개 중 놓친 사례 3건.
- 다음: 분류 불일치 8건(위치는 맞음) → 탈락 39건의 세분 조건 → 못 본 85건의 유형별 규칙(규칙마다 회귀 벤치).

도구: `skills/find_checks.py`(줄 모양 규칙), `bench/aitest.py loadj`(깨진 답 파일에서 판정 건지기), 스크래치 `H:/ca-bench/fx/{notin,notin2,notin3,pack_prep5,pack_prep8}.py`,
정답 키 `H:/ca-bench/aitest_pack{5,8}_key.json`.

## 31. 검토 개수 줄이기 (2026-12-16) — 묶음 수가 곧 AI 비용

사용자 기준: Haiku 는 벤치할 때만 쓰는 기준이고 운영은 상위 모델. 검토 대상의 절대 개수를 줄여야 한다 (미탐 없이, 오탐 적게).

네 CVE 세트 186개 저장소 합계 (측정: `H:/ca-bench/fx/volume.py`, 순위 위치는 `rankpos.py`)

| 시점 | 묶음 | 팩 안 정답 |
|---|---|---|
| 시작 (A 10,817 · B2 9,349 · B3 6,386 · B1 2,852 · B4 1,272) | 30,676 | 157 |
| 저우선 후보(B4)는 `--wide` 일 때만 | 29,896 | 157 |
| 분석기가 올리지 않은 자리는 테스트 이름 파일에서 뺌 | 29,609 | 158 |
| 한 줄 판정 후보(비밀값·템플릿 원문 출력)를 25개씩 목록 묶음으로 | 28,332 | 158 |

- 저장소당 중앙 100, 평균 152, 최대 731. 분량 한도(6,000줄)를 채운 저장소는 66개 — 한 종류를 빼면 다른 종류가 채워 총량이 덜 준다.
- 묶음 하나에 지시문이 약 5,000자 붙는다. 한 저장소는 전체 분량의 68% 가 지시문이었다. `--model large` 는 batch 를 2,400줄로 묶고 같은 절차를 한 번만 싣는다(검출률 미측정).
- 종류별 상한은 못 쓴다: 첫 정답 묶음이 100번째 뒤에 나오는 사례가 종류마다 있다. 저장소당 30개 상한이면 묶음 42% 로 줄고 정답 38건을 잃는다.
- 분석기 후보의 우선순위가 정답을 앞에 두지 못한다: P1 2,530개에 정답 22건, P3 5,872개에 52건.
- 좁히려다 실패한 것 (정답과 나머지가 갈리지 않음): 탈락 기록의 사유·판정·신뢰도·심각도·규칙, 탈락 자리의 함수 안 출처 판정(상수로만 만든 것 107/23,843),
  검증 함수 본문에 판단이 없는지(1,877개가 빠지지만 `quote`·`escape`·`sanitizePathname` 같은 실제 정답을 잃는다).
- B3(탈락 자리)는 위험 호출이 든 함수를 보여 줄 뿐이라 수익이 가장 낮다(6,456묶음에 이것만 닿는 정답 21건). `--without B3` 로 뺄 수 있다.

분석기 변경 (CVE 세트 재실행 전이라 위 표에는 미반영)
- 번역 묶음 `.properties` 는 비밀값 규칙에서 제외 — 벤치 소스 전체에서 104줄, 회귀 벤치의 11줄은 전부 화면 문구.
- 테스트 코드 안의 후보는 `candidates_low.json` 으로 — 네 세트 후보 12,888개 중 729개. real·real3·real7 기존 결과에 적용해 채점 출력이 같음을 확인(재실행은 아님).

### 31-1. 같은 날 뒤 — 탈락 자리 좁히기, 대신 잡는 규칙, 분석기 변경 검증 (d76)

팩 (네 CVE 세트 186개 저장소)

| 시점 | 묶음 | 저장소당 중앙 | B3 묶음 | 팩 안 정답 |
|---|---|---|---|---|
| 31절 끝 | 28,332 | 100 | 6,456 | 158 |
| 탈락한 경로 자리는 "쓰기 동작 + 자기 함수의 매개변수" 또는 "PHP 주소도 받는 읽기 함수에 변수" 일 때만 | 26,561 | 79 | 4,666 | 153 |
| 탈락한 SQL 자리는 줄에 DB 낱말이 있을 때만 · 설정 파일 규칙(CFGFILE) · SQL 문장 판단 함수 이름 | 26,522 | 79 | 4,522 | 156 |

- B3 로만 닿던 정답 23건 중 SSRF·역직렬화 쪽은 탈락 자리가 실제 취약 지점이었다. 경로 쪽은 절반이 우연(취약한 함수 안에 파일 호출이 있었을 뿐).
- 아직 놓친 것: fastapi-code-generator(명세 값으로 소스 생성), filelock(SQLite 이웃 파일 이름 선점). 일반 조건을 못 정했다.
- CFGFILE 과 SQL 문장 이름 규칙은 놓친 사례를 읽고 만들었다. CFGFILE 은 189자리, cve8·cve3 에서 한 건씩.
- 묶음은 batch 로 묶여 호출된다: 기본 700줄(묶음 약 14개)당 한 번, `--model large` 는 2,400줄당 한 번.

분석기 (사본 `H:/ca-bench/ca_dev76`, 태그 d76)
- 번역 묶음 제외, 테스트 코드 후보를 저우선으로, Go `sg-go-sqli-16`·`sg-go-sqli-14`(WriteString) 에 SQL 문 조건 복원.
- cve8 재실행: 정탐 11 → 11 (잃음·얻음 없음), 후보 1,482 → 1,447.
- 회귀 12종(`NOBASE=1 score_cmp2.sh`, 이전 결과는 `bench_out/sc_prev_*` 에 보관): real~real8 점수 전부 같음(real 은 채점 출력 diff 0줄),
  r10 100%/오탐 0, vnseed 11/12, OWASP Java·Python TPR 100/FPR 0. 후보는 real 463→438, real3 471→453.
- cve3·4·5 는 d76 으로 아직 다시 돌리지 않았다.

### 32. 연구 결과를 점검 지시서에 반영 (2026-12-16)

읽은 것과 가져온 것. 숫자는 각 논문이 보고한 값이고 여기서 재현한 것이 아니다.

| 출처 | 핵심 | 여기에 반영한 것 |
|---|---|---|
| Liu·Böhme, "LLM-based Code Auditing by Inferring and Evaluating Developer Assumptions" (arXiv 2610.15729) | 함수 하나에 대해 동작 나열 → 개발자가 믿는 것 → 타당성 → 깨지는 조건 → 취약점. CVE 50건 재현율 0.78. 동작 나열 단계를 빼면 0.60 으로 가장 크게 떨어짐. 50건 중 42%는 정적 패턴으로 적을 수 없음(인가 정책, 값의 의미, 검사의 충분함). 오탐 13건 중 10건은 호출자·피호출자가 막고 있던 것 | 새 유형 `types/assume.md`(절차 1 + 믿음 종류 8). 팩의 검증 함수 묶음(B2)과 표시 없는 함수 묶음에 "믿는 것 → 보장하는 줄 → 깨는 입력" 단계. 깨는 입력을 못 적으면 세지 않는다 |
| Li 외, "LLM-based Vulnerability Detection at Project Scale: An Empirical Study" (arXiv 2601.19239) | LLM 도구 5종 + CodeQL·Semgrep. 오탐 원인: 얕은 함수 간 추적 37%, 출처·위험 호출을 잘못 봄 19%, 서로 배타적인 실행 흐름을 이어 붙임, 암묵적 정화를 놓침 | 팩 안내문 규칙 5 — 확정 전에 같은 실행 경로인지, 그 호출이 정말 그 일을 하는지(저장소가 정의한 함수면 본문을 연다), 저장소 안 호출자가 전부 막는지 확인 |
| ZeroFalse (arXiv 2510.02534) | CWE 별 짧은 규칙표(위험 패턴, 안전한 관용구, **정화로 착각하기 쉬운 연산**)를 프롬프트에 넣음. 근거 없는 추측 금지 | 유형 20개 머리말에 `> 방어 아님:` / `> 방어:` 줄(파서가 강제). 팩의 A·B1·B3 묶음에서 "막는 줄" 단계 바로 뒤에 그 분류의 표를 싣는다 |
| IRIS (arXiv 2405.17238) | 판정 전에 설명을 먼저 쓰게 하면 더 낫다. 작은 모델은 맥락을 더 줘도 나빠질 수 있다 | 기존 방식(steps 를 먼저 쓰고 verdict)과 같다. 변경 없음 |
| Anthropic, "finding logic bugs" (2026-12) | 불변식을 알려 주면 21건 중 20~21건을 찾고, 모르면 11건 — **가설(불변식) 세우기가 병목**. 고정 파이프라인보다 에이전트식 검토와 비형식 증명(주장마다 근거, 근거 없는 주장을 입력으로 시험)이 낫다 | 믿음 단계를 "주장 → 보장하는 줄 → 없으면 깨는 입력" 꼴로 적은 근거 |

인가 묶음에는 세 가지를 더 묻는다(위 첫 논문의 사례에서): 비교에 쓰는 신원·조직 값의 출처(세션인가 요청인가), 범위만 보는가 대상 하나의 소유까지 보는가, 확인하는 권한이 이 동작의 권한인가.

알아 둘 것
- 지시문이 길어졌다(A 묶음 하나에 300~500자, B2 에 한 단계). 검출률·오탐에 주는 영향은 아래 측정으로만 말한다.
- `assume.uniqueness` 의 사례 한 줄(잠금 파일 옆 저널 파일 이름)은 이 벤치에서 놓친 사례를 알고 쓴 것이다. 그 유형의 일반 지식이지만 그 사례로 검증했다고 말할 수 없다.

같은 날 분석기·팩
- PHP: 클래스 선언 없이 `$this->` 를 쓰는 파일은 뷰 조각이라 직접 접근 진입점에서 뺀다(사본 `ca_dev77`, 태그 d77). CMS 한 곳 280 → 159, 회귀 12종 점수 같음(real8 뷰 템플릿 후보 3개 빠짐).
- 재실행: cve5 d76 정탐 13 → 13, 후보 3,848 → 3,541. cve4 d77 정탐 15 → 15, 후보 3,610 → 3,442. cve3 은 아직.
- 팩: 예제·샘플·테스트 폴더의 흐름 없는 인가 검토는 싣지 않음(343묶음, 정답 0). 인라인 스크립트 DOM 출력 후보는 목록 묶음으로.
  186개 저장소 26,522 → 25,905묶음, 팩 안 정답 156 그대로.
- 못 쓴 것: 호출자 없는 후보를 "자기 매개변수를 쓰는가" 로 가르기 — 정답이 양쪽에 다 있다(SSRF 456묶음은 정답 0 이지만 가를 원칙이 없다).

측정 — cve4, Haiku 한 번 (저장소마다 정답이 든 batch 하나, 38건), 양성 판정은 Sonnet 이 코드로 다시 확인

| | 판정 기준 | 이유까지 맞음 |
|---|---|---|
| 분석기가 잡은 것 유지 | 10/13 | 9/13 |
| 분석기가 놓친 것 찾음 | 16/25 | 14/25 |
| 양성 판정 119개 중 재확인에서 실제 | 53 (45%) | |

- 재확인에서 아니라고 본 64개의 이유: 원래 기능 29, 닿지만 영향 없음 21, 운영자만 정하는 값 11, 막는 코드 있음 3, 코드를 잘못 읽음 0.
- 이전 cve5 시험은 유지 9/11, 놓친 것 18/31, 정밀도 32% 였다. **세트가 달라 새 지시문의 효과라고 말할 수 없다** — 같은 세트에서 옛 지시문과 나란히 돌린 적이 없다.
- 이 결과를 보고 안내문에 두 가지를 더 넣었다(이 세트로는 다시 재지 않는다): 에이전트·MCP 도구 인자는 외부 값(잡았던 명령 주입을 "운영자 값" 으로 닫은 사례),
  확정 전 넷째 확인 "얻는 것이 있는가"(오탐의 78%가 원래 기능·영향 없음).
- 채점이 "잡음" 으로 세던 phpMyFAQ 건은 옆 함수(`getByLang`)에 걸린 우연이었다. 팩에서는 B1 묶음이 실제 함수(`add`)를 싣고 있었다.
  분석기 쪽 원인: `sg-php-sqli-1` 이 `sprintf` 의 형식 문자열(0번 인자)만 추적했다. 원 규칙대로 모든 인자를 보게 고치면 `add` 63행이 P1 으로 올라온다(회귀 확인 중).

## 33. 검증 함수 묶음을 코드로 거르기, cve8 Haiku 재측정

- **검증 함수(B2) 본문 모양 거르기** (`review_pack.validator_shape`, `--wide` 면 끔). 뺀다: 받는 값이 없는 세 문장 이하 함수 /
  본문에 비교·치환·경로·주소·비밀값·권한 낱말이 없는 함수 / 한 문장으로 다른 함수에 넘기기만 하는 함수.
  `return true` 처럼 통과만 시키는 함수는 빼지 않고 사유에 표시한다.
  186개 저장소: 묶음 25,905 → 23,775 (B2 9,573 → 7,392), 정답이 팩에 실린 사례 156 → 156.
  B2 로 닿는 사례는 46 → 45 (`hydrate` 한 건은 다른 종류 묶음으로 닿음). **낱말 목록과 기준은 이 186개 정답을 보며 정했다 — 다른 세트로 확인 필요.**
- **도구 처리기(TOOL) 자리 규칙은 넣지 않음**: 315묶음 추가에 새로 닿는 정답 0건. `types/agent.md` 점검표만 남김.
- **cve8 Haiku (31건, 한 번 실행)**: 정답 묶음 20/31 (유지 8/10, 놓친 것 12/21), 양성 68개 중 실제 32개(47%).
  옛 지시문은 24/33, 약 30%. 정밀도는 올랐고 검출은 오르지 않았다.
  "얻는 것이 있는가" 확인이 정답 2건(GitPython, File Browser)을 닫게 해서 닫는 경우를 둘(본인에게만 닿음 / 문서의 기능)로 좁혔다. 고친 뒤 미측정.
- **거를 수 없음**: 호출자 없는 후보(약 4천 묶음)는 공개 여부·참조 유무·폴더로 갈리지 않는다. 규칙별 추적 결함을 고쳐야 줄어든다.
- **Go `fmt.Fprint*(w, …)`**: `args="all"` 이 출력 대상 `w` 까지 외부 값으로 추적했다 → 1번 인자부터만 추적.
  회귀 12개 점수 변동 없음. CVE 세트는 **다시 돌리지 않았고**, 기존 결과에서 이 규칙의 후보 165건 중 정답 파일에 있는 것은
  `fmt.Fprint(w, "Running!")` 1건(상수 출력, 정답 아님)뿐임을 확인했다. cve3 d78(sprintf 규칙): TP 14 → 14.
- **거르기 규칙을 안 쓴 세트로 확인 (cve2·cve6·cve7, 검증 함수 5,644개)**: 검증 함수 묶음으로 정답에 닿는 사례 24건 중 1건을 잃었다
  (MCP Python SDK `verify_token` — 한 문장으로 다른 함수에 넘기는 검증 함수, 빠진 검사가 바로 그 자리).
  → "한 문장으로 넘기기만 함" 규칙을 **뺐다**. 남은 두 규칙(받는 값 없는 세 문장 이하 / 본문에 낱말 없음)은 24건 중 0건 손실.
  이 세트를 보고 규칙을 고쳤으므로 다음 확인은 또 다른 세트로 해야 한다. 규칙을 뺀 뒤 186개 저장소: 묶음 24,175 (B2 7,820), 정답 156 유지.
- **테스트 코드 파일의 분석기 후보는 팩에 싣지 않음** (`is_test_code`: `x_test.go` `x.test.ts` `test_x.py` `XTest.java` 등 러너 이름 규약만.
  `test-suggester.ts`, `proxyTest.js`, `design_spec.py` 같은 제품 코드는 남김). 186개 저장소: 묶음 24,175 → 24,055, 정답 156 유지.
- **탈락 자리(B3)에서 위험 호출이 아닌 줄 거르기** (`not_a_sink`): Go `x.Get(ctx, …)`(첫 인자가 context — HTTP 요청이 아님) 849항목,
  JS `setTimeout(함수, …)`(문자열이 아님 — 코드 실행이 아님) 537항목. 186개 저장소: 묶음 24,055 → 23,864 (B3 4,574 → 4,388), 정답 156 유지.
  같은 결함이 분석기 규칙(`go-http-get`, `js-timer-string`)에도 있다 — 거기서 고치면 후보에서도 빠지지만 CVE 세트 재실행이 필요해 아직 안 함.
- **PHP 변수 호출 `$f(...)` 중 함수 값임이 적힌 것 제외** (`php_closure_call`): 선언에 `Closure $f` 로 받았거나 같은 함수에서 `$f = function/fn` 으로 만든 경우.
  `callable $f` 는 문자열 이름도 받으므로 남김. 186개 저장소: 묶음 23,864 → 23,791 (B3 4,388 → 4,315), 정답 156 유지.
- **cve8 Haiku 2차 (팩 재생성, "얻는 것" 을 둘로 좁힌 지시문, 한 번 실행)**: 정답 묶음 18/31 (유지 7/10, 놓친 것 11/21), 양성 64개 중 실제 37개(58%).
  1차는 20/31, 47%. 좁혀도 검출은 돌아오지 않았다 — 9router SSRF 를 "요청자 자신의 키라 얻는 것 없음" 으로, GitPython 을 "문서의 기능" 으로 닫음.
  → **"얻는 것" 으로는 닫지 못하게 바꿈**(적기만 하고 결론은 규칙대로). 미탐 없음이 우선이고, 영향 없는 양성은 뒤의 검증 단계가 걸러낸다. 바꾼 뒤 미측정.

## 34. 모바일 앱 파일 분석 (`cli.py app`)

- `analyzer/appunpack.py`: apk/xapk/apks/aab 는 jadx 로 풀고(없으면 `--get-tools` 로 받음, 아래), ipa 는 압축 해제 + plist 변환 +
  entitlements 추출 + 암호화 여부 확인. 그 뒤 기존 `analyze` 를 푼 폴더에 돌린다. 기존 Android/iOS 규칙·매니페스트 규칙·바이너리 점검이 그대로 쓰인다.
- **jadx 받기** (`fetch_jadx`, 2026-12-29 고침): 최신 판을 `api.github.com` 에 물었는데 사내망에서는 그 주소만 막혀 403 으로 끝났다(github.com 은 열려 있다). → 써 보고 확인한 판을
  배포 주소에서 바로 받고 SHA-256 을 맞춰 본다(`JADX_URL` · `JADX_SHA256`, 판을 올릴 때 함께 바꾼다). 파일은 `release-assets.githubusercontent.com` 이 준다. 거기도 막힌 곳을 위해
  `vendor/` 나 `~/.code-analyzer/tools/` 에 넣어 둔 zip 을 인터넷 없이 쓴다(`jadx_zip`. 푼 폴더째 넣어도 된다). 내려받기 폴더는 뒤지지 않는다: 맥이 접근을 허용할지 묻는 창을 띄운다. 실행 중에 인터넷에서 받는 것은 이것뿐이다. 새로 더한다면 `api.github.com` 에 기대지 않는다.
  저장소에 zip(71MB)을 함께 넣지는 않았다. 저장소 전체(45MB)보다 크다. `vendor/` 에 넣어 커밋하면 그대로 쓰인다.
- 복원된 Java 의 대부분은 라이브러리다 → `LIB_PACKAGES` 를 `vendor/java/` 로, `res/values-*` 를 `vendor/res/` 로 옮김 (분석기는 vendor 를 건너뜀).
  앱 패키지가 라이브러리 접두어 아래면(com.android.insecurebankv2) 옮기지 않는다.
- 공개 연습용 앱 3개로 확인 (정답표 없이 눈으로 확인한 것): InsecureBankv2 후보 12건(콘텐츠 프로바이더 SQL 주입 3, 웹뷰·파일 경로, 백업/디버그,
  하드코딩 키), DIVA 21건(프로바이더 SQL 주입 3 등), DVIA-v2(ipa) 3건(URL 스킴, Mach-O 2). 그때는 iOS 의 실행 파일을 읽지 않았다 → 34-4 에서 읽는다.
- 안 한 것: 대시보드 업로드, Flutter/Xamarin/Hermes, 정답표가 있는(규칙을 맞추지 않은) 모바일 앱 벤치.

### 34-1. 공격 표면·난독화·실제 앱 (2026-12)

- `analyzer/appsurface.py` (정규식 없음): 매니페스트를 구조로 읽어 공개 판정(명시 exported / intent-filter 로 암묵 공개 / 권한 보호 수준),
  딥링크(스킴×호스트×경로 조합, `@string/` 값 풀기), 처리 코드가 읽는 쿼리·extra 이름, 코드 등록 리시버, 암묵 Intent, JS 인터페이스,
  nav-graph 딥링크, 네트워크 보안 설정 → `APP_SURFACE.json/.md`. iOS 는 Info.plist·entitlements·실행 파일 문자열/셀렉터.
  graph.py 가 이것을 읽어 (1) 규칙 결과로 넣고 (2) `_mobile_entries` 가 매니페스트 컴포넌트를 진입점으로 삼는다(부모 클래스 이름이
  난독화돼도 동작). 공개되지 않은 컴포넌트, 매니페스트에 없는 화면·프래그먼트는 INTERNAL. 공개 컴포넌트의 조상 클래스와 웹뷰 콜백은 EXTERNAL.
- 난독화: dex 의 클래스 이름으로 비율을 재고(라이브러리 제외, 두 글자 이하이거나 거의 모두가 네 글자 이하인 큰 패키지에 든 것이 25% 이상) 처음부터 `--deobf` 로 푼다. 이름이 바뀐 패키지는
  "매니페스트 클래스가 있는 패키지를 직접 참조하거나 깊이 2 이상 부모를 같이 쓰면 앱, 아니면 라이브러리"(패키지 단위, `vendor/java/_obf`).
  클래스 단위 참조 추적은 R 클래스·R8 이 합친 콜백 때문에 거의 전부 앱으로 판정돼 버렸다. 이름이 남은 제3자 패키지는 앞 두 마디 뿌리마다
  "앱 패키지와 이름 마디를 같이 쓰거나, 파일의 2% 이상(최소 2개)이 앱을 참조하면 앱"(`split_third_party`). jadx 가 앞에 붙인 `pNNN` 은 떼고 맞춘다.
- **jadx 는 힙이 모자라면 오류 없이 클래스를 빠뜨린다**: 저장이 끝난 클래스도 다른 클래스가 쓰면 다시 올려 두고 끝까지 내려놓지 않아 dex 1MB 에 70MB 쯤 들고, OutOfMemoryError 가
  한 번 나면 남은 클래스를 모두 버린 채 종료 코드 0 으로 끝난다(`TaskExecutor.terminateWithError`). 회사 맥(빈 메모리 5.3GB)에서 dex 79MB 앱의 매니페스트 클래스 31개가 이렇게 빠졌다(2026-12-29).
  → jadx 를 `analyzer/jadxlean/JadxLean` 으로 부른다: 메모리가 4분의 3 넘게 차면 저장이 끝난 클래스를 내려놓고(또 쓰이면 jadx 가 다시 읽는다), 그래도 못 푼 것은 맨 뒤에 하나씩 다시 푼다. 저장하는 차례도 바꾼다(68절).
  앱을 한 번에 읽으므로 풀어 준 이름이 어긋나지 않는다. dex 100MB 앱을 힙 2.9GB 로: 30,709개 중 30,709개, 6분 13초, 파일 수가 큰 힙으로 푼 것과 같다(30,562).
  - 힙 2.2GB 에서는 아직 저장하지 않은 클래스 2천 개(약 500MB)가 자리를 차지해 몹시 느렸다(6분에 22,022개까지 보고 멈췄다) → `jadx_heap_mb` 의 바닥은 dex 1MB 당 26MB.
  - 저장하지 않은 것까지 내려놓고 처음부터 다시 읽히는 길(`CLASS_DEEP_RELOAD`)은 해 보고 뺐다: 연습용 앱 3,463개 파일 중 209개가 달라졌다(익명 클래스가 겹쳐 나옴). 저장한 것만 내려놓으면 13개 34줄(throws 표기 등)이다.
  - 앱을 읽어 들일 메모리도 없으면 `NoMemory`. 이름을 바꾸지 않는 앱은 dex 를 묶음으로 나눠 풀고(`run_grouped`), 이름을 푸는 앱은 묶음마다 이름이 달라져 나눌 수 없으므로 그렇게 알리고 멈춘다.
  - JadxLean 은 jadx 의 안쪽을 쓴다(1.5.7 에서 확인). 판이 달라 맞지 않으면 명령줄 그대로 돌리고, 그때는 `lost_classes`(매니페스트 클래스가 dex 에는 있는데 소스가 없음)로만 안다.
    jadx 판을 올리면 다시 컴파일하고(명령은 소스 머리말에) jadx 가 있는 곳에서 `tests/appunpack_test.py` 를 돌린다.
- 푼 폴더가 `assets/**/package.json` 때문에 여러 레포로 쪼개져 Java 가 분석에서 빠지던 문제: `APP_UNPACK.json` 을 레포 표식으로 추가(`repos.py`).
- 실제 상용 앱 1개(가상자산 거래소, DxShield 적용, dex 9개 101MB, 클래스 66,266, 79% 가 짧은 이름)로 확인한 것 — 도구 동작만 봤고 취약점 판정은 하지 않았다:
  풀기 13분 34초 → 앱 Java 9,833 / 라이브러리 20,577. 컴포넌트 110(공개 6), 딥링크 5, 코드 등록 리시버 6, JS 인터페이스 12곳.
  분석 14분 36초, 함수 165,433, 후보 349 → 잡음 규칙 정리 뒤 161 (P1 29 · P2 33 · P3 99). **문자열 암호화**: `com.xshield.dc.m(숫자)` 호출 40,453곳, 복호화는 네이티브 → 딥링크 처리 코드의
  쿼리 파라미터 이름, API 주소, 키 문자열이 보이지 않는다. 그때는 풀지 않았다 → 34-5 에서 푼다.
  표면 목록은 `string_encryption` 과 "이름을 알 수 없는 읽기 N곳" 으로 한계를 적는다.
- 그 앱에서 나온 잡음을 일반 규칙으로 줄인 것: 화면 문구인 `<string name="…password…">`(공백·비ASCII 값), 주소 경로나 자기 이름과 같은 값의
  "비밀" 상수, 클라이언트 앱의 형제 메서드 권한 누락·대량 할당(서버 개념), 내용 해시가 붙은 압축 묶음의 프로토타입 오염, 매니페스트에 없는
  프래그먼트를 외부 진입점으로 본 것.
- 연습용 앱 점수(OVAA 7/18 → 17/18, InsecureShop 6/18 → 17/18)는 **그 두 앱을 보면서 규칙을 만든 뒤의 값**이다. 보지 않은 앱의 정답표는 아직 없다.

### 34-2. 상용 금융 앱 8개에서 확인한 것 (2026-12-17)

은행 3, 증권 3, 거래소 1, 간편금융 1 (공개 배포본). 도구 동작만 봤고 취약점 판정은 하지 않았다. 규칙은 이 앱들을 보면서 고쳤으므로
아래 후보 수는 **보고 고친 뒤의 값**이다.

- 8개 모두 상용 보호 솔루션이 걸려 있다. 이름 난독화 외에 세 가지가 정적 분석을 막는다:
  (1) 문자열 암호화 — 단일 복호화 메서드(호출 4만~6.7만 곳) 또는 클래스마다 바이트 배열 + `private static String x(byte,short,int)`
  (2) API 호출을 리플렉션 뒤에 숨김 (REFLECT sink 가 2만 개 넘게 나온 앱이 있다)
  (3) 매니페스트 클래스가 dex 에 아예 없음(1~87개) — 실행 중에 올리는 암호화된 코드. `absent_classes` 로 디컴파일 실패(`lost_classes`)와 구분한다. 이름만 남은 것은 `used_names` 로 가른다(68절).
      **이 수는 부풀려졌을 수 있다**(2026-12-28 확인): jadx 가 짧은 패키지 이름을 `ui` → `p054ui` 로 바꾸고 매니페스트도 그렇게 고쳐 적는데, 그 이름 그대로 dex 와 견줘 "없다"고 셌다. 거래소 앱에서는 36개가 모두 있는 것이었다. 고친 뒤 다른 앱은 다시 재지 않았다.
  (4) 메서드 본문(바이트코드)을 뒤섞어 둠 — jadx 가 `Failed to decode insn: UNKNOWN(0x…)` 으로 메서드를 통째로 못 읽는다. 8개 중 2개가 이 방식이고
  앱 Java 파일의 84~87%(메서드 5천 / 8만 4천 개)가 해당됐다. 같은 보호 솔루션을 쓰는 다른 두 앱은 0 이었다(옵션 차이). `scrambled_methods` 가 세어
  `APP_UNPACK.json` 의 `scrambled` 와 경고 줄로 알린다. **처음에는 이것을 보고하지 않았다** — "본문이 빠진 메서드" 를 다른 문구로만 세고 있었다.
  그때는 넷 다 풀지 않았다. 지금은 FxShield · DxShield 의 (1)(3)을 풀고(34-5), 보호 솔루션이 아니어도 앱 안의 메서드로 푸는 (1)을 되돌린다(34-6). (2)(4)와 다른 보호 솔루션은 여전히 풀지 않고, 결과 요약과 `APP_SURFACE.md` 에 한계로 적는다.
- 매니페스트 속성의 `android:` 접두어를 지워 둔 앱: 컴포넌트 이름을 못 읽던 것을 접두어 없는 속성도 읽게 고쳤다 (`stripped_attrs`).
- dex 가 커서(188MB, 291MB) 읽어 들일 힙도 없으면 dex 를 묶음으로 나눠 푼다 (`run_grouped`, 이름을 푸는 모드에서는 쓰지 않는다).
- jadx 의 상수 치환(`--no-replace-consts` 로 끔): 숫자를 "값이 같은 아무 상수 이름"으로 바꿔 적어 라이브러리 안에 앱 상수가 박히고,
  라이브러리가 앱을 참조하는 것처럼 보였다. 같은 종류의 거짓 참조 두 가지를 더 뺐다: jadx 출처 주석(`x.apk:assets/y.jar:…`),
  빌드가 앱 클래스에 묶어 둔 합성 클래스(`$$ExternalSynthetic…`).
  오류 주석 안의 파일 경로에 든 패키지 이름(`…\com.app.pkg\_dex\classes8.dex`)도 뺐다 — 이것 때문에 한 앱에서 라이브러리 7,339개 파일이 앱 코드로 남았다.
- 제3자 패키지 분리 뒤 앱 Java 파일: 676 ~ 5,293개 (분리 전 3,459 ~ 14,625). 매니페스트 컴포넌트의 절반 이상이 SDK 것인 앱이 많다.
  공개된(exported) SDK 컴포넌트도 표면 목록에는 나오지만 코드는 `vendor/` 로 빠져 추적되지 않는다 — 알려진 한계.
- 잡음을 일반 규칙으로 줄인 것: 바깥 입력이 닿지 않는 리플렉션(뒤로), 앱 안 웹 자산의 NoSQL 규칙(뒤로), 내용 해시 이름 묶음의 호출자 없는 항목(뒤로),
  같은 `.so` 의 ABI 별 사본(처음 것만 — 서버 레포에도 적용), 앱에 실린 `.so` 의 파일별 항목(비밀값 없는 것은 한 건으로 묶음),
  OID 값·`KEY_x = "x"` 꼴 이름 상수·이름과 값이 같은 `<string>`.
- 걸린 시간(16GB 기기): 풀기+분석 6 ~ 31분. 가장 큰 앱(dex 291MB, 클래스 27만)은 풀기만 45분이었고 분석까지는 끝내지 못했다
  (실행 도중 기기 메모리 부족으로 중단됨, dex 188MB 앱도 같은 이유로 미완).

### 34-3. 난독화된 이름 되찾기 (2026-12-28)

이름을 정하는 차례: 대응표(`appnames.py`) → 없으면 앱에 남은 단서(`nameclues.py`)와 라이브러리 이름 사전(`libnames.py`) → 나머지는 jadx 의 `--deobf` 가 지은 이름(`C0123a`).
앞의 둘은 Tiny v2 이름표를 만들어 jadx 에 `--mappings-path` 로 준다. dex 는 `dexread.py`, Kotlin 메타데이터는 `ktmeta.py` 가 읽는다(외부 도구 없음). 단서를 읽다 실패하면 jadx 의 짐작으로 돌아간다.

| 파일 | 하는 일 |
|---|---|
| `appnames.py` | `mapping.txt` 를 읽어 지금 이름 → 원래 이름. dex 에 적힌 `pg-map-id` 와 대응표의 `pg_map_id` 를 견줘 다른 빌드면 거절한다. 안에 펼쳐 넣은 메서드의 줄은 뺀다. AAB 는 `BUNDLE-METADATA` 안의 것을 쓴다 |
| `nameclues.py` | 소스 파일 이름 · `@DebugMetadata` · 줄 번호 표(SMAP) · `@Metadata` 로 클래스 · 메서드 · 필드의 이름을 찾고, 물려받은 메서드 · 다리 메서드 · `$default` 짝 · 틀에 박힌 코드(ViewBinding · Dagger · enum)로 넓힌다 |
| `libnames.py` | 공개 라이브러리의 클래스 · 메서드 이름을 사전(`data/libnames.xz`)과 견줘 찾는다. `bench/make_libnames.py <이름이 남은 앱 …>` 이 사전을 만든다. 앱 자신의 코드는 넣지 않고, 쓰는 글자는 해시만 둔다 |

**판단의 원칙**: 틀린 이름은 없는 이름보다 나쁘다. 한 이름을 둘이 주장하면 둘 다 쓰지 않고, 표가 갈리면(4배 미만) 쓰지 않는다. 한 파일에 클래스가 여럿이면 `Wallet_r` 처럼 파일 이름에 지금 이름을 붙여 "원래 이름이 아님"을 드러낸다(`near`).

**R8 이 이름을 매기는 차례** (직접 만든 앱의 대응표에서 확인): 꾸러미 안의 클래스와 클래스 안의 메서드는 원래 이름의 글자 차례대로 a, b, c … 를 받는다. 이름이 같으면 돌려주는 종류, 그다음 받는 종류의 차례다.
인터페이스의 메서드와 물려받은 메서드는 이 차례를 따르지 않는다. 필드는 적힌 차례다. 이 차례 덕에 라이브러리의 판이 달라 메서드가 몇 개 빠져 있어도 짝을 맞출 수 있다(`libnames.chain`).

**사전 없이 쓰는 근거와의 차이**: `written`(적힌 것) `file`(소스 파일 이름) `meta`(메타데이터) `lib`(사전) `made`(틀에 박힌 코드) `kin`(짝 · 물려받은 것) `near`(짐작). `Names.count()` 가 근거마다 센다.

**잰 것** — 정답은 R8 9.5.33 이 앱을 만들며 함께 내놓은 대응표다.

| 정답표 | 성격 | 메서드 | 클래스 | 필드 |
|---|---|---|---|---|
| OkHttp 3.9.0 · Okio 1.13 (사전에는 4.x · 2.x 판이 있다) | **처음 보는 것, 한 번만 잼** | 874 맞음 · 6 틀림 (지워진 1,665 가운데 880 을 앎) | 128 · 0 | 201 · 14 |
| Kotlin 표준 라이브러리 · Gson (사전과 다른 판) | 규칙을 고치며 본 것 | 8,137 · 69 (지워진 9,524 가운데 8,224) | 684 · 13, 안쪽 323 · 5 | 1,188 · 3 |
| 위에서 메서드를 절반 지운 것 | 규칙을 고치며 본 것 | 4,018 · 111 | 661 · 16 | 1,161 · 3 |

- 틀린 것의 대부분은 판이 바뀌며 이름이 달라진 같은 메서드 · 필드다(`promisesBody` ← `hasBody`, `calls` ← `allocations`).
- 이름이 남은 앱 셋의 이름을 일부러 지우고 견준 값은 더 높지만(메서드 99 % 이상) 사전을 그 앱들로 만들었으므로 사전 부분은 성능이 아니다.
- 실제 상용 앱(12월 17일 판, 클래스 66,266)에서 되찾은 이름: 클래스 21,262(파일 이름만 아는 2,935 는 뺀 수), 메서드 79,123, 필드 32,419. 앱 코드가 이름이 지워진 라이브러리 메서드를 부르는 69,313곳 가운데 56,211곳(81 %)이 원래 이름으로 읽힌다.
  남은 것은 사전에 없는 Compose · Hilt · RxJava · Navigation 이 대부분이다. 앱 자신의 메서드를 부르는 곳은 83,506곳 가운데 36,652곳(44 %)이다. 이 앱의 정답표는 없으므로 맞았는지는 재지 못했다.
- 걸리는 시간: 그 앱(dex 101MB)에서 읽기 9초, 풀기 8초.

**하지 않는 것**: 암호로 바뀐 채 남은 글자는 단서로 쓰지 않는다. 남은 이름을 모두 되찾으려면 앱을 만든 쪽의 대응표가 있어야 한다.

**시험**: `appnames_test`(대응표 · 메타데이터 · 단서 · 앱 풀기에 연결), `libnames_test`(사전 만들기와 짝짓기 · 붙이지 말아야 할 이름 · 다리 메서드 · 틀에 박힌 코드). 앱은 `tests/dexmake.py` 가 글로 적은 클래스들로 만든다. 망가뜨린 dex 4천여 개로도 멈추지 않는 것을 확인했다.

### 34-4. iOS 실행 파일의 기계어를 Swift 꼴의 코드로 되짚기 (2026-12-28)

외부 도구 없이 arm64 실행 파일만 읽는다. 적어 내는 꼴을 Swift 로 한 까닭: 이미 있는 `swift-*` 규칙과 소스 화면을 그대로 쓰려는 것이다. 새 규칙은 만들지 않았다.

| 파일 | 하는 일 |
|---|---|
| `macho.py` | 구역 · 심볼 · 함수의 시작 · 밖에서 가져온 이름(예전의 묶기 명령과 iOS 14 부터의 사슬 둘 다) |
| `objcmeta.py` | 실행에 필요해 배포판에도 남아 있는 Objective-C · Swift 의 클래스 · 메서드 · 변수 정보 |
| `swiftname.py` | Swift 심볼(`$s…`)의 이름과 받는 값 · 돌려주는 값 |
| `arm64.py` → `lifter.py` → `pseudo.py` | 명령 해독 → 값의 흐름(칸과 스택에서 이름 있는 값으로) → `if` · `switch` · 되풀이 · 클로저가 있는 문장 |
| `iosread.py` | 부르는 함수의 뜻. 이름이 지워진 짧은 함수가 컴파일러의 심부름꾼이면(`_short`) 부른 자리에 적지 않는다 |
| `iosapp.py` | 클래스마다 한 파일로 적는다. 앱의 것은 `sources/`, 공개 라이브러리는 `vendor/ios/` |

**이름을 찾는 차례**: 심볼 또는 dSYM(같은 빌드인지 UUID 로 확인) → Objective-C 셀렉터 → 컴파일러가 씌운 겉의 함수에 남은 셀렉터(`_cores`) → Swift 클래스의 메서드 표(`_tables`, 임자 클래스만 안다) → `sub_주소`.
공개 라이브러리는 Swift 는 모듈 이름으로, Objective-C 는 앞 글자로 가린다. 앞 글자는 겹치기 쉬워 그 라이브러리의 대표 클래스가 함께 있을 때만 믿는다.

**잰 것** — 연습용 앱 DVIA-v2 하나(함수 16,210개). 만들면서 본 앱이므로 성능이 아니라 도는지를 본 것이다.

| | 이름이 남은 빌드 | 이름을 지운 것(배포판 흉내) |
|---|---|---|
| 넘어진 함수 | 0 | 0 |
| 이름을 아는 함수 | 14,241 | 9,415 |
| Swift 문법으로 읽히지 않는 파일 | 0 / 142 | 0 / 143 |
| 걸린 시간(5개로 나눠) | 7초 | 8초 |

풀기부터 보고서까지 27초. 앱에 심어 둔 약점 가운데 코드에 박힌 비밀번호 비교, 웹뷰에 HTML 직접 넣기, 평문 통신, 비밀번호 평문 저장, 비밀값 로그가 되짚은 코드에서 잡혔다(그전에는 문자열만 봤다).

**하지 않는 것**: App Store 의 암호(FairPlay)는 풀지 않는다. 열쇠가 기기 안에 있어 파일만으로는 풀 수 없다. 앱을 만든 쪽의 ipa 를 받아야 한다. `@catch` 의 본문은 적지 않는다. 난독화 도구가 흐름을 뒤섞은 앱은 보지 못했다.
사슬 방식의 앱은 실물이 없어 손으로 만든 파일로만 확인했다.
함수 하나가 앱 풀기를 통째로 멈추던 일은 67절.

**시험**: `iosapp_test`(`tests/machomake.py` 가 만든 작은 실행 파일: 묶는 방식 셋 · dSYM · 암호 걸림 · 라이브러리 가리기 · 어긋난 파일 117개). 따로 어긋난 파일 5,600개와 크게 깨뜨린 실제 앱 15개로도 넘어지지 않는 것을 확인했다.

### 34-5. FxShield · DxShield 벗기기 (2026-12-28)

`analyzer/dxshield.py` 가 jadx 보다 먼저 돈다(`appunpack.unshield`). 앱 파일만 읽어 원래의 dex 를 만들고, 그 파일을 디컴파일한다. 앱을 실행하거나 고쳐 쓰지 않는다. **점검을 승인받은 앱에만 쓴다.**

**잠그는 방법** (엔진 6.9.10.18):
- 상수가 있던 자리를 `const 번호` → `invoke-static com.xshield.dc.<이름>(번호)` → `move-result` 셋으로 바꿔 둔다. 언제나 붙어 있는 세 명령이다.
- 원래 값은 `assets/.<패키지 이름의 MD5>.dex` 에 있다. 겉은 멀쩡한 작은 dex 이고, 머리의 link 자리가 암호로 잠근 묶음을 가리킨다: 설정 · 숨긴 클래스가 든 jar · 글자 표.
- 열쇠 셋(a · b · c)은 앱 안 파일들의 CRC 와 크기를 모아 만든다: a = `classes*.dex` 와 잠근 묶음, b = `lib/<기종>/*`, c = `assets/*`. 앱을 고치면 열쇠가 달라져 풀리지 않게 하려는 것이다.
  설정에 a^b^c 가 적혀 있어 맞는지 확인할 수 있고, b 는 라이브러리가 다른 조각 apk 에 있을 수 있어 이 확인 값으로 거꾸로 찾는다(2^24 가지, 약 3초).
- 번호의 아래 세 비트가 어느 열쇠인지, 나머지가 표 안의 자리다. 글자는 두 단계 암호이고 받는 메서드마다 열쇠의 차례가 다르다.

**만드는 것**: 세 명령을 `const-string` 이나 `const` 로 되돌리고, 새 글자는 dex 의 끝에 덧붙인다(글자 표가 가나다순이 아니게 된다 → 이름으로 글자를 찾는 이진 탐색을 쓰면 안 된다). 숨긴 dex 는 다음 번호의 `classesN.dex` 로 넣는다. 서명은 뺀다.

**잰 것** — 앱 하나(12월 17일 판, dex 101MB):

| | 벗기기 전 | 벗긴 뒤 |
|---|---|---|
| 암호로 바뀐 글자 · 숫자 | 75,372곳 | 0 |
| 빼서 숨긴 클래스 | 422개 | 0 |
| 자바로 옮기지 못한 메서드(jadx 가 큰 메서드에서 포기한 것) | 재지 않음 | 앱 쪽 31개 |
| 되찾은 원래 이름 | 클래스 21,262 · 메서드 79,123 · 필드 32,419 | 21,440 · 80,965 · 32,764 |
| 걸린 시간 | | 벗기기 10~15초, 풀기 전체 약 9분 30초 |

**어느 제품인가**: 처음에는 DxShield 라고 불렀으나 **이 앱에 걸린 것은 FxShield 다.** NSHC 의 제품들은 엔진(`libdxbase.so` · `com.xshield.*`)을 함께 써서 라이브러리 이름만으로는 가를 수 없고(공개 탐지 규칙도 모두 DxShield 로 적는다), 풀어낸 설정 글자에 서버 주소 `xo.fxshield.co.kr` 이 적혀 있다. 도구는 이 주소로 제품 이름을 적는다(`Shield.product`).

**다음 판에도 통하는가**: 판 번호로 가리지 않고 실제로 풀리는지로 안다. 더 새 엔진(6.9.19.30)이 든 다른 금융 앱(제품은 DxShield)도 고치지 않은 코드로 한 번에 벗겨졌다: 8.3초, 숫자 999곳, 숨긴 클래스 145개, 되돌리지 못한 곳 0. 엔진 6.10.5 가 든 또 다른 금융 앱도 고치지 않은 코드로 풀렸다: 15초, 글자 · 숫자 280,980곳, 숨긴 클래스 4,578개. 첫 앱의 다음 판(엔진 6.11.10)도 풀렸다. 이 앱은 숫자만 보호 솔루션에 맡기고 글자는 다른 난독화 도구로 가려 두었다 → 34-6.
켜 둔 보호 기능은 숨긴 파일의 `options=` 에 글자로 적혀 있다. 풀어 본 앱에 없던 글자가 있으면(`Shield.other`) 결과 요약에 경고한다. 글자마다 무엇을 뜻하는지는 모른다.

**하지 않는 것**: 다른 보호 솔루션. 풀리지 않으면 까닭을 적고 원래 파일로 진행한다. 열쇠나 앱의 자료는 저장소에 넣지 않는다.

**시험**: `dxshield_test`. 같은 방법으로 잠근 앱을 지어내(열쇠도 지어낸 것) 한글 · 긴 글 · 그림 글자 · 빈 글 · 숫자 · 숨긴 클래스가 되돌아오는지, 제품 이름과 모르는 기능의 경고, 보호가 없는 앱과 다른 판을 건드리지 않는지 본다.

### 34-6. 앱이 스스로 가려 둔 글자 (2026-12-28)

위의 두 번째 앱을 벗긴 뒤 **내용을 직접 읽어 보고** 알았다. "999곳을 되돌렸다" 는 것이 모두 숫자였고, 글자는 `ocs.k.D("…")` 같은 메서드가 쓸 때마다 풀고 있었다(1만 번). 개수만 보고 풀렸다고 하면 안 된다.
첫 앱에도 함께 든 보안 키패드 · 인증 라이브러리가 같은 식이었다.

`analyzer/dexcalc.py` 가 보호를 벗긴 다음, jadx 보다 먼저 돈다(`appunpack.show_texts`).
- **찾는 것**(`helpers`): 앱 안에 정의된 정적 메서드이고, 상수로 적을 수 있는 값만 받아 글자를 돌려주고, 되돌며 글자를 하나씩 셈해 새 글자를 만드는 것. 도구 이름이나 메서드 이름은 보지 않는다.
- **셈하는 것**(`Calc`): 그 메서드의 dex 명령을 파이썬으로 하나씩 따라간다. 정적 칸은 클래스가 시작할 때만 값이 정해지는 것만 믿는다. 자바의 메서드는 넣은 값만으로 결과가 정해지는 것(글자 · 배열 · Base64)만 안다. 그 밖의 것을 부르면 셈하지 않고 그대로 둔다. 앱을 실행하지 않는다.
- **부르는 자리**(`_sites`): 넣는 값이 상수인지 갈래를 따라가며 본다. 갈라졌다 만나는 자리에서는 어느 길로 와도 같은 값만 안다고 본다. 갈래를 보지 않았을 때는 3분의 1이 남았다.
- **평범한 도구는 두는 것**(`_hides`): 대문자로 바꾸기 · 주소 적는 법으로 바꾸기 · 해시는 결과로 바꿔 적지 않는다. 약한 해시를 쓰는지 봐야 하기 때문이다.

| | 되돌린 글자 | 남은 곳 | 푸는 메서드 | 걸린 시간 |
|---|---|---|---|---|
| 앱 둘째(엔진 6.9.19) | 23,088곳 | 12 | 110개 | 12초 |
| 앱 첫째(엔진 6.9.10, 보호를 벗긴 뒤) | 22,973곳 | 77 | 74개 | 17초 |

되돌린 글자의 99.6 % 가 읽히는 글자다. 나머지는 기호와 다른 나라 말이다.

**하지 않는 것**: 배열을 넣어 푸는 것(`f(new byte[]{…})`), 네이티브 코드로 푸는 것, `private static String x(byte,short,int)` 처럼 자기들끼리 번호를 셈해 넘기는 것(광고 분석 라이브러리에 있다).

**시험**: `dexcalc_test`. 지어낸 앱으로 글자마다 xor · Base64 와 정적 열쇠 배열 · 한글과 그림 글자 · 갈래 · try · 끝나지 않는 메서드 · 해시를 본다.

## 35. 재채점 도구 — 분석을 다시 돌리지 않고 규칙을 가늠한다 (2026-12-18)

CVE 세트 7개를 처음부터 다시 돌리면 저장소 668개 × 약 40초로 7~8시간이 걸리고, 16GB 기기에서는 도중에 메모리 부족으로 끊기는 일이 잦다.
탈락·우선순위 단계의 규칙은 이미 저장된 결과(`candidates.json` · `findings.json` · `dropped.jsonl`)에 다시 적용해 채점하면 된다.

- `bench/whatif.py --rules <규칙.py>`: 규칙 파일의 `drop(v)` / `rescue(v)` 를 저장 결과에 적용해 세트별 적중 · 수정 후에도 남음 · 후보 수의 변화를 낸다.
  7개 세트 전체가 5초 (처음 한 번은 결과를 줄여 `whatif_cache/` 에 두느라 약 50초). `--selfcheck` 는 규칙 없이 채점해 저장된 점수와 같은지 본다 (현재 일치).
- `--survey rule|reason`: 탈락 기록을 규칙(사유)별로 통째로 되살렸을 때의 이득과 비용.
- `--affected <파일>`: 규칙이 건드린 저장소 목록 — 규칙을 분석기에 넣은 뒤 실제로 다시 돌려 확인할 대상.
- 한계: 추정이다. 위험 호출을 새로 찾는 규칙, 추적 결과가 달라지는 변경, 묶음·순위 변화는 재지 못한다. 고른 규칙은 실제 실행으로 확인한다.
- 세트별 기준 실행 이름은 `DEFAULT_SETS` 에 적혀 있다 — 기준을 새로 잡으면 같이 고친다.

### 35-1. 첫 조사 결과: 탈락 기록을 되살리는 방향은 닫는다

놓친 CVE 의 가장 큰 원인이 "위험 호출은 찾았지만 외부 입력 경로가 없어 탈락"이라, 라이브러리의 공개 함수 인자를 입력으로 보는 방안을 검토하려 했다.
`--survey reason` 결과 (7개 세트, 탈락 기록 140,731건):

| 탈락 사유 | 탈락 기록 | 되살리면 새로 잡히는 CVE | 그중 수정 후에도 남음 |
|---|---|---|---|
| 출력류 sink 인데 외부 입력이 확인되지 않음 | 83,098 | 30 | 26 |
| 외부 입력이 닿는 경로를 찾지 못함 | 34,244 | 14 | 11 |
| 전부 | 140,731 | 40 | 34 |

전부 되살려도 334건 중 40건이고, 그 40건 중 34건은 고친 코드에서도 똑같이 걸린다 — 위험 호출 자체는 수정 뒤에도 남고 수정은 그 앞에 검사를 더하는 것이기 때문이다.
즉 "위험 호출이 있다"는 사실만으로는 취약한 코드와 고친 코드를 가르지 못한다. 가르는 것은 **검사가 있느냐**다.
다음 작업은 그래서 "같은 저장소에서 같은 일을 하는 코드 대부분이 거치는 검사를 혼자 거치지 않는 곳" 찾기다.

예외로 눈에 띈 것 (정답을 본 뒤에 찾았으므로 넣더라도 그렇게 적는다): 인자 흐름과 무관하게 그 줄만으로 위험한 호출이 입력 경로가 없다는 이유로 탈락한 경우 —
`torch.load(…, weights_only=False)` (안전하지 않은 옵션을 명시), `new TwigFilter('unserialize', 'unserialize')` (위험 함수를 템플릿에 그대로 노출). 탈락 기록 각 1건.

### 35-2. 이름만 같은 호출 제외 + 다수와 다른 위험 호출 (d88, CACHE_VERSION 178)

`analyzer/code/graph.py`:
- Go `x.Get(ctx, …)` (첫 인자가 context 면 HTTP 요청이 아님), JS `setTimeout(fn, …)` (함수를 넘기면 코드 실행이 아님) 을 위험 호출에서 뺀다.
- `_deviant_unguarded_sinks` (규칙 `deviant-missing-guard`): 같은 파일에서 같은 유형의 위험 호출을 하는 함수 3개 이상 중 대부분(2개 이상 · 나머지의 2배 이상)이
  값을 저장소 자체의 같은 검사 함수에 거치는데 혼자 거치지 않는 함수. 검사 함수 이름은 적어 두지 않고 다수결에서 얻는다. 입력 경로가 없어도 성립한다(구조 근거).
  검사로 인정하는 조건: 그 값을 인자로 받고, 저장소 함수로 해석된 호출이고, 본문에서 실행을 멈출 수 있다(예외·오류 반환). 제외: 테스트 파일, 이름 없는 함수,
  검사 함수 자신, 검사를 거친 함수가 부르는 내부 도우미.
  1차 버전은 값을 만들어 주는 조회 함수(`getGlobalStatePath()`)·인코딩 함수까지 검사로 세어 cve8 에서 51건을 지목했고 정답은 0건이었다 — 위 조건으로 좁힌 이유다.
- 결과: CVE 세트 7개 모두 놓친 것 없음 (128/334 그대로, 적중은 늘지 않았다). 회귀 벤치 12종 모두 이전과 같음.
  새 규칙이 지목한 곳은 cve2·cve8 94개 저장소에서 수정 전 4건: 정답 위치 2건(`validate_safe_path()` 를 안 거치는 업로드 함수, 수정 후 사라짐 —
  다만 그 CVE 는 정답표 분류가 인증 우회라 경로 조작 지목은 채점에 잡히지 않는다), 잡음 2건. 기대 이득은 작고 비용도 작다.
  상한 조사: 놓친 CVE 206건 중 수정이 "저장소에 이미 있던 검사 함수 호출을 더하는 것"으로 보이는 것은 눈으로 25~35건인데, 대부분 검사 함수가 다른 파일에 있거나
  같은 파일에 비교할 함수가 3개 미만이라 같은 파일 다수결로는 닿지 않는다.
- cve4 의 정답 파일 밖 후보가 1,827 → 2,117 로 늘었다. 이 변경 탓이 아니라 앞서 커밋한 "PHP sprintf SQL 의 모든 인자 추적"(`sg-php-sqli-1`) 때문이고,
  cve4 기준 결과가 그 전에 만들어져 이제 드러났다: 한 저장소에서 0 → 233건 (검증 거침 155, 외부 입력 58, 호출자 없음 20). 좁혀야 한다 — 다음 작업.

### 35-3. 실행기: 메모리가 모자라면 기다렸다가 이어서

16GB 기기에서 7~8시간짜리 전체 실행이 세 번 연속 끊겼다(세션의 메모리 보호가 백그라운드 작업을 종료). `bench/run_cve2.sh` 가 저장소마다 여유 메모리를 기다리고,
분석 중 위험 수준이면 그 저장소만 멈췄다 다시 한다. `bench/run_all_sets.sh <tag>` 는 세트를 차례로 돌리며 같은 명령으로 이어진다.
세션과 분리해(`Start-Process sh.exe …`) 띄우면 세션 쪽 종료에 걸리지 않는다 — cve3~7 은 그렇게 밤새 끝났다.

## 36. 남용 후보 — 고객에게 영향을 주는 동작 (2026-12-18)

서비스에서는 문자 폭탄, 쿠폰 무제한 사용, 이벤트 중복 참여가 최고 위험인데 위험한 함수 호출이 없어 주입 규칙에 걸리지 않는다.
예제 서비스로 확인했을 때 넷 다 잡히지 않았고, 기존 경쟁 조건 검사도 `if used:` · `existsBy…()` · `.count() > 0` 같은 모양을 놓쳤다.

- `analyzer/code/abuse.py` (진입점마다 `logic.py` 에서 부른다, 새 후보 유형 `ABUSE`, 정규식 없이 낱말 집합과 문자열 검사만):
  1. `send` — 진입점이 문자·메일·푸시 발송 호출에 닿거나, 경로 이름이 발송·인증 요청(`/sms`, `/sms/token`, `/e-mail`, `/fido`, `/otp`, `/push` …)인데 횟수 제한 근거가 없다.
  2. `guess` — 인증값을 비교하는데 실패 횟수 제한이 없다.
  3. `dup` — 참여·사용 여부를 조회로 확인한 뒤 기록·지급하는데 잠금·유일 조건 처리·조건부 갱신이 없다 (트랜잭션만 있는 경우 포함).
  4. `unlimited` — 쿠폰·코드를 적용하면서 사용 여부 확인도 사용 기록도 없다.
- 제한 근거로 보는 것: 라우트 등록 줄과 바로 위에 붙은 데코레이터·어노테이션, 진입점에서 닿는 함수 본문(깊이 3), 진입점 파일의 전역 미들웨어. 게이트웨이·WAF·DB 스키마의 유일 조건은 보지 못한다 — 후보에 그렇게 적는다.
- `sendMessage` · `sendText` · `sendCode` 는 내부 메시지 큐에도 쓰는 이름이라 발송으로 보지 않는다 (한 저장소에서 13건 오탐이었다). `token` 단독도 경로 낱말에 넣지 않았다 (OAuth 토큰).
- AI 점검표: `skills/types/abuse.md` (send-flood · guess-limit · duplicate-benefit · unlimited-use).
- 확인한 것: 직접 만든 예제 13건 전부 (`tests/abuse_test.py`, 제한 있는 발송·잠금 있는 참여·조회는 제외됨). cve2 의 웹 서비스 저장소 12개에서 남용 후보 8건 (전체 후보 975건, 한 저장소에 집중 — 비밀번호 재설정 메일, 로그인 시도 제한 등).
- 회귀 벤치 12종(연습용 취약 앱)에서 남용 후보: real 23 · real2 8 · real3 5 · real4 4 · real5 1 · real7 20 · real8 8, 나머지 0. 읽어 보면 비밀번호 재설정 메일, 로그인·인증번호 확인의
  시도 제한 없음이 대부분이고, 알려진 결함(인증번호 확인 v2 의 시도 제한 없음)도 들어 있다. 경로 이름만 보는 쪽은 확인 기능·삭제 요청을 빼도록 좁혔다 (이후 §37-3 에서 더 좁힘).
- 확인하지 못한 것: 예제는 탐지를 만든 사람이 썼으므로 13/13 은 실력 수치가 아니다. 쿠폰·이벤트가 있는 실제 커머스 코드에서의 정확도. CVE 벤치에는 이 유형이 거의 없어 적중률을 잴 수 없다 — 따로 정답 세트가 필요하다.
- CVE 세트 채점에는 영향이 없다 (채점기가 `ABUSE` 유형을 세지 않는다).

## 37. 규칙별 수익 조사로 오탐 줄이기 + 속도 (2026-12-22, CACHE_VERSION 179)

cve2~8 의 후보 21,123건을 규칙별로 "후보 수 · 정답에 꼭 필요한 건수"로 세고, 많이 나오면서 기여가 없는 규칙의 실제 코드를 읽었다. 정답을 보고 만든 규칙이 아니라 오탐의 모양을 보고 만든 것이다.
짝 테스트(진짜는 남고 닮은 것만 빠짐): `tests/quiet_rules_test.py`.

### 37-1. 좁힌 것

- 비밀값이 아닌 값(번역 파일, 점으로 이어진 키 이름, 삼항 연산의 'password'/'text')을 거르는 검사가 템플릿 쪽에만 걸려 있었고 **JS·Python 소스 루프에는 빠져 있었다** (`templates._benign_src_secret`). 줄 끝이 아니라 걸린 값만 본다.
- `sg-php-sqli-1`: 첫 인자가 리터럴이면 SQL 문 모양일 때만 (`sinks._sql_like_format`). 효과는 작다 — 후보가 몰린 저장소의 것은 실제로 SQL 을 만드는 코드다.
- `php-qb-concat`: 클로저, 문자열 조립이 없는 배열, `createNamedParameter` 로만 값이 들어가는 식은 바인딩이다 (`sinks._php_qb_bound`). `expr()->in('id', $ids)` 와 변수 열 이름은 남긴다.
- `py-return-body`: JSON·평문 응답, 클래스 뷰의 보조 메서드(`get_context_data` …), 모든 반환이 그런 저장소 함수의 결과를 넘기는 것은 HTML 본문이 아니다 (`graph._py_not_body`).
- `mybatis-provider`: 다른 함수에 그대로 넘기기만 하면 실제로 SQL 을 만드는 쪽을 본다 (`links._provider_bodies`).
- PHP 전역 함수의 본문이 드라이버의 `quote()` 호출뿐이면 SQL 값 처리로 인정한다 (`trace._quote_fns`, 이름이 아니라 본문으로 확인).
- `request-privileged-field`: `data`·`payload` 같은 이름만으로 걸렸고 파일에 요청을 읽는 코드가 없으면 P3 (서비스 계층일 수 있어 지우지 않는다).
- "서명 검증 없는 webhook": 익명 함수에 붙인 내부 이름 `<callback:…>` 이 낱말로 읽혔다 (71건 중 61건). 화면·감시 이벤트, MCP, IPC 진입점도 뺐다.

### 37-2. 속도

- `analyze --only` 로 저장소 하나를 골라도 사전 조사(inventory)가 폴더 안의 저장소를 **매번 전부** 훑었다. 고른 것만 본다 (한 저장소 100초 이상 → 8초, 결과 파일 동일).
- `trace._dominating` 이 대입이 수백 번인 변수에서 모든 쌍을 비교했다 → 영역별 가장 늦은 줄만 본다 (무작위 15만 건에서 옛 구현과 같은 답). `_enclosing`·살아 있는 대입 목록 캐시, 안전 처리 함수 이름 색인. 가장 무거운 sink 52초 → 5초.
- `bench/run_cve2.sh`: `JOBS`(기본 3) 병렬, `LIST=<파일>` 이면 그 저장소만. 16GB 기기에서 5개는 메모리를 압박했다 — 3개, `MINFREE_KB=4000000` 권장.

### 37-3. 남용 후보 좁히기

실제 웹 서비스 코드에서 알림 읽음 표시·템플릿 저장·차단 목록·환경설정까지 발송으로 지목했다. 경로 이름만으로 볼 때 다루는 낱말(`MANAGE_WORDS`)이 있고 보내는 낱말(`ASK_WORDS`)이 없으면 뺀다 (33건 중 19건 제외).
`notifications.create()` · `messages.create()` 는 `client.messages` 꼴이 아니면 레코드 저장으로 본다.

### 37-4. 확인한 것

- CVE 세트 7개 (기준 `d88` → `d94`): 128/334 → 128/334, 놓침 0, 새로 잡음 0. 수정 후에도 남음도 세트별로 그대로다. **적중률은 오르지 않았다 — 이번 변경은 후보를 줄이고 속도를 올린 것이다.**
- 취약 버전 쪽 후보(남용 제외) 21,123 → 19,940 (−5.6%), P1 4,276 → 3,882 (−9.2%). 65개 저장소에서 줄고 늘어난 곳은 없다. 다만 줄어든 양의 58% 가 저장소 3개(29782, 53648, 77315)에서 나왔으므로 다른 코드에서 같은 비율을 기대하면 안 된다.
- 남용 후보는 `d88` 뒤에 생긴 유형이라 따로 센다: 취약 버전 쪽 177건 (37-3 의 좁히기 전 코드로 잰 값).
- `d94` 는 37-3 만 빠진 코드로 돌렸다. 37-3 은 채점하지 않는 `ABUSE` 유형만 바꾼다. 최종 코드로는 회귀 벤치 12종과 테스트 34개를 다시 돌렸다: 회귀 벤치 점수는 이전과 같다.

## 38. 검토 팩을 CVE 세트 7개 전부로 재기, 속도, C/C++ (2026-12-22)

"검증 함수를 따로 모아 AI 검토로 보내기" 는 이미 B2 묶음으로 있었다(§30~33). 그래서 새로 만들지 않고, 팩에 정답 코드가 실리는지를 전 세트로 쟀다.
도구: `bench/pack_reach.py` (병렬, `--out` 이면 끊겨도 이어서 돎, `--base` 로 잃음·얻음 비교). **실렸다는 것은 AI 가 읽게 된다는 뜻이지 찾아낸다는 뜻이 아니다** — Haiku 시험에서 놓친 것을 짚은 비율은 절반 남짓이었다(§30, §32, §33).

| | 분석기만 | 팩에 정답 코드가 실림 |
|---|---|---|
| 전체 334건 | 128 | 253 (분석기가 놓친 206건 중 130건) |
| C/C++ 세트(cve7) 40건 | 10 | 10 |
| 나머지 294건 | 118 | 243 |

- 묶음 40,132 → 40,299, 새로 실림 1건(CVE-2026-57440), 잃음 0.
- **속도**: `find_sinks.literals` 를 다음 볼 글자로 건너뛰게 바꿈(실제 파일 16,167개·무작위 14만 개에서 옛 구현과 같은 답, 5배 빠름), 파일 해석을 자리마다 하지 않고 파일당 한 번(`Src.code`), 한 줄이 50만 자인 압축 JS 에서 줄 끝까지 복사하던 것을 자름. CVE-2026-29782 는 1분 안팎(처음 두 가지를 고친 뒤에도 56초) 걸리던 것이 8초. 팩 내용은 그대로다.
- **형식 문자열로 만든 HTML** (`html_format_arg`): `sprintf('<a href="%s">%s</a>', …)` 에 이스케이프하지 않은 값. 빠진 정답 줄을 읽고 만든 규칙이다(그 두 사례 중 새로 실린 것은 1건).
  처음에는 콘솔 태그(`<info>`)까지 잡아 예산을 차지하는 바람에 정답 2건을 밀어냈다 → HTML 태그 이름일 때만. **묶음을 늘리는 규칙은 예산을 통해 다른 정답을 잃게 할 수 있으니 반드시 전 세트로 잴 것.**
- **C/C++**: 함수 범위 찾기를 따로 만들었다(`find_memory.c_spans` — 반환형이 윗줄, 인자가 여러 줄, `#if` 분기). 할당 크기 계산·가변 길이 복사 등으로 함수를 고르는 `find_memory.py` 는 정답을 1건 더 싣는 데 약 460묶음이 든다(1,391묶음에 3건, 팩 평균은 약 160). 그래서 `--memory` 일 때만 켠다.
- 남은 81건: C/C++ 30건, 나머지 51건은 설정 파일·import 줄뿐이거나(정답 함수 정보 없음) 저장소 고유의 논리라 되풀이되는 모양을 찾지 못했다.

## 39. 앱 정적 점검, 남용 정답 세트, 작업 기록 (2026-12-23)

### 39-1. 앱 (정적 분석까지만 — 실행 점검은 별도 도구)

- jadx 가 쓰는 전체 이름 호출(`com.x.Foo.bar()`)이 이어지지 않았다 → `resolve.recv_classes`. androgoat 해석률 41.7% → 58.8%, 앱 7개에서 호출자 없는 후보 12 → 4.
- `analyzer/appchecks.py`: 클립보드·로그·생체 인증·서명 방식 등과 점검표(보임/없음/판단 불가/문제/양호). 앱 정답표는 34/36 그대로 — **새 점검은 정답표 점수를 올리지 않았고**, 일부는 연습용 앱 출력을 보고 만들었다.

### 39-2. 남용 규칙: 정답 세트로 재 보니 일반화되지 않았다

`bench/abuse/truth.json` 46건(실제 권고). 규칙을 만들기 전에 권고 번호 해시로 dev 24 / held 22 로 나누고, held 는 규칙을 고정한 뒤 한 번만 쟀다.

| | 규칙 추가 전 | 후 | 고친 버전에서 사라짐 |
|---|---|---|---|
| dev (보고 고친 것) | 4/24 | 8/24 | 0 → 3 |
| **held (처음 보는 것)** | **1/22** | **1/22** | 1 → 1 |

- **held 에서 나아진 것이 없다.** dev 의 증가는 답을 보고 맞춘 것이므로 실력 수치로 쓰면 안 된다. 특히 중복 처리(dup)는 held 0/7.
- dev 적중 8건 중 5건은 고친 버전에서도 나온다. 진짜 결함을 본 것인지 이름만 맞은 것인지 가리지 못한다.
- 남용 후보: 추가 전 결과가 있는 43건에서 85 → 99. 추가 전 결과가 없는 3건(2022-0777 · 2026-33763 · 2026-7820)은 비교에서 뺐다. 2022-0777 은 전체 분석이 15분 제한에 걸려 저장된 그래프로 규칙만 돌려 쟀다.
- 이제 held 도 결과를 봤다. 다음에 규칙을 고치면 새 권고로 새 held 를 만들어야 한다.
- 다음 방향: 놓친 것의 대부분은 후보 자체가 0건이다. 이름·모양 규칙을 더 붙이기보다 "로그인·쿠폰·발송 기능 목록을 모두 뽑아 AI 검토 팩으로 보내기"가 맞아 보인다 (아직 재지 않은 추정).

### 39-3. 분석기 오류

- 10분이 넘는 분석이 `faulthandler.dump_traceback_later` 때문에 통째로 죽었다 → 파이썬 스레드로 위치만 적는다.
- 헬름 템플릿처럼 모양이 이상한 YAML 하나 때문에 저장소 전체가 0건으로 끝났다 → 그 파일만 건너뛰고 사각지대에 적는다.

### 39-4. 작업 기록 (`analyzer/history.py`)

대시보드는 `<out>/runs/<id>/` 만 목록으로 읽는데 명령줄은 `<out>/` 바로 아래에 써서 `app`·`analyze`·`all` 이 모두 보이지 않았다. `~/.code-analyzer/runs/<id>.json` 에 어디서 돌렸든 남기고, 목록·불러오기·보고서·로그·이전 회차 비교가 이것도 본다.

- 결과 파일의 자리는 바꾸지 않았다 (벤치와 CI 가 `<out>/candidates.json` 을 읽는다). 그래서 같은 `--out` 을 다시 쓰면 앞 회차는 기록만 남는다. `run.json` 의 `run_id` 로 구분한다.
- 벤치 스크립트는 `CA_NO_HISTORY=1`, 임시 폴더 결과는 자동으로 빠진다. 벤치를 새로 만들면 이 줄을 넣을 것.
- 회차 이름에 한글이 있으면 보고서 링크가 열리지 않던 것도 고쳤다 (주소의 %XX 를 풀지 않았다).

### 39-5. 확인한 것

회귀 벤치 12종은 이전과 같다. CVE 세트는 이번 변경이 닿는 Java·Kotlin 저장소 54개만 다시 돌렸다: 24 → 24, 놓침 0. 나머지 280개는 다시 돌리지 않았다. 두 가지 모두 남용 규칙이 최종본보다 조금 앞선 사본으로 돌렸고, CVE 채점은 남용 유형을 세지 않는다. 테스트 40개 통과.

## 40. 남용: 판정하지 말고 기능을 모두 뽑아 AI 에게 묻기 (2026-12-23)

§39-2 에서 남용 규칙이 처음 보는 저장소에 통하지 않았다. 제한은 라우트 설정·미들웨어·DB 조건에 흩어져 있어 모양으로 판정하기 어렵다. 그래서 역할을 나눴다.

- `analyzer/code/features.py` → 결과 폴더의 `ai/features.json`: 인증값 확인(guess)·발송(send)·한 번만/정해진 만큼만(once) 기능의 **목록**. 취약하다고 주장하지 않는다. 후보·취약점 결과는 바뀌지 않는다.
- `skills/feature_pack.py`: 저장소 전체에서 제한·잠금으로 보이는 줄을 맨 앞에 모으고, 기능 함수의 코드와 지시를 붙인다. review_pack 과 예산을 나누지 않는다 (§38: 묶음을 늘리면 다른 정답을 밀어낸다).

### 40-1. 목록에 실리는가 (`bench/feature_reach.py`)

| | 기존 규칙이 잡음 | 목록에 진짜 위치가 실림 (직접 대조) |
|---|---|---|
| dev 24건 (보고 다듬음) | 8 | 23 |
| **held 22건 (규칙 고정 뒤 한 번)** | **1** | **10** — guess 10/15, dup **0/7** |

- 도구가 내는 "기능 닿음" 은 이름만 맞아도 센다 (held 14). 표는 함수가 권고의 취약 위치인지 하나씩 본 값이다. 판단이 섞여 있다.
- held 는 규칙 추가 여부와 상관없이 §39 에서 점수를 한 번 본 묶음이다. 코드는 보지 않았다.
- 목록 길이: 저장소당 평균 약 60개. 고정한 뒤 `contest` 같은 폴더까지 테스트로 보던 실수를 고쳤고, 두 묶음을 다시 재서 확인했다.

### 40-2. AI 가 찾아내는가 (Haiku, 자료 30개 = 사례 15 × 취약·수정 버전, 어느 쪽인지 가림, 앞 20개 기능만)

| | 취약 버전에서 정답 함수를 `MISSING` | 수정 버전에서 정답 함수를 `MISSING` |
|---|---|---|
| held 에서 실린 10건 전부 | 6 | 0 |
| dev 의 once 5건 | 2 | 1 (0739: 고친 곳이 저장소 계층이라 자료에 안 보임) |

- held 전체로는 **22건 중 6건** (기존 규칙 1건). 실리지 않은 12건은 놓친 것으로 셌다.
- 수정 버전 held 10건 중 4건은 정답 함수가 앞 20개에 들지 않아 AI 가 보지 않은 것이다. 나머지 6건은 보고도 `MISSING` 이라 하지 않았다.
- 정답이 아닌 함수의 `MISSING`: 취약 버전 15개 저장소에서 59건(저장소당 약 4건). **맞는지 확인하지 않았다** — 진짜 결함일 수도 오탐일 수도 있다.
- 한 번만 돌린 결과다. 비용은 자료 하나에 약 3만 9천 토큰(다시 읽은 것 포함).

### 40-3. 남은 것

- 중복 처리(dup)는 held 0/7. 놓친 것의 여럿이 "한 번 쓰는 토큰·코드를 읽고 지우는" 처리다. 지금 넣으면 held 를 보고 맞추는 셈이니, 새 권고로 묶음을 새로 만든 뒤에 넣을 것.
- 로그인이 프레임워크 안에 있으면(Laravel·Flask-Security·Symfony 의 기본 로그인) 저장소에 함수가 없어 목록에도 없다. 라우트·설정으로 "로그인은 있는데 제한 설정이 없다" 를 따로 물어야 한다.

## 41. 중복 처리: "찾고 나서 소진" 모양과 새 시험 묶음 (2026-12-23)

`features.py` 의 `_consume`: 한 번 쓰는 값(토큰·코드·초대·일회용 비밀)을 **찾은 뒤** 지우거나 사용 처리하는 함수를 `once` 로 싣는다. 관리용 삭제·구문 분석기의 토큰·국가/통화 코드는 뺀다.

순서: 예전 dup 사례(§39~40 의 dev+held)로 모양을 만들고 → 규칙 고정(sha256 앞자리 `b1a692df`) → 새 권고 17건의 수정 내용을 보고 정답 함수를 `bench/abuse/truth_fresh.json` 에 적고 → 한 번 채점.
권고의 **제목**은 고르는 과정에서 먼저 봤다. 완전히 모르는 상태는 아니다. 예전 held 는 이제 다듬는 데 썼으니 시험용으로 쓰지 말 것.

### 41-1. 새 묶음 17건

| | 이전 규칙 | 새 규칙 |
|---|---|---|
| 목록에 실림 (직접 대조) | 9 | **12** (늘어난 것: 26232 · 28268 · 27128) |
| 그중 위 40개 안 | 6 | **8** |
| 목록 길이 합 | 1,842 | 2,089 (+13%) |

- 도구는 13건으로 세지만 CVE-2025-46815 는 고친 줄만 우연히 겹친 다른 함수라 뺐다 (이전 규칙의 10건에서도 같은 것을 뺐다).
- 위 40개 밖: 26232(147위) · 53517(78위) · 64865(46위) · 12887(49위). 큰 저장소는 guess 가 수백 개라 뒤로 밀린다.
- 안 실림: 55088 · 32943 · 46815 · vh5j · 44jh.

### 41-2. AI 가 찾아내는가 (Haiku, 가린 채 한 번, 앞 30개)

위 40개 안에 실린 8건의 취약 버전 + 4건의 수정 버전.

- 취약 버전: 중복·재사용 문제를 이유까지 맞게 짚은 것 **4/8** (61628 · 20779 · 28268 · 42731). 새 규칙 덕에 찾은 것은 28268 하나이고, 나머지 셋은 이전 규칙의 목록에도 있었다.
- 놓침: 27128 은 경합을 설명하고도 `UNSURE`, 55003 은 `LIMITED`, 53518 은 `N/A`·`UNSURE`, 45675 는 `MISSING` 이지만 이유가 다르다(비밀번호 대입).
- 17건 전체로는 4건. 싣지 않았거나 시험하지 않은 것은 놓친 것으로 센다.
- 수정 버전 4건: 28268 은 고친 뒤에도 "동시에 두 번" 으로 `MISSING`(사실일 수 있으나 확인하지 않았다), 20779 는 다른 이유(대입)로 `MISSING`, 55003 은 `LIMITED`, 27128 은 앞 30개에 없음.
- 비용은 자료 하나에 약 6만 2천 토큰.
- **답 파일 둘(Q08 · Q12)이 서로 바뀌어 저장됐다.** 답에 적힌 파일 이름 30개가 모두 상대 자료와 맞아 바로잡아 채점했다. 한 AI 에게 여러 자료를 맡기면 생긴다 → **자료 하나에 AI 하나**. 여러 개를 맡겼다면 답의 파일 이름이 자료와 맞는지 확인할 것.

### 41-3. 같이 고친 결함

LinOTP 가 **0건**으로 끝났다: 소스에 64비트를 넘는 정수가 하나 있으면 캐시 저장이 실패해 저장소 전체가 빠졌다(`graph.py` `_write_jsonl`). 표준 json 으로 넘어가게 고쳤다 → 함수 7,596개. 로그의 `[analyze]   실패` 줄로 알아볼 수 있다.

### 41-4. 남은 것

- 문자·메일 발송 사례는 새 권고에서도 쓸 만한 것을 찾지 못했다. 문자 폭탄을 얼마나 잡는지는 여전히 모른다.
- 순위: guess 가 수백 개인 저장소에서 once 가 밀린다. 종류별로 자료를 나누는 것이 후보.
- 첫 사용자 경합(45675)은 목록에는 있으나 질문이 비밀번호 대입만 묻는다.

## 42. 대시보드 '소스' 메뉴 (2026-12-23)

`analyzer/srcview.py` + `dashboard.html` 의 `v-code`. 분석한 폴더 전체를 편집기처럼 본다 (사용법은 README §대시보드).

- 주소는 `/api/src/{tree,file,find,grep,def,refs}`. root 밖의 경로는 404 (`tests/srcview_test.py`).
- 정의·사용처는 호출 관계 → 같은 이름 → 글자 일치 순서로 찾고, 어느 쪽인지 화면에 적는다. 변수·필드의 정의는 찾지 못한다(글자 일치만).
- 화면은 보이는 줄만 그린다(큰 파일 대비). 파일은 앞 4MB 까지. 검색용 글은 256MB 까지 메모리에 둔다.
- 원래 이름은 jadx 의 `renamed from:` 주석에서 읽는다.

## 43. 이어지는 단계(step)와 헤더·거래번호 신뢰(trust) (2026-12-24)

여러 요청으로 나뉜 처리(로그인→2단계 인증, 주문→결제→완료)의 뒷 단계와, 세션 대신 거래번호·요청 헤더·클라이언트 상태값에 기대는 자리를 모은다. 판정하지 않는다(§40 과 같은 원칙).

- `analyzer/code/flows.py`: 자리 찾기와 앞뒤 단계 잇기(같은 세션·캐시 키를 넣는 함수 ↔ 꺼내는 함수). 정규식을 쓰지 않는다.
- `skills/feature_pack.py`: 종류마다 자료를 따로 만든다(`features_<종류>_NN.md`, 종류마다 위 15개). `trust` 에는 **그 헤더를 넣거나 지우는 줄**과 **조건에 쓰인 설정이 정해지는 줄**을 다른 파일에서 찾아 붙인다.
- 정답표 `bench/flow/truth.json`: CVE 35건(dev 17 · held 18). 채점은 `bench/feature_reach.py --by-kind`.

### 43-1. 목록에 실리는가

| | 전부 | 종류별 위 5 | 위 10 | 위 15 |
|---|---|---|---|---|
| dev 17건 (규칙을 만들며 본 것) | 16 | 13 | 14 | 14 |
| **held 18건, 규칙을 고정하고 한 번** | **7** | 4 | 4 | 4 |
| held, 놓친 이유를 보고 고친 뒤 (이제 시험용이 아니다) | 16 | 8 | 10 | 11 |

- **처음 보는 저장소에서의 기대치는 7/18 쪽이다.** 고친 뒤의 16 은 답을 보고 얻은 수다. 다시 재려면 새 사례가 필요하다.
- held 의 7 에는 재지 못한 2건이 놓침으로 들어 있다: 하나는 `session[` 로 끝나는 줄에서 난 오류로 목록 전체가 빠졌고, 하나(EC-CUBE)는 분석이 15분 안에 끝나지 않았다. 39411 은 이름 없는 안쪽 함수로 이미 실려 있었으나 정답표의 이름과 달라 고정 점수에서는 놓침으로 세었다.
- 사례를 고를 때 제목을 보았다. 정답 함수는 목록을 보기 전에 수정 커밋만 보고 적었다. 약 21건은 수정 커밋을 찾지 못해 뺐고, 발송(send) 사례는 여전히 없다.
- 놓친 이유와 고친 것: 2단계 인증 설정·확인 함수, 요청 객체에서 꺼낸 거래번호(`request.State`), 접속 주소가 127.0.0.1 이면 믿는 인증 함수, 사용자로 토큰을 만드는 호출, 파일이 곧 처리 함수인 PHP. 목록은 dev 기준 1,107 → 1,134개(+2%).
- 아직 놓침: CVE-2026-59216(소켓 `session_id` 의 주인), CVE-2026-73419. CVE-2026-59185 는 `step` 목록에는 있으나 정답을 `trust` 로 적어 놓침으로 세었다.

### 43-2. Haiku 가 답을 맞히는가 (자료 하나에 AI 하나, 이름·번호를 지움)

| | 취약 버전 7건 | 수정 버전 |
|---|---|---|
| 처음 | 2 (62669 · 32977) | 2건에서 `MISSING` 0 |
| 판정 문구를 고친 뒤 | 4 | 8621 에서 `MISSING` 5 (오탐) |
| 근거 줄을 자료에 붙인 뒤 | **5** (+ 8621 · 102895 · 2022-2818) | 고친 자리의 오탐 0, 다른 자리 2 |

- 처음 틀린 답 중 둘(8621 · 102895)은 결함을 **정확히 설명하고도** `LIMITED` 라고 적었다. → "뚫리는 방법을 적게 되면 `MISSING`" 을 넣었다.
- 문구만 늘리자 오탐이 생겼다. 원인은 자료였다: 앞단이 헤더를 `set` 으로 덮어쓰는 줄이 없었다. **지시를 늘리기 전에 판단에 필요한 줄이 자료에 있는지 본다.**
- 둘째·셋째 줄은 답을 보고 고친 뒤의 재시험이다. 셋째 줄은 `trust` 3건(취약·수정)만 다시 돌렸고 `step` 은 그 앞 시험의 답이다.
- 여전히 틀림: 4208(저장된 코드가 없을 때 빈 값 통과), 58269(가드 `AuthLocalGuard` 의 본문이 자료에 없어 `UNSURE`). 데코레이터로 붙은 가드의 본문을 싣는 것이 다음 후보.
- 비용은 자료 하나에 약 4만 3천~6만 9천 토큰.

### 43-3. 같이 고친 결함

- `graph.py` `_proto_path_splitter_sinks`: 압축된 묶음 파일(함수 수천 개)에서 함수마다 파일 전체를 다시 다듬어 끝나지 않았다. EC-CUBE 15분 초과 → 457초(다른 벤치와 함께 돌린 값). Juice Shop 결과는 181건 모두 같다.
- `features.py`: 함수 하나에서 난 오류가 저장소의 목록을 통째로 없애지 않게 했다.

## 44. 과적합 점검 (2026-12-24)

규칙마다 걸린 저장소 수와 정답 수를 세고(CVE 저장소 + 규칙을 만들 때 쓰지 않은 저장소 80개), 지시문을 읽었다.

- 벤치 저장소 이름을 조건으로 쓰는 규칙은 없었다. 한 저장소에서만 걸린 규칙 116개는 거의 모두 일반 라이브러리 API 다. 지시문(`skills/types/*.md`)에도 특정 저장소 이야기는 없었다.
- 실제 문제는 **넓은 규칙의 오탐**이었다. 값·이름의 모양만 보는 거르개를 `analyzer/code/benign.py` 에 모았다: 이름표일 뿐인 비밀값, 고정된 include, 문자열 밖의 HTML, 상태를 바꾸지 않는 `accept()`·`cancel()` 따위.
- 저장된 결과에 다시 적용: 무관한 80개에서 16,894 → 16,121건(-773), CVE 세트에서 241건 감소, **정답 위치에서 빠진 것 0건**. 빠진 것 중 60건을 뽑아 읽었고 모두 오탐이었다. (이 수에는 그래프·로직 쪽 거르개의 효과가 들어 있지 않다.)
- 점검 중에 real5 의 `"password": "password"`(JSON 설정)를 잃어 되돌렸다. `tests/benign_test.py` 는 걸러야 할 것과 남아야 할 것을 함께 시험한다.
- `score_cmp2.sh` 가 끝 세 줄만 보여 Juice Shop 이 통째로 빠져도(0/25) 알 수 없었다. 앱별 점수와 추출 실패를 보이게 했다.

### 44-1. 다시 돌린 결과

CVE 7세트(334건, 수정 전·후 전체 재분석, 기준 dev94 → dev101):

| 세트 | 잡음 (기준 → 지금) | 정답 파일 밖 후보 |
|---|---|---|
| cve2 | 54 → 54 / 61 | 1,817 → 1,810 |
| cve8 | 11 → 11 / 33 | 637 → 627 |
| cve3 | 14 → 14 / 51 | 1,584 → 1,577 |
| cve4 | 15 → 15 / 51 | 2,100 → 2,082 |
| cve5 | 13 → 13 / 51 | 1,342 → 1,334 |
| cve6 | 11 → 11 / 47 | 1,616 → 1,592 |
| cve7 | 10 → 10 / 40 | 1,213 → 1,213 |
| 합 | **128 → 128 / 334**, 새로 놓침 0 | 10,309 → 10,235 (-74) |

- cve3 `CVE-2026-63415` 수정 전 쪽은 15분 제한에 걸려 결과가 없다. 제한을 늘린 재실행도 메모리 부족으로 중단됐다. 기준도 놓치던 건이라 잡은 수는 그대로지만, 위의 -74 중 3건까지는 이 때문일 수 있다.
- 회귀 벤치 12종(dev103)은 직전과 점수가 같다: real 23/25, real2 48/61, real3 56/64, real4 66/71, real5 68/69, real6 46/67, real7 38/59, real8 41/66, vnseed 11/12, r10 100%/오탐 0, OWASP Java·Python TPR 100/FPR 0.
- CVE 는 dev101 로 쟀다. 그 뒤 바뀐 것: 흐름 목록(`flows.py`, 후보가 아니라 검토 자료), `graph.py` 의 반복 계산 제거, `yml-secret` 의 `password`/`secret` 값 거르기. 마지막 것에 걸리는 후보 56건을 확인했고 정답으로 센 것은 없다. 최종 코드로 CVE 전체를 다시 돌리지는 않았다.
- `bench/flow` 의 CVE-2026-39411 정답에는 결과를 본 뒤 안쪽 익명 함수를 추가했다(취약 코드가 실제로 있는 함수).


## 45. 대시보드 개편 (2026-12-24)

- 명령줄 기능을 모두 화면에 넣었다(대응표는 README "웹 대시보드"). `analyzer/webtools.py` 가 `cli.py`·`skills/*.py` 를 자식 프로세스로 실행한다 — 로직을 두 벌 두지 않기 위해서다. 새 명령을 만들면 `webtools.build()` 와 `dashboard.html` 의 `TOOLS` 에 함께 넣는다.
- `skills/find_checks.py` 는 단독으로 실행하는 스크립트가 아니라 넣지 않았다.
- 중지: 자식 프로세스는 트리째 종료한다. 대시보드 안에서 도는 분석은 다음 출력 때 멈추므로, 출력이 없는 단계에서는 늦을 수 있다. 멈춘 분석은 **지난 분석 → 이어서 분석**.
- 분석 작업(앱·GitLab)은 `output/runs/<id>`, 나머지는 `output/tools/<id>`. 자식의 회차 id 는 `CA_RUN_ID` 로 맞춘다.
- `dashboard.html` 은 정적 보고서 `report.html` 의 틀이기도 하다. 서버가 있어야 하는 요소에는 `live-only` 를 붙인다.
- 시험: `tests/webtools_test.py`(실제 서버를 띄워 실행·중지·이어서·업로드·폴더 밖 접근·토큰이 남지 않는지).

## 46. AI 분석 기록 (대시보드 밖에서 한 스킬 분석을 저절로 받기)

문제: 스킬로 분석하면 AI 가 답을 팩 폴더의 `answers_NN.json` 에만 썼고 대시보드가 읽는 길이 없었다. 사람이 `verdicts.jsonl` 로 바꿔 넣어야 보였다.

- `analyzer/review/sessions.py`: 팩을 만들 때 폴더를 `~/.code-analyzer/runs/ai/` 에 등록하고, 대시보드가 `/api/version`(4초마다) 에서 새 답을 읽는다.
  팩 없이 분석한 것은 `skills/save_review.py` 가 남긴다. 끄는 법은 작업 기록과 같다(`CA_NO_HISTORY=1`, 임시 폴더는 제외).
- 답 → 판정: TP=취약 확인, FINDING·MISSING=가능성 높음(AI 혼자 본 것이라 확인으로 올리지 않는다), FP·OK·LIMITED·N/A=취약 아님.
- 사람이 내린 판정은 바꾸지 않는다. 한 묶음에 후보가 여럿이면 유형이 같은 후보에만, 분석기가 이미 올린 자리면 그 후보에 붙인다.
- 스킬로 새로 찾은 후보는 그 소스를 불러왔을 때만 보인다. 답에 적힌 경로는 소스 폴더 안일 때만 연다.
- 낱말: "오탐" → "취약 아님", "가져옴" → "파일로 받음", "미검증" → "아직 판정 안 함". 배지에 마우스를 올리면 뜻과 판정한 곳이 나온다.
- 시험: `tests/ai_sessions_test.py`. 한계: 지시를 따르지 않고 채팅으로만 답한 AI 의 결과는 파일이 없으므로 남지 않는다.

## 47. 인증·인가의 '문' 안내, 두 번 보기와 합의 (2026-12-24)

문제: 인증 여부를 처리 함수만 보고 정했다. 앞단 프록시·게이트웨이·보안 설정의 순서·메서드 제한을 모르는 채로 답했고, 기각 한 번이면 그대로 사라졌다.

### 47-1. 문 지도 (`analyzer/review/gates.py`, `skills/gates/*.md`)

- 후보의 주소가 지나는 자리를 층 1(바깥)~6(함수 안) 순으로 모아 준다. 레포가 달라도 이름으로 이어지면 넣는다.
- 안내 카드는 스택 14종. 한 카드는 `확인`(볼 것) / `뚫림`(이러면 막히지 않는다) / `막힘`(이러면 막힌다) 세 줄이다. **신호**가 설정 코드에 있을 때만 그 코드 옆에 붙는다.
- `gw`·`api` 같은 흔한 서비스 이름은 주소·호스트 자리에 있을 때만 잇는다(`points`). 문을 하나도 못 찾으면 "못 찾았다"고 적는다(`NO_DOOR`) — 빈칸이면 AI 가 "없음"으로 읽는다.
- 설정 하나를 여러 주소가 지나면 설정 단위 묶음(B0)을 따로 만든다.
- 카드 형식은 `skills/README.md`. 고친 뒤 `python skills/build_index.py`.

### 47-2. 합의 (`analyzer/review/settle.py`, `pipeline.py`, `skills/cross_check.py`)

- 대시보드와 스킬이 같은 규칙을 쓴다: 따로 보기 → 프로그램이 근거 줄을 연다 → 갈리면 상대가 댄 줄을 확인 → 그래도 갈리면 세 번째 담당.
- 없는 줄을 댄 확정·기각은 "판단 보류". 확정인데 실제 줄이 하나뿐이면 "가능성 높음". 바꾼 답도 실제 줄이 있어야 받는다.
- 세 번째 담당의 답은 셋 중 둘이 같은 쪽이고 근거 줄이 있을 때만 결론이 된다. "취약 아님"+"모르겠음"은 자동으로 기각하지 않는다.
- `cross_check.py` 는 파일만 보고 다음에 할 일을 정한다(끊겨도 다시 부르면 이어진다). 돌려주는 값: 0 끝, 3 남음, 2 팩이 아님. 결과는 `final.json`.
- 설정: `LLM_CONSENSUS`, `LLM_ROUNDS`, `LLM_APPEAL`. 비용은 대략 두 배이고, 스킬은 인증 기각을 전부 다시 묻는다.
- `.claude/skills/ca-review/SKILL.md` 는 이 순서를 한 번에 돌리는 프로젝트 스킬이다. 주 에이전트는 첫 번째 결론을 두 번째 담당에게 알려 주면 안 된다.

### 47-3. 경로 규칙을 순서대로 읽기 (`analyzer/code/pathrules.py`, `auth.py`, `configs.py`)

예전에는 보안 설정에서 `호출한 자리` 만 모아 봤다. 그래서 틀리던 것:

- 앞에 있는 넓은 규칙이 뒤의 좁은 규칙을 가리는 경우, `HttpMethod.X` 로 메서드를 좁힌 규칙, 여러 `SecurityFilterChain` 중 먼저 맞는 하나만 적용되는 것
- 상수로 뺀 주소 목록, 2,000자를 넘는 설정, `OPTIONS, "/**"` 허용을 전체 공개로 읽는 것
- 한 레포에 따로 뜨는 서비스가 둘 이상일 때 남의 설정을 적용하는 것(`@SpringBootApplication` 모듈로 나눈다)

어떤 메서드든 받는 진입점은 공격자가 메서드를 고른다고 본다: 공개 규칙은 하나라도 맞으면 공개, 막는 규칙은 전부 덮어야 막힘.
시험: `tests/path_rules_test.py`. 직접 만든 21개 주소에서 예전 11개 오답 → 0개(만든 사람이 같은 표본이라 일반 성능 수치는 아니다).

## 48. AI 기록 모양, 그래프, 화면 나누기, 연동 점검 (2026-12-24)

- 기록: 요약에는 코드 위치를 넣지 않는다(`analyzer/review/plain.py` 가 정리). 위치는 따로, 들어가는 길은 메뉴 순서, 메뉴가 없으면 Burp 원문(`code/screens.py`, `code/reqbuild.py`).
  `{{HOST}} {{SESSION}} {{TOKEN}} {{CSRF}}` 만 바꾸면 보낼 수 있다. 값의 모양(DTO·헤더 이름·경로 변수)은 코드에서 읽고, 못 읽은 값은 예시로 채운다.
- 그래프: 노드가 많으면 줄여서 다 넣지 않고 읽히는 크기로 시작한다. 단계 접기·넓게·확대 버튼.
- 화면 경계(`.vsplit`/`.hsplit`)는 끌어서 바꾸고 폭을 기억한다. 두 번 누르면 원래대로.
- GitLab: `analyzer/net.py`(사내 인증서, 재시도, 이유를 쉬운 말로), `fetch.py`(하위 그룹·페이지·일부 실패. 다시 돌리면 받은 것은 최신으로 맞춘다). 토큰은 주소·로그·`.git/config` 에 남기지 않는다.
- 시험: `tests/gui_test.py`(실제 Edge 로 화면을 눌러 본다. 묶음 `ai base tools git runs static`), `tests/llm_test.py`, `tests/gitlab_test.py`(가짜 서버 `tests/mock_gitlab.py`), `tests/ai_job_test.py`.
  한계: 진짜 사내 GitLab·LLM 서버로는 확인하지 않았다. 윈도우 인증서 저장소를 쓰는 길은 시험할 수 없었다.

## 49. 레포와 서비스 가르기, 맥, 접근 토큰 (2026-12-24)

### 49-1. 레포 찾기 (`analyzer/repos.py`)

원칙: **같은 소스면 git 으로 받았든 zip 으로 받았든 결과가 같다.**

- 예전에는 `.git` 없는 레포 하나를 고르면 하위 폴더마다 레포로 쪼개고, 맨 위에 놓인 파일(`app.js`, `login.php`)은 말없이 분석하지 않았다. 명령줄은 레포 하나를 아예 거절했다.
- 지금은 폴더 자신이 레포인지 먼저 본다(`.git` · 빌드 파일 · 소스 · `LICENSE` 같은 것이 맨 위에 있는가). 레포 하나는 `(부모 폴더, "^이름$")` 로 기록하므로 결과의 경로는 언제나 `레포 이름/파일` 이다.
- 어느 레포에도 들지 않는 소스는 분석하지 않되 **알려 준다**(`outside`).
- 레포 하나를 골랐을 때 AI 의 파일 읽기 도구가 옆 프로젝트까지 읽을 수 있던 것을 막았다(`review/agent.py` `_safe`).

벤치 real2·3·4·6·7·8 은 소스에 `.git` 이 없어 묶는 방식이 바뀌었다(crAPI 는 여덟 조각 → 하나). 채점기는 `레포 이름 + 경로` 로 맞춰 보므로 점수가 48→53, 56, 66→71, 46→65, 38→55, 41→62 로 올랐는데,
**탐지력이 오른 것이 아니다.** 같은 규칙으로 두 방식을 돌려 후보를 직접 비교하면 새로 나온 38개 중 32개는 예전에 분석하지 않던 파일이고, 나머지 점수 차이는 이름이 어긋나 못 세던 것이다. 앞으로는 새 숫자를 기준으로 쓴다.

### 49-2. 한 저장소에 서비스가 여럿일 때 (`code/modules.py` `Services`)

레포 단위로 모으던 판단이 다른 서비스로 번지고 있었다. 예: 자바 회원 서비스의 `anyRequest().authenticated()` 때문에, 옆 폴더의 **인증이 전혀 없는** 파이썬 서비스가 "인증 있음"이 됐다.

- 모듈 = 빌드 파일이 있는 가장 가까운 폴더, 서비스 = 그중 스스로 뜨는 것(`@SpringBootApplication`, `NestFactory.create`, `Flask(…)`, `manage.py` …).
- 서로 다른 서비스 사이에는 보안 설정·전역 가드·미들웨어·전역 필터를 적용하지 않는다. 언어가 달라도 적용하지 않는다. 스스로 뜨지 않는 모듈(공용 라이브러리)은 예전처럼 함께 건다.
- 라이브러리 버전 조건(log4j 등)은 파일에서 위로 올라가며 만나는 빌드 파일로 본다. 예전에는 맨 위와 한 단계 아래만 읽어 `services/identity/build.gradle` 의 log4j 2.14 를 놓쳤다.
- 화면(React 등) 모듈의 코드는 서버와 한 저장소에 있어도 화면 코드로 본다.
- Next.js 의 `middleware.ts`(16 부터 `proxy.ts`)는 `app`·`pages` 와 같은 높이에 있을 때만 건다. `src/app` 을 쓰면서 맨 위에 둔 파일은 실행되지 않는다.
- 시험: `tests/monorepo_test.py`.

### 49-3. 맥

진짜 맥으로는 확인하지 못했다. 맥 명령을 흉내 낸 시험(`tests/mac_test.py`)과 리눅스(WSL)에서 전체 시험을 돌린 것이 전부다.

- 파일 이름: 맥은 한글을 풀어 쓴 모양(NFD)으로 돌려준다 → `common.walk` 가 합친 모양으로 맞춘다. `__MACOSX`, `._*`, `.DS_Store` 는 보지 않는다.
- 사내 인증서: 키체인의 CA 를 `~/.code-analyzer/mac-ca.pem` 으로 모아 git·urllib 에 쓴다(`net.py`). `http.sslBackend=openssl` 은 윈도우에서만 붙인다 — 리눅스·맥에서는 이 옵션 때문에 사내 인증서를 쓰는 GitLab 에서 항상 실패했다.
- 자바: `/usr/bin/java` 는 자바가 없어도 있는 껍데기다 → `java_home`, Homebrew 폴더에서 진짜를 찾는다(`appunpack.java_env`).
- 화면: 사파리에서 한글을 조합하는 중의 Enter 를 무시하고, 단축키를 ⌘·⌥ 로 적는다.
- 그 밖: 남은 메모리 읽기(`vm_stat`), 프로세스 번호 재사용, spawn 방식과 작업 수 제한(`common.pool`).

### 49-4. 접근 토큰 (`--token`)

127.0.0.1 에만 열어도 이 PC 의 브라우저로 연 **다른 웹사이트**가 요청을 보낼 수 있다. 처음에는 토큰이 기본이었으나 2026-12-27 부터 **토큰 없이 여는 것이 기본**이다(사용자 결정). `serve --token` 이면 토큰이 든 주소로만 열린다. `--no-token` 은 예전 명령이 깨지지 않게 받아 주기만 한다.
토큰이 없을 때는 Host 검사 + `Sec-Fetch-Site`(보낸 곳) + 바꾸는 요청의 `X-CPA` 헤더로 막는다. 남는 차이는 하나다: 같은 PC 에 함께 로그인한 다른 사용자는 열 수 있다. 시험: `tests/dash_access_test.py`.

### 49-5. 화면 시험으로 찾아 고친 것

- 레포를 찾는 동안 결과 상자가 뒤늦게 나타나 "분석 시작" 버튼을 58px 밀어내서, 그때 누른 것이 빗나갔다. 자리를 미리 잡아 둔다.
- GitLab 프로젝트 여러 개를 동시에 받을 때 하나가 "대상 폴더 밖" 으로 잘못 거절됐다(윈도우 `Path.resolve()` 가 다른 스레드가 폴더를 만드는 순간 `\\?\` 가 붙은 경로를 돌려준다). 750번 중 109번 → 0번.

## 50. 로그인 확인을 이름이 아니라 실행으로 가리기 (2026-12-24 ~ 25)

예전에는 `auth`, `login` 같은 글자가 든 이름이 라우트에 걸려 있으면 "로그인 필요"로 봤다. `isAuthorized` 는 놓치고, `@CrossOrigin`(안에 "sso" 가 있다)·`helmet.frameguard()`·`passport.initialize()` 는 로그인 확인으로 셌다.

- **`code/anon.py`(작은 해석기) + `code/passes.py`**: 문 자리에 온 함수를 "로그인하지 않은 요청"과 "지어낸 토큰을 든 요청"으로 실제로 따라가 본다. 처리 함수까지 닿으면(`GO`) 로그인 확인이 아니다. 모르는 값은 `None` 으로 두고, 모르면 확인으로 세지 않되 근거를 남긴다.
- 주소를 가리는 문: `code/address.py`(`Here`)·`pathrules.py`. `if req.path in OPEN: next()` 처럼 주소를 보고 비키는 문은 주소마다 따로 돈다. 주소를 읽지 않은 결과는 `ANYWHERE` 열쇠로 한 번만 적어 모든 주소가 함께 쓴다(`passes._once`). 이것이 없으면 주소가 많은 저장소(hackazon)에서 `detect_auth` 가 41초 걸린다(지금 11초).
- 꺼진 문: `code/gateoff.py`. 설정 파일·환경에서 꺼 둔 필터, 테스트용 우회, 목록에서 뺀 주소를 `entries.csv` 의 `gate_off` 에 적는다.
- 어디에나 거는 문: `everywhere.py`(틀 전체), `jsgates.py`(Express·Koa·Fastify·Hono·Next), `goroutes.py`, `csroutes.py`, `handlers.py`, `routers.py`, `mounts.py`.
- 데이터의 주인인가: `keys.py`(식별자)·`sqlkeys.py`(MyBatis·SQL)·`claims.py`. **세션 번호는 사용자가 아니다**(`answer_line`), **역할 비교는 주인 확인이 아니다**. 저장소가 아닌 것(메모리 표)을 읽는 것도 데이터 접근으로 세지 않는다(`_not_store`).
- 시험: `anon_test`, `never_stops_test`, `page_guard_test`, `gate_off_test`, `router_test`, `exempt_test`, `listed_test`, `own_or_role_test` 등. 모두 표본에 정답을 적어 두고 하나씩 맞춰 본다.

## 51. 돈·지갑·AI·스마트 컨트랙트 규칙 (2026-12-25)

규칙 71가지. 모두 `skills/types/` 의 `pay` · `wallet` · `agent` · `guard` · `contract` 카드에 안내가 있고 `rule_cards_test` 가 빠진 것을 잡는다.

| 파일 | 무엇 | 규칙 수 |
|---|---|---|
| `code/pay.py` | 결제 알림 서명, 금액·수량·통화를 요청이 정함, 품목 합계, 넘침, 재사용, 실패 처리 | 13 |
| `code/wallet.py` | 서명 증명 없는 지갑 로그인, 재전송, 입금 확인, 열쇠 노출 | 9 |
| `code/llm.py` | 열린 도구 서버, 열쇠를 남의 주소로 보냄, 모델 답변 실행·출력 | 7 |
| `code/guards.py` + `prefixes.py` | 지나갈 수 있는 확인: 값이 없으면 통과, 이름만 비슷한 호스트 비교, 폴더를 앞글자만으로 비교, 손님에게는 묻지 않는 주인 확인 등 | 11 |
| `code/contracts.py` + `solread.py` | 솔리디티(자체 읽기 — 파서가 없다) | 31 |

- 뼈대: `conds.py`(비교·대입·부르기를 줄로 읽는다) → `rulebase.py`(`Base`: 가드가 어디까지 덮는가, 이 함수를 부르는 쪽의 확인 `callers`) → 규칙 묶음. `logic.run` 이 `sweep(self, profiles, [Pay, Wallet, Llm, Guards])` 로 한 번에 돈다.
- 서명을 확인한 웹훅·지갑 로그인은 "인증 없음"이 아니라 `SIGNED` 로 본다(`pay.sign_doors`, `p["signed"]`).
- AI 모델의 답변도 바깥 값이다(`extract.is_answer`). 답변이 명령·SQL·HTML 로 가면 부르는 화면을 못 찾아도 P2.
- 새 규칙은 **유형별 정답 표본(안전한 짝 포함)** 과 **보지 않던 공개 저장소의 헛후보**를 함께 보고 넣는다.

## 52. 진입점을 놓치던 곳 (2026-12-25)

| 파일 | 메운 것 |
|---|---|
| `code/aitools.py`, `tooltables.py` | MCP·에이전트 도구: 직접 등록, 표·클래스·맵·감싼 함수로 등록 |
| `code/unroll.py` | 표를 돌며 거는 라우트, 돕는 함수, 불러온 배열, 주소 배열 |
| `code/places.py` | 주소를 코드의 부르기로 적지 않는 틀: 파일이 놓인 자리(PrestaShop · Magento · CakePHP · OpenCart …), 설정 파일(Symfony · Drupal yaml, Play `routes`), 엣지·서버리스 함수, 파이썬 웹 화면(Gradio · Streamlit · Chainlit), 봇, gRPC, 웹소켓 |
| `code/frameworks.py`, `goroutes.py`, `csroutes.py` | 흔한 틀의 주소. Go 는 `mux` · `chi` · `gin` · `fiber` · `beego` 와 표준 라이브러리 |
| `code/before.py` | **부르는 줄이 저장소에 없는 함수**: 미들웨어·필터·가드·`before_action`·데코레이터·`Depends`·검증기·오류 처리기. 걸리는 주소를 찾아 그 안의 취약점을 그 주소에 잇는다 |

- `before` 는 경로에 `before` 단계로 나온다("틀이 부름"). 요청의 값이 들어온다고 확인하지 못한 것은 P3, 오류 객체에서만 오는 값은 P2.
- 틀이 부르는 메서드 표는 `KINDS`·`OWN` 에 있다. 새 틀은 여기에 한 줄 더하면 된다.
- DRF 의 일반 뷰처럼 **부르는 식이 없는 엣지**가 있다(`how="framework"`, `call_idx=None`). `e["call_idx"]` 를 쓰는 곳은 `None` 인지 먼저 봐야 한다(이것 때문에 분석이 통째로 죽었다).

## 53. 헛후보를 줄인 판정 (2026-12-25)

- **어느 서버로 가는가** (`code/outgoing.py`): `${base}/users/${id}` 의 `id` 는 정해진 서버 안의 경로만 바꾼다 → SSRF 가 아니라 참고 목록의 `REQ_PATH`. 이름이 경로인 값(`path`, `endpoint` …)을 통째로 고르게 하면 SSRF P2 로 남긴다.
- **어느 사이트로 가는가** (같은 파일, `go=True`): `/login?next=` + 값은 이 사이트 안에 머문다. `'/' + 값`(`//evil.com`)과 주소의 앞부분을 정하는 값만 Open Redirect 로 본다.
- **정해 둔 표에서 고르기** (`code/lookups.py`): `COLS[입력]` 에서 나오는 것은 표의 값이다. 표가 어디서도 바뀌지 않을 때만 뺀다.
- **SQL 만 쓰는 저장소의 Mongo 규칙** (`code/libs.py`): 의존성에 Mongo 가 없으면 NoSQL 주입을 묻지 않는다.
- **이름만 같은 안전한 함수**: 저장소가 만든 `escapeHtml` 이 실제로는 글을 잇기만 하면 안전하다고 보지 않는다(`trace._only_builds`).
- 외부 값이 여러 함수를 거쳐 글로 만들어지는 자리는 `made` 단계로 보여 준다(최대 4곳).

## 54. 느려지거나 멈추던 것 (2026-12-25)

- 여섯 줄짜리 평범한 JS 에서 끝나지 않던 것, 같은 출력 폴더에 다시 분석하면 옛 결과가 나오던 것(줄 수가 같은 수정), DRF 저장소에서 죽던 것을 고쳤다. 시험: `endless_test`, `again_test`, `before_test`.
- 추출이 적는 내용을 바꾸면 `graph.CACHE_VERSION` 을 올린다. 올리지 않으면 옛 캐시와 섞여 `IndexError` 가 난다.
- 분석 기록에서 `Traceback` 뿐 아니라 `판정을 돕는 함수가 N번 실패` 도 찾는다. 돕는 함수의 실패는 분석을 멈추지 않고 이 줄로만 남는다.
- **같은 소스는 언제나 같은 결과를 내야 한다.** `set` 을 그대로 훑어 목록을 만들면 실행마다 순서가 달라진다(파이썬이 글자 해시 씨앗을 실행마다 바꾼다) → `dict.fromkeys` 나 `sorted` 를 쓴다. 메모리에만 둔 값은 같은 폴더에 다시 분석할 때 사라진다 → 중간 저장에 함께 넣는다. 시험: `same_twice_test`(씨앗 셋 · 같은 폴더에 다시 · 멈췄다가 이어서).
- 파일마다 저장소 전체를 훑지 않는다. `g.calls_in_file`, `g.funcs_in_file` 색인이 있다. 파이썬 파일마다 전체 호출을 훑던 곳 하나 때문에 함수 5만 8천 개짜리 저장소에서 2분이 더 걸렸다.


## 55. 분야별 벤치: Web3·결제, AI 서비스 (2026-12-25)

공개 권고에서 분야만 골라 만든 두 세트. 코드와 결과는 저장소 밖(`D:/ca-bench`)에 둔다.

| 단계 | 도구 | 하는 일 |
|---|---|---|
| 1 | `bench/adv_fetch.py` | 검토된 GitHub 권고를 생태계별로 받아 둔다 |
| 2 | `bench/domain_build.py` | 분야·언어·고친 파일 수로 고르고, **저장소 이름의 해시로** 다듬는 세트(tune)와 마지막에 한 번만 재는 세트(held)를 나눈다 |
| 3 | `bench/domain_fetch.py` | 취약한 판과 고친 판을 받는다(훅·링크 끔, 실행하지 않음) |
| 4 | `bench/cve2_truth_build.py` | 고친 커밋에서 정답(파일·함수·줄)을 만든다 |
| 5 | `bench/run_cve2.sh` | 저장소마다 따로 분석한다. `SIDES=pre` 면 취약한 판만 돌고, `LIST` 에 적은 저장소만 돌릴 수도 있다. 병합·채점이 끝나면 저장소별 폴더는 지운다(`KEEP_PARTS=1` 이면 남긴다) |
| 6 | `bench/eval_domain.py` | 채점. `--why` 는 무엇 때문에 맞았는지 보여 준다 |

- **채점 기준이 바뀌었다**: 도구가 스스로 "안전하다"고 판정한 행(`SANITIZED`)이 맞은 자리에 있어도 맞힌 것으로 세지 않는다. 이전 기록은 이 기준으로 다시 쟀고, 파일 이름이 `*_s.json` 이다. `reg_guard.py` 의 기준은 반드시 이 파일을 쓴다.
- 고친 판에서도 같은 자리에 나오면 우연히 맞은 것일 수 있다. 숫자를 말할 때 함께 적는다.
- held 세트는 규칙을 다 만든 뒤 한 번만 잰다. 그 전에는 소스를 받지도 열어 보지도 않는다.
- 솔리디티는 SmartBugs(143개 계약)를 반으로 나눠 앞의 반만 보고 규칙을 만들었다.
- 지난 벤치의 결과 폴더는 `bench/tidy.py` 로 본다. `--do` 를 줘야 지운다.

## 56. 놓치기 쉬운 세부 판정 (2026-12-25)

다시 고칠 때 이유를 모르면 되돌리기 쉬운 것들이다. 괄호 안은 그것을 지키는 시험이다.

**로그인·권한**
- 로그인 사용자를 가리키는 낱말은 `logic.principal_at` 으로 찾는다. "Authentication failed" 같은 안내 글·설명 글 안의 낱말은 세지 않는다(`own_or_role_test`). MCP 는 `extra.authInfo`, 파이썬은 `mcp` 에서 가져온 `get_access_token()` 이 부른 사람이다. 이름이 같은 다른 `get_access_token` 이 많아 가져온 곳을 본다(`fine_lines_test`).
- 데코레이터를 만드는 함수가 설정이 틀렸을 때 예외를 던지는 것은 로그인 확인이 아니다(`gate_off_test`).
- Laravel 의 `['middleware' => ['throttle:api', 'token_auth']]` 는 목록을 모두 읽는다. 첫 이름만 읽어 InvoiceNinja 의 라우트 절반을 "보호 없음"으로 본 적이 있다(`router_test` 의 `larlist`).
- NestJS 전역 가드가 둘 이상이면 모두 본다. `@Public()` 처럼 메타데이터로 비키는 가드는 그 표시를 읽는다(`nest_mark_test`, `fine_lines_test`).
- Go 의 `if key == "" { next }` 처럼 설정이 비면 통과하는 열쇠 확인은 "꺼질 수 있는 문"이다. 헤더와 설정값을 견주는 미들웨어 자체는 인증으로 센다(`never_stops_test`).

**AI 도구**
- 도구의 주소 `mcp:tool:get_by_id` 는 이름이지 경로 변수가 아니다. 도구가 받는 값은 `logic._tool_args` 가 언어마다 읽는다(`fine_lines_test` 의 `names_*`).
- 도구마다 "주인 확인 없음"을 묻지 않는다. 같은 서버의 다른 도구가 부른 사람을 가려 쓸 때만 묻는다(`_tool_users`). 서버 전체가 열려 있는 것은 `llm/open` 한 건이다.
- 챗봇 도구의 `customerId` 처럼 **누구의 자료인지를 모델이 정하면** 후보다. 로그인한 사람의 값으로 정하면 아니다.
- `status` · `success` 는 무엇을 할지 적은 말이라 뺀다. `confirmed` · `approved` 는 "사람이 확인했다"는 말을 모델이 채우는 것이라 후보다(`state/confirm`).

**값의 흐름**
- 모델의 답변(`extract.is_answer`)도 바깥 값이다. 답변이 명령·SQL·HTML 로 가면 부르는 화면을 못 찾아도 P2 로 남긴다.
- `const { user } = req.body` 의 `user` 는 본문의 조각이다(`part`). 조각을 객체째 저장하면 대량 할당이고, `amount` 하나를 꺼낸 것은 아니다(`whole_body_test`).
- 파이썬의 `Optional[str]` · `Annotated[int, …]` · `Enum` 은 값 하나다(`logic._py_core`). 본문 전체로 보면 거의 모든 함수가 대량 할당 후보가 된다(`fine_lines_test` 의 `fa_types`).
- 변수에 담긴 값을 부르는 것(`handler = HANDLERS[k]; handler(x)`)은 다른 파일의 같은 이름 함수로 잇지 않는다(`resolve._held`).
- `obj[입력] = v` 한 겹은 그 객체 하나만 바꾼다 → 참고 목록. 두 겹이나 `cur = cur[k]` 로 내려가며 쓰는 것만 본 목록에 낸다(`graph._one_level`).

**결과의 모양**
- 이름 없는 콜백은 `who()` 가 주소까지 넣어 가린다. 이름만으로 열쇠를 만들면 다른 주소의 후보가 합쳐져 사라진다. 이 때문에 **이전 판의 AI 판정 가운데 이름 없는 콜백의 것은 이어지지 않는다**.
- `abuse._words_of` 는 `sendSMSCode` 를 send·sms·code 로 나눈다. 예전에는 `send`·`smscode` 로만 나뉘어 이름에 든 `sms` 를 보지 못했다.
- 편집기용 파일(`_ide_helper*`, `.phpstorm.meta*`)과 한 줄로 줄인 JS 는 읽지 않는다.
- 분류가 같아도 물을 것이 다른 규칙은 `review_pack.FLOW_STEPS` 에 `분류/규칙` 이름으로 제 절차를 둔다. 카드(`skills/types/*.md`)의 `규칙:` 칸에도 같은 이름을 적는다(`rule_cards_test`).

## 57. 값이 어디까지 닿는가 (2026-12-25 ~ 26)

역추적(`trace.py`)은 "보낸 값이 이 자리에 닿는가"를 묻는다. 예전에는 이름이 이어지면 닿는 것으로 보고, 조건문에 이름이 나오면 확인한 것으로 봤다. 지금은 **무엇이 남는가**를 식마다 읽는다. 아래 모듈은 모두 정규식 대신 글자와 구문 나무로 읽는다. 분석 대상의 코드가 우리 정규식을 느리게 만들 수 있어서다.

**닿지 않는 것** (`sinks.effective` 가 모아서 쓴다. 주입을 따라가는 코드는 식의 `idents` 를 바로 쓰지 말고 반드시 이 함수를 거친다)

| 파일 | 무엇을 가리는가 | 시험 |
|---|---|---|
| `counts.py` | 개수 · 자리 · 참거짓: `items.length`, `ids.map(() => "?")` | `plain_values_test` |
| `charset.py` | 걸러 낸 뒤 남는 글자: `q.replace(/[^a-z0-9]/g, "")`. 남는 글자로 그 자리를 벗어날 수 있는지를 유형마다 따진다(`safe`) | `plain_values_test` |
| `turned.py` | 숫자 · 날짜 · 해시 · base64 · `%d` 자리. 같은 함수가 도로 풀면 치지 않는다 | `plain_values_test` |
| `typed.py` | 받는 자리에 적은 형: `limit: int`, `Guid id`, 열거형. TypeScript 의 형은 지켜지지 않으므로 믿지 않는다 | `plain_values_test` |
| `routeforms.py` | 주소에 적은 꼴: `/users/<int:id>`. 등록한 주소 **모두**에서 정해져 있어야 한다 | `plain_values_test` |
| `lookups.py` | 고정된 표에서 고른 값: `COLS[입력]` | `lookups_test` |

**확인한 뒤에 쓰는 것** (`checks.py`, `checks_test`)

- "조건이 맞을 때(틀릴 때) 이 값은 무엇일 수 있는가"를 읽어 `fn["guards"]` 에 적는다. 줄 범위(`scope`)가 있어 **확인보다 앞에서 쓴 것**, **다른 갈래에서 쓴 것**은 지켜지지 않는다.
- 돌려주는 값도 읽는다(`fn["back"]`): `if (!fine(q)) return` 의 `fine` 이 무엇을 확인하는지 추적할 때 안을 본다.
- 이름만 그럴듯한 확인은 믿지 않는다(`trace._looks_at`): `isValidUrl` 이 `new URL(u)` 만 해 보면 SSRF 를 막지 못한다. 서버 이름을 보는 코드가 안에 있어야 한다.
- 도우미가 무엇을 돌려주는지 끝까지 읽혔으면 이름은 보지 않는다(`trace._sworn`: 막는다 · 모두 읽었는데 모자라다 · 못 읽었다). 이름을 믿는 것은 못 읽었을 때뿐이다. `isValidServerName` 이 `;` 를 허락하는 정규식을 쓰면 명령 실행을 막지 못한다.
- **일부만 막는 확인**: `..` 가 없다 · 빗금이 없다 · 따옴표가 없다는 각각 따로 적는다(`lacks` · `left` · `quote`). 경로에서 `/` 만 막거나 `../` 만 막은 것은 리눅스에서는 막히고 윈도우에서는 `..\` 로 지나간다. 이런 줄에는 `half` 단계를 달고 P3 로 낮춘다. 파일을 내려주는 자리가 아니면 참고 목록으로 보낸다. 따옴표만 막은 확인은 그 값이 따옴표 안에 놓일 때만 막는다(`trace._fenced`).
- **확인한 뒤에 푸는 값**: `if (!/^[\w%]+$/.test(q)) return; open(decodeURIComponent(q))` 는 막지 못한다. 푸는 방식(주소 · base64 · HTML)마다 남은 글자로 다시 따진다(`turned.opens`, `charset.safe` 의 `PATH%` 꼴).

**갈래마다 다른 값** (`reach.py`, `reach_test`)

- 담은 값이 **어느 줄까지 닿는지**를 파일을 읽을 때 한 번 계산해 담은 기록에 적는다: `off`(여기부터는 닿지 않는다) · `on`(반복문이라 앞줄에도 닿는다) · `offs`(칸마다). 함수에는 `stay`(받은 값이 아직 남아 있는 줄)와 `into`(안쪽 콜백이 담은 값)를 적는다.
- if · switch · select · try · 반복문 · 이름 붙은 break · 먼저 떠나는 갈래 · 블록 안의 같은 이름을 언어마다 읽는다. 한 갈래에서 담은 값도 뒤에 닿고, **모든** 갈래가 덮어야 닿지 않는다.
- 추적할 때는 `reach.alive(기록, 줄, 칸)` 과 `reach.given(함수, 이름, 줄)` 만 묻는다. `stay` 가 없는 함수(C/C++, `goto`, 한 줄짜리)는 예전 방식(`_dominating`)으로 본다.
- 나중에 붙인 기록(PHP include, 받은 자리에 써 주는 함수)은 `late` 로 표시한다. 순서를 알 수 없으므로 예전 방식으로 본다.
- `reach.py` 를 고쳐도 `CACHE_VERSION` 을 올려야 한다. 결과가 추출 캐시에 들어간다.
- 알면서 둔 빈틈 7곳은 `checks_test.KNOWN` 에 있다(미들웨어 안의 확인, 데코레이터, 넘겨받은 객체에 써 넣기).
- 읽다가 실패하면 그 파일이 "일부만 읽음"으로 기록에 남는다. 이 줄이 보이면 먼저 고친다.

**이어지는 것**

| 파일 | 무엇을 잇는가 | 시험 |
|---|---|---|
| `each.py` | 반복문과 콜백이 하나씩 꺼내 주는 값, 묶음의 자리(`o.cmd` 와 `o.name` 은 다르다) | `flow_forms_test`, `lambda_sink_test` |
| `made.py` | `new X(값)` → 생성자 → 칸 → 다른 함수. 호출 그래프에는 넣지 않는다(만들기만 해도 "부른다"가 된다) | `flow_forms_test` |
| `extract._peel` | 형을 단 것은 같은 이름: `(x as T).run()`, `x!`, `(T) x` | `cast_test` |
| `held.py` | 객체 없이 담아 둔 값 (PHP 의 `Box::$req` · `global` · `$GLOBALS`). 담은 자리와 꺼낸 자리가 **한 요청 안에서 함께 도는지**까지 본다 | `held_test` |
| `includes.py` | PHP `include` 가 정확히 어느 파일을 가리키는가. `../../header.php` 를 저장소의 모든 `header.php` 로 잇지 않는다 | `held_test` |
| `fnvars.py` | 변수에 담은 함수: `run := func(c string){…}; run(q)`. 그 변수에 닿는 함수만 부른 것으로 본다 | `callbacks_test` |
| `callbacks.py` | 우리 함수에 넘긴 콜백: `readBody(req, (body) => …)` 의 `body` 는 `readBody` 안에서 `cb(…)` 에 적은 값이다. 거슬러 올라갈 때는 콜백을 넘긴 **바로 그 줄**로만 간다(간선의 `only`). 그러지 않으면 같은 함수에 넘긴 다른 콜백의 값이 섞인다 | `callbacks_test` |
| `livewire.py` | Livewire 컴포넌트. 아래를 본다 | `livewire_test` |
| `outputs.py`, `respbody.py` | 응답을 내보내는 방식 백여 가지와, 브라우저가 그것을 HTML 로 여는지 | `out_forms_test` |

**콜백 안에서 읽는 칸** (`trace._this_of`, `_from_outer`)

- `() => exec(this.cmd)` 의 `this` 는 바깥 메서드의 것이다. JS 의 `function () {}` 는 제 `this` 를 따로 가지므로(`fn["own_this"]`) `.bind(this)` 나 `const self = this` 가 있어야 잇는다.
- Go 의 안쪽 함수(`go func(){…}()`, `db.Transaction(func(tx){…})`)는 바깥 함수가 부르는 것으로 잇는다. 잇지 않으면 핸들러 안의 코드가 "호출자 없음"이 된다.
- 추적할 때 같은 함수를 "출처를 모른다"로 먼저 지나갔어도 "보낸 값이 확인됐다"로 다시 오면 다시 본다(`seen` 의 키에 `src_hit` 가 있다).

**Livewire** (PHP, `livewire.py`)

- 요청이 모두 `/livewire/update` 한 주소로 들어가 라우트에는 보이지 않는다. 컴포넌트의 public 메서드가 곧 주소다. 화면에 버튼이 없어도 부를 수 있고, `#[Locked]` 가 없는 public 속성은 브라우저가 고쳐 보낼 수 있다.
- 주소는 `/livewire/update#<컴포넌트>.<메서드>` 로 적는다. `$속성` 은 그 속성을 고치면 도는 메서드(`updatedX`), `$refresh` 는 요청마다 도는 것(`render`, `hydrate`)이다.
- 로그인 여부는 그 컴포넌트를 **보여 주는 화면**에서 물려받는다. 라우트에 바로 이은 것, 다른 화면이나 틀 화면(layout) 안에 놓인 것, `@if(auth()->check())` 안에 놓인 것을 따라간다. 여러 화면에 놓였으면 가장 열린 화면이 문이다(`settle`).
- 물려주기만 하는 바탕 클래스(abstract)는 주소가 아니다.

**어디로 가는가**

- `outgoing.py`: `u = new URL(고정); u.searchParams.set("q", 입력)` 은 서버가 정해져 있다 → 참고 목록. `u.hostname = 입력` 은 SSRF 다(`fixed_host_test`).
- `protos.py`: 새로 만든 표에 키로 쓰는 것은 그 표 하나만 바꾼다 → 참고 목록. 키로 꺼낸 객체에 쓰는 것만 본 목록에 낸다(`proto_test`).
- DRF 의 `Response(...)` 는 JSON 이거나 글자를 바꿔 보여 주는 화면이라 XSS 가 아니다(`outputs.as_json`).
- 찾을 이름의 꼴을 보낸 쪽이 고르는 것(`base.glob(입력)`)은 폴더 밖의 이름을 내주므로 경로 유형이다(`*-glob` 규칙).

**파서의 빈틈**

- Kotlin · Swift 의 문법은 `!a.b(c)` 를 `(!a).b(c)` 로 읽는다. 읽기 전에 `bangs.fixed` 가 괄호를 넣는다(`negation_test`). 새로 파서를 부르는 곳을 만들면 **같은 바이트**를 넣어야 호출 번호(`cid`)가 맞는다.
- Kotlin 의 `f<T>(x)` 는 `(f < T) > (x)` 라는 비교로 읽힌다. `bangs.fixed` 가 `f<T>(x,)` 로 바꿔 넣는다. 벤치의 Kotlin 파일 96개에서 이렇게 잘못 읽힌 호출이 135곳이었다.
- Kotlin 에서 `open(x)` 로 시작하는 문장은 `open` 이 수식어라 호출로 읽히지 않는다. `run(x) { y -> … }` 는 `run(x)` 와 `{ … }` 를 **두 번의 부르기**로 읽는다. 앞의 것은 `bangs.py`, 뒤의 것은 `extract_mobile.py` 가 바로잡는다.
- 안드로이드 입력 칸(`findViewById<EditText>`, `lateinit var user: EditText`)의 `.text` 도 밖에서 온 값이다(`extract._typed_in`). 다만 화면에 적은 값을 자기 앱의 설정에 저장하는 것은 참고 목록으로 보낸다(`candidates._typed_only`).
- 깨진 파일은 앞부분만이라도 읽는다. 돕는 코드가 예외를 내면 파일을 통째로 잃던 것을 고쳤다(`odd_code_test`). 분석 기록의 "일부만 읽음"과 `blindspots.json` 의 `skipped` 를 본다(Go 파일 87개를 이렇게 잃은 적이 있다).

**잇지 않는 것** (이름만 같은 함수로 잇던 자리)

- 등록만 하는 콜백은 그 자리에서 돌지 않는다: `server.setRequestHandler(X, f)` (`anon._LATER`, `later_test`).
- 제품 코드의 `transport.connect()` 를 `test/` · `examples/` 의 같은 이름 함수로 잇지 않는다(`resolve._aside`, `later_test`).
- 웹소켓은 연결할 때의 확인이 메시지에도 미친다(`socket_test`). 연결한 사람은 로그인 사용자로 친다.

**요청 객체에 실려 다니지만 서버가 채운 값** (`carried.py`, `carried_test`)

- `req.user` · `req.session` · `res.locals` · `ctx.state` · `Depends(get_current_user)` · gin 의 `c.MustGet("user")` · `Principal` · `HttpSession`(JSP 의 `session` 포함)은 보낸 값이 아니다. 모르는 이름은 보낸 값으로 둔다.
- 저장소가 보낸 값을 그 칸에 넣으면(`req.session.dir = req.query.dir`) 그 칸은 보낸 값이다(`_keeps`). 읽거나(업로드한 파일의 내용) 풀거나(base64 · URL) 자르거나 이어 붙인 것, 그런 일만 하는 저장소 함수를 거친 것도 같다(`_keeps_text`, `_hands_back`). 찾아 온 것(`users.find(x)`) · 수로 바꾼 것 · 해시 · 서명을 확인한 토큰은 아니다.
- 한 함수가 세션에서 여러 값을 꺼내면 그 줄에서 꺼낸 이름만 본다(`_near`).
- 못 잇는 것: 플라스크의 `session` 과 닷넷의 `HttpContext.Session` 은 인자로 오지 않아, 꺼내 쓰는 쪽에서 출처가 끊긴다(`carried_samples.KNOWN` 15곳).
- 화면·기록·응답 머리글처럼 "보낸 값이 확인될 때만" 적는 규칙에서는 뺀다. 다만 이름·이메일·소개처럼 사람이 적은 글을 HTML 에 그대로 내보내면 저장형 XSS 일 수 있어 P3 로 남긴다(`written`). SQL · 명령 · 경로 쓰기는 가입·프로필 화면에서 정할 수 있는 글일 수 있으므로 P2 로 남기고 까닭(`facts.ours`)을 적는다.
- 도구 인자(MCP · TOOL) · 이벤트 · 소켓의 이름으로는 판단하지 않는다.

## 58. 경쟁 조건 (2026-12-26)

예전 규칙은 줄 글에서 "수량을 셈하는데 잠금이라는 말이 없다"를 찾았다. 쿠폰·환불·출금은 참고 목록에 묻히고, 조건을 넣은 갱신처럼 이미 막아 둔 자리가 P1 로 나왔다. 지금은 **확인하는 줄과 바꾸는 줄을 짝지어** 그 사이를 막는 것이 있는지 본다.

| 파일 | 하는 일 |
|---|---|
| `stores.py` | 함수 하나에서 일어나는 저장소의 일을 읽는다. 읽어 둔 기록(`Load`), 빼고 더하고 적는 일(`Act`), 잠금, 스키마의 유일 조건과 버전 칸(`Schemas`). ORM 스무 가지와 SQL 글, redis 표시, 메모리의 묶음을 함께 본다 |
| `races.py` | 짝을 짓고(`checks`), 막는 것을 찾고(`safe`), 누가 쓰는 기능인지 본다(`where`) |

| 규칙 | 뜻 |
|---|---|
| `race/limit` | 남은 값을 확인하고 따로 바꾼다 (잔액 · 재고 · 한도) |
| `race/once` | 이미 있는지 확인하고 새로 적거나 준다 (쿠폰 발급 · 거래 번호 · 논스) |
| `race/state` | 상태를 확인하고 처리한다 (환불 · 1회용) |
| `race/lost` | 읽은 값에서 빼서 그대로 적는다. 늘 P2 |
| `race/torn` | 먼저 주고 나중에 뺀다. 빼기가 막혀도 준 것은 남는다 |

**막는 것으로 치는 것**

- 확인할 값을 읽기 **전에** 건 잠금. 읽는 식 안의 잠금(`lockForUpdate()->first()`)도 된다. 읽은 뒤에 걸면 막지 못한다.
- 잠금이 **확인하는 값이 든 기록**에 걸려야 한다(`Seen.elsewhere`). 주문만 잠그고 지갑의 잔액을 보면 주문 번호를 바꿔 나란히 보낼 수 있다. 잠근 기록의 번호로 찾은 것이면(`{ orderId: order.id }`) 막는 것으로 친다. 무엇을 잠갔는지 모르면 막는 것으로 친다.
- 조건을 넣은 갱신은 **바뀐 줄 수를 볼 때만**. 유일 조건은 스키마·마이그레이션·모델에서 찾은 칸이 적는 칸을 덮을 때. 준 뒤에 적으면 한 트랜잭션 안일 때만 친다.
- 메모리의 표시(`used.add(nonce)`)는 확인과 표시 사이에 기다리는 자리(`await`)가 없을 때만.
- DB 가 셈하는 증감(`balance = balance - ?`)과 스키마의 `CHECK (balance >= 0)` 이 함께 있을 때(`Schemas.floor`). 앱이 셈한 값을 적으면 막지 못하고, `UNSIGNED` 는 MySQL 에서만 막으므로 P2 로 낮출 뿐이다.
- redis 표시는 답을 볼 때만(`SADD` · `SET NX` · `INCR` 의 답). `GET` 으로 보고 `SET` 하면 막지 못한다.

**막는 것처럼 보이지만 아닌 것** (`Seen._weak` · `Races._floor` · `Schemas.soft`)

- 요청마다 새로 생기는 잠금: 지역 변수의 `new ReentrantLock()`, 읽어 온 줄이나 상자에 담은 번호(`Long`)로 건 `synchronized`, 이어 붙인 글로 건 `synchronized`, Go 의 값 리시버에 든 `sync.Mutex`, ASP.NET 컨트롤러의 정적이지 않은 필드.
- 보낸 값으로 고르는 잠금(`locks[body.request_id]`): 값을 바꾸면 서로 기다리지 않는다.
- 커밋보다 먼저 풀리는 잠금: `@Transactional` 메서드 안에서 `lock()` · `unlock()` 을 하면 틈이 남는다(P2).
- 트랜잭션을 열지 않고 건 `FOR UPDATE`. 부르는 쪽이 보일 때만 말한다.
- 바뀐 줄 수를 보지 않는 조건 갱신 뒤에 값진 일이 이어지는 것(`_unheeded`).
- 모델이 하는 겹침 검사(Rails `validates uniqueness`): 조회 한 번일 뿐 DB 조건이 아니다.
- 트랜잭션 자체, DB 가 셈하는 증감, TypeORM 의 `@VersionColumn` 은 막는 것이 아니다. TypeORM 의 `save()` 는 버전을 올릴 뿐 견주지 않는다(문서와 이슈 기준: typeorm.io/docs/entity/entities, github.com/typeorm/typeorm/issues/3608).

**적지 않는 것**: 관리자 화면, 뒤에서만 도는 작업, 기다리는 자리가 없는 JS, 블록체인 노드 안의 코드, 얻는 것이 없는 기록.

**어디에 나오나**: 혜택을 주는 주소는 남용(ABUSE `dup`) 하나로, 나머지는 함수마다 RACE 하나로 적는다. 같은 자리를 두 번 적지 않는다(`_dup_told`). 예전 규칙의 줄은 이 규칙이 판정하지 않은 함수에만 남고 참고 목록으로 간다.

**고칠 때**: 직접 만든 표본만 보고 규칙을 넓히지 않는다. 표본이 다 맞던 때에도 큰 실제 저장소에서 헛후보가 스무 건쯤 나왔다. 넓힌 뒤에는 저장된 그래프 백여 개에서 새로 나온 줄을 모두 읽고, 전에 진짜로 판단한 줄이 남아 있는지 견준다. 분석기를 모르는 사람에게 표본을 쓰게 하는 것도 꼭 한다: 내 표본 489곳이 다 맞던 날, 남이 쓴 80곳에서는 취약한 39곳 가운데 20곳을 놓쳤다(이름 읽기 · 상자에 담은 잠금 · 셈해서 내놓는 칸 · 프로시저). 지금 `races_test` 는 그 둘을 합친 106개 저장소를 본다.

## 59. 한 곳이 실패해도 멈추지 않는다 (2026-12-26)

실제 권고 저장소 26개를 돌리니 4개에서 분석이 통째로 멈췄다(다른 1개는 시간 한도 20분). 둘 다 커밋하기 전 코드의 결함이었다: 그 자리에서 부르는 Go 함수에 라우터를 넘기는 꼴, 타입 있는 묶음을 요청 객체에 넣는 꼴. 회귀 벤치와 표본에는 없는 꼴이라 아무 시험도 알려 주지 않았다. 둘을 고치고, 다시는 한 줄 때문에 전체가 멈추지 않게 했다.

- `common.spared(하던 일, 자리)`: 반복문의 한 바퀴를 감싼다. 실패하면 그 자리만 건너뛰고 `FAULTS` 에 적는다. 사용자가 멈춘 것(KeyboardInterrupt)은 삼키지 않는다.
- 감싼 곳: 부르기 하나 잇기, 진입점 · 라우트 하나, 위험한 호출 하나, 규칙 하나, 값 추적 하나, 주소 하나의 업무 규칙, 후보 하나.
- 감싸지 않은 곳: `build_call_edges` · `detect_entries` · `compute_exposure` · `detect_auth` · `find_sinks` 의 바깥. 여기가 실패하면 결과가 반쪽이라 멈추는 편이 낫다.
- 실패한 자리는 사각지대(`blindspots.json` 의 `faults`, 대시보드의 '읽다가 실패한 자리')에 보인다. 값을 따라가다 실패한 위험한 호출은 후보로 남고 까닭이 제목에 적힌다. 실패한 것은 중간 저장에 넣지 않아 다음에 다시 본다.
- 시험은 `spared_test`: 실제로 멈췄던 꼴 둘과, 단계마다 일부러 실패시킨 아홉 곳. **새 반복문을 넣을 때는 감싸고, 분석 기록에서 `실패해` 를 찾아 고친다** — 삼킨 실패는 놓침이다.

## 60. 1차 마무리 때의 상태 (2026-12-26)

(2026-12-27) 여러 서비스를 거쳐 들어오는 결함은 후보의 `entry.from` 에 맨 앞 서비스의 주소를 함께 적는다. 안쪽 주소를 밖에서 부를 수 없으면(`first`) 요청 원문·들어가는 길·DAST 대상·인증 표시를 모두 그 주소로 만든다(`candidates._front`, `outside`). 바깥 주소로 검색해도 나온다. 시험: `e2e` 의 "안쪽 서비스의 결함", `gui_test base`.

잰 것 — 회귀 벤치 12종(지금 코드): real 24/25 · 39/39 · 안전판 7/7, real2 61/61, real3 64/64, real4 71/71, real5 68/69, real6 65/67, real7 55/59, real8 62/66, r10 100 %/0 %, OWASP Java · Python 100 %/0 %, vnseed 11/12. 지난 푸쉬(`a2bff45c`)보다 낮아진 것은 없고 Juice Shop 이 하나 늘었다. 후보는 7,954 → 7,034, P1 은 2,975 → 2,562.

예전 판(d129)으로만 잰 것 — 다듬는 데 쓴 세트라 부풀려진 숫자다: AI 서비스 36/73(처음 18/73), Web3 12/66(처음 10/66).

**재지 않은 것** (다음 차례)

1. CVE 세트 7종(기준 124/334)과 cve9(19/63): `ca_dev135` 로 얼려 `bench/run_all_sets.sh` 뒤 `bench/reg_guard.py`.
2. AI · Web3 다듬는 세트를 지금 코드로. 그 다음 held 세트를 받아 한 번만.
3. 경쟁 조건 실제 권고 32건: 26건을 돌리다 멈췄고 채점하지 않았다. 큰 그래프 34개도 새 규칙으로 다시 보지 않았다.
4. 화면(GUI) 시험, 리눅스 시험, 같은 조건의 분석 시간 비교.

경쟁 조건 규칙은 표본을 본 뒤 고친 것이라 표본의 0 은 성능이 아니다. 분석기를 읽지 않은 사람이 쓴 80곳에서 처음에 22곳이 틀렸다(놓침 20/39, 헛후보 2/41). 이쪽이 처음 보는 저장소에서 기대할 값에 가깝다.

## 61. 값이 없을 때 · 이름으로 고를 때 · 남의 앱에 준 토큰 (2026-12-27)

실제 권고를 놓친 까닭을 유형별로 규칙으로 옮겼다. 새 파일은 모두 구문 나무로 읽고 정규식을 쓰지 않는다. 앞머리 글에 보는 꼴과 보지 않는 꼴이 적혀 있다.

| 파일 | 규칙 | 뜻 |
|---|---|---|
| `proofs.py` | `guard/omit` | 요청에 열쇠 · 암호 · CSRF 토큰이 **있을 때만** 맞는지 본다. 빼고 보내면 지나간다. 같은 읽기로 "빼도 틀려도 거절한다"(held)를 찾으면 IDOR 에서 주인을 아는 것으로 친다 |
| `limits.py` | `guard/quota` | 횟수 제한이 있는데 셀지 말지 · 누구로 셀지 · 몇 번까지인지를 요청의 값이 정한다 |
| `issued.py` | `guard/aud` | 받은 토큰이 우리 앱에 준 것인지 보지 않는다. `swap`(소셜 토큰으로 로그인) · `free`(남의 열쇠로 서명만 확인) · `field`(기록에 받는 쪽 칸이 있는데 만료만 본다) |
| `inner.py` | `guard/inner` | 서버가 안쪽 주소로 요청하지 못하게 막는 확인에 빠진 대역이 있다. 막는 근거(대역 · 앞머리 · 정규식 · 언어의 물음 · 마디 견주기)를 모아 안쪽 주소 열세 갈래를 하나씩 넣어 본다. 읽지 못한 글에 그 대역이 적혀 있으면 막는 것으로 친다 |
| `hops.py` | `guard/hop` | 주소를 확인한 뒤 옮겨 가라는 답을 저절로 따라간다 · 답이 알려 준 다음 주소를 확인하지 않고 다시 요청한다. 확인하는 함수는 `inner.walls` 와 이름(`_judging`), 도구마다의 기본값은 `client` |
| `dyncalls.py` | `js-dyn-call` `js-dyn-store` `js-node-method` `py-dyn-call` `py-node-method` `php-dyn-call` `go-node-method` | 부를 것을 요청이 이름으로 고른다: 결제사 기능 · 계약의 함수 · 아무 표 · 체인 노드의 명령. C# · Go 는 `sinks.py` 의 `cs-reflect-*` `cs-assembly-load` `go-reflect-method` `go-plugin-open` |
| `abuse.code_lookup` | ABUSE `guess` | 쿠폰 · 상품권 번호 하나로 기록을 찾아 주는데 횟수 제한이 없다. `limiter_names` 는 이름으로만 걸린 제한(`app.post('/x', strict, h)`)을 알아본다 |
| `queries.py` | `js-prisma-operator` 와 NOSQLI 전부 | 조회 조건에서 **연산자로 읽힐 수 있는 자리**의 값만 남긴다. `$eq` 안 · 글로 이어 붙인 것은 뺀다 |

**추적기의 '다르게 읽는' 유형** (`trace._READ_AS`): 같은 규칙이라도 막는 것이 다르면 이름을 따로 둔다. `GOTO` 는 이동할 주소의 앞부분만 보는 REDIRECT, `NOQL` 은 조건을 객체가 아니라 글 · 코드로 적는 NOSQLI(`$where`, N1QL)다. 글로 바꾸는 것(`String(x)`)은 NOSQLI 는 막지만 `NOQL` 은 막지 못한다. 새 유형 이름을 붙일 때는 `sinks.sanitizer` 의 `more` 와 `_WIDE` 도 함께 본다.

**Host 머리글로 만드는 이동 주소**: `redirect('https://' + req.headers.host + …)` 는 `host-redirect` 로 '영향이 낮은 유형'에 둔다. 우리 주소로 보낸다고 끝내는 판단(`_own_host`)보다 먼저 본다 — 순서를 바꾸면 CVE-2026-25651 을 놓친다.

**주소가 정해지는 자리** (`jsplaces.py` · `moreplaces.py`): 부르기 한 줄이 아니라 설정 객체 · 파일이 놓인 자리 · 클래스와 함수의 이름이 주소를 정하는 틀 예순 가지 남짓. 표본은 `tests/more_door_samples.py`(저장소 71개, 주소 157개)이고, 틀의 문서를 확인하지 않고 아는 대로 적은 것이라 `OPEN` 으로 적은 줄은 "로그인이 필요한지 틀만 보고는 모른다"는 뜻이다.

**보낸 값으로 치는 것이 넓어졌다.** 모든 규칙의 입력이 바뀌므로 `logic.py` · `reqread.py` · `places.py` · `conds.py` 를 고치면 회귀 벤치 12종을 줄 단위로 견준다.
- 묶음을 담은 변수에서 꺼낸 것도 보낸 값이다: `const data = await req.json(); data.orderId` (`reqread.boxed` · `fields`).
- 주소에 적힌 이름은 `logic.path_vars` 가 읽는다. Flask 의 `<int:id>` 와 Sanic 의 `<id:int>` 를 함께 본다.
- 다른 서버의 답은 보낸 값이 아니다: `axios.post('https://…', { code: req.query.code })` 의 답은 상대가 준 것이다 (`conds._own_text`).
- 라라벨 · 하이퍼프의 `Context::get` 은 요청이 아니다(라이믹스/XE 에서만 요청이다). `reqread._static` 은 파일을 모르므로 아직 글만 보고 요청으로 읽는다.

**SSRF 를 막는 확인을 보는 두 규칙** (`inner.py` · `hops.py`): `sinks.py` 는 `validate_url` 같은 이름을 지난 주소를 SSRF 로 보지 않는다. 그래서 확인이 있는 저장소는 줄이 아예 나오지 않았다. 두 규칙은 그 확인을 읽는다.
- `inner._judge` 가 안쪽 주소를 가리는 묶음을 찾으면 `walls`(함수 → 가리는 줄)에 적는다. 막아 주는 라이브러리(`_LIBS`)를 쓰는 묶음은 `walls` 에는 넣고 빠진 대역은 말하지 않는다.
- 막는 확인인지는 `_stops` 가 가린다: 참 · 거짓을 돌려주거나, 걸리면 거절하고 떠나는 것만 본다. 주소의 갈래에 따라 다른 일을 하는 것(공인 주소일 때만 공유기에 문을 열어 달라고 한다 · 가까운 순서로 점수를 매긴다: go-ethereum)은 아니다. 날것의 소켓을 여는 것(`_RAW`)과 시험 코드가 부르는 것은 "밖으로 요청을 보낸다" 는 근거로 치지 않는다.
- 안쪽 주소일 때의 답이 맨 끝의 답과 같으면(아마존 주소 목록에 있을 때만 참인 coder 의 `CheckIP`) 정한 것만 지나가는 확인이라 빠진 대역을 말하지 않는다 (`_only`). Go 의 `netip` 은 `go.mod` 의 판이 1.21.11 · 1.22.4 이상이면 감싼 주소도 알아보는 것으로 친다 (`_go_new`).
- `name`(이름을 주소로 풀어 보지 않는다)은 글로만 견주고, 둘레에 이름을 푸는 부르기가 없고, 정한 서버로만 보내는 것이 아닐 때 나온다. 비어 있으면 보지 않는 허용 목록(`allowed.length > 0 && …`)은 막는 것으로 치지 않는다 (`_listed`). CVE-2026-61612 의 원인이다.
- 빠진 것이 감싼 꼴(NAT64 · `fe80::`)뿐이면 참고 목록으로 간다 (`candidates._low_tier`).
- `hops.lead` 는 식에서 **어느 서버인지를 정하는** 이름만 남긴다: `f"{base}/x?u={u}"` 는 `base`. 확인한 값이 물음표 뒤에만 들어가면 그 확인은 이 요청과 상관이 없다. `hops.paths` 는 식에 나오는 이름 전부다.
- 안쪽 주소를 가리는 확인이면 P2, 이름이 "믿는 주소인가" 를 말할 뿐이면 P3 이다. 옮겨 갈 때마다 · 연결하는 순간 다시 보는 장치(`_AGAIN`)가 그 함수나 파일에 있으면 나오지 않는다.
- 스스로 요청을 보내는 함수를 부른 것은 확인이 아니다 (`_sends`): `try: crawl(url) except ImportError: urlopen(url)` 의 `crawl` 이 안에서 주소를 확인해도, 뒤의 요청은 확인한 주소에서 옮겨 간 것이 아니다.
- 손으로 따라가는 것(`by_hand`)은 요청의 주소가 앞선 **답에서 온 값**이고(`_told_by`), 같은 파일이나 부르는 쪽에서 처음 주소를 확인하고, 그 사이에 다시 확인하지 않을 때만 나온다.

**검토 안내**: 규칙 81가지에 모두 안내가 있고(`rule_cards_test`), `guard/aud` · `guard/inner` · `guard/hop` 은 제 절차도 있다(`review_pack.FLOW_STEPS`).

**로그인 판정에 더한 것**: Vaadin `@PermitAll` 은 "로그인한 사람 모두"다. PHP 의 거절하는 부르기(`anon._REFUSES`)와 "거절할 수도 있는" 부르기(`_MAY`)를 나눠 본다. `ONLY_IF` 의 줄은 `(있어야 하는 말, 있으면 안 되는 말, 정규식)` 도 된다.

**이름만 같은 자리는 근거가 아니다** (`alike_test`, 회귀 벤치를 줄 단위로 견주다 찾은 것):
- 분기 조건의 이름은 요청을 담은 변수에서 꺼낸 것일 때만 보낸 값이다. 찾아 온 기록의 칸(`user.admin`)은 아니다 (`logic._told`).
- 결제 · 장바구니 화면의 `product_id` 는 누구의 것인지를 고르는 번호가 아니다 (`_SHOPS` · `_GOODS`). `openai_api_key` · `country_code` · `pageNum` 도 아니다 (`logic._no_id`: 그런 낱말이 있고 이름이 key · code · num · no 로 끝날 때만. `pageId` · `apiKeyId` 는 번호다).
- 찾아 온 기록 하나를 고치는 `user.update({…})` 의 인자는 찾을 조건이 아니라 적을 값이다 (`graph._one_record`).
- 서버가 채운 값(로그인 토큰의 이름)은 글자로 굳어 있어 NOSQLI 의 연산자가 되지 못한다 → 참고 목록 (`candidates._low_tier`).
- 원격 호출(GWT · gRPC · SOAP · GraphQL …)이 돌려준 글은 화면이 아니다 (`outputs._WIRED`).
- 모든 요청 앞에서 도는 함수가 관리자인지 보고 멈추면 그 주소에는 역할 확인이 있다 (`logic._role_gate`). Symfony 의 `isGranted('ROLE_…')` 는 로그인하지 않은 사람에게 거짓이다 (`anon._known`).

**시험**: `proofs_test` 16곳 · `limits_test` 32곳 · `nosql_test` 16곳 · `dyncalls_test` 34곳 · `issued_test` 19곳 · `inner_test` 저장소 35개 · `hops_test` 저장소 12개, 21곳 · `picked_test` 234곳 · `alike_test` 저장소 5개 · `places_test`(두 표본). 모두 직접 만든 표본이라 0 은 성능이 아니다.

**잰 것** (2026-12-27, `CACHE_VERSION` 294): 전체 시험 134개와 화면 시험 67가지 통과.
- 회귀 벤치 12종의 점수는 383538a6 부터 그대로다. 후보는 383538a6 의 7,034건(P1 2,562)에서 c4917ab9 의 7,011건(P1 2,548)으로 줄었고, SSRF 규칙 둘을 더한 뒤에도 줄 하나 다르지 않다.
- 두 규칙이 실제 저장소 151개에서 낸 줄은 모두 소스와 맞춰 보았다. 처음에 잘못 나온 네 갈래(주소를 갈래로만 나누는 코드 · 스스로 요청을 보내는 함수 · 정한 것만 지나가는 확인 · 새 Go 의 `netip`)는 고치고 표본에 넣었다. 이 저장소들은 규칙을 고칠 때 본 것이라 처음 보는 코드에서의 정확도는 아니다.
- CVE · AI · Web3 · 남용 세트는 이 판으로 아직 재지 않았다.

## 62. 과적합 점검과 마무리 (2026-12-28)

며칠 동안 더한 규칙이 벤치에만 맞춰진 것인지 확인하고, 드러난 것만 고쳤다. **새 규칙은 더하지 않았다.**

### 62-1. 무엇으로 보았나

| 본 것 | 결과 |
|---|---|
| 벤치 저장소의 이름이나 CVE 번호를 조건으로 쓰는가 | 없다. 저장소 이름 617개를 코드의 글자와 견줬고, CVE 번호는 주석에만 있다 |
| 규칙에 적은 낱말이 저장소 하나에만 나오는가 | 공개 저장소 140곳에서 12,140개 가운데 1,151개. 모두 읽었다. 일반 라이브러리와 틀의 이름 · 구문 나무의 마디 이름이고, 특정 제품의 것은 없다 |
| 한 번도 들어가지 않은 규칙 함수(10줄 이상) | 공개 저장소 130곳에서 23개. C# · Ruby 읽기, 저장 프로시저, Struts, Adonis, 서버리스처럼 그 저장소들이 쓰지 않는 일반 기술이다. 제품 하나를 위한 함수는 없다 |
| 건수는 많은데 맞힌 적 없는 규칙 | 참고 목록을 빼고 세면 두 갈래뿐이다: 같은 제품이 두 번 든 것(`jinja-safe` 112건 가운데 104건이 한 쇼핑몰, `js-ssh-exec` 30건이 한 도구)과 `AUTHZ`. 좁힐 근거가 없어 그대로 두었다 |
| 스마트 컨트랙트 규칙 31개 | 규칙을 만들 때 본 절반 70/76(92 %), 안 본 절반 57/67(85 %). 한 번도 쓰지 않은 셋째 모음은 정적으로 알 수 있는 15개 중 12개 |
| 처음 보는 저장소 | 62-2 |

세는 데 쓴 저장소의 다수는 규칙을 다듬을 때 본 것이다. "맞힌 적 없다" 는 까닭만으로 규칙을 지우지 않는다: 쿠폰 · 문자 · 결제처럼 공개 저장소에 드문 기능이 우리 서비스에는 있다.

### 62-2. 처음 보는 저장소에서의 값

AI 서비스와 Web3 권고 가운데 따로 떼어 두고 한 번도 열지 않은 것에서, 저장소마다 하나씩 68곳을 받아 작은 것부터 41곳을 한 번만 돌렸다.

| | 저장소 | 고친 자리이면서 유형도 맞는 후보가 있는 곳 | 읽어 보니 원인을 짚은 곳 |
|---|---|---|---|
| AI 서비스 | 28 | 11 (39 %) | 11 |
| Web3 · 결제 | 13 | 4 (31 %) | 2 |
| 합 | 41 | 15 (37 %) | 13 (32 %) |

- 채점 기준은 `eval_domain.py` 와 같다(고친 함수 안이나 고친 줄 ±10줄, 유형이 맞을 것). 참고 목록은 세지 않았다. 원인을 짚은 곳에는 유형이 달라 자동 채점에서 빠진 1곳(CVE-2026-55786)이 들어 있고, 자리와 유형만 겹친 3곳은 뺐다. 후보는 저장소당 평균 39건.
- 같은 기준으로 다듬는 데 쓴 세트는 처음에 AI 18/73(25 %) · Web3 10/66(15 %), 다듬은 뒤(d129) 36/73(49 %) · 12/66(18 %)이었다. **AI 는 다듬은 저장소보다 10 %포인트쯤 낮고, 이것이 부풀려진 몫이다.** 그래도 다듬기 전보다는 높다: 처음 보는 곳에서도 새 규칙(`llm/open` 4곳, `guard/shell` 1곳)이 원인을 짚었다.
- 저장소가 작은 것부터 돌렸으므로 큰 저장소에서의 값은 아니다. 큰 것 26곳은 돌리지 않았고, 하나는 윈도우에서 쓸 수 없는 파일 이름이 있어 받지 못했다.
- 놓친 것에 많은 갈래: 비밀값을 로그 · 추적 기록에 남기는 것(0/3), 브라우저가 로컬 서버를 부르는 것(Host · Origin 확인이 없음), 서명 · 금액의 뜻을 알아야 하는 것, 한 저장소만의 규약을 어긴 것.

이 저장소들도 이제 본 것이다. 다음에 다시 재려면 새로 모아야 한다.

### 62-3. 고친 것

- **이름만 같은 타입** (`extract._java_type` · `resolve.resolve_type` · `_at_path` · `_outside`): jadx 는 타입을 모두 온전한 경로로 적고 `kotlin` 을 `p536kotlin` 으로 바꾼다. 마지막 마디만 남기던 탓에 라이브러리의 `Function0` 을 앱의 같은 이름 인터페이스로 알고, `invoke()` 하나를 람다 수천 개와 이었다. 이제 온전한 경로(`full_types`, 같은 짧은 이름이 둘이면 `full_more`)를 함께 적고, import 가 없는 파일은 그 경로로만 푼다.
  앱 하나에서 호출 연결 2,000,603 → 213,205개(88 % 가 잘못된 연결이었다), `ai/edges.jsonl` 1.3 GB → 153 MB. 후보는 126 → 127건: 사라진 것은 없고, 잘못된 길로 P1 이던 2건이 P2 로 내려갔고, 가려져 있던 진짜 길 1건이 나왔다. 시험 `full_type_test`.
- **한 줄로 압축한 묶음** (`graph._keyvars_of` · `_uncast` · `_proto_path_splitter_sinks`): 한 줄에 든 함수 수백 개가 모두 그 줄 전체를 자기 글로 받아 같은 검색을 되풀이했다. 읽은 결과를 다시 쓴다. 앱의 차트 화면(압축 파일 501개)에서 몇 분 걸리던 단계가 1분 안에 끝난다. 결과는 같다.
- **휴대폰 앱에는 경쟁 조건 규칙을 돌리지 않는다** (`races.look`): 한 사람이 쓰는 코드라 나란히 온 요청이 없다. iOS 는 전부터 그랬다. 앱에서 나온 것이 없었는데 몇 분을 썼다.
- 이 앱을 처음부터 끝까지 분석하는 데 17분 17초(다른 작업 없이, 이미 디컴파일한 폴더에서). 소스 읽기가 7분 반으로 가장 크다: 저장소 하나는 프로세스 하나가 읽는다.
- **스마트 컨트랙트** (`contracts.py`): 생성자에서 정한 난수도 본다(`luck`). 곱셈이 넘쳤는지는 넘친 결과를 잔액과 견주는 것으로 확인되지 않는다(`overflow`, `_capped`). 안 본 절반 57 → 59/67. 이 절반도 이제 본 것이다.
- **쓰이지 않던 코드**: 부르는 곳이 없는 함수 · 상수 14개를 지웠다. 소스를 두 번 읽던 곳(`features.json`)은 한 번만 읽는다.

### 62-4. 그대로 둔 것

- Tornado 의 `self.finish(json.dumps(x))` 는 JSON 이어도 형식이 `text/html` 로 나간다(묶음을 그대로 넘길 때만 JSON 형식이 붙는다). 그래서 XSS 후보로 두는 것이 맞다.
- 계약 규칙 `slip` · `stale` 은 실제 저장소 21곳에서 한 번도 나오지 않았다. 잔액을 줄이지 않고 내주는 것 · 시각을 조작하는 놀이 둘 · 제어자를 통한 재진입 · 토큰 앞지르기는 여전히 놓친다.
- 이 판으로 다시 재지 않은 것: CVE 세트 8종, AI · Web3 다듬는 세트, 남용 · 경쟁 조건 세트, 리눅스 · 맥.

**잰 것** (`CACHE_VERSION` 296): 전체 시험 139개, 화면 시험 67가지 통과, 회귀 벤치 12종은 점수도 후보 7,011건도 `4396cdaa` 와 한 줄도 다르지 않다.

## 63. 화면에도 명령줄의 옵션을 모두 (2026-12-28)

48 절에서 명령줄의 **기능**은 화면에 다 넣었지만 **옵션**은 빠진 것이 많았다. 사용자가 "모든 cli 명령에 있는 옵션이 gui에서도 사용할 수 있어야 한다" 고 해서 모두 넣었다.

- **새 분석**: 옵션을 접어 두지 않고 펼쳐 둔다. 고른 것(소스 폴더 · 앱 · GitLab)에 맞는 칸만 나온다. 새로 넣은 것: 결과를 둘 폴더, 푼 소스를 둘 폴더, 받은 결과를 적을 CSV, GitLab 에서의 별칭 파일과 동시 작업 수, jadx 받아 오기.
- **도구**: 빠져 있던 칸(별칭 · 동시 작업 수 · 결과를 둘 폴더 · 묶음 크기 · 빼고 만들 것 · 찾을 종류 …)과 도구 둘(AI 답 맞춰 보기 = `cross_check.py`, AI 결과 넣기 = `save_review.py`), 분석하지 않은 폴더에서의 역추적.
- **설정 → 대시보드 켜기**: `serve` 의 옵션. 켜진 뒤에는 바꿀 수 없는 값이라 `serve.json`(설정 파일 옆)에 저장해 다음에 켤 때 쓴다(`analyzer/startup.py`). 명령줄에 적은 것이 먼저다. 저장해 둔 폴더가 없어졌으면 알리고 빼고 켠다.
- **`tests/options_test.py`** 가 빠진 옵션을 잡는다: `cli.py` 의 옵션마다 화면이 보내는 값으로 만든 명령을 `cli.py` 가 다시 읽어 그 값이 들어 있는지 본다. 화면이나 명령줄 한쪽만 고치면 실패하는 것을 일곱 가지로 망가뜨려 확인했다. **옵션을 새로 만들면 화면에도 넣어야 통과한다.**
- 결과를 둘 폴더를 따로 정하면 목록 · 미리보기 · 내려받기는 그 폴더에서 이 작업이 쓴 파일만 보인다(`webtools.result_dir`).
- 켜자마자 메뉴를 누르면 늦게 온 첫 자료가 홈으로 되돌리고 적던 칸을 비웠다. 이미 고른 화면과 적은 값은 그대로 둔다(`gui_test.py` 의 git 묶음이 첫 자료를 일부러 늦춰서 본다).

**오탐 둘** — CVE 세트를 다시 재면서, 예전보다 후보가 크게 는 저장소를 들여다보고 찾았다.
- grpc-gateway 가 만든 전달 코드(`*.pb.gw.go`)의 주소마다 "로그인 확인 없음" 이 붙었다(3건 → 185건). 확인은 뒤의 gRPC 서비스가 하고 그 메서드는 따로 진입점이 되므로 뺀다(`candidates._mcp_inventory_noise`). 값이 흘러드는 후보는 그대로 둔다.
- 도구가 스스로 "로그인 대상이 아니다" 라고 적어 놓은 자리(라이브러리의 예제 폴더 · 다른 파일이 불러 쓰는 PHP 조각 · 일을 맡겨 돌리는 작업)도 "로그인 확인 없음" 후보로 나갔다(0건 → 271건). 뒤로 미룬 목록(`candidates_low.json`)으로 보낸다(`candidates._no_door`). 저장소 139곳에서 인가 후보 1,728건 가운데 385건이 그랬고, 정답 자리와 겹친 것은 없었다. 밖에서 직접 부르는 것(웹소켓 이벤트 · 챗봇 · 앱의 화면)은 그대로 둔다.

**오탐 다섯 더** — 다시 잰 세트에서 1순위로 나간 것을 하나씩 열어 보고 고쳤다.
- 새로 만든 것의 주소를 알려 주는 `Location`(201 · 202 응답)은 다른 곳으로 보내는 것이 아니다(`outgoing.made`). 같은 함수에 3xx 로 답하는 갈래가 있으면 그대로 둔다.
- 캐시나 문서의 열쇠를 이어 붙인 글(`pad:${id}`)을 질의문으로 보고 있었다(`queries.key_name`). SQL 은 낱말 사이에 빈칸이 있다.
- Go 의 `yaml.Unmarshal` 을 위험한 역직렬화라고 한 semgrep 규칙을 뺐다. 받는 쪽이 정한 형에만 담고 코드를 부르지 않는다(세트 일곱에서 15건 가운데 정답 0).
- Go 의 묶음 주소를 상수 이름으로 적거나(`r.Group(apiPrefix, auth)`) 권한 확인을 변수에 담아 쓰면(`pm := a.auth.Perm`) 읽지 못해 "로그인 확인 없음" 이라고 적었다(`goroutes.py`).
- PHP 의 `$GLOBALS["cfg"][$k]`: 고를 수 있는 것이 정해진 표에서 하나를 꺼낸 것을 사용자가 정한 경로로 보고 있었다(`trace.py` · `lookups.py`).

**놓치던 것 넷** — 위의 두 번째를 고치다가, 폴더 이름만 보고 시험 · 예제 코드로 여기는 규칙이 다섯 곳에 저마다 다르게 적혀 있고 실제 서비스를 버리는 것을 알았다. `common.py` 한곳(`in_dirs` · `trial` · `unshipped` · `sample_dir` · `is_test_file`)으로 모으고 다음을 고쳤다.
- `src/main/java/com/회사/coverage/`(보험의 보장) · `…/test/` · `…/spec/`: 메이븐의 운영 소스 아래는 폴더 구실이 아니라 **패키지 이름**이다. 인가 후보를 모두 버리고 있었다. 스프링이 처음 만들어 주는 `com.example.demo` 도 "예제 코드" 라고 적혔다.
- `WebContent/test/run.jsp` · `htdocs/test/run.php`: 웹 폴더에 든 페이지는 **파일 자리가 곧 주소**라 시험용이라도 함께 올라가 누구나 연다. 명령 실행 · SQL 이 있어도 나오지 않았다. 폴더가 `webcontent` · `webroot` · `webapp(s)` · `htdocs` · `public_html` · `wwwroot` 일 때만 그렇게 본다(PHPUnit 의 `tests/` 는 여전히 뺀다).
- `Contest.java` · `mail_test.php` 처럼 이름만 닮은 파일을 시험 코드로 보았다. 클래스 이름은 대문자(`OrderTest.java`)일 때만, 웹 페이지는 PHPUnit 클래스일 때만 그렇다.
- `…/shop/vendor/VendorController.java`(판매자 · 협력사): `vendor` 라는 폴더는 외부 라이브러리로 보고 파일을 읽지도 않았다. `src/com/회사/target/`(대상) · `src/coverage/`(보장)도 빌드 결과로 보고 그랬다. 자바 패키지의 안쪽이거나 그 이름의 컨트롤러가 바로 들어 있으면(`src/vendor/vendor.controller.ts` · `shop/coverage/views.py`) 읽는다(`common.left_out`).

AI 검토 묶음(`skills/review_pack.py`)도 폴더 이름을 따로 보아, 분석기가 찾아 준 `com/example/demo` 의 인가 후보를 "예제 폴더" 라며 싣지 않았다. 같은 규칙을 쓰게 했다.

**느린 저장소** — CVE-2026-63415(API 클라이언트를 만들어 내는 도구)는 함수 157,087개 가운데 이름이 `isInitialized` 인 것만 4,414개라 40분 안에 끝나지 않았다. 부를 수 있는 함수를 고를 때 같은 비교를 호출마다 다시 하던 것을 한 번만 하게 했다(`resolve.py` 의 `_impls` · `_spread` · `_could` · `_reach` · `_fit`). 답은 같다. PHP 의 진입점을 찾을 때 클래스마다 파일을 여는 조건도 싼 확인을 먼저 하게 바꿨다.

**CVE 세트 여덟을 다시 쟀다** (`28b92702` 의 코드, 취약한 판만. 고친 판은 아직). 맞힘은 고쳐진 함수 안이나 그 줄의 ±10줄에 알맞은 유형의 후보가 있는 것이다. "그때" 는 세트를 만들고 그 무렵의 코드로 잰 값이다.

| 세트 | 채점하는 CVE | 그때 | 지금 | 후보 그때 → 지금 |
|---|---:|---:|---:|---:|
| 2 | 61 | 53 | 53 | 1,857 → 1,816 |
| 3 | 51 | 14 | 20 | 1,479 → 1,478 |
| 4 | 51 | 15 | 20 | 1,716 → 1,582 |
| 5 | 51 | 12 | 16 | 1,382 → 1,601 |
| 6 | 47 | 10 | 13 | 1,585 → 1,163 |
| 7 | 40 | 10 | 10 | 1,227 → 1,234 |
| 8 | 33 | 10 | 11 | 662 → 880 |
| 9 | 63 | 19 | 22 | 1,729 → 1,917 |
| **합** | **397** | **143** | **165** | 11,637 → 11,671 |

- 새 유형(GUARD · LLM · RACE …)까지 세는 채점(`eval_domain.py`)으로는 144 → 173 / 395.
- 잃은 것 둘(116684 · 76802)은 옛 코드가 엉뚱한 까닭으로 같은 자리를 적어 우연히 맞았던 것이다.
- 세트마다 처음 잰 값만이 처음 보는 코드의 성능이다. 그 뒤로 놓친 것을 들여다보며 고쳤으므로 "지금" 은 처음 보는 코드의 값이 아니다. 세트 2 는 규칙을 만들면서 가장 많이 본 세트라 유난히 높다.
- 세트 3 의 CVE-2026-63415 는 이때 시간을 넘겨 실패로 셌다(위의 "느린 저장소").

## 64. 모바일 앱: 규칙 · 점검표 · AI 자료 (2026-12-28)

앱을 풀어(34 · 61 절) 소스가 다 보이게 된 뒤, 사용자가 "딥링크 · 암호 열쇠 · 생체 인증 · 열쇠 보관 같은 이슈를 잡아야 하고, AI 가 잘할 수 있게 스킬도 만들고, 모바일 앱에서 생길 수 있는 취약점을 전부 잡아야 한다" 고 해서 넣었다. 세 겹이다.

| 겹 | 파일 | 하는 일 |
|---|---|---|
| 규칙 | `analyzer/code/mobile.py` · `origins.py` | 앱 코드(푼 앱의 자바 · 되돌린 스위프트, 소스 저장소의 자바 · 코틀린 · 스위프트)에서 29가지. 종류는 `MOBILE` |
| 점검표 | `analyzer/appreview.py` | OWASP MASWE 78 항목마다 상태 하나 → `app_checklist.json` · `APP_CHECKLIST.md` · 화면 **앱 점검표** |
| AI 자료 | `analyzer/code/appareas.py` · `skills/app_questions.py` · `feature_pack.py --kinds app` | 규칙으로 정할 수 없는 것을 갈래 아홉(`link web key bio store net act guard check`)의 질문지로. 스킬은 `.claude/skills/ca-mobile` |

**규칙에서 알아 둘 것**
- **값의 출처**(`origins.py`): 열쇠 · IV · 비밀번호로 넘기는 값을 함수와 필드를 건너 처음 생긴 자리까지 거슬러 올라가 갈래(`lit` 앱에 적힘 · `res` 리소스 · `device` 기기 번호 · `prefs` 설정 파일 · `outer` 받은 인텐트 …)로 나눈다. 여러 길 가운데 **한 길이라도** 앱에 적힌 값이 통째로 닿으면(`Origins.some`) 고정 열쇠로 본다. 전부 상수일 때만 보면, 열쇠를 정하는 도우미 함수가 하나로 모인 실제 앱에서 놓친다.
- **페이지 주소를 읽는 것은 확인이 아니다**(`asks_page`): 웹뷰에 내준 기능이 `getUrl()` 을 부르기만 해도 "확인한다" 고 보고 있었다. 견주는 줄이 있어야 확인으로 친다. 실제 앱의 내준 기능 클래스 열 가운데 여덟을 이것 때문에 놓쳤다.
- **앱에 함께 든 외부 코드**: 광고 · 통계 · androidx 의 자리는 앱이 쓴 자리가 하나라도 있으면 싣지 않는다(`Areas.mine`). 점검표에서 방어가 `vendor/` 에만 보이면 `방어 있음` 이 아니라 `확인` 이다(글꼴 라이브러리의 서명 비교를 위변조 확인으로 읽고 있었다).
- **서비스가 다른 앱에 내주는 메서드**(`graph._remote_calls`): AIDL 의 `Stub` 을 잇는 클래스와 `Messenger` 의 `handleMessage`. 앱 안에 부르는 곳이 없어 명령 실행이 있어도 "호출자 없음" 으로 밀렸고, 이름 없는 클래스로 적은 메서드는 함수로 읽히지도 않았다. 공개되고 서명 권한이 없는 서비스만 진입점으로 삼는다. 난독화돼 `Stub` 의 이름이 바뀌면 조상에 `onTransact` 가 있는지로 안다(앱 안에서만 쓰는 `LocalBinder` 에는 없다).
- **공유받은 파일의 이름**(`share-name`): 가장 흔한 도우미 함수는 이름이 없을 때만 `lastIndexOf('/')` 로 자른다. 함수 어딘가에 자르는 줄이 있다고 안전하다고 보면 안 된다. 이름을 담은 변수를 따라간다.
- **열쇠 파일**(`appchecks.private_key`): 확장자가 아니라 내용을 본다. 서버를 확인하려고 넣은 인증서만 든 저장소는 문제가 아니다. openssl · keytool 로 만든 진짜 파일 13개로 맞춰 보았다(BKS 는 만들 도구가 없어 지어낸 바이트로만 확인).
- **데이터베이스**(`Mobile.rows` · `models` · `columns`): 값을 넣는 줄이 보이면 P2, 표를 만드는 글이나 `@Entity` 의 칸 이름만 보이면 P3 이고 "넣기 전에 암호화하는지는 알 수 없다" 고 적는다. 앱이 스스로 부르는 SQLCipher · Realm 의 encryptionKey 가 있으면 말하지 않는다. 데이터베이스 도구 자신의 코드에 든 `sqlite3_key` 는 증거가 아니다(YapDatabase 때문에 처음에는 모두 가려졌다).
- **지워진 이름**(`Mobile._labeled`): 배포한 앱에서는 변수가 `str2` 가 되고 로그의 글 `"password="` 만 남는다. 바로 뒤에 붙는 값이 참 · 거짓이나 숫자이면 지나친다. 푸시 등록 번호를 찍는 줄("token: ")이 아주 흔해서 푸시 · FCM 이 보이는 함수의 token 은 말하지 않는다.
- **앱이 만든 로그 함수**(`Mobile.prints`): `LogUtil.a("password : " + pw)` 은 그 함수가 이 배포판에서 정말 남길 때만 말한다. 몸이 비었거나(R8 이 지움), 켜는 함수가 늘 `return false` 이거나, `BuildConfig.DEBUG` 를 보면 남기지 않는 것이다. 실제 앱에서 비밀값을 로그 함수에 넘기는 줄이 스무 곳 가까이 있었지만 배포판에서는 하나도 찍히지 않았다. Timber 는 `Timber.plant` 가 개발 조건 밖에 있어야 남긴다. 로그에 적으려고 만든 주소(`"url : …?token=" + t`)도 주소로 치지 않는다.
- **함수마다 자기 몸만**(`origins.inside`): 파일 전체를 훑어 함수 이름이 `<file>` 로 적히던 것을 고쳤다. 안에 따로 선언한 함수는 그쪽 것이고, 이름 없는 자바 클래스의 메서드는 감싼 함수의 것이다.
- **화면이 없는 모듈**(`AppCode`): 저장소를 모듈마다 갈라 읽으므로 `:core:data` 처럼 Activity 가 없는 모듈은 앱 코드로 치지 않고 있었다 → `android.*` 를 가져다 쓰면 앱 코드다. 코틀린의 `prefs.edit { putString(…) }` 도 받는 쪽이 적혀 있지 않아 놓치고 있었다(`_lent`).
- **화면 배치에서 저절로 만들어진 코드**(`/databinding/` · `/generated/callback/`)는 질문지의 "부르는 곳" 에 싣지 않는다. 탈옥을 보는 자리는 `cydia` 가 아니라 `cydia:` · `cydia.app` 으로 찾는다(글꼴 이름에 걸렸다).
- `java-*` · `android-*` 옛 규칙이 같은 자리를 또 적으면 새 규칙 쪽만 남긴다(`candidates._without_mobile_twins`).

**점검표에서 알아 둘 것**
- 상태를 부풀리지 않는다: `방어 있음` 은 "막는 코드가 보인다" 이고 정말 막는지는 실행해야 안다. `나온 것 없음` 은 없다는 증명이 아니다. 문서나 서버를 보아야 하는 것은 `직접 확인` 으로 두고 무엇을 볼지 적는다.
- jadx 같은 다른 도구로 푼 폴더도 된다. 전에는 `sources` 와 `resources` 를 저장소 둘로 갈라 읽어 매니페스트와 코드가 이어지지 않았다(`repos.unpacked`). 목록 파일이 없으면 메모리에서 만들고 그 폴더에는 쓰지 않는다.
- 검사 항목을 늘리면(`appchecks.MORE`) 예전에 푼 앱도 다시 읽는다(`guards_read`).
- 로직이 읽지 못하는 파일(Flutter · Hermes · .NET)에 있는 앱은 "나온 것 없음 · 방어 없음" 대신 `판단 불가` 다. 읽은 코드도 넉넉한 앱(화면 일부만 Flutter)은 상태를 그대로 두고 읽지 못한 부분을 밝힌다(`App.unread` · `part`).
- `check` 갈래의 AI 답은 점검표의 그 줄에 붙고 검토 대상을 늘리지 않는다. 다른 갈래의 답은 `MOBILE` 후보가 된다(`review/sessions.py`).

**잰 것**
- 지어낸 표본(`tests/mobile_samples.py`): 결함 79곳을 모두 잡고, 같은 일을 바르게 하는 67곳을 모두 지나친다. 규칙을 만들면서 쓴 표본이라 성능의 증거가 아니라 되돌아가지 않게 하는 시험이다.
- 규칙을 만들 때 보지 않은 연습용 앱(회귀 벤치의 iGoat-Swift)에서 데이터베이스 규칙이 CoreData · Realm · YapDatabase 저장 셋을 새로 찾았다.
- 정답이 공개된 연습용 앱 둘(ovaa · insecureshop): 36개 가운데 34개. 이것도 규칙을 다듬으며 본 앱이다. 남은 둘은 앱 안의 표에 적힌 계정(해시맵에서 꺼내 견줌)과 받은 묶음을 푸는 것(낮은 목록에는 있음). **본 적 없는 앱으로 잰 수치는 아직 없다.** OWASP MASTG 의 시연 코드가 알맞지만 받아 오려면 사용자 허락이 필요하다.
- 스킬을 약한 모델로 끝까지 돌려 봄(연습용 앱 dvba, 묶음 30개): 첫 검토의 답을 코드와 하나씩 맞춰 보니 어긋난 것이 하나였다(서명을 만들지 않는 앱에 "서명 방법" 을 물음 → 질문에 "하지 않으면 `N/A`" 를 적음). 다시 물은 25개 가운데 22개가 같은 답, 3개는 세 번째가 정했다. 묶음에 외부 코드가 셋 섞여 있던 것을 이때 찾아 뺐다.
- 다시 보기 자료에 첫 검토의 답 쓰는 법이 함께 실려 답 꼴이 둘이었다. 일곱 가운데 다섯이 헷갈렸다고 적었다 → 잘라 냈다.

**안 한 것**: Flutter(`libapp.so`) · React Native 의 Hermes 바이트코드 · 네이티브 라이브러리 안의 열쇠 · 인증서 고정을 정말 거르는지 · 서버가 다시 확인하는지(앱만 보고는 알 수 없다). OAuth 를 앱 전용 스킴으로 받는 것은 규칙이 아니라 질문지(`link`)에서 묻는다.

옵션을 더할 때처럼 규칙을 더할 때도 자리가 정해져 있다: `Mobile.CWE` 에 이름 → `appreview.ITEMS` 의 알맞은 항목 → `skills/types/mobile.md` 의 카드(`python skills/build_index.py`) → `tests/mobile_samples.py` 에 결함과 바른 코드의 짝. 하나라도 빠지면 `app_review_test` · `rule_cards_test` · `mobile_test` 가운데 하나가 실패한다.

## 65. 로그인 확인을 잘못 센 곳 (2026-12-28)

CVE 세트 여덟의 후보와 진입점 판정(`entries.csv`)을 저장소마다 들여다보고, 틀린 판정이 몰려 있는 까닭부터 고쳤다. 방향이 둘이고 첫째가 더 나쁘다. **열려 있는데 막혔다고 적으면** 진짜 취약점이 뒤로 숨는다. **막혀 있는데 열렸다고 적으면** 헛후보가 쌓인다.

**열려 있는데 막혔다고 적던 것**
- **Go 의 앞단 함수**(`anon.py`): 돌려받은 `err` 가 있으면 모두 "로그인하지 않았다" 로 보았다. 거래를 여는 함수 · 회원이 있으면 채워 주기만 하는 함수까지 로그인 확인이 되어, 한 저장소의 주소 123개 가운데 116개가 `로그인 필요` 였다. 이제 부른 함수의 이름이 인증을 말할 때만 그렇게 본다(`_denied`). `var user *User` 는 nil 에서 시작하고(`_zero`), `&x` 로 넘긴 이름은 부른 쪽이 채우며, `m, ok := x.(*T)` 는 비어 있어도 멈추지 않는다.
- **문맥에서 꺼내는 것**: `requestid.FromContext(ctx)` 도 로그인 확인으로 셌다. 이름이 사용자 · 세션 · 토큰을 말할 때만 센다(`anon.of_ctx`). 저장소에 그 함수의 몸이 있으면 이름이 아니라 몸을 실행해 안다.
- **`.htaccess`**(`configs.py` · `gateoff.htaccess`): `<FilesMatch "^\.">` 안의 `Deny from all` 을 폴더 전체를 닫은 것으로 읽었다. 프레임워크의 `application/.htaccess` 도 마찬가지였다. 그 줄은 코드 파일을 직접 여는 것만 막고, 요청은 맨 앞의 `index.php` 로 들어온다. 웹 서버가 실제로 여는 파일(`_door`)의 폴더를 본다.
- **`@app.post("/login")` 의 `post`**: 데코레이터 이름을 저장소의 같은 이름 함수에 이어, 시험 코드의 가짜 `post(url, token)` 가 토큰을 보면 그 주소를 모두 `로그인 필요` 로 적었다. 주소를 적는 이름은 찾아보지 않고, 운영 코드가 부르는 이름을 시험 코드에서 찾지 않는다(`passes.defs`).
- **시험할 때만 쓰는 설정**: `src/test/java/…/TestSecurityConfig` · `tests/` 의 `@app.before_request` · 시험 파일이 만든 앱의 `app.use(lock)` 이 서비스의 주소에 걸린 것으로 읽혔다. 로그인 장치가 없는 서비스가 통째로 `로그인 필요` 가 된다. 장치를 고르는 한곳(`AuthDetector.mine`)에서 뺀다.
- **익스프레스의 오류 처리기**: `(err, req, res, next)` 는 로그인 확인이 아니다. 인자가 넷이면 문으로 치지 않는다(`jsgates._stops`).
- **나가는 요청의 인터셉터**: `addInterceptor` 는 OkHttp · MyBatis 에도 있다. 스프링의 `InterceptorRegistry` 를 받는 함수에서만 센다.

**막혀 있는데 열렸다고 적던 것**
- 묶음에 건 앞단 함수를 10 · 9 · 6개에서 잘랐다. 로그인 확인은 대개 맨 뒤에 붙는다 → 자르지 않는다(`routers.py` · `extract.py`).
- 역할 확인이 라우트의 앞단 함수(`restrictTo('chief')`)나 상위 클래스의 `beforeFilter` · 생성자에 있으면 "역할 검사가 없다" 고 적었다 → `logic._role_gate` · `_asks_role`. `['user', 'admin'].includes(role)` 은 회원이면 누구나 지나므로 역할 확인이 아니고, `if (role === 'user') return 403` 은 역할 확인이다.
- FastAPI 의 `dependencies=[Depends(known)]` 을 이름으로만 보았다. 이름이 로그인 같지 않아도 몸을 본다. 목록을 상수로 빼 둔 것(`dependencies=GUARDS`)도 따라간다.
- `web.xml` 의 빈 `<auth-constraint/>`(TRACE 를 아무도 못 쓰게 막은 것)를 로그인 관문으로 읽어, 나머지 메서드가 뚫린 것처럼 적었다.
- `robots.txt` · `favicon` · `health` 처럼 누구나 읽으라고 두는 것은 로그인 후보로 내지 않는다(`logic._ANYONE`).
- Go 의 `path.Clean(x)` 만 있고 그 값으로 파일을 열지 않는 자리는 경로 후보가 아니다(`graph._opens`). `os.Stat` 은 있는지만 알 수 있어 낮은 순위로 둔다.

**같은 까닭 묶기**: 로그인 장치가 아예 없는 서비스는 주소마다 앞자리를 차지했다. 점수가 높은 다섯 곳만 앞에 두고 나머지는 같은 까닭이라고 적어 뒤로 보낸다(`logic.same_cause`).

**잰 것** (`28b92702` 로 잰 값과 견줌)
- 이미 맞히던 CVE 가운데 이번 고침이 건드릴 만한 저장소 30곳을 다시 재어 잃은 것 0. 함께 다시 잰 놓친 것 11곳은 여전히 놓친다. 새로 맞히려는 고침이 아니라 판정을 바로잡는 고침이다.
- 회귀 벤치 12종은 점수가 같다. 줄로는 `/.well-known/security.txt` 하나가 빠지고, 로그인 장치가 없는 서비스의 같은 까닭 후보가 뒤로 갔다(OWASP Java 467건이 P2 → P3).
- 주소마다의 판정과 근거를 견주면(`entries.csv`): FastAPI 서비스 하나(CVE-2026-86062)는 20개의 근거가 시험 코드의 가짜 `post` 였다. 19개는 제 근거(`dependencies=[Depends(…)]`)를 찾았고 `/login` 만 열린 것으로 바로잡혔다. 익스프레스 서비스 하나(CVE-2026-133469)는 26개의 근거가 오류 처리기였다. 16개는 HTTP 주소가 아니었고 나머지 10개는 확인이 보이지 않는다. Go 서비스 하나(CVE-2026-77562)는 16개가 열린 것으로 바로잡혔다. 시험 파일에 적힌 주소 636개가 "로그인 필요로 보임" 이던 저장소도 있었다(지금은 대상이 아님).
- 큰 CMS 하나(CVE-2026-63012)의 후보가 478 → 296건(인가 1순위 172 → 4)으로, 자바 서비스 하나(CVE-2026-53435)가 673 → 389건으로 줄었다. 새로 나온 것은 없고 빠진 것은 모두 인가 후보다. Go 서비스 하나(CVE-2026-65840)는 100 → 100건이지만 속이 다르다: 앞단의 역할 확인을 못 읽어 생긴 것들이 빠지고(40건), 막혔다고 잘못 적던 주소 39개가 열린 것으로 바로잡히며 그 자리의 후보가 나왔다(40건).

**알고 남겨 둔 것**
- 회원의 값을 읽어 쓰기만 하는 앞단(`key := GetSession(c).UserID()` 뒤에 `return next(c)` 뿐)은 로그인 확인으로 **센다**. 값이 없으면 오류로 끝나 뒤까지 가지 못하기 때문이다(`req.user.id` 도 그렇다). 세지 않게 바꿔 보았다가, 실제로 막힌 주소를 열렸다고 적게 되어 되돌렸다. 대신 세션을 누구에게나 만들어 두는 저장소에서는 틀린다: CVE-2026-77562 의 주소 셋(`/whoami` 와 GitLab 연결 둘)을 막혔다고 적는다.
- 숨은 관리자 주소에 쿠키가 있는지 보는 확인(Pimcore)은 `로그인 필요로 보임` 으로 둔다.
- 놓친 로그인 CVE 넷(125323 · 137181 · 58254 · 104099)은 그 제품만의 논리라 일반 규칙이 없다.
- 시험 파일이 등록한 주소로만 닿는 후보가 0.7% 있다. 없애면 진짜 자리까지 함께 사라질 수 있어 둔다.

## 66. 큰 앱 분석이 오래 걸리던 것 (2026-12-29)

회사 맥에서 앱 하나가 45분이 지나도 끝나지 않았다. 멈춘 곳은 iOS 앱 풀기였지만(→ 67절), 재 보니 안드로이드 큰 앱의 분석도 20분이 걸렸고 같은 일을 되풀이하는 곳이 있었다. 실제 앱 하나(dex 101MB, 분석하는 소스 9,164개 · 함수 159,301 · 부르기 422,370)로 재고 고쳤다. **판정은 바꾸지 않고 시간만 줄인다.**

| | 고치기 전 | 고친 뒤 |
|---|---|---|
| 소스 읽기 | 8분 57초 (코어 하나) | 1분 1초 (일꾼 11) |
| 분석 전체 | 20분 6초 | 8분 46초 (다른 시험을 함께 돌리며 잰 값) |
| 깃발 20개가 이어진 함수(178줄) | 6.1초 | 0.2초 |

**까닭과 고친 것**
- **조건을 따라가는 일이 갈래마다 불어났다** (`checks.tells`). `if (a) b = true; if (b) c = true;` 처럼 깃발이 앞의 깃발에 달려 있으면, 깃발 하나를 물을 때마다 앞의 것을 처음부터 다시 풀었다. 안드로이드의 화면 묶기(data binding)가 만들어 내는 코드가 이런 모양이라 파일 하나에 71초가 들었고, 화면이 더 크면 끝나지 않는다. 한 번 푼 답을 적어 둔다. 깃발 400개(3,598줄)도 1.2초다.
- 같은 함수에서 `conds.Body.needs` 는 문장마다 앞 문장들을 처음부터 다시 훑었다. 본 데까지 적어 두고 이어서 본다.
- **저장소 하나를 코어 하나로 읽었다.** 앱은 저장소 하나라 코어가 몇 개든 하나만 일했다. 소스가 300개를 넘으면 파일을 묶음으로 잘라 나눠 읽고(`graph._parts` · `extract_part` · `_extract_big`), 캐시에는 원래 순서대로 이어 붙인다. 캐시 599,449줄이 모두 같다.
- 템플릿 규칙(확장자마다 240 ~ 300개)을 모든 줄에 돌렸다. 정규식이 맞으려면 꼭 있어야 하는 낱말을 정규식에서 뽑아(`words.needed`), 그 낱말이 파일에 하나도 없으면 그 규칙은 돌리지 않는다. 맞을 수 없는 곳만 건너뛴다. 권한 거부 문구를 찾는 단계(`logic._learn_checks`)도 같다.
- 압축한 자바스크립트는 한 줄에 함수 수백 개가 들어 있는데, 함수마다 그 줄을 처음부터 다시 훑었다(`graph._proto_lookup_target_sinks`). 같은 줄은 한 번만 풀고, 그 줄이 부르는 막아 주는 도우미도 한 번만 찾는다. 함수 400개짜리 33KB 파일이 100초를 넘겨도 끝나지 않던 것이 1초다. 50KB 를 넘는 압축 파일은 읽지 않으므로 표본은 그보다 작아야 한다.
- 앱에 적힌 비밀값과 견주는 자리(`mobile.local`)는 null · true · 두세 글자와 견주는 곳까지 값의 출처를 따라갔다. 맞혀야 하는 값일 수 없으니 따라가지 않는다.
- 분석하는 동안 읽은 소스는 들고 있는다(`common.holding`, 300MB 까지). 단계마다 다시 열어 한 번에 8만 번이었다. 끝나면 버린다.
- 새로 쓴 파일은 처음 열 때 백신이 검사한다(하나에 7 ~ 14ms, 두 번째부터 0.1ms). 푼 직후에 여럿이 함께 한 번씩 열어 둔다(`appunpack.open_once`).
- 첫 단계(`inventory`)는 서버를 여는 자바 파일을 찾느라 앱의 파일을 다 여는데, 하나씩 열어 92초가 걸렸다(백신) → 16개씩 함께 연다.
- `abuse.code_only` 는 글자를 하나씩 보는데, 따옴표도 주석 표시도 없는 줄은 볼 것이 없다.
- 긴 단계에 진행 줄을 넣었다. 멈춘 자리 기록(`hang_trace.txt`)이 대시보드로 돌린 분석에는 남지 않던 것도 고쳤다(`run.watched`).
- `extract.py` 가 견줌의 이름들을 `set` 순서 그대로 적어, 같은 줄의 확인 기록 순서가 실행마다 달랐다 → `sorted`.

**결과가 같은지**: 위의 앱은 결과 파일 44개가 모두 같다(화면 그래프의 점을 적는 차례만 다르다). 소스 저장소 87곳(이 가운데 63곳은 마지막 코드로)을 옛 코드와 새 코드로 끝까지 분석해 견준 것도 다른 곳이 0이다.

**또 막히더라도 전체가 멈추지 않게** (`common.within`): 파일 하나를 읽는 데 120초, 함수 하나에 규칙을 돌리는 데 60초를 넘기면 그 자리에서 `TooLong` 을 일으켜 그것만 건너뛰고 사각지대에 적는다.
`signal` 의 시계는 윈도우에 없고 대시보드의 스레드에서도 쓸 수 없어, 따로 도는 스레드가 `PyThreadState_SetAsyncExc` 로 알린다. 때는 프로세스가 일한 시간으로 잰다(절전 · 다른 프로그램은 세지 않는다). `BaseException` 이라 중간의 `except Exception` 에 잡히지 않는다. 정규식 하나가 오래 도는 것은 끊지 못한다(그래서 정규식은 `redos` 로 따로 막는다).

**잴 때 조심할 것**
- 다른 스레드에서 스택을 찍어 재면, 파이썬이 GIL 을 놓는 자리(파일 열기 · 구문 나무 만들기)에 시간이 몰려 적힌다. 처음에는 파일 여는 데 40초로 나와 엉뚱한 곳을 고칠 뻔했다. 재는 프로세스에서 `sys.setswitchinterval(1e-5)` 를 준다.
- 재려고 덧댄 코드가 결과를 바꿀 수 있다. `staticmethod` 를 감싸다 망가뜨려 후보가 14개 빠진 채 "빨라졌다"고 나온 적이 있다. 시간을 잰 회차의 결과도 견준다.
- 구문 나무를 더 많이 들고 있는 것은 거의 도움이 되지 않았다(다시 만드는 횟수 9,460 → 8,795). 나무 하나가 소스의 18배쯤 자리를 쓴다.

시험: `big_repo_test`(나눠 읽은 캐시가 같은가 · 이어진 깃발 · 압축한 파일 · 들고 있는 파일), `words_test`(맞는 글을 지어내 건너뛰는 일이 없는지), `toolong_test`(끝나지 않는 일 하나만 그만두는지).

## 67. iOS: 함수 하나가 앱 풀기를 통째로 멈추던 것 (2026-12-29)

ipa 를 푸는데 48분이 지나도 끝나지 않았다. 일꾼 하나만 일하고 나머지는 기다렸다. 멈춘 곳은 차트 라이브러리의 `minMaxIntPositive` 같은 작은 함수(명령 225 ~ 267개) 넷이고, `lifter._fold` → `_alive` 를 되풀이했다.

**까닭**: `v > 0 && v < min ? v : min` 을 컴파일러가 펼치면 고르는 명령(`csel`)이 줄줄이 이어진다. 고른 값은 다음 비교와 다음 고르기에 **두 번** 쓰이는데, 셈(`op`)만 길면 이름을 붙이고 고르기(`pick`)와 견주기는 그대로 끼워 넣었다. 식이 한 단계마다 두 배가 되어, 16번 펼치면 글자 285만 자, 24번이면 끝나지 않는다. 값은 나눠 쓰는 그래프인데 나무로 펼쳐 세기 때문이다.

**고친 것**
- 종류를 가리지 않고 긴 식에는 이름을 붙인다(`lifter._exec` 의 `put`. 셈 · 고르기는 14, 견주기는 56 을 넘으면). 400번 펼친 함수도 0.1초다. 펼쳐 세는 쪽(`_alive` · `size` · `pseudo._uses` · `x`)은 식이 짧아졌으므로 그대로 두었다.
- 함수 하나에 30초를 넘기면 그만두고 넘어간다(`common.within`, 위 66절). 이름을 화면과 결과 요약에 적는다. 그 함수 안에 적으려던 클로저는 따로 적는다.
- 작은 반복문이 수백 개 이어진 함수는 되부르기 한도(1,000)에 걸려 읽지 못했다 → 20,000.
- 함수 1만 개마다 진행 줄을 적는다.
- `SciChart` 는 공개 제품이라 읽지 않는 목록에 넣었다.

**확인**: DVIA-v2 의 함수 9,064개 가운데 글이 달라진 것 43개(긴 한 줄이 두세 줄로 나뉨), 걸린 시간 같음, 읽지 못한 함수 0. 셈 · 고르기 · 견주기 · 갈림길을 마구 섞어 지어낸 함수는 2초 안에 끝나지 않는 것이 고치기 전 539개 가운데 24개, 고친 뒤 18,920개 가운데 0개다. 문제가 난 실제 파일은 이 PC 에 없어 같은 모양의 명령을 지어내 확인했다.

시험: `iosapp_test`(300번 펼친 함수 · 반복문 900개 · 끝나지 않는 함수 하나).

## 68. 클래스가 많은 앱을 푸는 시간 (2026-12-30)

승인받은 다른 금융 앱(엔진 6.10.5, dex 102MB, 클래스 68,428개)은 보호 솔루션이 한 번에 벗겨졌지만(글자 · 숫자 280,980곳, 숨긴 클래스 4,578개, 15초) 소스로 푸는 단계가 기어갔다.
빈 메모리로 정한 힙 2.9GB 에서 11분에 51,000개. 34-4 의 앱보다 dex 는 비슷하고 클래스가 두 배 많다.

**까닭**: 클래스 하나를 저장하려면 그것이 쓰는 클래스를 모두 처리해 올려 두어야 하고, 올라온 것은 제 차례에 저장할 때까지 내려놓을 수 없다(두 번 풀면 익명 클래스가 겹친다). jadx 는 쓰는 것이 많은 큰 클래스를 뒤로 미룬다. 그래서 "처리했지만 아직 저장하지 못한 것" 이 계속 쌓여 힙을 채우고, 내려놓아도 비는 것이 없어 청소만 되풀이했다.

**고친 것** (`JadxLean`)
- 저장하는 차례(`order`): 새로 올려 둘 것이 가장 적은 클래스부터. 클래스의 무게는 명령 수로 잰다. 쌓이는 양의 최고가 절반이 된다(6,685 → 3,168, 명령 천 개 단위).
- 저장한 클래스가 쓰던 것 가운데 더 쓸 클래스가 남지 않은 것은 바로 내려놓는다(`used`). 저장하지 않는 것(람다처럼 다른 클래스에 녹아드는 것)은 두어야 한다: 내려놓으면 쓰는 쪽이 다시 처리될 때 jadx 가 올려 주지 않는다.
- 청소하는 스레드 수를 정하지 않는다. 3 은 jadx 의 시작 스크립트에서 옮겨 온 값이었고, 자바에 맡기면 한 번에 3~4초 걸리던 것이 1~1.5초다.

| 힙 2.9GB, 일꾼 11 | 걸린 시간 | 저장한 클래스 |
|---|---|---|
| 고치기 전 | 11분에 멈춤 | 51,366 |
| 차례만 | 6분 43초 | 68,428 / 68,428 |
| 모두 | 4분 53초 (다른 일과 함께 돌 때) | 68,428 / 68,428 |

앱 파일 하나를 실제 명령으로 끝까지 푸는 데는 9분 10초다(보호 벗기기 33초 · 리소스와 소스 5분 30초 · 라이브러리 가르기와 뒤처리 3분). Java 파일 68,405개.

34-4 의 앱도 6분 13초에서 2분 28초가 됐다(30,709개).

**함께 고친 것**
- **수는 다 맞는데 파일이 없던 클래스**: jadx 는 푸는 도중에 `toString` 을 보고 이름을 새로 짓는데(`okio.z0` → `buffer`), 그 이름이 다른 클래스와 같거나 대소문자만 다르면(Windows · macOS) 뒤에 적는 파일이 앞의 것을 지운다. 저장한 수에는 둘 다 든다. 34-4 의 앱에서 17개가 이렇게 사라져 있었다 → 같은 이름이면 번호를 붙여 적는다(`JadxLean.write`, `buffer_2.java`).
- 이름을 바꾸지 않는 앱에서 jadx 의 Kotlin 기능이 필드를 꺼내는 메서드의 이름을 새로 지었다: okio 의 `timeout()` 이 `getThis$0()`, `toString()` 이 `getName()`, 데이터 클래스의 `component1()` 도 `getName()` 이라 한 클래스에 `getName()` 이 둘이 됐다. 도는 차례에 따라 달라지기까지 했다. 끈다(`-Pkotlin-metadata.getters=no`).
- 식이 깊은 메서드가 스택 1MB 를 넘겨, 넘친 자취 천 줄이 소스에 적혔다 → 4MB(`-Xss4m`).
- 소스로 푸는 동안 30초마다 어디까지 했는지 적는다(`telling`). 몇 분 동안 아무 말이 없으면 멈춘 것과 가릴 수 없다.

**확인**: 고치기 전의 부분 결과와 함께 있는 파일 51,855개에서 풀지 못한 메서드가 146 과 147, 34-4 의 앱은 263 과 264. 연습용 앱(3,463개 파일)은 같은 65개이고, 달라진 것은 52개 파일 361줄(51만 줄 가운데)로 `throws` 표기 · 갈래를 적는 꼴이다. 같은 판을 두 번 돌려도 3~8개 파일이 달라진다.
연습용 앱 다섯을 처음부터 끝까지 분석하면 후보 168건과 점검표가 전후로 같다.

**매니페스트에 이름만 남은 클래스**: 이 앱은 매니페스트의 클래스 6개가 dex 에 없었고, 도구는 "보호 솔루션이 코드를 빼서 숨겨 두었다" 고 적었다. 숨긴 클래스까지 되찾은 뒤에도 그 이름을 쓰는 코드가 앱 어디에도 없으니 빌드에서 뺀 기능이다. 이제 이름을 쓰는 코드가 있는지 보고 둘을 갈라 적는다(`used_names`). 벗기지 못한 보호 솔루션이 있으면 전처럼 숨긴 것으로 본다.

시험: `appunpack_test`(진행 줄 · 이름만 남은 클래스 · 실제 jadx 로 서로 물린 클래스 13개, 그 가운데 둘은 이름이 대소문자만 다르다).

## 69. 아주 큰 앱을 분석할 때의 메모리 (2026-12-30)

68 의 앱(함수 37만 개, 호출 191만 개)은 풀리기는 해도 분석이 메모리에 올라가지 않았다. 캐시를 읽는 것만으로 7.6GB 로 셈됐다.

**까닭**: 캐시에서 읽은 기록은 줄마다 새 글자 · 새 목록이다. 앱의 코드는 같은 말의 되풀이라(같은 타입 이름, 같은 확인의 줄 번호 목록, 같은 인자) 대부분이 겹친다. 그 위에 호출마다 한 칸씩 적어 두는 색인이 여럿 있었다.

**고친 것** (판정은 그대로, 들고 있는 꼴만)
- 읽을 때 같은 글자 · 같은 목록 · 같은 인자는 먼저 온 것 하나만 둔다(`graph._Once`). 안에 호출이 든 인자는 자리(cid)를 담고 있어 저마다 다르므로 그대로 둔다. **읽은 기록의 목록은 이제 여러 호출이 함께 쓴다: 고치면 안 된다.** 새 값이 필요하면 새 목록을 만들어 바꿔 끼운다. 표본 시험들(`tests/marked.py`)은 이 목록들을 고치면 예외가 나는 것으로 바꿔 돌므로, 어기면 시험이 알려 준다.
- 호출 번호를 찾는 표 셋(자리로, 기록 자체로, 줄로)은 묻는 파일의 것만 만들고 오래 안 물은 것부터 버린다(`callnos.py`, `auth.calls_at`).
- 줄로 나눈 소스는 100만 줄까지만 들고 있는다(`graph._file_lines`). 잇지 못한 호출의 답은 까닭마다 하나만 둔다(`resolve.memo`).
- 로그인 판정이 쓰던 것들은 서로 물려 있어 다 쓰고도 지워지지 않았다. 언제 치울지를 파이썬에 맡기니 34-4 의 앱에서 450MB 가 업무 규칙 단계의 끝 무렵까지 남았다 → 판정이 끝나면 한 번 치운다(`Graph.build` 의 `gc.collect`). 다른 단계에는 남는 것이 없었다.
- 그래프를 파일로 적는 동안에는 객체마다 번호를 매긴 표가 더 든다(함수 16만 개에 0.2~0.6GB). 남은 메모리가 그보다 적으면 저장만 건너뛰고 까닭을 적는다(`gsnap._tight`). 이어서 할 때 그래프를 다시 만들 뿐 결과는 같다.

| 메모리 | 함수 · 호출 | 읽은 뒤 | 연결을 만든 뒤 | 끝까지의 최고 |
|---|---|---|---|---|
| 34-4 의 앱, 전 | 16만 · 42만 | 1.6GB | 2.0GB | 3.9GB (349초) |
| 34-4 의 앱, 후 | | 1.2GB | 1.5GB | 2.6GB (348초) |
| 68 의 앱, 전 | 37만 · 192만 | 7.6GB (셈) | | |
| 68 의 앱, 후 | | 4.8GB | 5.6GB 넘음 | 8~9GB (셈) |

68 의 앱은 줄이고도 빈 메모리가 5.6GB 인 개발 PC 에 통째로 올라가지 않는다. 멈추는 코드가 없는지 보려고 셋으로 나눠 끝까지 돌렸다(추출부터, 일꾼 4): 기본 패키지(함수 15만 6천) 15분 27초 · 4.1GB, 결제와 부가 서비스(5만 9천) 6분 23초 · 1.8GB, 나머지(15만) 13분 37초 · 3.5GB. 시간은 함수 수를 따라 고르게 들었고 읽다가 실패한 함수는 없다.
끝까지 드는 메모리는 캐시 파일 크기의 네 배에서 다섯 배에 0.7GB 를 더한 만큼이다(한 호출이 여러 곳으로 이어지는 난독화된 패키지가 많이 든다). 남은 메모리가 그보다 적으면 읽기 전에 알린다(`graph.room_for`).
그래프에 남은 것의 7할이 함수와 호출 기록 자체다. 더 줄이려면 기록의 꼴(파이썬 dict)을 바꿔야 한다.

**확인**: 저장소 47곳(함수 250~9,000개)과 34-4 의 앱을 고치기 전후로 돌려 결과 파일이 모두 같다(47곳의 658개, 앱의 44개. 만든 시각 말고).

**함께 고친 것**
- 난독화 정도를 두 글자 이하의 이름만으로 쟀더니 이 앱은 8% 로 나와 이름을 풀지 않았다. 한 패키지에 수천 개를 몰아넣으면 새로 지은 이름도 세 글자 · 네 글자까지 간다(`oer`, `oeu`) → 거의 모두가 네 글자 이하인 큰 패키지도 센다(`dex_obfuscation`). 이 앱은 74%.
- 이름을 풀면 jadx 가 짧은 패키지 이름을 고치는데(`ui` → `p163ui`), 매니페스트에서 별칭(`activity-alias`)이 가리키는 화면만 옛 이름으로 남았다. 별칭에 적힌 딥링크가 그 화면의 코드와 이어지지 않았고, 그 화면이 빠졌다는 틀린 경고가 났다(`appsurface._aliases`).

시험: `read_once_test`(값은 그대로 한 벌 · 호출 번호 · 소스 줄 · 저장 건너뛰기), `appunpack_test`(난독화 정도), `appsurface_test`(별칭), `marked` 를 쓰는 표본 시험 여덟.

## 70. 같은 자료를 다루는 주소끼리 견주기 (2026-12-30)

IDOR 를 찾는 작은 도구 [idorbite](https://github.com/zuhairhalawa/idorbite)(TypeScript 25KB, MIT)를 읽고 우리에게 없는 것만 옮겼다. 코드는 가져오지 않았다(읽기만 했고 내려받거나 돌리지 않았다).
그 도구의 생각: 같은 표를 다루는 주소를 **파일과 상관없이** 모아, 소유자를 확인하는 주소가 있는데 혼자 확인하지 않는 주소를 고른다. 우리는 같은 클래스 · 같은 파일의 이웃만 견주고 있었다.
그 도구는 이름만 본다(`@UseGuards(…)` 가 있으면 확인한 것으로, `@GetUserLocale()` 도 로그인한 사람으로 친다). 이름으로 정하는 부분은 옮기지 않았다.

**옮긴 것과 그러다 고친 것**

| 무엇 | 어디 |
|---|---|
| 같은 자료를 번호로 고르는 주소끼리 견준다. 새 후보를 만들지 않고, 이미 나온 후보에 본보기를 붙이고 앞당긴다. 읽는 것은 읽는 것과만 견준다 | `samedata.py` |
| 앞의 코드가 알아내 넘겨준 로그인한 사람의 값: 돌려주는 함수 · 파라미터 표시 · 감싼 함수 · 가드. 이름이 아니라 본문을 읽어 정한다 | `handed.py` |
| 확인한 번호와 쓰는 번호가 다른 것: 확인은 `typebotId`, 읽는 것은 `resultId` 로만 | `keys.py`(`links` · `covered`) |
| tRPC · oRPC · 서버 액션의 주소를 이름 사슬로: `/trpc/deployment.killProcess`, `/_action/saveAction`. 라우터가 여러 파일이어도 담은 자리를 따라 올라간다 | `rpcs.py` |
| 그 자리에서 만든 절차 `t.procedure.use(async ({ ctx, next }) => …)` 의 로그인 확인 | `passes.py`(`_hung`) |
| 파라미터에서 바로 꺼낸 값 `({ input: { botId }, ctx: { user } })` 가 요청의 것인지 로그인한 쪽의 것인지 | `jsplaces.sent` · `places.given` · `keys` |
| Next.js 의 감싼 처리 함수, `const params = await props.params` | `frameworks.py` · `keys`(`carry`) |
| **`tsconfig.json` 을 버리던 결함**: `"@/*"` 안의 `/*` 를 주석의 시작으로 읽어 파일을 통째로 버렸다. Next.js 의 기본 설정이 이 꼴이라 `@/…` 로 부른 것이 이어지지 않았다 | `configs._load_jsonc` · `resolve.py` |

**잰 것**: 권고가 난 공개 저장소 아홉(hoppscotch · Taskosaur 두 판 · teable · Dokploy 두 판 · zipline · typebot · Formbricks). 권고에 적힌 주소가 정답이다. 고치기 전후를 같은 조건으로.

| | 전 (`924c0474`) | 후 |
|---|---|---|
| 권고에 적힌 주소 63곳에 표시 | 41 (4곳은 주소로 잡히지도 않았다) | 50 |
| 그 가운데 순위 P1 · P2 | 24 | 44 |
| 나머지 주소에 표시 | 2,332곳 가운데 1,080 (46%) | 2,654곳 가운데 774 (29%) |
| 나머지의 P1 · P2 | 694 | 543 |

- 나머지에 붙은 표시가 모두 오탐인 것은 아니다. 권고에 없을 뿐 맞는 것이 섞여 있다. 표시가 준 만큼 사람과 AI 가 볼 것이 줄었다고 읽는다.
- Dokploy 새 판만 55% 로 높다. 그대로 둔 까닭이 있다: 확인 함수(`checkServicePermissionAndAccess`)가 관리자 역할에서는 서비스가 제 조직의 것인지 보지 않는다.
- 권고 주소에서 아직 놓치는 13곳(Taskosaur 옛 판 7 · 새 판 1, Dokploy 옛 판 4, zipline 1): 소유자를 **요청이 보낸** `requestUserId` 와 견주는 것 셋, 요청이 보낸 사용자 번호로 거르는 목록, 번호를 받지 않고 권한 확인만 빠진 것(`cluster.*` 넷), 지우면서 옮겨 담을 폴더만 확인하지 않는 것. 앞의 둘은 72절에서 고쳤다.
- 아홉 가운데 여섯은 만들면서 본 것이다. zipline · typebot · Formbricks 는 만든 뒤에 받아 쟀고, 거기서 찾은 결함도 고쳤으므로 이제는 이것도 본 것이다. 처음 보는 저장소에서는 이보다 낮을 수 있다.
- 회귀 벤치 12종은 점수가 같다. 후보는 빠진 것 없이 셋 늘었다: `/v1/love/:beer_id` 둘은 맞는 것(남의 번호를 주소에서 받아 그대로 쓴다), `/apply_coupon` 하나는 P3 잡음.
- 로그인 판정(`detect_auth`)이 바뀐 것은 Dokploy 의 `enterpriseProcedure` 19곳뿐이고 모두 맞게 바뀌었다(모름 → 로그인 필요).

tRPC 의 주소가 `/trpc/killProcess` 에서 `/trpc/deployment.killProcess` 로 바뀌어, 그 후보에 적어 둔 지난 판정은 이어지지 않는다. `CACHE_VERSION` 302 라 첫 실행은 처음부터 읽는다.
Formbricks 의 권고 문서는 열리지 않아 정답으로 세지 않았다.

시험: `handed_test`(만든 예제 셋 · 주소 21곳 · 로그인 확인 · `tsconfig`).


## 71. 푼 앱의 폴더와 글자 (2026-12-30)

이름을 되찾은 뒤에도 소스를 열면 읽기 어렵던 것 셋. 34-4 의 앱(승인받은 실제 앱)으로 쟀다.

**1. `@Metadata(d1 = {"\u00002\n\u0002…"})`**: 암호가 아니라 Kotlin 컴파일러가 클래스마다 붙이는 기록(protobuf)이다. 이름표가 그 칸의 이름까지 되돌려 `getData1 = …` 로 나왔다.
이름 되찾기에 쓰던 해독(`ktmeta`)으로 풀어 한 줄 설명으로 바꾼다(`ktnote.py`): `/* 코틀린 기록: data class · 받는 값 isLoop, scaleType · 속성 … · 함수 load(id, page) */`. 이름이 없는 것(람다)은 빈 줄이 된다. 줄 수는 그대로이고, 읽지 못한 것은 건드리지 않는다. 라이브러리(`vendor/`)에 남은 제어 글자는 글이 아니라 그 라이브러리가 싣고 다니는 표(protobuf 설명 · 서명)다.

**2. 패키지(폴더) 이름 `a1` · `ca`** (`nameclues`)
- **차례**: R8 은 패키지에도 원래 이름의 글자 차례대로 새 이름을 매긴다. 그래서 이름을 모르는 패키지도 앞뒤 패키지가 모두 `com.x.ui` 아래의 것이면 그 아래에 있던 것이다(`_between`). 앞뒤가 두 마디도 같지 않으면 모르는 것으로 둔다.
  아는 142개 가운데 135개가 차례를 지켰고, 하나씩 가리고 맞혀 보면 맞음 87 · 틀림 0 · 모름 55. 마지막 마디의 원래 이름은 알 수 없어 지금 이름을 그대로 둔다(`com.x.ui.ca`).
- **Hilt**: `_com_x_LoginViewModel_HiltModules_BindsModule` 같은 빈 클래스가 수백 개 든 패키지는 `hilt_aggregated_deps` 다. 빌드가 만드는 목록이라 `vendor/` 로 뺀다.
- **본디 짧은 이름**(`ui` · `di` · `v4`): 새 이름은 차례대로 지으므로, 곁에 그만큼 많은 짧은 이름이 없으면 지은 것이 아니다(`true_short`). R8(숫자를 섞는다)과 ProGuard(글자만)의 차례가 달라 따로 센다.
- jadx 가 붙이던 번호(`p536kotlin` · `p054ui`)를 뗀다(`JadxLean.packages`). 되찾은 이름이 본디 있던 패키지로 들어가면 이름이 같은 패키지가 둘이 되어 붙던 것이다. 자바에서 쓸 수 없는 이름(`do` · `new`)은 그대로 둔다.
- R8 이 스스로 만든 클래스(람다)도 그것을 쓰는 클래스와 함께 옮긴다. 예전에는 그것만 옛 폴더에 남았다.

**3. 빈 폴더**: 라이브러리를 `vendor/` 로 옮기고 남은 자리였다 → 지운다(`drop_empty`). 소스 메뉴도 파일이 없는 폴더는 보이지 않는다.

**끝내 모르는 패키지**: 소스 메뉴(`srcview.tree`)가 폴더 대신 `이름이 지워진 패키지의 클래스 N개` 한 묶음으로 보여 준다. 되찾은 이름의 클래스가 먼저, 새로 지은 이름(`C0123a`)이 뒤에 오고 실제 폴더는 흐리게 적는다. 파일의 자리는 바꾸지 않으므로 분석과 후보의 경로는 그대로다.
모르는 패키지는 `APP_UNPACK.json` 의 `names_clues.unnamed` 에 적힌다. 이것이 없는 예전 결과는 맨 위의 짧은 폴더를 그렇게 본다.
안에 이름이 남은 폴더가 있으면(`kr/co/bank` · `me/zhanghai`) 묶지 않고 보통 폴더로 둔다. 새로 지은 이름이 본디 있던 이름과 같을 수 있기 때문이다(이 앱에는 새로 지은 `me` 와 진짜 `me.zhanghai` 가 함께 있다).

**잰 것** (같은 앱, 고치기 전에 푼 것 → 새로 푼 것)

| 앱 쪽 소스 | 전 | 후 |
|---|---|---|
| 읽지 못하는 글자가 든 줄 | 7,988 | 0 |
| 빈 폴더 | 208 | 0 |
| 맨 위에 있는 짧은 이름의 폴더 | 179 | 71 |
| 그 안의 클래스 (소스 메뉴의 한 묶음) | 1,166 | 114 |
| 짧은 이름의 폴더에 든 클래스 모두 | 1,223 | 503 (`ga4` · `di` 처럼 본디 짧은 것 포함. 줄어든 것의 대부분은 Hilt 목록 710) |
| 번호가 붙은 폴더(`p536kotlin` 꼴) | 231 | 64 (이름을 모르는 것만) |

- 패키지 143개를 원래 이름으로, 162개를 원래 들어 있던 곳 아래로. 436개는 모른다: 앱 쪽 181개(클래스 446개, 앱 쪽 전체의 6%), 라이브러리 쪽 213개, 나머지는 파일이 남지 않은 것이다.
- 클래스 이름이 달라진 것은 없다. 공개 화면 · 딥링크 목록도 순서 말고 같다.
- 분석 결과는 그대로다. 같은 코드로 두 풀이를 분석하면 검토 후보 136건이 모두 같고, 취약점은 215건이 모두 남고 1건(거름을 거친 것으로 표시) 늘었다. 새로 적은 설명 줄 때문에 생긴 것은 없다. 시간은 475초와 437초로 비슷하다(다른 작업과 함께 돌린 값이다).
- 파일이 16개 더 많다: 견준 옛 풀이는 이름이 겹치는 파일을 덮어쓰던 때(`a2626104` 앞) 푼 것이다. 그때는 `PaddingValues` 셋이 하나로 남았다.
- 기록 바꾸기는 하나씩 하면 4,000개에 58초였다. 갓 만든 파일은 열 때마다 백신이 검사하기 때문이다(하나에 10ms 남짓). 여덟씩 함께 열어 8초다. 리소스 번호 바꾸기도 같게 했다. 앱 전체를 푸는 시간은 475초에서 341초가 됐는데, 앞의 것은 다른 작업과 함께 돌린 값이라 다 이 덕은 아니다.

시험: `appnames_test`(꾸러미의 자리 · 기록을 글로) · `appunpack_test`(진짜 jadx 로 번호 떼기 · 리소스 번호 · 빈 폴더) · `srcview_test` · `gui_test git`(묶음을 열고 클래스를 여는 것까지).
이미 풀어 둔 앱은 소스 메뉴의 묶음과 빈 폴더 감추기만 바로 듣는다. 글자와 폴더 이름은 다시 풀어야 바뀐다. 경로가 바뀐 클래스에 적어 둔 지난 판정은 이어지지 않는다.


## 72. 이름만 주인 확인인 줄 (2026-12-30)

`if (entry.userId !== requestUserId) throw …` 는 주인 확인처럼 보인다. 그런데 `requestUserId` 를 **요청이 보냈으면** 주인의 번호를 적어 보내는 것으로 누구나 통과한다. 이런 줄을 확인으로 세어서 그 주소를 안전하다고 보던 것을 고쳤다.

**1. 비교하는 값이 어디서 왔는가** (`whose.py`)
- 주소에서 시작해 부르는 함수를 따라가며, 비교하는 양쪽이 모두 요청에서 왔다고 **밝혀진 줄만** 뺀다. 왼쪽은 보낸 번호로 찾은 기록, 오른쪽은 보낸 값인 꼴이다. 모르는 값이나 로그인한 사람의 값이 한 번이라도 나오면 확인으로 둔다.
- 사람의 번호를 비교해 실제로 돌려보내는 줄이면 까닭을 적는다(+4): `주인인지 비교는 하는데 비교하는 값(requestUserId)을 요청이 보낸다: 주인의 번호를 적어 보내면 누구나 통과한다`. 근거의 종류는 `feigned`(화면에는 "막지 못하는 주인 비교").
- 같은 클래스에서 같은 자료를 고르는 옆 기능에는 `옆의 … 은(는) 같은 자료의 주인을 비교하려 하는데 여기는 번호만 본다`(+3)를 붙인다. 가짜 확인이 사라지면 "옆에는 확인이 있는데 여기만 없다" 는 근거도 함께 사라져서, 정말 빠진 곳의 순위가 내려가기 때문이다.
- 이벤트 · 큐 · gRPC · 스케줄러처럼 안에서 부르는 기능과 밖에서 닿지 않는 기능은 그대로 둔다. 부르는 서버가 확인해서 넘긴 번호일 수 있다.

**2. 보낸 값처럼 보이지만 서버가 채우거나 앞에서 확인한 값** (`handed.front`)
- 미들웨어가 채운다: `req.body.userId = decoded.id`, Laravel `$request->merge([...])`
- 앞에서 확인한다: `if (req.user.id !== req.params.userId) 403`, Rails `before_action`, FastAPI `dependencies=[Depends(...)]`, `@PreAuthorize("#memberId == principal.id")`. 주소의 번호를 확인했다고 본문의 번호까지 확인한 것은 아니므로 자리(주소 · 쿼리 · 본문)를 함께 본다.
- 처리 함수가 덮어쓴다: `form.setUserId(loginUser.getUserId())` 뒤에 서비스로 넘긴 `form` 은 로그인한 사람의 값이다.
- 토큰을 확인한 미들웨어가 요청에 달아 둔다: `req.plotNo = data.plotNo` 뒤의 `const { plotNo } = req`. 이름이 사람 같지 않아도 로그인한 사람의 값이다(JS).
- 스프링의 파라미터 채우개가 요청 맵에 세션 값을 담는다: `map.put("memberId", session.getAttribute("memberId"))`.
- 앱 전체에 걸어 이 주소 앞에서도 도는지 모르는 것은 '모름' 이고, 모르면 확인으로 둔다. 주소마다 건 것인지는 `before` 가 `on` 에 적는다.

**3. `getUserId()` 를 누구에게 묻는가** (`principal_at`)
자바의 `order.getUserId()`(그 주문의 주인)와 `dto.getUserId()`(요청이 적은 번호)를 모두 **로그인한 사람의 값**으로 읽고 있었다. 그래서 요청이 보낸 번호로 찾기만 해도 "로그인 값을 쓴다" 고 적혔다. 이제 묻는 상대를 본다: `SecurityUtils` · `loginUser` · `session…` · `…Service` · `user` 이면 로그인한 사람, 나머지는 기록이나 요청이다. 인자가 있으면(`getUserId(token)`) 도우미로 본다.

**4. 괄호 없는 `if`**: Python · Go · Ruby 의 `if a.owner != b:` · `head :forbidden if a != b` 도 돌려보내는 비교로 읽는다. 전에는 자바처럼 괄호가 있는 것만 읽었다.

**잰 것** (전: `2a51702d`)

| | 전 | 후 |
|---|---|---|
| 권고에 적힌 주소 63곳에 표시 (70절의 저장소 아홉) | 50 | 56 |
| 그 가운데 순위 P1 · P2 | 44 | 47 |
| 나머지 2,482곳에 표시 | 757 (30%) | 757 (30%) |
| 나머지의 P1 · P2 | 527 | 525 |
| 회귀 벤치 12종의 후보 (점수는 모두 같다) | 7,063 | 7,064 (빠진 것 없음) |

- 새로 표시한 여섯은 모두 Taskosaur 옛 판이다: `requestUserId` 와 비교하던 `DELETE /task-watchers/:id` · `PATCH` 와 `DELETE /time-entries/:id`(P3 → P1), 요청이 보낸 `userId` 로 거르던 목록과 통계 셋(`GET /time-entries` · `/time-entries/summary` · `/task-watchers/stats`, P3 그대로). 이 앱을 보고 만든 규칙이므로 처음 보는 저장소에서 여섯만큼 는다는 뜻이 아니다.
- `feigned` 와 `옆의 …` 표시는 잰 저장소를 통틀어 12곳에만 붙었고(3곳 · 9곳) 모두 권고에 적힌 주소다. 이제 확인으로 치지 않는 줄은 저장소마다 모두 읽었다: 요청이 보낸 값끼리 견준 것, 정해진 글자와 견준 것(`"Jerry".equals(user)`), 값이 있는지만 본 것이고 로그인한 사람을 보는 줄은 없었다.
- 벤치에서 는 하나는 WebGoat 의 `PUT /IDOR/profile/{userId}` 다. 요청이 보낸 번호로 만든 객체(`new UserProfile(userId)`)를 로그인한 사람의 것으로 읽어 놓치던 교과서 같은 IDOR 다.
- 인가 표시 하나로만 맞히던 CVE 7건(CVE-2026-61442 · 61440 · 43976 · 115761 · 62970 · 69131 · 102343)을 채점기로 다시 쟀다. 여섯은 그대로다.
- **CVE-2026-43976 은 빠졌다.** 이번 수정이 아니라 `37178334`(70절)부터다: 그 전후 코드로 다시 돌려 확인했다. 70절에서 CVE 세트를 다시 재지 않아 몰랐다. 그전에는 "소유자 비교가 보이지 않는다" 는 틀린 까닭으로 우연히 맞히고 있었다. 실제로는 비교가 있고(`user.userprofile.gym != member.userprofile.gym`), 둘 다 소속이 없으면 `None != None` 이 거짓이라 지나가는 것이 결함이다. → 73절에서 이 까닭으로 다시 잡는다.
- 판정에 걸리는 시간은 같다(진입점 391개에 12~14초, 전후 두 번씩).

**아직 모르는 것** (모두 확인으로 남는 쪽이라, 놓칠 수는 있어도 새 오탐은 아니다)
- 생성자로 옮겨 담은 값: `new NoteCmd(req.getNo(), req.getMemberId())` 뒤의 비교.
- `user.getUserId()` · `userInfo.getUserId()` 처럼 사람 이름의 변수. 처리 함수가 요청으로 받은 것이 분명할 때만 보낸 값으로 본다.
- 70절의 63곳 가운데 일곱은 아직 놓친다: `POST /automation/rules`(두 판), Dokploy 옛 판의 `cluster.*` 넷, zipline 의 폴더 지우기. 까닭이 달라 여기서 다루지 않았다.

새 표시가 틀릴 수 있는 경우: 자바 인터셉터가 `.equals` 로 주소의 번호를 확인하거나 Python 데코레이터가 `kwargs[...]` 로 확인하는 것은 아직 읽지 못한다. 그런 저장소에서는 막힌 비교를 막지 못한다고 적을 수 있다.

시험: `whose_test`(만든 저장소 15개 · 주소 72곳 · `getUserId()` 를 묻는 상대 30가지).

## 73. 둘 다 비어 있으면 통과하는 비교, 잘못 자르던 비교식 (2026-12-30)

72절에 이어 주인 확인을 읽는 데서 두 가지를 고쳤다.

### 둘 다 비어 있으면 통과한다

72절에서 빠진 것을 안 CVE-2026-43976(wger)을 맞는 까닭으로 다시 잡는다.

```python
gym = models.ForeignKey(Gym, null=True)                                          # 소속이 없는 사람도 있다
if request.user.userprofile.gym != user.userprofile.gym: return 403              # 둘 다 없으면 None != None 은 거짓 → 지나간다
```

- 소속이 같은지 비교하는 줄이 있으면 전에는 거기서 끝이었다. 이제 셋이 다 맞으면 `gym 이(가) 같은지 비교하는데 둘 다 비어 있으면 통과한다: UserProfile.gym 은(는) 비어 있을 수 있는 칸이다 (파일:줄)`(+4)를 붙인다(`blanks.py`).
  1. 로그인한 사람의 값과 다른 기록을 비교하는데, 양쪽이 **같은 이름의 칸**이다(`gym` · `gym_id` 는 같은 칸).
  2. 그 칸이 **양쪽 모델에** 비어 있을 수 있다고 적혀 있다: Django `null=True`, SQLAlchemy `nullable=True` · `Optional[…]`, Prisma `String?`, TypeORM `nullable: true`, Sequelize `allowNull: true`, drizzle(`.notNull()` 이 없는 것), 라라벨 `->nullable()`, Doctrine `?Team`, 코틀린 `Long?`, C# `Guid?`, JPA `nullable = true` · `@Nullable`.
  3. 비어 있는지 보는 줄이 이 함수에 없다.
- 모델은 그런 비교가 나온 저장소에서만 읽는다(파일 3,000개까지). Go 는 빈 값이 아니라 0 이라 보지 않는다. 비어 있을 수 있다는 것이 적혀 있지 않고 기본값인 것(JPA 의 `private Long companyId;`, SQL 의 열)은 말하지 않는다. 다른 함수나 미들웨어가 먼저 거절하는 것은 모른다.
- 화면의 근거 이름은 "비어 있으면 통과하는 비교". AI 지시서에는 `identity.both-empty` 를 더했다.
- 고친 판(wger)에도 13곳이 남는다: 회원 켜기 · 끄기, 관리자 메모, 계약, 문서. 권고가 말한 곳은 아니지만 13줄을 모두 읽어 보니 같은 비교를 그대로 쓰고 비어 있는지 보지 않는다. 소속 없는 관리자가 실제로 생길 수 있는지는 확인하지 않았다.
- 이 규칙은 이 CVE 를 보고 만들었고, 다른 저장소에서 새로 찾은 것은 아직 없다. CVE 397건의 기록에서도 양쪽이 같은 칸인 비교는 17줄뿐이라 더 나올 수는 적을 것이다.

### 비교식의 왼쪽을 잘못 잘랐다

70절에서 넣은 `handed.compares` 는 비교하는 글자의 양쪽을 잘라 읽는다. 왼쪽을 뒤에서부터 읽다가 엉뚱한 데서 멈추고 있었다.

| 코드 | 전에 읽은 왼쪽 | 지금 |
|---|---|---|
| `post.author.toString() !== req.user.id` | `)` | `post.author.toString()` |
| `getUser(req).id !== post.authorId` | `req).id` | `getUser(req).id` |
| `$loom->mill_id !== $request->user()->mill_id` | `mill_id` (오른쪽은 `$request-`) | `$loom->mill_id` |
| `(await find({ where: { id } })).ownerId !== user.id` | 값을 담는 줄로 보고 버림 | `(await find(…)).ownerId` |
| `user.has_perm('x') and member.gym != user.gym` | `'x') and member.gym` | `member.gym` |

- 그래서 가드가 제대로 막는데도 "로그인 사용자 비교가 보이지 않음(IDOR 후보)" 이라고 적는 일이 있었다.
- 마지막 줄은 첫 줄을 고치다가 드러났다. 괄호에서 멈추지 않게만 하면 `user` 까지 딸려 와 양쪽이 다 로그인한 사람이 된다. `and` · `or` 도 괄호 밖에서는 식의 끝이다.
- `->` 는 PHP 에서만 칸을 가리키는 것으로 본다. 자바의 `x->x.getOwnerId()` 에서는 여전히 끝이다.
- 실제 저장소 13곳(앱 여덟 · PHP 넷 · wger)의 비교 17,120줄 가운데 3,130줄을 이제 다르게 읽는다(PHP 2,349 · 타입스크립트 524 · 자바스크립트 211 · 파이썬 46). 무작위로 뽑은 14줄은 모두 바르게 읽었다.
- 판정까지 바뀐 곳은 적다. Hoppscotch 5곳과 wger 1곳(근거만)이고, 모두 코드를 읽어 맞는 쪽으로 바뀐 것을 확인했다: 초대 수락(`acceptTeamInvitation`)은 가드가 `user.email.toLowerCase() !== invitation.value.inviteeEmail.toLowerCase()` 로 막는데 "권한 검사가 없다" 고 적혀 있었다.

### 잰 것

| | 전(`7cb08a9a`) | 후 |
|---|---|---|
| CVE-2026-43976 의 취약한 판 (정식 채점기) | 놓침 | 맞힘: 새 표시 18곳, 권고의 다섯 곳이 모두 들어 있다 |
| 같은 CVE 의 고친 판 | - | 고친 자리에는 남지 않는다(다른 13곳은 위에 적었다) |
| 인가 표시로만 맞히는 CVE 7건 | 6 | 7 |
| 회귀 벤치 12종의 후보 | 7,064 | 7,064 (빠진 것도 새것도 없고 점수도 같다) |
| 왼쪽을 바로 읽어 판정이 바뀐 주소 (앱 아홉 · 벤치 열둘 · PHP 넷 · wger 의 14,694곳 가운데) | - | 6 (표시 3 · 근거만 3) |
| 벤치 12종 · 실제 앱 아홉 · PHP 넷에서 "비어 있으면 통과" 가 울린 곳 | - | 0 |
| 판정에 걸리는 시간 (진입점 391곳, 두 번씩) | 7.7 · 7.8초 | 8.2 · 8.3초 |

- 전체 시험 151개(실패 0)는 커밋한 코드 그대로 돌렸다. 벤치 12종과 CVE 7건은 `->` 를 PHP 에서만 보게 좁히기 직전 코드로 돌렸다. 좁힌 뒤에 비교 26,829줄을 다시 잘라 보니 달라진 것은 PHP 파일 안의 HTML 주석 16줄뿐이고, 그 줄이 있는 두 저장소의 판정은 같았다.
- CVE 의 고친 판은 CVE-2026-43976 만 다시 쟀다. 7건은 모두 정식 채점기로 셌다.

### 남은 것

- **Express 의 미들웨어가 기록의 주인을 비교하는 것은 읽지 않는다.** `app.get('/memos/:id', auth, ownsMemo, …)` 에서 `ownsMemo` 가 `memo.ownerId !== req.user.id` 면 403 을 주어도 "비교가 보이지 않음" 이라고 적는다. 적는 모양 열한 가지를 만들어 보았는데 모두 놓쳤고, 오늘 고치기 전의 코드도 같았다. 기록의 주인까지 비교하는 앞단은 NestJS 의 가드에서만 읽는다(`handed.gates`). Express 말고 다른 프레임워크는 재지 않았다. **74절에서 고쳤다.**

시험: `blanks_test`(만든 저장소 셋 · 주소 14곳, 모델 읽기 10가지), `handed_test` 에 주소 3곳과 양쪽 읽기 13가지를 더했다. 결함을 재는 경우는 고치기 전 코드에서 틀리는 것을 확인했다(나머지는 그대로여야 하는 것이다).

## 74. 앞에 선 미들웨어가 하는 주인 확인 (2026-12-30)

73절의 "남은 것" 을 고쳤다. Express · Koa · Hono · Fastify 에서 라우트 앞에 건 함수가 남의 기록이면 돌려보내는 것을 읽는다. 고치면서 주소와 가져오기를 잘못 읽던 것이 여럿 드러나 함께 고쳤다.

```js
const load = async (req, res, next) => { req.memo = await Memo.findById(req.params.id); next(); };
const own  = (req, res, next) => { if (req.memo.ownerId !== req.user.id) return res.sendStatus(403); next(); };
router.put('/memos/:id', auth, load, own, edit);          // 전에는 "비교가 보이지 않음(IDOR 후보)", 이제 올리지 않는다
```

### 무엇을 확인으로 치는가 (`owners.py`)

다음 단계로 넘어가는 자리(`next()`, Koa 의 `await next()`, Fastify 의 함수 끝)마다 **거기 이르려면 무엇이 맞아야 하는가**를 읽는다. 답은 셋이다.

- 묶였다: 요청이 보낸 번호나 그 번호로 찾은 기록이 로그인한 사람의 것이어야 지나간다.
- 괜찮다: 남의 것이어도 지나가지만 까닭이 있다(기록이 없다 · 관리자다 · 모두에게 연 기록이다).
- 모른다: 나머지 전부. **모르는 자리가 하나라도 있으면 확인으로 치지 않는다.** 열린 주소를 막혔다고 적으면 아무도 다시 보지 않는다.

읽는 모양: 찾아서 견주기, 질의에 로그인한 사람을 함께 넣기(SQL · knex · Prisma · drizzle · Mongoose · Firestore), 다른 파일의 함수에 맡기기(`if (!(await mayEdit(req.user, id)))` · `const why = await whyNot(…); if (why) return …` · `if (!verdict.allowed)`), 찾아 두는 함수와 견주는 함수로 나눈 것(`req.memo` · `res.locals` · `ctx.state` · `c.set`), 공장(`ownerOf(Memo, 'memoId')` · `ownerBy((req) => req.params.id)` · `new OwnerGuard('memoId').check`), `asyncHandler` 로 감싼 것, 배열로 묶어 내보낸 것, `router.use` · `router.param` · `.route().all()`, `fastify.decorate` 와 `preHandler`, 주소 옆에 바로 적은 함수, 요청 방식에 따라 갈리는 것(`if (req.method === 'PUT')`), 두 단계로 확인하는 것(내 프로젝트인지 → 그 프로젝트의 할 일인지).

확인으로 치지 않는 것:

- `return` 을 빠뜨려 거절한 뒤에도 이어지는 것, 기록만 남기는 것, `catch` 에서 `next()` 를 부르는 것
- 기다리지 않은 `async` 함수의 답(`if (!mayEdit(…))` 는 늘 거짓이다), 늘 참인 묶음(`if (!verdict)` 인데 `verdict` 는 `{ allowed: false }`)
- 여러 줄을 돌려주는 질의가 비었는지 `!rows` 로 보는 것, 보낸 번호 여럿 가운데 첫째만 보는 것(`req.body.ids[0]`)
- 하나만 맞으면 되는 것: `WHERE id = $1 OR owner_id = $2`, `{ OR: [{ id }, { ownerId }] }`, `some(a, b)`, `fastify.auth([a, b])`
- 요청이 보낸 값으로 건너뛰는 것, 경로 없이 건 `router.use(check)` 가 아직 모르는 `:teamId` 를 읽는 것
- 다른 번호를 확인하는 것. 이때는 `확인하는 번호와 쓰는 번호가 다르다: 주소의 id 를 확인하고 본문의 id 로 고친다` 라고 적는다.

근거의 종류는 `principal` 로 둔다. `owner_cmp` 로 두면 확인하지 않은 다른 번호까지 조용해진다. 주인이거나 관리자면 지나가는 미들웨어는 이제 "관리자만" 으로 읽지 않는다. 전에는 그렇게 읽혀 후보가 숨는 일이 있었다.

### 함께 고친 것

| 무엇 | 전 | 지금 |
|---|---|---|
| 타입스크립트 ESM 의 가져오기: `import { own } from './access.js'` (파일은 `access.ts`) | **한 번도 따라가지 못했다**. 이름이 저장소에 하나뿐인 함수만 이름으로 이었고, 라우터를 붙이는 줄과 미들웨어는 이어지지 않아 주소의 앞부분과 앞단이 빠졌다. CVE 저장소 398곳 가운데 46곳, 가져오기 9,517개 | `.js` 가 없으면 같은 이름의 `.ts` · `.tsx` · `.mts` · `.cts` 를 찾는다 |
| 점 앞에서 줄을 바꾼 등록: `router⏎  .route('/x')⏎  .get(show)` (정렬 도구가 만드는 모양) | **주소가 통째로 빠졌다** | 읽는다. 상수와 `${}` 가 든 주소도 |
| `server.get(PATH, { preHandler: [auth] }, h)` 인데 프레임워크를 express 로 짐작한 것 | 선택 사항을 풀지 않아 "미들웨어 없음" | 푼다. zipline 61곳의 로그인 판정이 짐작에서 확인으로 바뀌었다 |
| `router.put('/x', (req, res, next) => {…}, move)` | 옆에 적은 미들웨어를 처리 함수로 잡고 `move` 는 보지 않았다 | `move` |
| 앞의 함수가 남의 기록을 찾아 두고 처리 함수는 `res.json(req.memo)` 만 한다 | 후보로 올리지 않았다 | IDOR 후보. 앞의 함수가 바로 지우거나 고치는 것도 |
| 주소 옆에 바로 적은 로그인 확인 | 글의 앞 60자에 든 낱말로 짐작했다(`req.authenticated = !!req.user` 를 확인으로 봄) | 본문을 읽는다. Fastify 의 `{ preHandler: async (…) => {…} }` 도 |
| 배열로 내보낸 미들웨어 | "이 라우트에는 적용되지 않음" | 푼다 |
| 형제 라우터와 달리 인증이 없다는 후보 | 파일 안에 `router.use(requireAuth)` 가 있어도 없다고 적었다 | 함께 센다. 한 파일에 라우터가 여럿이면 붙인 것만 본다 |
| 타입스크립트의 `a !== b!.c` | 구문 분석기가 `(a !== b)!.c` 로 읽어 **조건에서 비교가 사라졌다** | 판정에 쓰는 글에서 `!` 를 지운다(`bangs.fixed`). 화면의 줄은 그대로다 |
| `findByIdAndUpdate(id, { name: req.body.name })` | `name` 도 기록을 고르는 번호로 봤다 | 첫 인자만 |
| `const r = Router(); r.put('/x', h)` 의 `r` | 마지막에 등록한 `h` 가 `r` 에 붙은 것으로 읽혔다 | `Router()` |

추출이 바뀌어 `CACHE_VERSION` 이 306 이다. 첫 분석은 처음부터 다시 읽는다.

### 잰 것

표본은 모두 만든 것이다. 실제 저장소에는 이런 Express 미들웨어가 드물어서(CVE 저장소 200곳을 세어 보니 Express 를 쓰는 곳이 22곳) 벤치로는 효과를 잴 수 없었다.

| 만든 표본 | 막힌 주소를 후보로 올림: 전 | 처음 돌렸을 때 | 고친 뒤 | 열린 주소를 놓침: 전 | 처음 돌렸을 때 | 고친 뒤 |
|---|---|---|---|---|---|---|
| 1 (내가 씀, 만들면서 봄) | 32 / 36 | - | 0 / 36 | 0 / 17 | - | 0 / 17 |
| 2 (내가 씀) | 40 / 42 | 18 / 42 | 0 / 42 | 0 / 18 | 1 / 18 | 0 / 18 |
| 3 (내가 씀) | 28 / 28 | 10 / 28 | 0 / 28 | 0 / 24 | 3 / 24 | 0 / 24 |
| 4 (분석기를 모르는 에이전트가 씀) | 30 / 33 | **13 / 33** | 0 / 34 | 1 / 31 | **3 / 31** | 0 / 32 |

- **처음 보는 코드에서의 값은 굵은 쪽에 가깝다.** 오른쪽의 0 은 틀린 것을 보고 고친 뒤에 다시 잰 것이다. 틀린 까닭마다 일반 규칙으로 고쳤고 표본에 나온 이름을 넣은 규칙은 없다. 표본 4 는 주소 두 곳을 앞부분 없이 읽어 처음에는 세지 못했다(33 · 31 이 34 · 32 가 된 까닭).

| 실제 저장소 | 전(`233cc52c`) | 후 |
|---|---|---|
| 앱 아홉에서 신고된 주소 63곳 가운데 표시가 있는 것 | 56 | 56 |
| 나머지 2,482곳 가운데 표시가 있는 것 | 757 | 749 |
| 후보에서 내려간 주소 | - | zipline 7곳(모두 `administratorMiddleware` 뒤), hopp 1곳 |
| 로그인 판정이 바뀐 주소 | - | zipline 61곳: 짐작 46 · 모름 15 → 확인됨. 다른 여덟 앱은 0 |
| 회귀 벤치 12종의 후보 | 7,064 | 7,064 (빠진 것도 새것도 없고 점수도 같다) |
| 가져오기의 영향을 받는 CVE 저장소 가운데 전에 맞히던 17곳 | 17 | 17 |
| 그 17곳의 후보 | 1,223 (12-28 의 코드) | 1,233 |
| 전에 놓치던 나머지 29곳 가운데 맞히는 것 | 0 | 0 (후보는 1,999 → 1,983) |
| 인가 표시로만 맞히는 CVE 7건 | 7 | 7 |
| 전체 시험 | 151개 | 152개, 실패 0 |

- `POST /api/upload`(zipline)도 "확인됨" 이 되었는데, 이 미들웨어는 `x-zipline-folder` 머리말이 있으면 그냥 보낸다. 모두에게 연 폴더에 올리는 길이라 취약점은 아니지만, 판정으로는 전의 "다른 조건과 함께 걸려 있다" 가 더 맞았다.
- 마운트가 이어지면서 주소의 앞부분도 돌아왔다: CVE-2026-87001 의 `POST /login` → `POST /api/auth/login` 따위 7곳. 이 46곳을 도는 시간은 7,857초에서 6,391초가 되었다(다른 일이 함께 돌던 때라 어림값이다).
- 이 46곳을 12-28 의 결과와 견주면 일곱 곳에서 로그인 판정 817곳이 다르다. 이번 수정이 아니라 그 사이에 올린 커밋 때문이다: 가장 많이 다른 세 곳(CVE-2026-8462 · 142651 · 82400, 합해서 756곳)을 직전 코드로 다시 돌리니 주소 · 판정 · 후보가 하나도 다르지 않았다. 다음에 `d136` 과 견줄 때 헷갈리지 않게 적어 둔다.

### 남은 것

- **Go 는 아직이다.** 실제 저장소에서 이런 미들웨어는 Express 보다 Go 에 많다(echo · gin · mux). traQ 는 `retrieve.WebhookID()` 가 찾아 담고 `CheckWebhookAccessPerm` 이 견준다. 권한을 이름으로 적는 것(Portainer `bouncer.AdminAccess`, listmonk `pm(…, "media:manage")`)도 읽지 않는다. CVE 저장소에서 라우트 미들웨어 뒤에 있는데 IDOR 후보로 오른 주소가 traQ 50곳, DevGuard 40곳, Portainer 32곳, listmonk 17곳이다(12-28 의 코드로 센 것이고, 모두 오탐이라는 뜻은 아니다). 다음에 고칠 후보다.
- 보낸 번호를 하나씩 도는 확인(`for (const id of ids)` · `Promise.all(ids.map(…))`), 주소로 나누는 갈래(`if (req.path === …)`), 데이터베이스의 행 보안 정책(RLS), 규칙 파일로 정하는 라이브러리(casbin · CASL)는 읽지 않는다. 모른다고 두므로 후보로 남는다.
- **처리 함수 안에서 하는 확인은 이만큼 따지지 않는다. 76절에서 고쳤다.** 로그인한 사람의 값이 같은 질의나 비교에 들어 있으면 확인으로 친다. 그래서 `WHERE id = $1 OR owner_id = $2`, `{ OR: [{ id }, { ownerId }] }`, `if (page.ownerId !== req.user.id && page.locked)` 처럼 남의 것도 지나가는 확인을 놓친다(만든 보기 셋을 모두 놓쳤고, 고치기 전에도 같았다). 얼마나 흔한지는 세지 않았다.
- 한 줄에 이름 없는 함수를 여럿 적은 등록에서는 로그인 확인을 하는 함수를 잘못 고를 수 있다.
- 같은 처리 함수를 운영 코드와 테스트 파일에서 함께 등록하면 테스트 쪽 주소가 대표로 뽑히는 일이 있다. CVE-2026-82400(Go)의 주소 831곳 가운데 두 곳이 그렇다: 운영 주소는 미들웨어로 막혀 있는데 테스트 주소의 "다른 조건과 함께 걸려 있다" 가 적힌다. 이번 수정과는 상관없다.

시험: `owners_test`(만든 저장소 일곱 · 막히는 주소 53곳 · 지나가는 주소 50곳), `router_test` 의 `lines`(주소 16곳). 고치기 전 코드에서는 앞의 것이 103곳 가운데 49곳 틀리고 3곳은 찾지 못하며, 뒤의 것은 16곳 모두 틀린다. 형제 라우터 여섯을 견주는 확인도 `owners_test` 에 있다.

## 75. 같은 소스면 늘 같은 결과 (2026-12-31)

같은 소스를 백 번 점검하면 백 번 같은 결과가 나와야 한다. 분석기에는 AI 도 난수도 없지만, 파이썬의 set 은 실행할 때마다 차례가 다르고 폴더를 읽는 차례는 운영체제마다 다르다. 그 차례가 결과에 남는 자리가 있었다. 이제 결과 파일이 **글자까지** 같다.

### 무엇이 달랐는가

| 자리 | 어떻게 달라졌는가 | 지금 |
|---|---|---|
| set 을 그대로 훑어 목록을 만드는 곳, 폴더를 읽은 그대로 쓰는 곳 | 근거 줄의 차례가 바뀌고, 앞에서 몇 개만 남기는 곳에서는 내용까지 달라졌다. 맥과 윈도우의 결과도 이렇게 갈릴 수 있었다 | 모두 차례를 정한다 |
| 같은 점수가 여럿일 때 하나를 고르는 곳 | 먼저 본 것이 이겼다 | 이름과 자리로 정한다 |
| "이을 곳이 여럿이라 잇지 않은 호출" 의 수 | 나중 단계에서 다시 물어본 것까지 세어서, 처음 돌릴 때와 이어서 돌릴 때가 달랐다 | 그래프를 만드는 동안만 센다 |
| 위험한 자리의 설명 | 추적하면서 덧붙인 글("같은 레포의 오염 가젯 후보" 따위)이, 이어서 돌리면 화면의 코드 탐색에서 빠졌다. 저장해 둔 추적 결과가 그래프의 자리와 이어져 있지 않았다 | 저장할 때 한 몸이던 것은 다시 잇는다 |
| 서버가 채워 주는 인자(NestJS 의 `@CurrentUser()`) | 판정하면서 알아낸 것을 그래프의 진입점에 적어 두어, 이어서 돌리면 사라졌다. 화면뿐 아니라, 멈췄다가 이어서 한 분석의 판정에도 닿을 수 있는 자리였다 | 진입점이 아니라 판정에 적는다 |
| `report.html` 과 `report_data/` | 만든 시각으로 표를 붙여 늘 달랐다 | 내용으로 만든 표를 붙인다 |

`run.json`(언제 돌렸는지)과 `hang_trace.txt` 만 돌릴 때마다 다르다. 시각이나 남은 시간에 따라 판정이 바뀌는 자리는 `analyzer/code` 에 없다.

### 잰 것

저장소마다 네 번 돌린다. 씨앗과 일꾼 수(4 · 8 · 3)를 바꿔 세 번(세 번째는 폴더를 읽는 차례도 흩트린다), 같은 결과 폴더에 이어서 한 번. 결과 파일 42가지를 글자까지 견준다.

- 저장소 열세 곳이 모두 같다: TypeScript(formb · zipline · hopp · typebot), Go(semaphore), Java(apollo), Python(lemur), C(sudo), PHP(bolt · CVE-2026-59192), C#(CVE-2026-135167), Rust(CVE-2026-110802), Kotlin(CVE-2026-63499).
- 표의 넷째 줄은 semaphore 와 apollo 에서, 다섯째 줄은 hopp 에서 나왔다. 처음에 고른 formb · zipline 만 보고 끝냈다면 몰랐을 것이다.
- 회귀 벤치 12종 7,064개 후보는 고치기 전과 하나도 다르지 않고, 전체 시험 152개 실패 0, 화면 시험 6묶음 통과다. 넷째 · 다섯째 줄은 그 뒤에 고쳤다. 처음부터 끝까지 돌리는 분석은 이 두 수정으로 달라지지 않으므로 `same_twice` · `again` · `claims` · `handed` 시험과 위의 반복만 다시 돌렸다.

시험: `same_twice_test` 가 네 조건으로 돌린 결과 파일을 모두 견준다. 여기에 두 가지를 더 본다: 차례를 정하지 않고 폴더를 읽는 줄이 있는가, 추적과 판정이 그래프를 고치는가(끝난 뒤의 그래프를 저장해 둔 것과 칸마다 견준다). 고치기 전 코드에서는 둘 다 걸린다.

### 남은 것

- AI 검토의 답이 매번 같은지는 77절에서 잰다. 분석기가 넘기는 묶음은 이제 늘 같으므로, 답이 갈린다면 모델이나 지시 쪽이다.

## 76. 처리 함수 안의 주인 확인: 적혀 있다고 막는 것은 아니다 (2026-12-31)

처리 함수 안에 "이 기록이 로그인한 사람의 것인가" 를 보는 줄이 있으면 분석기는 확인한 것으로 쳤다. 그런데 그런 줄이 있어도 남의 기록에 닿는 일이 있고, 사람이라는 말만 나올 뿐 아무것도 견주지 않는 줄도 있다. 이제 그 줄이 정말 막는지를 본다. Go 는 다음 단계다 (아래 "남은 것").

### 무엇을 보는가

| 경우 | 보기 | 지금 |
|---|---|---|
| 아니라고 답만 보내고 멈추지 않는다 | `if (memo.userId !== me) { res.sendStatus(403) }` 다음 줄에서 지운다. PHP 의 `response()->json(…)`, Python 의 `jsonify(…), 403` 을 돌려주지 않은 것 | 후보에 올린다 |
| 요청에 값을 더 보내면 견주지 않는다 | `if (!req.body.force && memo.userId !== me)` | 후보에 올린다 |
| 번호만 맞아도 찾는 조건 | `WHERE id = ? OR owner_id = ?`, `orWhere`, `.or(…)`, `{ OR: […] }`, `Q(…) \| Q(…)`, `m => m.Id == id \|\| m.OwnerId == me` | 후보에 올린다. `id = ? AND (owner = ? OR shared)` 처럼 괄호 안에 있으면 아니다 |
| 고친 다음에 본다 | 지우고 나서 주인을 견준다 | 후보에 올린다. 거래(transaction)로 묶어 되돌리면 아니다 |
| 다른 갈래에서만 본다 | 요청의 `mode` 가 `archive` 면 확인 없이 고친다 | 요청이 고르는 갈래면 후보에 올린다. 서버가 고르면 아무 말도 하지 않는다 |
| 이름이 같은 두 번호 | `DELETE /folders/:id` 가 본문의 `id` 를 확인하고 주소의 `id` 를 지운다 | 서로 다른 번호로 본다 |
| 사람이라는 말만 나오는 줄 | 로그인했는지 · 값이 있는지만 본다, 사람을 꺼내 담는다, 다른 함수에 넘기거나 기록에 남긴다, 주석 | 확인으로 치지 않는다 |

거꾸로, 확인인데 몰라보던 것도 읽는다: `@PreAuthorize(value = "@guard.canModify(#id)")`, 팀이 만든 `@CheckOwner(id = "#id")`, `me.equals(memo.getOwnerId())`, `Objects.equals(a, b)`, C# 의 `string.Equals(a, b)`. `@Cacheable(key = "#id")` 처럼 번호를 받지만 누구의 것인지는 보지 않는 표시는 세지 않는다.

코드: `whose.py` 의 `Row`(말만 나오는 줄) · `View.ajar`(지나갈 길) · `View.fork`(갈래), `keys.py` 의 `late` · `_open` · `_either`. 새 까닭 넷은 후보의 근거에 `ajar` · `late` 로 남는다.

### 잰 것

| 무엇으로 | 고치기 전 | 고친 뒤 |
|---|---|---|
| 직접 만든 보기 56곳 (`tests/passby_test.py`. **이 보기를 보며 규칙을 맞췄다**) | 열린 29곳 중 8곳 찾음 · 막힌 27곳 중 23곳은 조용함 | 29곳 · 27곳 |
| 진짜 앱 9개: 신고된 결함 주소 63곳 | 56곳에 까닭이 붙음 | 57곳 (Zipline 의 폴더 삭제가 더해졌다) |
| 같은 앱의 나머지 주소 2,482곳 | 749곳에 까닭이 붙음 | 758곳 |
| 회귀 벤치 12종 | 후보 7,064 | 7,064. 8건의 순위가 한 단계 내려갔다: "다른 주소에는 권한 검사가 있다" 고 적은 것이 로그인만 보는 줄이었다 |
| 저장소 21곳의 주소 5,614곳 (Go 빼고) | 검토할 것 887 | 908. 새로 오른 것을 읽어 보니 대부분 정말 확인이 없었다 (예: 옆의 관리 기능은 권한을 보는데 여기는 로그인만 본다) |
| **처음 보는 표본** 52곳 (규칙을 모르는 다른 AI 가 7개 스택으로 만든 것, 한 번 실행) | 열린 27곳 중 11곳 · 막힌 25곳 중 12곳 | **12곳 · 10곳** |

마지막 줄이 이 수정의 진짜 크기다. 떠올릴 수 있던 모양에는 듣지만 까다로운 변형에는 거의 나아지지 않았고, C# 두 곳은 새로 잘못 올렸다. 놓친 모양은 78절에서 이어서 고친다.

### 남은 것

- **Go**: 확인을 앞에 선 미들웨어가 하는 앱이 많은데 아직 그 안을 읽지 못한다. 그래서 "말만 나오는 줄" 을 가리지 않고 예전처럼 확인으로 친다.
- 조건에 섞인 값이 **서버에 적힌 것**이면 (`page.ownerId !== me && page.locked`) 모두에게 연 기록일 수 있어 말하지 않는다.
- 로그인 정보에 든 목록(`auth.environmentPermissions`)으로 거르는 조회는 그 사람의 것으로 좁힌 것으로 치지 않는다 (Formbricks 의 주소 2곳을 잘못 올린다).

## 77. AI 검토도 매번 같은 답이 나오게 (2026-12-31)

분석기가 넘기는 묶음은 이제 늘 같다(75절). 그래도 같은 묶음을 여러 번 검토시키면 답이 갈리는 것이 있었다. 답이 갈린 묶음을 모아 읽어 보니 모델의 변덕보다 **묻는 쪽**의 문제가 많았다.

### 왜 갈렸나 · 무엇을 바꿨나

| 갈린 까닭 | 지금 |
|---|---|
| "취약한가" 를 한꺼번에 물어서, 어떤 검토자는 묻는 것에, 어떤 검토자는 옆에서 본 다른 위험에 답했다 | 결론은 **그 묶음이 묻는 것 하나**에 대한 답이다. 옆에서 본 위험은 `extra` 에 따로 적고, 다음 검토자가 하나씩 따로 답한다. 거기서도 맞다고 한 것만 남는다 |
| 같은 사실을 보고도 "권한이 있어야 하니 괜찮다" 와 "그래도 뚫린다" 로 갈렸다 | 세 칸(`attack` 누가 무엇을 보내 무엇을 얻나 · `stop` 멈추는 줄 · `need` 먼저 있어야 하는 것)을 채우면 결론은 표에서 정해진다 |
| 적은 것과 결론이 어긋났다 (막는 줄을 적어 놓고 취약하다고 함) | 도구가 찾아서 다시 묻는다 |
| 넣어 볼 값을 검토자가 떠올려야 했다 | 코드가 계산해서 적어 준다 (경로를 벗어나는 글, 검사에 걸리는 끝 글자 따위) |
| 결론을 정하는 함수의 본문이 잘려 있어 어떤 검토자만 파일을 열어 봤다 | 그런 함수는 30줄까지 통째로 싣는다. 함수의 처음과 끝도 분석기가 읽은 것을 그대로 쓴다 |
| 절차와 점검표를 묶음마다 되풀이해 실었다 | batch 앞머리에 한 번만 |

**"이 요청이 지나는 문"** 도 손봤다. 처음 보는 묶음을 만들어 읽어 보니 상관없는 문이 많이 붙어 있었다. 시험 파일의 앱, 다른 앱에 있는 같은 이름의 변수, 소켓 · 이벤트의 `.use(`, 요청이 지나지 않는 라우터의 미들웨어, 호스트로 열지 않은 데이터베이스의 포트 따위다. 거꾸로 꼭 있어야 할 것이 빠지기도 했다. 이제 이렇게 읽는다.

- NestJS: 모든 요청에 도는 가드(`APP_GUARD` · `useGlobalGuards`)와 그것을 거는 줄, GraphQL 필드가 붙는 부모 질의와 그 가드
- tRPC: `export const authenticatedProcedure = t.procedure` 처럼 다음 줄에서 `.use(` 로 이어 붙인 절차와 그 본문
- 여러 줄에 걸쳐 적은 표시 (`@ApiOperation({ … })`) 위에 있는 `@PreAuthorize` 같은 것. 전에는 그 위가 통째로 빠졌다 (자바도 같다)
- 상수와 설정은 문이 아니라 한 줄짜리 참고로 적는다. 카드에 `> 제외:` 를 두어 맞지 않는 것은 붙이지 않는다

코드: `review_pack.py` · `cross_check.py`(묶고 다시 묻기) · `settle.py` 의 `clash`(어긋난 답) · `gates.py`(문).

### 잰 것

약한 모델에게 시키고, 서로 모르는 검토자를 따로 세웠다. 숫자는 "취약 / 아님 / 모르겠다" 가 같은지다.

| 무엇으로 | 같은 답 | 맞은 답 |
|---|---|---|
| 고치기 전, 22묶음을 세 번씩 | 22묶음 중 20 | 66개 답 중 54 |
| 고친 뒤, 같은 22묶음 (**이 묶음을 보며 다듬었다**. 네 갈래로 나눠 두 번에서 세 번씩). 마지막으로 다듬은 뒤에 다시 잰 것은 이 가운데 11묶음 두 번씩이고 10묶음이 같았다 | 22묶음 중 20 | 55개 답 중 51 |
| **처음 보는 13묶음** (저장소 9곳, PHP · Python · JS · TS), 두 번씩 — 첫 답만 | **13묶음 중 13** | 26개 답 중 22, 틀린 답 0, "모르겠다" 4 |
| 같은 13묶음, 다시 묻고 합의까지 마친 결론 | **13묶음 중 13** | 26개 결론 중 22, 틀린 결론 0, "모르겠다" 4 |

- 처음 보는 13묶음 가운데 3묶음은 첫 답과 두 번째 답이 달랐다가, 세 번째 검토가 코드를 읽고 두 번 다 같은 쪽으로 정했다. 한 번 물어 끝냈다면 갈렸을 자리다.
- 그 가운데 하나(teable 의 템플릿 삭제)는 **내 정답이 틀렸다.** 관리자 권한을 적은 주소만 보고 "막혀 있다" 고 적어 두었는데, 검토자 둘이 같은 일을 하는 다른 주소(`DELETE /api/template/unpublish/:templateId`)에 권한 표시가 없는 것을 찾았다. 권한 표시가 없으면 가드가 그냥 통과시키는 것까지 코드로 확인했다. 정답을 고치기 전의 숫자는 26개 중 20이다.
- "모르겠다" 두 묶음은 결론을 정하는 코드가 저장소 밖 라이브러리에 있는 것이다. 하나(Symfony 의 내부 주소를 막는 클라이언트)는 라이브러리의 소스를 읽어 확인하고 SSRF 카드에 적었다. 처음에는 "설치된 판을 알 수 없다" 며 또 모르겠다고 했고, 판을 모르면 막는 것으로 본다고 분명히 적은 뒤에는 막혀 있다고 바로 답했다. 카드를 고친 다음의 답이라 위 표에는 넣지 않았다. 이렇게 네 번 시키는 동안 같은 저장소의 나머지 다섯 묶음은 네 번 모두 같은 답이었다.
- 정답 하나(dok29 의 배포 정지)는 신고된 것이 아니라 내가 코드를 읽고 정한 것이고, 하나(폼 편집자가 적는 템플릿)는 사람마다 다르게 볼 수 있다.

| 큰 저장소의 묶음 전체 | 고치기 전 | 고친 뒤 |
|---|---|---|
| zipline | 26 batch · 105만 글자 | 22 batch · 68만 글자 (35% 줄어듦) |
| typebot | 38 batch · 169만 글자 | 31 batch · 96만 글자 (43% 줄어듦) |

batch 하나를 검토하는 데 든 토큰은 9만~16만으로 전과 비슷하다(소스를 열어 보는 몫이 크다). 줄어든 것은 batch 의 수다.

시험: `review_pack_test` · `settle_test` · `gates_test` 에 더했다.

### 남은 것

- 13묶음은 적다. 백 번 시켜 백 번 같다고 말할 수 있는 크기가 아니라, 갈리던 까닭이 처음 보는 코드에서도 다시 나타나지 않는지를 본 것이다.
- 취약하다고 한 것과 인증 · 인가 묶음은 모두 두 번 묻는다. 토큰이 두 배로 들지만, 위의 3묶음처럼 한 번으로는 갈리는 자리가 남아 있어 줄이지 않았다.

## 78. 확인이 적혀 있는데도 지나가는 모양을 더 (2026-12-31)

76절에서 고친 것이 처음 보는 코드에서도 통하는지 재 보았다. 이 분석기를 모르는 AI 에게 작은 앱을 지어 달라고 하고, 주소마다 열려 있는지 막혀 있는지 적은 답과 맞추었다. 첫 표본(앱 일곱 개, 답 52개)의 첫 점수는 **열린 곳 27개 중 12개, 막힌 곳 25개 중 10개**였다. 틀린 것을 하나씩 읽어 아래를 고쳤다.

### 새로 잡는 것

| 모양 | 보기 |
|---|---|
| 누가 고쳤는지 적어 두기만 한다. **저장할 값은 조건이 아니다** | `update({ where: { id }, data: { editedBy: me } })` · `SET edited_by = :me WHERE id = :id` |
| 화면에 보일 값에만 로그인한 사람이 든다 | `select b.*, (select 'Y' from fav where user_id = :me) as fav_yn from board b where b.id = :id` |
| 자기 모임에서 맡은 역할이면 번호를 보지 않고 지나간다 | `const member = await findMember(me.id, activeOrgId); if (member.role !== "owner") { 번호 확인 }` |
| 요청이 그 조건을 빼게 할 수 있다 | `if (req.query.mine) filter.owner = me; Page.findOne(filter)` |
| 요청이 적어 보낸 주인만 견준다 | `if (body.ownerId !== me) 403` 다음에 `update(body.id, …)` |
| 여러 개 가운데 하나만 내 것이면 된다 | `if (!notes.some(n => n.ownerId === me)) 403` 다음에 모두 지운다 |
| 담아 두는 열쇠에 사람이 없다 | `@Cacheable(key = "#orderId") issue(orderId, memberId)` |
| `return` 이 콜백만 벗어난다 | `notes.forEach(n => { if (n.ownerId !== me) return … })` 다음에 모두 지운다 |
| 보는 사람을 넘기지 않으면 지나가는 함수에 넘기지 않았다 | `load(id)` · `if (viewer && note.ownerId !== viewer.id) throw` |
| 요청을 통째로 채워 넣은 뒤에 견준다 | `$r->fill($request->all()); if ($r->user_id !== $me) abort(403)` |
| 읽어도 되는지만 묻고 고친다 | `$this->authorize('view', $item); $item->update(…)` |
| 사람을 담은 이름에 다른 사람을 담는다 | `user = db.get(User, visit.user_id); if visit.user_id != user.id` |
| 답을 만들기만 하거나 답을 보지 않는다 (C#) | `Forbid();` · `await _auth.AuthorizeAsync(User, card, "OwnerOnly");` |
| 조건을 붙인 질의를 버린다 | `readings.Where(r => r.Device.OwnerId == me);` 담지 않았다 |
| 딸린 곳을 바꿔 넣은 뒤에 확인한다 (Rails) | `lot.assign_attributes(lot_params); authorize lot` (`:hive_id` 를 받는다) |

### 확인으로 더 읽는 것 (오탐이 줄어든 까닭)

- Pundit · CanCanCan 의 `authorize`, C# 의 `AuthorizeAsync(User, 자료, 정책)` 과 `OwnedBy(User)` 같은 확장 메서드, `@PostAuthorize("returnObject…")`, `$user->is($letter->author)`, `current_user.card_ids.include?(id)`, 내 것만 모은 묶음에서 꺼내는 것, Rails 모듈의 `included do before_action … end`, 번호를 읽어 주는 도우미(`intParam(req, "id")`), 한 번 고른 질의에 따로 덧붙인 조건
- **SQL**: WHERE 와 줄을 거르는 JOIN 에 선 값만 조건으로 센다. `$3` 은 적힌 번호대로 짝을 짓는다. 메서드 위에 적은 SQL(`@Query` · `@Select` · `@Update`)은 읽는다고 적어 놓고 실제로는 읽지 않던 것이라 이번에 읽게 했다
- **따로 모아 둔 조건과 값**: `values.push(id, me)` · `wanted["owner"] = me; filter(**wanted)` · `{ replacements: values }`, 그리고 다른 함수가 범위를 넣어 주는 것(`addScope(where, 내 모임들)`)

### 만드는 동안 스스로 낸 잘못

처음에는 "신고된 주소를 하나도 놓치지 않으면서 다른 주소의 검토 대상이 크게 줄었다" 고 적으려 했다. 그 전에 목록에서 빠진 주소를 모두 읽었더니 **그 말은 틀렸다.** 빠진 186곳 가운데 173곳은 함께 쓰는 확인 함수 하나 때문이었는데, 그 함수는 자기 모임의 관리자이면 번호를 보지 않고 지나가게 한다(위 표의 셋째 줄). 나머지 13곳은 11곳이 정말 막혀 있었고, 2곳은 저장할 값을 조건으로 읽어 조용해진 것이었다(첫째 줄). 두 규칙은 이것을 읽고 넣은 것이다.

- 저장할 값을 조건으로 읽는 버릇은 이번에 생긴 것이 아니라 전부터 있었다. 같은 까닭으로 묻혀 있던 주소가 더 나왔다(초대장 다시 보내기, 작업 흐름 고치기, 지운 상태 되살리기, 확인하지 않은 플러그인 설치 따위). 코드를 읽어 확인한 것이고, 실제로 요청을 보내 본 것은 아니다.
- 이어 부른 `.where(…)` 가 다른 파일에 있는 `where` 라는 이름의 함수로 이어져서 열린 주소 다섯 개가 사라진 적도 있다. 실제 앱을 다시 돌려 앞뒤를 견주다가 찾았다.
- 메서드 위에 적은 SQL 을 읽게 한 것이 경쟁 조건 쪽 판정 하나를 지웠다(상태를 확인하고 바꾸는 사이에 끼어드는 것). 그쪽은 구문의 글을 XML 파일에서 다시 읽는데, 새로 이어 준 구문은 XML 에 없기 때문이다. 전체 시험이 찾아냈고, 두 가지를 나누어 두었다.
- 그래서 앞으로는 **목록에서 빠진 것을 모두 읽은 다음에만** 줄었다고 말한다. 빠진 주소를 뽑아 주는 것은 두 결과를 견주는 스크립트 하나면 된다.

### 잰 것

| 무엇으로 | 고치기 전 | 고친 뒤 |
|---|---|---|
| 첫 표본 (**이것을 보며 고쳤다**) | 열림 12/27 · 막힘 10/25 | 열림 23/27 · 막힘 24/25 |
| **처음 보는 둘째 표본, 첫 점수** (앱 일곱 개, 답 56개) | 열림 14/28 · 막힘 17/28 | **열림 12/28 · 막힘 18/28** |
| 둘째 표본, 틀린 것 가운데 다섯 가지를 고친 뒤 (이제 본 것이다) | | 열림 16/28 · 막힘 18/28 |
| 저장할 값 · 모아 둔 조건의 짝 (내가 지은 것, 앱 아홉 개) | 열림 17/46 · 막힘 30/39 | 열림 46/46 · 막힘 39/39 (**보며 고쳤다**) |
| 실제 앱 9종, 신고된 주소 63개 | 57개에 표시 (1·2순위 48개) | 57개에 표시 (1·2순위 51개) |
| 실제 앱 9종, 그 밖의 주소에서 검토 대상 | 2,482개 중 758개 (30%) | 2,482개 중 755개 (30%) |
| 회귀 벤치 12종 | 점수 그대로 | 점수 그대로 (후보 7,064 → 7,065개) |
| 인가 CVE 7건 | 모두 맞힘 | 모두 맞힘 |

- **둘째 표본의 첫 점수는 나아지지 않았다.** 모양 하나하나에 규칙을 더하는 것은 다음 코드에서 통하지 않는다는 뜻이다. 통하는 것은 더 큰 규칙이다. 막는 조건 안에 그 기록과 로그인한 사람이 함께 있으면 이름이 무엇이든 확인이고, 아니라고 한 갈래는 정말로 떠나야 하며, 저장할 값은 조건이 아니다. 남은 오답의 절반은 **틀마다 확인을 적는 자리**를 읽지 못한 것이어서, 다음은 그쪽이다.
- 실제 앱의 검토 대상 수는 거의 그대로다. 잘못 조용해졌던 것을 되돌리고 나면, 이번 일은 수를 줄인 것이 아니라 까닭을 바로잡은 것이다. 신고된 주소 가운데 앞 순위에 드는 것이 48 → 51개로 늘었다.
- 그 밖의 주소에서 1·2순위는 521 → 685개로 **늘었다**. 늘어난 만큼(168개)은 한 앱에서 확인 함수 하나를 함께 쓰는 주소들이다. 그 함수에 길이 남아 있어 모두 까닭이 맞지만, 주소마다 따로 검토하게 하는 것은 낭비다. 확인 함수 하나에 한 번만 묻게 하는 것은 다음 묶음에서 한다.
- 벤치에서 새로 오른 P3 두 개(WebGoat 의 수업 이름 · 쿠폰 코드 조회)는 오탐이다. 정해 둔 목록에서 고르는 것이라 남의 것이 없다.

시험: `passby_test` (열린 주소 122곳 · 막히는 주소 124곳). 표본은 `letby_samples.py` · `stamp_samples.py` 에 나누어 두었다.

### 읽지 못하는 것

- 틀이 정해 둔 자리: Nest 의 파이프가 기록을 찾아 주는 것, DRF 의 `perform_destroy` 가 던지는 것, 스프링의 `HandlerInterceptor`, 라라벨의 `Route::bind` 와 전역 스코프, EF Core 의 `HasQueryFilter`, ASP.NET 라우트 정책, 레일스 `before_action` 에서 `head :forbidden unless …`
- **옆 자료만 나로 거른 것**: 글은 번호만으로 찾고 내 '좋아요' 만 나로 찾아 함께 보여 준다. 같은 번호로 찾은 것이라 글까지 확인한 것으로 읽는다
- 회원이기만 하면 되는 확인(그 기록의 모임인지는 보지 않는다), 세션이 넣지 않는 칸으로 거르는 조건, 견준 결과를 화면에 보일 값에만 쓰는 것, 본문의 번호가 확인한 번호를 덮어쓰는 `save({ ...listing, ...dto })`

## 79. 확인이 서 있는 자리: 틀이 정해 둔 곳 · Go · 함께 보여 주는 자료 (2026-12-31)

78절의 표본에서 남은 오탐은 거의 다 한 가지였다. 확인은 있는데 **처리 함수가 아니라 틀이 정해 둔 자리에** 있었다. 모양을 하나씩 더하는 대신 그 자리를 모두 적었다. 자리는 틀마다 몇 안 되고, 거기에 적힌 코드는 처리 함수를 읽는 바로 그 코드로 읽는다(`analyzer/code/fronts.py`). 그래서 앞에 선 확인도 "답만 보내고 계속 간다" 같은 구멍이 있으면 확인으로 치지 않는다.

### 읽는 자리

| 틀 | 자리 |
|---|---|
| NestJS | 인자에 붙은 파이프 `@Param('tripId', OwnedTripPipe)` · 가드 |
| 스프링 | `HandlerInterceptor` 와 걸리는 주소(`addPathPatterns`) · 메서드의 `@PreAuthorize` |
| 라라벨 | `Route::bind` · `resolveRouteBinding` · 전역 스코프 · `can:update,boat` · `->can(…)` · `authorizeResource` |
| ASP.NET | `[Authorize(Policy = …)]` 의 처리기 · 필터 표시 · `[ServiceFilter(…)]` · EF Core 의 `HasQueryFilter` |
| 레일스 | `before_action` 과 `head :forbidden unless …` · `default_scope` · Pundit(`authorize` · `policy(@x).destroy?` · `policy_scope`) · CanCanCan(`load_and_authorize_resource` · `can?` · `cannot?`) |
| FastAPI · DRF · Flask | `Depends(owned_item)` · `get_queryset` · `has_object_permission` · `perform_destroy` · 데코레이터 |
| Go | 미들웨어가 요청에 담아 넘기는 값(`ctx.Set` · `context.WithValue` 와 그것을 감싼 도우미) |

- **아니라고 한 갈래가 정말로 떠나야** 확인이다. 부른 함수가 거짓을 돌려주거나 던지면, 부른 쪽이 그 답을 보고 떠나는지까지 본다.
- 정책 이름만 적힌 자리(`can:update,boat`)는 정책 안에서 무엇을 견주는지까지는 보지 않는다. 모두에게 예라고 하는 정책은 놓친다.
- **레일스의 `update` 처럼 주소가 둘(PATCH · PUT)인 기능은 앞에 건 확인이 통째로 빠지고 있었다.** "모든 주소 앞에서 도는가" 를 주소 하나로만 세던 탓이다. 이번에 고쳤다.

### 옆 자료만 나로 거른 것

글은 번호만으로 찾고, 같은 번호로 **내 '좋아요'** 를 찾아 함께 보여 주는 주소가 있다. 전에는 같은 번호로 나를 거른 질의가 있으니 글도 확인했다고 읽었다. 이제 나로 거른 결과가 **막는 데 쓰이는지** 본다. 보여 주기만 하면 확인이 아니다.

### 확인처럼 보이지만 막지 못하는 모양

처음 보는 Go 앱에서 이 절의 규칙을 쟀더니 막힌 주소는 더 잘 알아보았지만(6곳 중 0 → 3곳), **열린 주소 6곳 중 4곳을 조용하게 만들었다**(③ 은 6곳을 모두 올렸다). 고치기 전에는 넣지 않기로 했고, 네 곳의 까닭을 그대로 규칙으로 적었다. 마지막 줄은 뒤에 실제 저장소에서 하나 더 나온 것이다.

| 모양 | 보기 |
|---|---|
| **물어보고 답을 보지 않는다** | `if _, err := db.HasCert(ctx, id, me); err != nil {…}` · `plans.existsByIdAndOwnerId(id, me); plans.deleteById(id);` |
| **조건이 이 기록과 이어지지 않는다** | `DELETE FROM tokens t WHERE t.id = $1 AND EXISTS (SELECT 1 FROM members m WHERE m.user_id = $2)` |
| **누구인지를 요청이 고른다** | `const me = req.get("x-acting-for") \|\| req.user.id` (직원일 때만 바꿔 적게 막아 두었으면 확인으로 본다) |
| **주소를 다 고르기 전에 돈다** (chi · fiber 의 `Use`) | `r.Use(owned); r.Put("/{hookID}", …)`: `owned` 가 도는 때에는 `hookID` 가 비어 있다. `With` · `Group` 에 건 것은 괜찮다 |
| **보여 줄 것만 고른다** | `for _, pump := range pumps { for _, crew := range myCrews { if crew.ID == pump.CrewID { names = append(names, crew.Name) } } }`: 우물은 번호만으로 이미 찾았고, 내 목록은 덧붙일 이름을 고르는 데만 쓴다 |

- 답을 보지 않는 것은 **읽기만 하는 부르기**이고 그 번호를 **다른 데서 로그인한 사람과 상관없이 쓸 때만** 잡는다. `updateMany({ where: { id, ownerId: me } })` 의 결과를 버리는 것은 문제가 아니다.
- 거꾸로 막힌 것을 더 읽는다: 로그인한 사람으로 만든 객체의 메서드(`db.ShelfOf(me).Rewrite(ctx, id)` · `new SheetShelf(pool, req.user.id).rename(id)`), Go 의 `switch { case !mine: … }`.
- 다른 길로 스스로 확인하는 주소에는 "형제 주소는 모두 부르는 확인 함수를 부르지 않는다" 를 대지 않는다. 로그인한 사람을 도우미에 넘기기만 한 것은 스스로 확인한 것으로 치지 않는다: 그 도우미가 확인하는지 알 수 없다.

### 로그인한 사람은 담는 자리로 안다

이름은 앱마다 다르다. 그래서 **누가 거기에 담았는지**를 본다.

- 레일스: `before_action` 이 세션이나 토큰으로 채운 값은 이름이 무엇이든(`current_keeper`) 로그인한 사람이다.
- Go: 로그인을 확인하는 미들웨어가 `c.Set("userID", …)` 로 담은 것은, 세션 표에서 `db.Get(&userID, …)` 로 채워 값을 따라갈 수 없어도 로그인한 사람이다. 주소나 물음표 뒤에서 온 값이면 아니다.
- 담은 것이 누구인지 읽지 못하면 "아니다" 라고 하지 않는다. 적힌 글만으로 보던 예전 판정을 그대로 둔다.
- **이름이 `user` · `organization` 이어도 이 주소 앞에서 보낸 번호로 고른 것이면 로그인한 사람의 것이 아니다.** `r.Route("/users/{userID}", …)` 앞의 `UserCtx` 가 주소의 번호로 찾아 `user` 로 담는 것(chi 문서에 나오는 모양)과, 조직을 주소의 글로 골라 `organization` 으로 담는 것이 그렇다. ③ 까지는 이런 주소를 모두 조용히 지나쳤다.
- `before_action` 은 답을 내보내야(`render` · `redirect_to` · `head`) 멈춘다. `return false` 는 멈추지 않는다. 답 없이 끝에 닿는 길이 하나라도 있으면 그 길로 지나간다고 본다.
- C# 의 `if (b is null || b.OwnerId != me) return NotFound();` 는 없는 것과 남의 것을 함께 돌려보내는 확인이다.

### 이름만으로 잇던 자리

`x.f()` 의 `x` 가 무엇인지 모르면 `f` 라는 이름이 저장소에 하나뿐일 때 그리로 이었다. 그래서 `Array.from` · `url.startsWith` · `userSchema.pick`(zod) 이 엉뚱한 파일의 함수로 이어졌다. 자바스크립트가 스스로 가진 것, `package.json` 에 버전을 적어 가져온 것, 밖으로 내보내지도 어디에 담지도 않은 함수는 잇지 않는다. 실제 앱 하나에서 335개가 사라졌고 모두 읽어 보니 잘못 이은 것이었다. 새로 이어진 것은 없다.

### 함께 쓰는 확인 함수는 한 번만 묻는다

확인 함수 하나에 길이 남으면 그것을 지나는 주소가 모두 걸린다. 실제 앱 하나에서 후보 175개가 한 줄 때문이었다. 이제 검토 팩은 그런 주소를 **묶음 하나로** 묻고, 그 답을 나머지에 붙인다. 막는 줄이 대표 주소의 처리 함수 안에만 있으면 나머지에는 붙이지 않는다.
다른 까닭이 하나라도 더 있는 주소는 따로 묻는다. 그 앱에서 300묶음에 넣지 못한 후보가 272개에서 98개로 줄었다.

### 잰 것

| | ③ (`40d69482`) | ④ |
|---|---|---|
| **처음 보는 코드**(앱 8개, 답 60개를 분석기를 모르는 AI 가 지음). 고치기 전에 한 번만 쟀다: 열린 주소를 올림 | 20 / 30 | 21 / 30 |
| 〃 막힌 주소를 조용히 둠 | 9 / 30 | 11 / 30 |
| **처음 보는 코드 하나 더**(앱 8개, 답 60개, 다른 AI 가 지음). 역시 한 번만 쟀다: 열린 주소를 올림 | 18 / 29 | 17 / 29 |
| 〃 막힌 주소를 조용히 둠 | 17 / 31 | 23 / 31 |
| Go 저장소 10곳(주소 2,490곳)에서 검토할 주소 | 811 | 665 (새로 43 · 빠짐 189) |
| 실제 앱 9종: 권고에 실린 주소 63곳 가운데 올린 것 | 57 (P1 · P2 는 51) | 57 (P1 · P2 는 51) |
| 〃 그 밖의 주소 가운데 올린 것 | 755 / 2,482 (30%) | 754 / 2,482 (30%) |
| 회귀 벤치 12종 | 점수 그대로 | 점수 그대로 (후보 7,065 → 7,068개) |
| 인가 CVE 7건 | 7 | 7 |

- 처음 보는 코드에서 **열린 주소를 찾아내는 비율은 오르지 않았다.** 새 모양은 여전히 셋 가운데 하나를 놓친다. 막힌 주소에 말을 거는 일은 줄었는데, 표본에 따라 크게 다르다(11/30 과 23/31). 거기서 틀린 것을 까닭별로 고친 것이 다음 절이다.
- 앱 9종에서는 새로 오른 주소가 없고 하나가 맞게 내려갔다. "그 밖의 주소" 의 수가 다른 것은 ④ 를 저장해 둔 그래프로 다시 판정해서 쟀기 때문이다.
- Go 에서 빠진 189곳은 무엇이 확인으로 읽혔는지를 묶음마다 원래 코드와 맞춰 보았다. 관리자만 지나가는 미들웨어 뒤, 회원인지 보는 미들웨어 뒤, 회사 번호를 견주는 줄이 있는 곳이었다.
- 벤치의 실제 점수는 real 24/25 · real2 61/61 · real3 64/64 · real4 71/71 · real5 68/69 · real6 65/67 · real7 55/59 · real8 62/66 · vnseed 11/12, r10 과 OWASP 둘은 100% / 오탐 0 이다.

시험: `passby_test` (열린 주소 212곳 · 막히는 주소 240곳, 표본은 `front_samples.py` · `stash_samples.py` · `aside_samples.py` · `heed_samples.py`), `link_test`, `review_pack_test`, `same_cause_test`.

### 마지막 확인이 찾아낸 것

규칙이 다 맞는 줄 알고 마지막 확인을 돌렸는데 여기서 일곱 가지가 나왔다. 모두 고치고 표본으로 남겼다.

| 무엇이 | 어떻게 드러났나 |
|---|---|
| 판정 함수 하나가 인자 하나짜리 `.get(x)` 에서 죽어서 주소 4개가 목록에서 사라졌다 | 실제 앱 9종의 기록에 `[blind]` 가 찍혔다 |
| 같은 질의에 조건을 계속 더하는 함수(`q = q.filter(…)`)에서 분석이 끝나지 않았다. ③ 에도 있던 것이라 `beff8d83` 으로 먼저 고쳤다 | CVE 다시 돌리기에서 20분 제한에 걸렸다. 지금은 6분 |
| 도우미에 로그인한 사람을 넘기기만 해도 "스스로 확인한다" 로 보아 `CVE-2026-69131` 을 놓쳤다 | CVE 7건 채점 |
| 내 목록과 견주어 화면에 덧붙일 이름만 고르는 줄을 확인으로 보아, 열린 주소 1곳이 조용해졌다 | Go 저장소에서 빠진 주소를 읽다가 |
| 세션 표에서 읽어 담은 `userID` 와 `RetrieveRestrictedRequestContext(r)` 를 로그인한 사람으로 보지 않아, 멀쩡한 주소가 "로그인 미확인" 으로 올랐다 | 위의 표본을 만들다가, 그리고 Go 저장소에서 새로 오른 주소를 읽다가 |
| 주소의 글로 고른 조직을 로그인한 사람의 조직으로 보아, 로그인 없이 열리는 주소가 조용해졌다 | Go 저장소에서 빠진 주소를 읽다가 |
| Go 후보 157곳에 "로그인한 사용자를 인자(ctx_ME …)로 받지만" 이라는 틀린 까닭이 붙고 1점씩 올랐다. 그런 인자는 없고 `ctx_ME` 는 분석기 안에서만 쓰는 이름이다 | Go 후보에 붙은 까닭 글을 직접 읽다가. 이제 시험이 안쪽 이름이 새는지 본다 |

### 읽지 못하는 것

- 회원이기만 하면 되는 확인(그 기록의 모임인지는 보지 않는다), 세션이 넣지 않는 칸으로 거르는 조건, 견준 결과를 화면에 보일 값에만 쓰는 것(반복문 안에서 고르는 모양만 읽는다), 본문의 번호가 확인한 번호를 덮어쓰는 `save({ ...listing, ...dto })`
- 정책의 메서드가 모두에게 예라고 하는 것, DRF 의 기능 하나가 `permission_classes` 를 바꿔 적는 것(80절부터 읽는다), `Promise.allSettled` 가 거절을 삼키는 것
- 번호로 먼저 담아 둔 답을 확인 전에 돌려주는 것(80절부터 읽는다)

## 80. 더 촘촘하게: 묶음에 담아 넘긴 값 · 담아 둔 답 · 번호 여러 개 · 틀마다 다른 순서 (2026-12-31)

79절의 두 표본(앱 여덟 개씩, 답 60개씩)에서 틀린 것을 까닭별로 모아 고쳤다. 앱 하나의 모양을 외우지 않고 **어느 코드에서나 통하는 규칙**으로 적었고, 규칙마다 열린 주소와 막힌 주소를 짝으로 새로 지어 시험했다.

### 한 객체에 담아 넘긴 값은 칸마다 본다 (`analyzer/code/parcels.py`)

`orders.cancel(new CancelOrder(orderId, member.getId()))` 처럼 여러 값을 한 객체에 담아 넘기면, 전에는 로그인한 사람의 값이 하나만 들어 있어도 **객체 전체를 그 사람의 것**으로 보았다. 그래서 받는 쪽이 번호만 보고 일해도 조용했다. 이제 칸마다 무엇이 들었는지 따로 적고, 받는 쪽이 그 칸을 조건으로 쓰는지를 본다.

- 읽는 모양: 생성자(자바 · 코틀린 · C# · PHP · TypeScript · 파이썬), C# 의 `new X { A = a }`, 빌더, 만들어 돌려주는 함수(`DropTray.of(id, me)` · `form.toCommand(id, me)`), Go 의 구조체.
- **명령 객체를 보내는 줄과 받는 클래스를 잇는다**: `mediator.Send(new RenamePermit(…))` → `RenamePermitHandler.Handle`. MediatR · Nest CQRS · Symfony Messenger 의 모양이다. 전에는 보내는 줄에서 끊겨서 그 뒤를 보지 못했다.

### 순서가 중요한 것

| 모양 | 보기 |
|---|---|
| **담아 둔 답을 확인보다 먼저 돌려준다** (`early.py`) | `hit = cache.get(f"note:{id}")` 이 있으면 바로 돌려주고, 주인은 없을 때만 확인한다 |
| **번호 여러 개 가운데 하나라도 내 것이면 모두 지나간다** (`oneof.py`) | `own = Note.find({ _id: { $in: ids }, owner: me }); if (!own.length) return 404; Note.deleteMany({ _id: { $in: ids } })` |
| **기다리지 않은 약속을 묻는다** | `if (!Note.findOne({ _id: id, owner: me })) return 404` 는 언제나 지나간다 |
| **고치고 나서 확인한다** | 라라벨에서 `$note->fill($request->all())` 다음에 `authorize('update', $note)` 를 부르면, 주인 칸까지 바꾼 다음에 묻는다. DRF 에서 `saved = serializer.save()` 다음에 주인을 견주고 던지면 이미 저장한 뒤다(거래로 묶었으면 되돌아가므로 괜찮다) |
| **gin 의 미들웨어가 답만 적고 `Abort` 를 부르지 않는다** | `c.JSON(403, …); return` 다음에도 처리 함수가 돈다 |

### 틀마다 다른 것

- **DRF**: 확인하는 믹스인이 틀의 클래스 뒤에 적혀 있으면 쓰이지 않는다. `get_permissions()` 는 하는 일마다 다르게 읽는다. `filter_backends` 는 `get_object()` 안에서도 돈다.
  - `@action(permission_classes=[…])` 에 적은 것이 클래스에 적은 것을 **대신한다**. 클래스에 주인 확인이 있어도 이 기능에는 걸리지 않는다.
  - `get_object()` 를 새로 적으면서 `self.check_object_permissions()` 를 빠뜨리면 `has_object_permission` 은 불리지 않는다.
  - `get_queryset()` 이 `if self.action in ("list", "retrieve"):` 안에서만 거르면 다른 기능은 거르지 않은 것을 받는다. 기능마다 지나가지 않는 줄을 빼고 읽는다.
  - `return self.destroy(request, *args, **kwargs)` 처럼 틀의 동작을 부르는 줄에서 `perform_destroy` 까지 이어 읽는다. 전에는 여기서 끊겨 막힌 주소를 열렸다고 했다.
- **라라벨**: `FormRequest` 의 `authorize()` 가 먼저 돈다. `scopeBindings()` 는 안쪽 번호를 바깥 기록에 묶는다.
- **NestJS**: 물려받은 처리 함수는 물려받은 클래스마다 주소가 다르다. 그 가운데 확인이 가장 적은 것을 보여 준다.
- **스프링**: `@ModelAttribute` 메서드는 처리 함수보다 먼저 돈다.
- **레일스**: `ticket = authenticate_with_http_token {…}` 이 없으면 돌려보내고 `@rower = ticket.rower` 를 담는 `before_action` 에서 `rower` 는 로그인한 사람이다.
- **C#**: 처리 함수가 바로 받은 `CurrentPatient me` 의 `me.Id` 가 토큰의 번호이면 로그인한 사람이다. `HasQueryFilter` 의 사람이 넣어 받은 객체의 속성이어도(`x => x.HolderId == me.Id`) 그 속성이 무엇을 돌려주는지 따라간다.
- **Go**: 토큰을 라이브러리가 확인해 담아 주는 흔한 모양을 읽는다: `c.Get("user").(*jwt.Token).Claims.(jwt.MapClaims)["sub"].(string)` 을 한 줄로 돌려주는 도우미, gin-jwt 의 `ExtractClaims(c)`, `jwtauth.FromContext(r.Context())`. 글 머리에 제목이 적힌 SQL(sqlc 의 `-- name: GetPlot :one`)을 읽고, 이름에 담아 둔 SQL 도 자료를 만지는 것으로 센다.

### 어느 언어에서나

- **기록이 스스로 확인한다**: `claim.withdraw(내 번호)` 안에서 `if (!holder.getId().equals(askedBy)) throw …`. 자바 · 코틀린 · C# 은 칸을 `this` 없이 적어서 놓치고 있었다.
- **로그를 남기고 돌려보내는 것도 돌려보내는 것이다**: `if (…) { logger.warn(…); throw …; }`.
- **요청이 적어 보낸 주인만 견주는 것은 확인이 아니다**. 이름이 `ownerId` 가 아니어도(`holderId` · `skipperId`) 로그인한 사람과 견주어 돌려보내면 그것이 주인이다.
- **로그인한 사람을 돌려주는 도우미가 `X-Account-ID` 같은 헤더를 먼저 보면** 그 헤더를 믿어도 되는지 한 번 묻는다.
- **앞에서 확인한 번호에 묶여 있으면 확인한 것이다**. 미들웨어가 모임의 주인인지 보고 나서 처리 함수가 `DELETE … WHERE person_id = ? AND group_id = ?` 로 지우거나 `robe.choirId !== req.choir.id` 를 보고 돌려보내면, 회원 번호도 그 모임에 묶인 번호다. 처리 함수 안에서 확인한 번호에는 전부터 쓰던 규칙인데, 앞에 선 미들웨어가 확인한 번호에는 빠져 있어서 헛질문을 하고 있었다.
- **없으면 새로 적는 찾기는 확인이 아니다**. `FirstOrCreate(&b, &Berth{DroneID: 내 것, HangarID: 보낸 번호})` · `find_or_create_by(user: current_user, team_id: …)` · `get_or_create` · `findOrCreate` · `firstOrCreate` · `ON CONFLICT (user_id, team_id)` 는 아무 번호나 받아 새 줄을 만든다. 만들기(`create`)와 같은 무게로 묻는다. 그 줄 자신의 번호로 찾는 것(`get_or_create(id=…, writer=me)`)은 그대로 찾기다.
- **새로 만들 때만 쓰는 값은 조건이 아니다**. `get_or_create(id=…, defaults={"owner": me})` · `firstOrCreate(['id' => $id], ['owner_id' => $me])` · `findOrCreate({ where, defaults })` · `find_or_create_by(id: …) { |r| r.owner = me }` · GORM 의 `Attrs` · `Assign`. 이미 있으면 누구의 것이든 그대로 돌려주거나(`update_or_create` 는 내 것으로) 고쳐 적는다.
- "조건 없는 전체 삭제"는 인자를 준 삭제(`deleteAll(own)`)나 골라 놓은 것의 삭제(`Note.where(…).destroy_all`)를 더는 잡지 않는다.
- 로그인한 사람만 오고 **아무것도 고르지 않는 기능**(새로 만들기 · 내 목록)에는 "같은 클래스의 다른 기능에는 확인이 있다" 를 붙이지 않는다. 누구의 것인지 견줄 것이 없다. 주소에 자리가 있으면 이름이 번호 같지 않아도(라라벨의 `{shelf}`) 고르는 기능이다. 옆 기능이 주인을 견주고 403 으로 돌려보내는 것은 주인 확인이지 역할 확인이 아니다. 시험은 `beside_test.py`.
- 라우트 파일이 내보내는 `GET` · `POST` 는 틀이 부르는 것이다. `authHandlers.POST(req)` 를 저장소에 하나뿐인 다른 라우트의 `POST` 로 잇던 것을 고쳤다.

### 잰 것

| | ③ (`40d69482`) | ④ (`64c2f880`) | ⑤ |
|---|---|---|---|
| **처음 보는 코드**(앱 8개, 답 60개를 분석기를 모르는 AI 가 지음). 고치기 전에 한 번만 쟀다: 열린 주소를 올림 | 18 / 29 | 17 / 29 | **20 / 29** |
| 〃 막힌 주소를 조용히 둠 | 17 / 31 | 23 / 31 | **25 / 31** |
| 같은 표본, 틀린 것을 **보며 고친 뒤** | | | 25 / 29 · 30 / 31 |
| 79절의 다른 표본(앱 8개, 답 60개), 보며 고친 뒤 | 20 / 30 · 9 / 30 | 21 / 30 · 11 / 30 | 28 / 30 · 24 / 30 |
| Go 저장소 10곳(주소 2,490곳)에서 검토할 주소 | 811 | 665 | 656 (④ 보다 새로 2 · 빠짐 11) |
| 실제 앱 9종 가운데 권고가 나온 8종: 권고에 실린 주소 63곳 가운데 올린 것 | 57 (P1 · P2 는 51) | 57 (P1 · P2 는 51) | 57 (P1 · P2 는 51) |
| 〃 그 밖의 주소 가운데 올린 것 | 755 / 2,482 (30%) | 754 / 2,482 (30%) | 708 / 2,482 (29%) |
| 회귀 벤치 12종 | 점수 그대로 | 점수 그대로 | 점수 그대로 (후보 7,068개가 ④ 와 하나도 다르지 않음) |
| 인가 CVE 7건 | 7 | 7 | 7 (어떻게 확인했는지는 아래) |

- "보며 고친 뒤" 의 점수는 그 표본을 보며 고친 것이라 실력이 아니다. **처음 보는 코드에서의 실력은 첫 점수다: 열린 주소 셋 가운데 둘, 막힌 주소 다섯 가운데 넷.**
- Go 에서 ④ 와 달라진 13곳(새로 2 · 빠짐 11)은 모두 원래 코드와 맞춰 보았다. 앱 9종에서는 권고에 실린 주소가 그대로이고, 줄어든 46곳은 모두 아무것도 고르지 않는 기능에 "옆 기능에는 확인이 있다" 만 붙어 있던 곳이다.
- **매번 같은 결과**: 앱 하나를 난수 씨앗과 일꾼 수를 바꿔 세 번 처음부터 돌렸다. 후보 · 낮은 후보 · 인가 목록 · 발견 · 진입점 · 못 읽은 곳 파일이 글자까지 같다.
- 무엇을 어느 판으로 확인했나
  - 전체 시험 154개: 마지막 판, 실패 0.
  - 벤치 12종: 마지막에서 몇 가지 고치기 전 판으로 처음부터 돌려 점수와 후보 7,068개가 ④ 와 하나도 다르지 않았다. 그 뒤에 고친 것(새로 만들 때만 쓰는 값, 옆 기능)은 저장해 둔 그래프를 두 판으로 판정해 견주었다: 벤치 10,383곳 · Go 2,510곳 · 라라벨과 장고 500곳 · 앱 2,967곳 가운데 15곳에서 "옆 기능" 한 줄이 달라졌고, 그 가운데 10곳은 보기로 드는 주소만 바뀌었다. 나머지 5곳은 코드와 맞춰 보았다: 조용해진 둘은 맞다. 말이 돌아온 셋(모두 Go)은 서비스 안에서 이미 내 것 가운데서 고르고 있어 없어도 되는 말이다. 약한 까닭이라 뒤쪽 목록에 들어가고, 이것까지 빼면 라라벨의 진짜 구멍도 함께 조용해져서 그대로 두었다.
  - 인가 CVE: 다섯은 마지막 판으로, 하나는 그 앞판으로 처음부터 돌려 모두 맞혔다. 저장소가 가장 큰 하나는 돌리던 중 메모리가 모자라 멈춰서, 이 판이 만들어 둔 그래프를 판정해 정답 파일의 까닭이 ④ 와 똑같음을 보았다.
- 시험: `passby_test` (열린 주소 300곳 · 막히는 주소 346곳). 새 표본은 `detail_samples.py`(앱 서른여섯 개) · `parcel_samples.py`(앱 다섯 개)에 있다.

### 마지막 확인이 찾아낸 것

규칙을 다 적고 나서 **목록에서 빠진 주소를 원래 코드와 하나씩 맞춰 보다가** 나왔다. 점수만 보았으면 지나갔을 것들이다.

| 무엇이 | 어디서 |
|---|---|
| 앞에서 확인한 번호에 "묶였다" 고 보는 새 규칙이 `FirstOrCreate` 까지 묶은 것으로 쳐서, 내 봇을 **아무 채널에나** 넣는 주소가 조용해졌다 | Go 저장소에서 빠진 12곳을 읽다가 |
| 위를 고치며 지은 표본에서, 미들웨어가 `db.First(&d, &Drone{ID: …})` 로 바로 찾거나 조건에 로그인한 사람을 함께 넣어 찾으면 그 기록을 알아보지 못해 헛질문을 했다 | 표본 다섯 언어 |
| `defaults={"owner": me}` 처럼 새로 만들 때만 쓰는 값에 든 "나" 를 조건으로 세고 있었다. ④ 에도 있던 구멍이다 | 위의 표본을 넓히다가 |
| `authHandlers.POST(req)` 가 이름만 같은 다른 라우트의 `POST` 로 이어져서, 로그인 처리 주소에 왓츠앱 메시지 코드가 딸려 왔다 | 앱 9종에서 새로 나온 주소를 읽다가 |
| 바로 위의 "옆 기능" 규칙이 처음에는 `{shelf}` 를 고르는 것으로 알아보지 못해서, 모델을 주소로 받는 라라벨의 **진짜 구멍**(남의 것을 고치는 `PUT /shelves/{shelf}`)이 조용해졌다 | 라라벨 저장소에서 표시가 달라진 세 줄을 읽다가 |
| 로그인이 필요 없는 주소에서 "옆 기능에는 확인이 있다" 까지 빼 버려서 벤치의 8곳이 2순위에서 3순위로 내려갔다 | 벤치의 후보를 하나씩 견주다가 |

### 읽지 못하는 것

- 데이터베이스가 스스로 거르는 것(행 단위 보안), Prisma 의 `$extends` 로 끼운 조건, Hibernate 의 `@Filter`, MediatR 의 `IPipelineBehavior` 에 모아 둔 확인
- 스프링 시큐리티 설정에서 주소마다 적은 주인 확인, 레일스 라우트의 제약 객체
- 세션이 한 번도 넣지 않는 칸으로 거르는 조건, 모두에게 예라고 하는 정책, 다른 것을 묻는 정책(형광펜의 주인이 아니라 같은 책을 가졌는지)
- `내 것이거나 대리인 칸이 비어 있지 않으면` 처럼 옆 조건이 늘 참이 되는 것, `||` 뒤에서 기다리지 않은 약속을 묻는 것, CASL 에 기록이 아니라 클래스를 넘겨 묻는 것

## 81. 고친 코드에서도 계속 묻는 것 (2026-12-31 ~ 2027-01-02)

공개된 취약점(CVE)에는 취약한 판과 고친 판이 있다. 고친 판의 **같은 자리에 같은 종류의 후보가 또 나오면** 셋 가운데 하나다.

1. 우연히 겹쳤다. 후보가 가리킨 것은 그 취약점이 아니라 같은 파일의 다른 일이다.
2. **더해진 확인을 분석기가 읽지 못했다.** 고칠 수 있는 오탐이다.
3. 고친 뒤에도 위험이 남아 있거나, 이 도구가 일부러 남겨 묻는 것이다.

2번을 찾아 고쳤다. 오탐을 가장 바로 보는 방법이다. 막는 코드가 어떤 모양인지를 우리가 상상하지 않고, 실제로 고친 사람들이 적은 것을 보기 때문이다.

### 어떻게 쟀나

- 전에 맞힌 CVE 165건은 두 판을 모두, 전에 놓친 로그인 · 인가 CVE 39건은 취약한 판만, 모두 369번 처음부터 분석했다. 기준은 80절의 ⑤ (`4df1edbf`) 다.
- **과적합을 막으려고 세트를 반으로 나눴다.** 까닭은 세트 2 · 3 · 8 · 9 에서만 읽었다. 세트 4 · 5 · 6 · 7 은 고치는 동안 열어 보지 않고, 다 고친 뒤에 수만 셌다. 앞서 이미 들여다본 다섯 건(`CVE-2026-112942` · `CVE-2026-43954` · `CVE-2026-8274` · `CVE-2026-15529` · `CVE-2026-141553`)은 처음 보는 쪽의 수에서 뺀다. **수를 센 뒤에는 이쪽도 열어 보았다**(사라진 자리를 읽느라). 같은 방법으로 다시 재려면 새 CVE 세트가 있어야 한다.
- 고친 것마다 막은 코드와 **확인을 하나 빠뜨린 쌍둥이**를 새로 지어 함께 시험했다. 막은 것을 알아보게 되면서 안 막은 것까지 조용해지면 안 되기 때문이다.

### 값을 확인하는 코드에서 읽지 못하던 모양

| 무엇을 | 보기 |
|---|---|
| **값을 보냈을 때만 확인한다** | `if (StringUtils.isNotBlank(u) && !ok(u)) return` · `if (u) { if (!ok(u)) return; }` 다음의 `u` 는 비었거나 확인한 것이다. 일곱 언어 모두에서 읽지 못하고 있었다. `if (strict && !ok(u))` 는 여전히 확인이 아니다 |
| **두 갈래가 저마다 확인한다** | `if (wide) { if (!inB(p)) return; } else { if (!inA(p)) return; }` |
| **이름을 풀어 나온 주소를 모두 본다** | `for ip in getaddrinfo(host): if ip.is_private: raise` · `addrs.some((a) => isPrivate(a.address))` · 자바의 `InetAddress.getAllByName` 과 스트림 · Go 의 `slices.ContainsFunc` · PHP 의 `dns_get_record`. 하나라도 건너뛰면(`continue`) 확인이 아니다 |
| **폴더 밖으로 나갔는지를 다르게 묻는다** | `path.relative(BASE, p).startsWith("..")` · `BASE in p.parents` · `os.path.commonpath([p, BASE]) == BASE` · `p.relative_to(BASE)` · `path.dirname(p) !== DIR` · 확인하는 자리에서 바로 푼 `f.getCanonicalPath().startsWith(BASE)` |
| **만든 다음에 확인한다** | `const f = path.resolve(DIR, id); if (!inside(f)) throw …; read(f)`. 만들기만 한 줄은 아직 아무것도 열지 않는다. 확인하기 전에 한 번이라도 쓰면 그대로 묻는다 |
| **마지막 조각이나 확장자만 쓴다** | `Path(name).suffix` · `name.split("/").pop()` · `filepath.Ext(name)` · `pathinfo($name, PATHINFO_EXTENSION)`. 조각을 `/` 로만 자르면 윈도에서는 `\` 가 남는다는 것까지 본다 |
| **따옴표를 바꿔 적는다** | 우리 함수가 `'` 를 `''` 로 바꾸고 바로 그 따옴표 안에 놓았으면 벗어날 수 없다. MySQL 은 `\'` 도 따옴표로 읽으므로 `\` 까지 바꿔야 한다. 따옴표 없이 놓았거나 다른 따옴표 안이면 그대로 묻는다 |
| **우리 도메인 안의 한 마디만 고른다** | `https://s3.${region}.amazonaws.com` 의 `region` 에 `/` · `:` · `@` 가 들지 못하면 서버는 그 도메인 안이다 |
| **답을 받아 두면서 확인한다** | `const addresses = await checkUrl(url)` 도 어긋나면 던지는 함수를 지나온 것이다 |
| **확인을 다른 함수에 한 번 더 맡긴다** | `isValidEndpoint(u)` 가 `isOurHost(host, "example.org")` 를 부르고 견주는 일은 그 안에서 한다 |
| **이름 꼴을 묻는다** | `/` 와 `.` 을 모두 허락해도 `^[\w-]+(/[\w-]+)*\.json$` 으로는 `..` 를 만들 수 없다. 글자 묶음이 아니라 꼴 전체로 만들 수 있는 글을 따져 본다(`redos.wander`) |
| C 의 길이와 빗금 | `if (strlen(s) >= sizeof buf) return` 다음의 `strcpy` · `if (strchr(name, '/')) die()` 다음의 `open` |
| 원형이 없는 객체 | `Object.create(null)` 에 담는 것은 원형을 더럽히지 않는다. 세 겹째부터는 안쪽 객체의 원형이 나오므로 그대로 묻는다 |
| **시험 코드만 확인 없이 부른다** | 서비스가 부르는 길이 모두 확인을 거치면, 시험이나 예제가 바로 부르는 길 때문에 묻지 않는다(`trace.Tracer._served`). 시험이 부르는 바로 그 함수를 서비스의 길도 지나가고, 길을 끝까지 다 보았을 때만이다. 부르는 것이 시험뿐이거나 서비스의 길에서 값이 어디서 왔는지 못 찾았으면 전과 같이 적는다 |

### 라이브러리가 막아 주는 것 (`analyzer/code/shields.py`)

- Jinja 의 `SandboxedEnvironment` 로 만든 틀, `gql` 의 `client.execute(gql(…))` (DB 가 아니다)
- 안쪽 주소로 못 가게 하는 통로: Symfony 의 `NoPrivateNetworkHttpClient`, Node 의 `request-filtering-agent` · `ssrf-req-filter` · `got-ssrf`
- Jupyter 의 `APIHandler` 는 JSON 으로 답한다. `self.finish(json.dumps(…))` 가 화면에 그려지지 않는다
- `await self._session.delete(item)` 은 요청이 아니라 데이터베이스의 일이다. 이름은 둘 다 `session` 이라, 파일이 SQLAlchemy 를 들여오고 요청 라이브러리(`requests` · `httpx` · `aiohttp` 따위)는 들여오지 않을 때만 그렇게 본다. FastAPI 로 만든 서비스 하나에서 지우는 줄 일곱 곳이 모두 P1 SSRF 로 올라 있었다
- `QueryBuilder` · `EntityManager` · `*gorm.DB` 처럼 조회를 짜는 도구를 인자로 받은 것은 보낸 값이 아니다

### 로그인 · 역할 · 주인

- **Jenkins**: 주소에 적힌 항목의 권한을 보는 것(`@AncestorInPath Item item` 과 `item.hasPermission(Item.CONFIGURE)`)은 그 기록에 대한 확인이다. `Item.READ` 만 보면 아니다. `Jenkins.get().checkPermission(ADMINISTER);` 처럼 문장 하나로 막는 것도 읽는다. **`if (item != null && !item.hasPermission(…)) return` 뿐이면 확인이 아니다**: 항목 없이 부르는 주소(`/descriptorByName/…`)로는 그냥 지나간다. 읽기 규칙을 넣은 뒤 함정을 지어 보다가 찾은 구멍이다.
- **장고**: 데코레이터 안에서 관리자만 건너뛰는 겹친 확인을 두 길로 나눠 읽는다. 관리자만 지나가는 데코레이터는 역할 확인이다. `Membership.objects.filter(user=request.user, org=kwargs["org_id"], role__in=roles).exists()` 처럼 역할까지 함께 묻는 것은 역할이 아니라 그 단체의 회원인지 보는 것이다. `@method_decorator(X, name="post")` 는 그 메서드에만 건다. `**kwargs` 로 받는 값은 본문이 아니라 주소에서 왔다. 거꾸로 **이름에 staff 가 들어도** 몸이 `if not user.is_authenticated and not user.is_staff: return 403` 이면 로그인만 하면 지나가므로 역할로 치지 않는다(전에도 있던 구멍).
- **아무 단체에서나 관리자면 지나가는 확인은 관리자 확인이 아니다** (`analyzer/code/anyteam.py`): `Membership.exists?(user_id: me.id, role: "admin")` · `member.findFirst({ where: { userId, role: { in: roles } } })`. 단체를 하나 만들면 누구나 그 단체의 관리자다. Node · Laravel 에는 전부터 있던 구멍이고, Rails 는 이번에 관리자만 지나가는 데코레이터를 읽기 시작하면서 생길 뻔했다. 단체를 고르는 칸(`org_id` 따위)이 하나라도 있으면 이 얘기가 아니다.
- **새로 만든 목록에 담는 것은 자료를 바꾸는 것이 아니다**: `model = new ListBoxModel(); model.add(…)`. `verifyConnection()` 처럼 상태를 바꾸지 않는 이름도 뺐다.
- **확인이 아닌데 확인으로 세던 것도 뺐다**: `"isAdmin": user.is_superuser` 처럼 화면에 넘기기만 하는 역할, `getattr(request.user, "id", None)`, 내 것 가운데 첫 번째(`user.memberships.first()`)는 보낸 번호와 관계가 없다.
- **앞에서 도는 함수가 주소의 번호로 찾아 담은 사람은 로그인한 사람이 아니다** (`analyzer/code/placed.py`): `c.Set("user", 찾은 사람)` 을 `loadUser` 가 `c.Param("id")` 로 채우면, 그 주소에서 `c.MustGet("user")` 가 있는 것은 로그인을 뜻하지 않는다. Express 의 `req.user` 도 같다.
- **있는지만 보는 것은 주인 확인이 아니다**: 보낸 번호만으로 찾아 놓고 `if (!doc || !req.user) return 403`. 여덟 가지로 적어 보니 80절의 판은 일곱 가지를 주인 확인으로 셌다.
- **줄 모양이 달라도 답이 같다.** 본문을 한 줄에 다 적은 함수(`{ if (!req.user) return …; await db.x.deleteOne({ id }); }`)는 문장마다 나눠 읽는다. 전에는 로그인한 사람의 조건으로 지우는 것으로 읽었다. 거꾸로 `Project.objects.filter(` 다음 줄에 `owner=request.user` 를 적은 것은 한 줄에 적은 것과 같이 읽는다.
- 시험 코드로 `tests.py` 와 `*_test.py` 를 더 알아본다.

### 나를 옆에 적은 것은 확인이 아니다

고친 판에서 새로 묻는 주소 하나를 코드와 맞춰 보다가 나왔다. ⑤ 에도 있던 구멍이고, 이 절에서 고친 것 가운데 가장 크다. **로그인한 사람이 같은 줄이나 같은 함수에 적혀 있으면** 보낸 번호를 그 사람의 것인지 확인했다고 읽는 때가 있었다.

| 무엇이 | 보기 | 지금 |
|---|---|---|
| **찾은 것과 나를 답에 나란히 싣는다** | `render_template("order.html", order=Order.query.get(보낸 번호), user=current_user)` · `Ok(new { order = db.Orders.Find(id), me = User.Identity.Name })` · `mapOf("order" to orders.findById(id), "me" to principal.name)` · tRPC 의 `{ order: await …, me: ctx.session.user.id }` | 묶음에 나란히 적은 값은 저마다 제 글만 본다(`whose.View.sole`). 이름이 확인하는 함수(`canView(order, user)`)의 인자이거나 서로 견주면 전처럼 확인이다 |
| **내 것을 따로 찾는다** | `me = Member.objects.get(user=request.user)` 다음에 `Course.objects.get(pk=보낸 번호)` | 나로 거른 조회가 보낸 번호와 이어져 있는지 본다(`keys.strange`). `course.org.member_set.filter(user=나)` 처럼 찾은 기록에서 이어 부른 조회, `me.org_id` 를 다음 조회에 쓰는 것은 이어진 것이다. 이어졌는지 읽지 못하면 묻는 까닭에서 "번호만 본다" 는 말을 뺀다 |
| Go 에서 결과를 받는 자리 | `db.Where("user_id = ?", uid).First(&me)` | `me` 는 나로 찾은 것이다. `order.TeamID != me.TeamID` 는 확인이다 |
| 파이썬 ORM 의 찾기 | `Order.query.get(id)` · `Order.get(id=…)` · `session.execute(select(Order).where(…))` | 모델에 대고 부른 `get` 도 찾기다. 모델이 아닌 것(`Config.get(…)`)은 아니다. `execute(select(…))` 는 읽기이고 `execute(delete(…))` 는 바꾸기다 |
| 로그인만 보는 표시 | 관리 기능에 단 `@PreAuthorize("isAuthenticated()")` · `#[IsGranted('IS_AUTHENTICATED_FULLY')]` | 역할을 본 것이 아니다. 거꾸로 본문 첫 줄의 `$this->denyAccessUnlessGranted('ROLE_ADMIN')` 은 로그인도 본 것이다 |
| 쓰지 않는 번호 | `def post(self, request, order_id=None)` 이 `order_id` 를 쓰지 않는다 | 한 클래스가 `/orders` 와 `/orders/{번호}` 를 함께 맡아 적기만 한 것이다. 고르는 것이 없으므로 근거로 삼지 않는다 |
| **내 것인지 물어 화면에만 쓴다** | `if (order.owner === 나) mine = true; render({ order, mine })` · `can_edit = task.owner == request.user` · `"by" to if (order.username == 나) "me" else "other"` | 답이 표시를 고를 뿐 아무도 돌려보내지 않으면 확인이 아니다(`whose.View.flaunts`). 견준 결과를 이름에 담아 화면까지 가는 길을 따라가고, 그 이름을 물어 돌려보내는 자리가 하나라도 있으면 확인이다 |

마지막 줄은 뒤집기 쉽다. **내 것일 때만 값을 내주는 것은 막은 것이다**: `mine ? order.memo : null` · `...(mine && { memo: order.memo })` · `if (mine) body.memo = order.memo`. 보여 줄 화면이나 상태 번호, 갈 곳을 고르는 것(`res.render(mine ? "order" : "denied")`)도 그렇다. 표시만 다른 것(`mine ? "나" : order.ownerName`)과 갈라 읽는다(`whose.View._labels`).

이 일곱 가지를 언어와 틀 열 가지, 파이썬 ORM 여섯 가지로 지어 주소 304곳을 만들었다(`tests/apart_test.py`). ⑤ 는 물어야 하는 145곳 가운데 94곳을 놓치고, 막은 159곳 가운데 10곳을 잘못 물었다. 지금은 모두 맞다. 규칙을 정한 뒤에 말투를 바꿔 새로 지은 것으로도 두 번 재 보았다. 32곳(`view()->with()->with()`, `header(나).body(찾은 것)`, 글에 끼워 넣기 따위)에서는 처음에 4곳이, 표시만 하는 것 33곳에서는 처음에 9곳이 틀렸다(⑤ 는 14곳). 셋은 알면서 두고 나머지는 고쳤다. **구멍을 보고 지은 표본이라 실제 서비스에서 놓친 비율이 아니다.** 앞서 분석해 둔 실제 코드의 주소 16,360곳을 다시 판정하면 새로 묻는 것이 12곳, 조용해진 것이 17곳이다.

### 거꾸로, 막지 못하는데 막는다고 하던 것

- **앞부분만 견주는 것은 `..` 을 푼 다음이라야 뜻이 있다.** 자바의 `root.resolve(name).startsWith(root)` 와 파이썬의 `(BASE / name).is_relative_to(BASE)` 는 `..` 을 풀지 않으므로 `../../etc/passwd` 가 지나간다. 전에는 이름에 `resolve` 가 든다고 푼 것으로 보았다. 그 일을 하는 도우미 함수도 풀지 않은 값을 받으면 믿지 않는다.
- **파일을 옮기거나 베낄 때 옮겨 적을 자리(둘째 인자)를 보지 않았다.** `shutil.copy(원본, 갈 곳)` · `os.rename` · PHP 의 `copy` · Go 의 `os.Rename` · C# 의 `File.Move` · 루비의 `FileUtils.mv` 모두 첫째 인자만 따라갔다. 보낸 사람이 갈 곳을 고르면 아무 파일이나 덮어쓴다. `CVE-2026-133968` 은 첫째 인자가 우연히 따라가져서 맞은 것으로 세고 있었고, 확장자를 바르게 읽자 그 우연이 사라지면서 드러났다.
- **일부만 본 확인은 전체를 본 것이 아니다.** 확장자 · 첫 낱말 · 앞 글자 몇 개만 확인하고 값 전체를 쓰는 코드다. `if not allowed_file(name): abort()` 다음의 `open(폴더 + name)` 은 `../../x.png` 로 나간다. 전에는 함수 이름에 `allowed` 가 들었다고 믿었다. 이제 본문이 확장자만 보면 믿지 않는다(`trace._only_ext`). 파일 올리기에서 가장 흔한 모양인데 80절의 판은 여섯 언어로 지은 11곳을 모두 놓쳤다. 확장자 확인을 거친 이름에서 꺼낸 확장자만 새 이름에 붙이는 것(`uuid + "." + name.rsplit(".", 1)[1]`)은 막은 것이다.
- **확인에 걸려서 가는 곳은 확인한 곳이 아니다.** `try { 확인(p) } catch { 읽기(p) }` · `finally { 지우기(p) }`. 걸렸을 때 도는 줄까지 지나온 것으로 세고 있었다(`checks._fell`). 여덟 언어에 모두 있던 구멍이다.
- `copyfileobj` 를 파일 쓰기로 세던 것을 뺐다. 이미 열어 둔 것끼리 옮길 뿐이다.

### 잰 것

| | 80절의 판 (`4df1edbf`) | 지금 |
|---|---|---|
| **읽은 절반** (세트 2 · 3 · 8 · 9 의 CVE 125건): 취약한 판에서 찾은 것 | 110 | 109 |
| 〃 그 가운데 AI 가 보는 목록에 실린 것 | 104 | 104 |
| 〃 두 판을 다 잰 105건 가운데 **고친 판에서도 걸리는 것** | 51 | **42** |
| 〃 그 가운데 AI 가 보는 목록에 실리는 것 | 45 | **36** |
| **열어 보지 않은 절반** (세트 4 · 5 · 6 · 7 의 CVE 74건): 취약한 판에서 찾은 것 | 58 | 58 |
| 〃 그 가운데 AI 가 보는 목록에 실린 것 | 58 | 58 |
| 〃 두 판을 다 잰 54건 가운데 고친 판에서도 걸리는 것 | 31 | **31** |
| 〃 그 가운데 AI 가 보는 목록에 실리는 것 | 31 | **31** |
| CVE 마다 그 저장소 전체에서 나온 후보 수의 합, 읽은 절반 (취약한 판 · 고친 판) | 9,241 · 8,337 | 9,073 · 8,158 |
| 〃 열어 보지 않은 절반 | 3,852 · 2,622 | 3,809 · 2,582 |
| 실제 앱 9종의 후보 | 2,194 | 2,185 |
| 회귀 벤치 12종 | 점수 그대로 | 점수 그대로 |
| 전체 시험 | 154개 | 157개, 실패 0 |

- **나아진 것은 읽은 쪽뿐이다.** 읽은 절반에서는 고친 판에서도 걸리는 것이 51건에서 42건으로(AI 가 보는 목록으로는 45 → 36) 줄었지만, 열어 보지 않은 절반에서는 31건 그대로다. 이번 규칙은 읽은 쪽에서 본 모양을 옮긴 것이어서, 처음 보는 코드의 고친 판에서도 덜 묻게 되었다는 증거는 없다. 그쪽에서 놓친 것도 없다(58 → 58).
- 80절의 판과 견주어 잃은 것은 `CVE-2026-101909` 하나다. 취약점이 아닌 줄(원형이 없는 객체에 담는 줄)이 우연히 같은 자리에 있던 것이고, AI 가 보는 목록에는 전에도 없었다. 새로 찾은 CVE 는 없다.
- 실제 앱 9종에서 빠진 9개(SQL 4 · 명령 실행 3 · 다른 곳으로 보내기 1 · 인가 1)와 벤치 12종에서 달라진 24줄은 모두 원래 코드와 맞춰 보았다.
- 무엇을 어느 판으로 쟀나
  - CVE 369번 · 벤치 12종 · 앱 9종, 모두 390번을 마지막 바로 앞 판으로 처음부터 돌렸다. 실패 0, `[blind]` 0.
  - 그 뒤에 PHP 정규식 읽기를 한 번 더 고쳤다(아래 표의 마지막 줄). PHP 가 든 62번의 코드에서 문자열을 모두 훑어 이 고침으로 읽기가 달라지는 정규식을 찾고, 판정이 달라지는 여섯 번을 마지막 판으로 다시 돌렸다. 달라진 것은 정규식 발견 두 곳과 빠진 항목 한 곳(저마다 두 판에)뿐이고 후보는 하나도 다르지 않다. 나머지에서는 "판정하지 않음" 이 "안전" 이나 "모름" 으로 바뀔 뿐이라 결과가 같다.
  - 전체 시험 157개는 마지막 판으로 돌렸다.
- 같은 저장소를 두 번 돌려 글자까지 같은지는 실제 저장소 6곳으로 보았다(PHP 읽기를 마지막으로 고치기 전 판).
- 아래 "시험" 에 적은 표본의 수는 구멍을 보고 지은 것이라 실력이 아니다.

### 마지막 확인이 찾아낸 것

시험과 벤치를 다 돌리고 **달라진 줄을 하나씩** 맞춰 보다가 나왔다.

맨 끝에는 CVE 가 난 자리만 보지 않고, **80절의 판에는 결과가 있는데 지금은 없는 자리를 모두** 까닭별로 모아 읽었다(390번 돌린 것에서 처음에는 665곳, 구멍을 고친 마지막 측정에서는 648곳. 마지막 측정에서 처음 보인 53곳도 읽었다). 인가 · 논리 후보에서 달라진 155줄도 같이 읽었다. 아래 표의 앞쪽 여덟은 이번에 넣은 규칙이 만든 구멍이라 그대로 두었으면 진짜 결함을 놓쳤을 것이다. 그 가운데 다섯은 CVE 점수 · 벤치 12종 · 시험 157개가 모두 그대로인데도 있었고, 사라진 자리를 읽어서야 보였다.

| 무엇이 | 어디서 |
|---|---|
| **전에 찾던 CVE 둘을 놓쳤다**(`CVE-2026-15529` · `CVE-2026-141553`). 시험이 부르는 길을 무조건 빼니, 예제가 정해 둔 파일을 넘기는 것이나 서비스가 넘기는 값의 출처를 모르는 것까지 "안전한 값만 온다" 가 되었다. 서비스의 길이 모두 **확인을 거쳤을 때만** 빼도록 좁혔다. 앞서 통과한 시험 157개와 벤치 12종은 이것을 잡지 못했고, `kept_test.py` 에 두 모양을 넣었다 | CVE 를 고친 코드로 다시 재다가 |
| 콜백 안의 확인을 읽으려고 넓힌 함수 찾기를 값을 따라가는 데까지 써서, `rows.map((r) => shape(r))` 를 지나면 `rows` 가 어디서 왔는지를 잃었다 | 앱 하나에서 SQL 후보 넷이 까닭 없이 사라진 것을 보고. 저장소 15곳의 51자리가 돌아왔다 |
| `raw.trim()` 처럼 다듬기만 한 것은 같은 값이라고 한 규칙이 `path.extname(p).toLowerCase()` 나 `parts[0].toLowerCase()` 까지 같은 값으로 보았다 | 사라진 자리를 읽다가. 여기서 `allowed_file` 도 나왔다 (위) |
| 확인이 실패해서 가는 `except` 안의 `return False` 까지 확인된 것으로 보아, 그 함수가 아니라고 답해도 안전하다고 했다 | 사라진 자리를 읽다가 |
| 시험이 바로 부르는 길을 빼면서, **서비스는 부르지 않는 공개 함수**까지 뺐다. 라이브러리에서 그 함수의 인자는 가져다 쓰는 쪽이 정한다 | 저장해 둔 그래프 388개를 다시 추적해 80절의 판과 견주다가. 압축 라이브러리의 푸는 함수 8자리(두 판을 합쳐 16) |
| 시험만 부르는 공개 함수가, 시험이 안전한 값을 넘긴다는 까닭으로 사라졌다. 부르는 것이 시험뿐이면 호출자가 없는 함수와 같게 적는다 | 압축 라이브러리의 지우는 함수 넷이 사라진 것을 보고 |
| 확인한 다음에 답만 하는 처리 함수를 "막는다" 로 읽기 시작하면서, 앞 함수가 주소의 번호로 찾아 담은 사람까지 로그인으로 셌다. 자료를 바꾸는 처리 함수에는 전부터 있던 구멍이다 | 전체 시험 156개 가운데 `before_test` 하나 |
| `if 윈도: s = "cmd /c " else: s = "sh -c "` 를 지나면 `s` 는 정해진 글이라고 기록하는데, **바로 다음 줄의 `s += 보낸 값` 을 보지 않았다.** `$s .= "</h4>"` 처럼 덧붙이는 것도 새로 넣은 것으로 읽었다 | OWASP 파이썬 벤치에서 명령 실행 7건, 웹고트 PHP 에서 XSS 1건이 빠진 것을 보고 |
| 데이터베이스 세션의 `delete` 를 서버로 보내는 요청으로 읽었다 (위) | 고친 판에도 남은 SSRF 를 읽다가 |
| 조건을 다음 줄에 적은 찾기를 내 것만 찾는 것으로 읽지 못했다 (위) | 벤치에 새로 생긴 한 줄을 읽다가 |
| 내 것을 따로 찾은 줄이 다른 번호의 주인 확인으로 세어졌고, 그것을 고치다가 답에 나란히 실은 것도 그렇다는 것을 알았다 (위) | `CVE-2026-77419` 의 진짜 구멍이 조용해진 것을 보고 |
| 남의 작업을 그대로 보여 주는 주소가 약한 목록으로 내려갔다. 화면에 넘기기만 하는 `assigned_to` 를 주인 확인으로 세고 있었다. 이것을 고치자 이번에는 내 것일 때만 값을 내주는 코드 여섯 곳을 새로 잘못 물었고, 둘을 가르는 규칙까지 넣었다 (위) | 벤치에서 등급이 내린 한 줄을 읽다가 |
| **PHP 의 정규식 문자열을 자바스크립트처럼 읽고 있었다.** `\d` 가 `d` 가 되고 구분 기호와 `^` 의 자리가 어긋나, `'/^[a-z0-9\_\-\.\/]+$/i'` 처럼 안전한 것을 오래 걸린다고 적었다. CVE 세트의 PHP 저장소 55곳에 적힌 정규식 1,430가지 가운데 184가지를 잘못 위험하다고 하고 60가지를 놓쳤다. 이제 PHP 의 규칙대로 읽는다(`redos.extract_php`). 전부터 있던 것이다 | 정규식 지적 하나가 새로 뜬 까닭을 읽다가 |
| 장고의 `get_context_data(self, **kwargs)` 가 받는 것을 주소의 값으로 읽어 "부모와 자식이 다르다" 고 잘못 말했다 | 등급이 오른 주소 둘을 읽다가 |
| PHP 정규식을 PHP 의 규칙대로 읽게 하면서 `[[:alpha:]]` 같은 POSIX 묶음과 글자 `}` 뒤의 `+` 를 "다루지 않는 문법" 으로 넘겨 판정하지 않았다. 그래서 80절의 판이 (글자를 잘못 읽은 채로나마) 적던 **정말로 느린 패턴 두 곳**이 조용해졌다: 경로를 나누는 `^(?<root>…)(?<path>(.*))$` 와 `^(\{+)(.*)(}+)$`. 줄바꿈이 든 값 2만 글자에 0.5초 · 1.8초가 걸리고 길이가 두 배면 네 배다(같은 꼴을 파이썬으로 쟀다). 이제 POSIX 묶음은 같은 뜻의 글자 묶음으로 옮겨 읽고, 횟수(`{2}`) 뒤의 `+` 만 되돌아가지 않는 반복으로 본다 | 마지막 측정에서 처음 사라진 53곳을 읽다가 (PHP 정규식 45곳 가운데 넷) |

분석기가 코드를 읽다가 실패하면 그 자리를 건너뛰고 `[blind]` 로 적는다. 후보가 없는 것이 안전하다는 뜻이 아니게 되므로 보이는 대로 고친다. 이번에 셋을 고쳤다: 이름이 같은 자바 함수가 셋일 때 콜백에 넘긴 값을 **다른 함수의 인자 자리로** 찾으려던 것(⑤ 에도 있던 것), "둘 가운데 하나는 맞다" 는 기록에 이름이 빠진 것과 부르기에 없는 칸을 읽던 것(이번에 넣은 것).

### 알면서 둔 것

읽은 쪽(세트 2 · 3 · 8 · 9)에서 고친 판에 남은 것을 모두 읽고 넷으로 나눴다. 이제 규칙을 더 넣지 않는다.

- **그 저장소에만 있는 막는 방법.** Yamcs · YesWiki · terragrunt · Stanza · potato · Gradio · es-toolkit · toml-node · jupyter_server · silverstripe · jupyterlab-git · echo · tornado · Froxlor · SunEditor · PyTables 는 저마다 제 이름의 함수와 약속으로 막는다. 규칙으로 만들면 그 저장소에만 맞는다. AI 검토가 코드를 보고 거를 몫이다.
- **고친 뒤에도 따질 것이 남은 것.** `p.indexOf(dir) != 0` 은 구분자가 없어 `/data-old` 도 지나간다(`CVE-2026-59972` · `CVE-2026-123807`). 단체 번호만 확인하고 등록 번호는 그대로 쓰는 주소는 고친 판에도 그대로 있다(`CVE-2026-77419`).
- **우연히 겹친 것.** 같은 함수의 다른 줄이 걸렸을 뿐 그 취약점을 말하는 것이 아니다(`CVE-2026-77318` · `CVE-2026-123816` · `CVE-2026-67316` · `CVE-2026-101909` · `CVE-2026-73088` · `CVE-2026-55451`). AI 가 보는 목록에는 없고 참고 목록에만 있다.
- **읽지 못하는 모양.** 데코레이터에 설정으로 넘긴 함수, 연결할 때마다 도는 Go 의 `Control` 함수와 `safeurl`, 파이썬의 `advocate`, 함수 이름만 넘긴 콜백(`addresses.some(isPrivateIp)`), 두 갈래가 서로 다른 이름을 확인하는 것, `if not (a if deep else b)`, 한 줄에 다 적은 루비 메서드의 주인 확인(묻는다). PHP 정규식 가운데 되돌아가지 않는 반복(`a++` · `a{2}+` · `(?>…)`)이나 뒤집은 POSIX 묶음(`[[:^alpha:]]`)이 든 것, 이어 붙이거나 값을 끼워 만든 것은 판정하지 않는다(조용하다).

놓칠 수 있는 쪽으로 남은 것도 적어 둔다.

- Flask 의 `before_request` 가 **요청에 적힌 값으로** `g.user` 를 채우면 로그인 확인으로 센다.
- `placed` 는 처리 함수가 부르는 도우미까지 따라가지 않는다.
- `get_object_or_404(Post, pk=pk).likes.add(me)` 처럼 찾아서 바로 나를 더하는 한 줄, `send_mail(…, Post.objects.get(pk=pk).title, …, [me.email])` 처럼 받는 사람으로만 나를 적은 줄은 조용하다.
- 확인하기 전에 이미 바꿔 놓고(`execute(update(…))`) 같은 함수에서 `commit()` 하는 것은, 되돌릴 수 있는 묶음으로 보고 묻지 않는다.
- mongoengine 의 `with_id(번호)`.
- `flags.append("mine")` 처럼 목록에 덧붙여 표시만 하는 것은 조용하다. 거꾸로 `if (남의 것이면) order = null` 로 비워서 막은 것은, 같은 파일의 다른 기능에 주인 확인이 여럿이면 여전히 묻는다.
- 올린 묶음 파일을 `shutil.unpack_archive(…)` 로 푸는 코드에서 **파일 이름만** 닦은 것은 조용하다. zip 은 파이썬이 `..` 을 걸러 주고 tar 만 위험하다.
- 이름이 밋밋한 도우미(`def step(p): …`)가 하는 확인은 따라가지 않는다(묻는다). 스위프트의 `do { try 확인(p) } catch { 적기만 }` 다음은 확인한 것으로 본다(조용하다).

### 시험

- `kept_test.py` (막지 못한 줄 295곳 · 막은 줄 236곳), `kept_access_test.py` (막은 주소 20곳 · 확인이 빠진 주소 25곳). 막지 못한 쪽에는 일부러 헷갈리게 지은 것이 많다: 다른 값이 비었는지 묻기, 확인한 뒤에 다른 값을 넣기, 적기만 하고 이어 가기, 예외를 삼키기, 답을 보지 않기. 80절의 판으로 돌리면 531줄 가운데 216줄(놓친 것 55 · 잘못 물은 것 161), 45곳 가운데 13곳이 틀린다.
- `apart_test.py` (물어야 하는 주소 145곳 · 막은 주소 159곳): 위의 "나를 옆에 적은 것".
- `redos_test.py` 에 꼴로 만들 수 있는 글을 따지는 시험과 PHP 정규식 문자열을 읽는 시험 24가지를, `page_guard_test.py` 에 답만 하는 처리 함수를, `callbacks_samples.py` 에 이름이 같은 함수들을 더했다.
