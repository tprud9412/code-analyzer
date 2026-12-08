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
