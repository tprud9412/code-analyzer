# AI 검증용 데이터 안내

이 폴더는 정적 분석 결과를 **AI 가 이어서 추적/검증할 수 있게** 내보낸 것이다.
정적 분석은 "놓치지 않는 것"이 목표라 후보를 넓게 잡았다. 후보마다 실제 코드를 따라가 판정해야 한다.

## 파일

| 파일 | 내용 |
|---|---|
| `candidates.jsonl` | 검토 대상 1줄 1건. 우선순위(P1~P3), 근거(파일:라인), 확인할 질문, 요청 템플릿, 관련 코드 조각 |
| `entries.jsonl` | 모든 진입점(API)의 인증 근거, 외부 입력, 로그인 사용자 사용, 데이터 접근, 세션 값, 같은 기능의 다른 진입점 비교 |
| `functions.jsonl` | 함수 목록 (id = `repo::file::Class.method@line`) |
| `edges.jsonl` | 호출 관계. type: call(코드 호출) / http(서비스 간) / event(메시지) / mybatis 등, confidence 와 연결 근거(reason) |
| `unresolved.jsonl` | 후보가 여러 개라 연결하지 않은 호출 → 경로가 끊긴 곳 |
| `dropped.jsonl` | 분석 중 후보에서 **빠진** 항목과 사유(stage: sink/trace, reason). 출력류인데 외부 입력을 못 찾은 것, 경로를 못 찾은 것 등 — 정적 분석이 놓쳤을 수 있는 곳 |
| `blindspots.json` | 분석이 못 본 곳: 지원 안 되는 언어 파일, 건너뛴 파일, 대상을 못 찾은 HTTP 호출/라우트, 라우팅 안 된 진입점 |

## 후보 종류 (`type`)

| type | 코드가 한 일 | AI 가 확인할 것 |
|---|---|---|
| INJECTION | sink(SQL/명령/경로/SSRF/역직렬화 등)에서 역추적한 경로와 판정 | 경로의 각 엣지가 실제 호출인지, 중간 검증이 우회 가능한지 |
| TEMPLATE | 템플릿의 이스케이프 없는 출력, 동적 평가 | 출력 값이 사용자 입력에서 오는지 |
| AUTHZ | **모든 진입점**의 인증 근거·외부 입력·로그인 사용자 사용·데이터 접근 사실 | 인증 강제 여부, 역할 검사, 식별자 조작 시 남의 데이터 접근(IDOR), 다른 진입점과 보호 차이 |
| MASS_ASSIGN | 요청 객체 전체 바인딩 → 복사/저장 경로, DTO 필드, 프론트가 보내는 필드와 차이 | 추가 필드가 실제 저장되는지, 서버가 덮어쓰는지 |
| CLIENT_STATE | 요청 값(verified/step/status 등)으로 분기하는 코드 | 값 조작으로 앞 단계를 건너뛸 수 있는지 |
| STATE_SKIP | 상태 변경(결제/승인/환불 등) 전에 상태/세션 확인이 안 보이는 진입점 | 선행 단계 없이 호출 가능한지 (깊은 호출/다른 레포 포함) |
| STATE_FLOW | 세션 값으로 이어지는 앞/뒤 단계 | 뒷 단계가 값 없음을 모든 분기에서 거부하는지, 재사용 가능한지 |

`priority` 는 정렬용일 뿐이다. P3 도 버리지 말고, 시간이 허락하는 만큼 확인한다.

## 결과 돌려주기 (`verdicts.jsonl`)

한 줄에 하나로 저장하고 `python skills/save_review.py verdicts.jsonl --src <소스 폴더> --analysis <결과 폴더>` 를 부르면 대시보드 "AI 분석 기록" 에 바로 남는다.
호출 관계 보정(`corrections`)까지 반영하려면 대시보드 "설정" → "판정 파일 넣기" 를 쓴다.

```json
{"key": "후보 key", "verdict": "CONFIRMED", "confidence": "high",
 "summary": "쉬운 말 두세 문장 (코드 위치·함수 이름 없이)", "reason": "자세한 근거",
 "access": {"menu": "주문 관리 > 주문 목록", "url": "/order/list", "action": "취소를 누른다"},
 "request": "POST /api/orders/1/cancel HTTP/1.1\nHost: {{HOST}}\nCookie: JSESSIONID={{SESSION}}\n…",
 "evidence": [{"repo": "grp/x", "file": "src/A.java", "line": 10, "note": "조건에 사용자 id 없음"}],
 "corrections": [{"op": "add_edge", "src": "grp/x::src/A.java::A.run", "dst": "grp/x::src/B.java::B.exec",
                  "reason": "리플렉션 호출", "file": "src/A.java", "line": 42}],
 "by": "my-ai"}
```

- verdict: `CONFIRMED`(취약 확인) / `LIKELY`(가능성 높음) / `NEEDS_DYNAMIC`(동적 확인 필요) / `FALSE_POSITIVE`(취약 아님) / `UNSURE`(보류)
- summary 는 처음 보는 담당자가 읽는 글이다. 코드 위치는 `evidence`(또는 `locations`)에만 적는다. `access`·`request` 는 후보에 이미 있는 `access`·`request_template` 을 확인해서 쓴다.
  자세한 규칙: `python skills/save_review.py --rules`
- corrections: 호출 관계 보정 제안. `add_edge` / `remove_edge` (src, dst) / `add_entry` (fid, method, path).
  함수는 `repo::file::Class.method` (끝의 `@line` 생략 가능) 로 지정한다.
  대시보드에서 **승인한 보정만** 다음 분석부터 그래프에 반영된다 → 경로/판정이 다시 계산된다.

## 권장 작업 순서

1. `blindspots.json` 으로 분석이 못 본 레포/파일을 먼저 확인 (여기 있는 곳은 후보가 없을 수 있음)
2. `candidates.jsonl` 을 P1 부터: 후보의 `evidence`, `snippets` → 실제 파일을 열어 앞뒤 흐름 확인
3. 호출 관계는 `edges.jsonl` 로 따라가고, 끊긴 곳은 `unresolved.jsonl` 과 소스 검색으로 이어 붙인다
4. 판정과 보정을 `verdicts.jsonl` 로 정리해서 `save_review.py` 로 남기기
5. 시간이 남으면 `dropped.jsonl` 에서 위험도 높은 유형(CMDI/SQLI/CODE/PATH 등)의 '경로를 찾지 못함' 항목을 소스로 확인 — 끊긴 호출 때문에 놓친 것이면 보정으로 연결
6. 보정을 승인하고 다시 분석 → 새로 이어진 경로에서 생긴 후보를 다시 확인

## 주의

이 데이터에는 내부 소스 코드 일부가 포함되어 있다. 외부 서비스에 올리지 말고 사내 승인된 AI 에서만 사용한다.
