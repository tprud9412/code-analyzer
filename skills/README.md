# 소스코드 정적 분석 스킬 모음

취약점 유형마다 "어떤 이슈가 있을 수 있고, 무엇 위주로 봐야 하고, AI 에게 무엇을 시켜야 하는지" 를 짧게 적은 점검 지시서 모음.
분석기(`ca`)가 규칙으로 가릴 수 없는 부분 — 특히 **검증 로직 자체가 틀린 경우** — 을 사람이나 AI 가 읽을 때 쓴다.

## 왜 필요한가

분석기가 본 적 없는 CVE 세트(cve6, 47건)에서 놓친 것의 대부분은 "검사가 없다" 가 아니라 "검사가 있는데 틀렸다" 였다
(IPv6 변환 주소를 모르는 사설 대역 차단, `//evil.com` 을 통과시키는 로컬 URL 검사, 접두어 단위의 클래스 허용 목록).
이런 함수가 옳은지 틀린지는 값의 의미를 알아야 해서, 규칙으로 판정하면 오탐이 쏟아지거나 아무것도 못 잡는다.

그래서 둘로 나눈다.

1. **위치는 결정적으로 찾는다** — `find_validators.py` 가 검증·차단·허용 판단 함수를 이름으로 찾아 목록을 만든다. 취약점이라고 주장하지 않으므로 오탐이라는 개념이 없다. 목록 크기가 곧 검토 비용이다.
2. **판정은 지시서로 맡긴다** — 목록의 각 함수에 해당 섹션의 `AI 지시` 를 붙여 AI(또는 사람)에게 넘긴다. 지시는 구체적인 입력을 넣어 줄 단위로 따라가게 하므로 "문제없어 보입니다" 식의 답이 나오기 어렵다.

## 구조

```
skills/
  types/<유형>.md      유형별 파일. 섹션 하나가 이슈 하나
  index.json           역색인 (자동 생성)
  INDEX.md             사람이 보는 목차 (자동 생성)
  skilllib.py          형식 파서 · 색인 작성
  build_index.py       색인 생성 / --check 형식·최신 여부 검사
  search.py            검색
  find_validators.py   소스 트리에서 검증 함수 목록 추출
  find_sinks.py        값을 끼워 넣어 만든 SQL·명령·동적 코드·이동 대상 자리 목록 (분석기 후보에 없는 것)
  find_checks.py       줄 모양으로 잡는 판단·설정 자리 (주소 종류 판단, 앞·뒷부분 비교, 허용·차단 목록, 직접 만든 이스케이프,
                       서버 여는 자리, 옵션 뒤에 값을 넣는 인자 목록, XML 파서 설정 …) — find_sinks 가 불러 쓴다
  review_pack.py       볼 함수만 잘라 묶은 검토 팩 (batch_NN.md + 00_GUIDE.md) — AI 에게 저장소 대신 이것을 준다
  REVIEW.md            AI 에게 그대로 주는 두 지시문 (놓친 부분 점검 · 후보 오탐 걸러내기)
```

섹션 형식 (파서가 강제한다):

```
## <파일이름>.<섹션이름> — 제목
> 키워드: … · CWE: … · 분류: … · 규칙: … · 신호: …
- **이슈**: 무엇이 잘못될 수 있는가
- **정적 탐지**: 가능 / 부분만 / 불가 — 분석기가 어디까지 보는가
- **볼 것**: 코드에서 확인할 항목
- **AI 지시**: AI 에게 그대로 줄 지시문
- **오탐 구분**: 문제가 아닌 경우
- **사례**: 실제 권고 (선택)
```

메타데이터 다섯 가지가 각각 역색인이 된다: `키워드`(단어 검색), `CWE`, `분류`(분석기 후보의 `cat`), `규칙`(분석기 규칙 id, `-` 로 끝나면 접두어), `신호`(검증 함수 이름 조각).
검색은 `index.json` 만 읽으므로 섹션이 수천 개가 돼도 파일을 훑지 않는다.

## 쓰는 법

```
python skills/search.py IPv6 사설 대역            # 단어
python skills/search.py --cat SSRF                # 분석기 분류
python skills/search.py --rule java-xxe-dom       # 분석기 규칙 id
python skills/search.py --cwe 601
python skills/search.py --id redirect.local-check --show     # 섹션 본문 출력
python skills/search.py --candidates output/<run>/candidates.json   # 후보마다 볼 섹션 붙이기
python skills/find_validators.py <소스 폴더> [--json] [--out 파일]   # 검증 함수 목록
python skills/find_sinks.py <소스 폴더> --candidates output/<run>/candidates.json   # 위험 동작 자리 목록
python skills/review_pack.py <소스 폴더> --analysis output/<run> --out <팩 폴더>     # 검토 팩 (AI 한 번에 batch 하나)
```

검토 순서: (1) `ca` 후보를 본다 → 후보의 `cat`/`rule` 로 섹션을 찾아 `오탐 구분` 과 `볼 것` 으로 판정.
(2) `find_validators.py` 목록을 본다 → 함수마다 붙은 섹션의 `AI 지시` 를 함수 본문과 함께 AI 에게 준다.
(3) AI 답이 "통과하는 입력이 있다" 면 그 입력으로 실제 확인한다. 답은 가설이지 결론이 아니다.

## 측정 (정직하게)

`find_validators.py` 를 CVE 수정 전 체크아웃에 돌려, 패치된 함수(또는 바로 위 80줄 안의 함수)가 목록에 드는지 셌다.

| 세트 | 목록에 든 CVE | 저장소당 목록 크기 (중앙값 / 최대) |
|---|---|---|
| cve5 (51건) | 5 | 5 / 88 |
| cve3 (51건) | 5 | 4 / 90 |
| cve4 (51건) | 1 | 6 / 67 |
| cve6 (47건) | 9 | 6 / 108 |

- cve6 수치는 부풀려져 있다. `신호` 조각을 고를 때 cve6 에서 놓친 함수 이름을 봤기 때문이다. 신호를 고를 때 보지 않은 세 세트(cve3·4·5)를 합치면 **11/153, 약 7%** 이고 세트마다 2~10% 로 흔들린다. 이쪽이 실제 기대치다.
- cve6 의 9건 중 7건은 분석기가 놓친 것이다(Cloudreve `checkIP`, Dozzle `isBlockedIP`, TYPO3 `sanitizeLocalUrl`, Karaf `resolveClass` 등). 즉 겹치지 않는 곳을 메운다.
- 목록에 들었다는 것은 "사람이 볼 자리에 올랐다" 는 뜻일 뿐이다. AI 가 지시서로 실제 결함을 찾아내는 비율은 **재지 않았다**.
- 이름으로 찾으므로 `handle`, `upload`, `receive` 같은 평범한 이름 안에 든 검증 로직은 못 찾는다. 처음에는 흔한 조각(`validate`, `parse`, `read` …)까지 넣어 26/47 이 나왔지만 저장소당 184개(최대 7,637개)라 쓸 수 없어 뺐다.

## 섹션 추가 규칙

- 한 섹션은 한 이슈. 길어지면 나눈다. 본문은 필드당 한두 문장.
- `AI 지시` 에는 넣어 볼 구체적 입력이나 만들 표를 적는다. "취약한지 확인하라" 는 지시가 아니다.
- `신호` 는 보안 판단 함수에만 붙는 조각만(`isprivateip`, `sanitizelocalurl`). 흔한 동사는 넣지 않는다 — 넣기 전에 `find_validators.py` 를 큰 저장소에 돌려 목록이 얼마나 느는지 본다.
- 고친 뒤 `python skills/build_index.py`, 검사는 `python tests/skills_test.py`.
