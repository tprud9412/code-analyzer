# code-analyzer

여러 레포로 나뉜 서비스의 소스를 정적 분석해서
**위험 함수(sink) → 호출 체인 역추적 → 진입점 → 게이트웨이/Ingress → 외부** 경로를
단계마다 근거(파일:라인, 코드, 연결 이유, 신뢰도)와 함께 보여주는 도구. LLM 을 사용하지 않는다.

지원 언어: Java, PHP, Python, TypeScript, JavaScript (Node)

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

- `~/work/repos` 는 **레포 폴더들이 들어 있는 상위 폴더**다. 폴더 없이 `sh run.sh` 만 실행하면 화면의 "분석 실행" 탭에서 고를 수 있다 (홈 폴더부터 탐색).
- 실행하면 기본 브라우저가 열린다. 안 열리면 터미널에 찍힌 `http://127.0.0.1:8800/?t=...` 주소를 그대로 연다. 토큰이 포함된 주소여야 접속된다.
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

**문제가 있을 때 보낼 것**: 터미널의 `[coverage]` 줄, 해석률 탭에서 해석률이 낮은 레포 몇 개와 "자주 놓친 이름", 대시보드 오류 메시지.
소스 코드나 report.html 자체는 보내지 않는다.

Windows 에서는 `.\install.ps1` 으로 설치하고 `.\run.ps1 D:\work\repos` 로 실행한다.

## 설치 (오프라인)

필요한 Python 패키지는 전부 `vendor/wheels/`에 들어 있다 (macOS arm64·Intel / Linux x86_64 / Windows, Python 3.10~3.14).
웹 화면도 시각화 라이브러리를 내장하고 있어 외부 리소스를 불러오지 않는다.

```bash
sh install.sh                                   # macOS / Linux
.venv/bin/python tests/e2e.py                   # 통합 테스트 (모두 OK 면 정상)
.venv/bin/python tests/rules_test.py            # 룰 단위 테스트
```
```powershell
.\install.ps1                                   # Windows
.\.venv\Scripts\python.exe tests\e2e.py
```

## 사용법

### 1) 웹 대시보드 (권장)

```bash
sh run.sh                     # 브라우저가 열림 → "분석 실행" 탭에서 폴더 지정
sh run.sh ~/work/repos        # 시작하면서 바로 분석
# 같은 동작: .venv/bin/python cli.py serve ~/work/repos
```

- `127.0.0.1` 에만 바인딩되고, 콘솔에 출력되는 토큰 URL 로 접속해야 한다 (다른 PC/다른 사이트에서 접근 불가).
- 분석 결과는 `output/runs/<id>/`에 저장되고, "지난 분석"에서 다시 불러올 수 있다.
- 파싱 결과는 `output/cache/`에 레포별로 캐시된다 (git 커밋 또는 파일 변경 기준). 바뀐 레포만 다시 파싱한다.

| 탭 | 하는 일 |
|---|---|
| 분석 실행 | 폴더 탐색 → 인식된 레포 미리보기 → 분석, 진행 로그, 지난 분석 불러오기 |
| 취약점 경로 | 점수순 목록 (판정/유형/인증/신뢰도/레포 필터). `외부 → 라우트 → 진입점 → … → SINK` 체인 + 그래프 + 근거 코드 |
| 탐색 · 소스 | 함수·URL·파일·코드 문자열 통합 검색. 호출자/피호출자 깊이 조절 그래프. 소스 보기에서 호출 줄 클릭 → 대상 함수로 이동(다른 레포 포함), **아무 줄이나 "이 줄 역추적"** |
| 서비스 맵 | 레포 단위 라우팅 / HTTP / 메시지 연결. **시스템별 묶음**, 독립 레포, **대상 미확인 라우트**와 aliases.yml 초안 |
| 진입점 · 인증 | 모든 엔드포인트의 외부 노출 + 인증 판정 + 근거 |
| 룰 후보 | 래퍼 함수 후보와 바로 붙여넣을 룰 YAML |
| 해석률 | 레포/언어별 호출 해석률과 근거 종류, 자주 놓친 이름 |
| 미해결 호출 | 후보가 많아 연결하지 않은 호출 (룰 보강 대상) |

### 2) 명령행

```bash
.venv/bin/python cli.py analyze ~/work/repos            # → output/report.html (오프라인 단일 파일, 대시보드와 같은 화면)
.venv/bin/python cli.py analyze ~/work/repos --only "order|user"
.venv/bin/python cli.py trace --root ~/work/repos grp/order/src/main/java/x/OrderDao.java:42
.venv/bin/python cli.py fetch --gitlab https://gitlab.example.com --group my-group   # GITLAB_TOKEN 환경변수 필요
```

레포 인식: `.git` 이 있거나 빌드 파일(pom.xml, package.json, composer.json, requirements.txt …)이 있는 폴더,
그리고 그 형제 폴더(SQL 만 있는 레포, 설정만 있는 레포 등). zip 으로 받은 폴더도 된다.
레포 하나가 아니라 **레포들이 들어 있는 상위 폴더**를 지정한다.

## 별도 레포로 나뉜 구성 (게이트웨이, 배포 설정, 별개 시스템)

- **게이트웨이/nginx/Ingress 가 별도 레포**여도 된다. 모든 레포에서 라우팅 설정을 찾고, 라우트 대상 이름을 서비스 레포에 연결한다.
  연결 근거: 레포 이름, `spring.application.name`, package.json 이름, k8s Service/Deployment 이름, helm 차트 이름, 컨테이너 이미지 이름.
- **Java 코드로 정의한 게이트웨이 라우트**(`RouteLocatorBuilder` 의 `.route(r -> r.path(..).filters(f -> f.stripPrefix(n)).uri(..))`)도 읽는다.
- **배포 설정 레포**(k8s 매니페스트, helm values, docker-compose)의 워크로드 환경변수는 해당 서비스 레포의 설정값으로 합쳐진다.
  서비스 코드의 `${X}`, `process.env.X`, `@Value("${x}")` 가 다른 레포에 정의된 URL 로 해석된다.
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

**인증 판정**: 인증 필요 / 인증 추정 / 인증 없음(명시적 공개) / 인증 미확인 — 근거 위치와 코드를 함께 표시하고 점수에 반영한다.

| 근거 | 예 |
|---|---|
| 어노테이션/데코레이터 | `@PreAuthorize`, `@Secured`, `@RolesAllowed`, `@PermitAll`, NestJS `@UseGuards`, `@login_required`, FastAPI `Depends(get_current_user)`, DRF `permission_classes` |
| 보안 설정 경로 규칙 | Spring Security `requestMatchers(..).permitAll()` / `anyRequest().authenticated()`, `<intercept-url>`, `security="none"` |
| 필터/인터셉터 | `addInterceptor(..).addPathPatterns/excludePathPatterns`, `<mvc:interceptor>`, web.xml 인증 필터 |
| 미들웨어 | Express 라우트 미들웨어, `router.use(auth)`, Laravel `->middleware('auth')`, 그룹, 생성자 |
| 게이트웨이 | SCG 필터/default-filters, Kong jwt/key-auth/oauth2 플러그인, nginx `auth_request`/`auth_basic` |
| 추정 | 인증 관련 상위 클래스, 생성자 세션 검사, 레거시 PHP 세션 체크 include |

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

**해석률 리포트** (`해석률` 탭, `output/coverage.csv`): 레포·언어별로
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
- **기타 sink**: 명령 실행, eval/템플릿, 리플렉션/동적 로딩, SSRF, 파일 경로, include, 역직렬화, 리다이렉트, 직접 출력 XSS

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

"룰 후보" 탭에 나오는 YAML 을 그대로 붙여넣어도 된다.

## 알려진 한계

- Express `app.use('/prefix', router)` 마운트 prefix 는 경로에 합치지 않음
- 필드를 거쳐 흐르는 값(this.x)은 도달성만 추적 (신뢰도 low)
- 리플렉션·완전 동적 URL·DB 에서 읽은 설정은 연결 불가 → "끊긴 체인"으로 표시
- 인증은 정적 근거만 본다. 런타임에만 정해지는 정책(외부 IAM, 동적 ACL)은 "미확인"으로 남는다
- 호출 해석: 제네릭 타입 인자(`List<User>` 의 원소), 오버로딩 구분(같은 이름은 모두 연결), `@Qualifier` 로 구현체 선택,
  동적 언어에서 타입 힌트 없는 반환값은 정밀하게 못 본다
- 값 흐름: 컬렉션/객체 필드를 거치는 흐름, 별칭 분석은 근사치 (놓치기보다 과잉 보고 쪽)

## 주의

- `repos/`, `output/`은 커밋 금지 (`.gitignore`). report.html 과 대시보드에는 분석 대상 코드가 들어 있다.
- 문제 보고 시에는 에러 메시지와 마스킹한 일부만 공유한다.
