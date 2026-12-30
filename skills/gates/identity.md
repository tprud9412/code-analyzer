# 신원을 넘겨받는 자리 (스택과 상관없이)
> 확장자: *
> 신호: X-User, X-Member, X-Role, X-Auth-User, X-Account, X-Remote-User, X-Forwarded-User, X-Forwarded-For, getRemoteAddr, remote_addr, REMOTE_ADDR, req.ip, /internal
> 층: 6
> 순서: 이 값을 누가 채웠나 → 손님이 직접 보낼 수 있나 → 앞단이 지우나

## identity.header — 헤더에 적힌 사용자를 믿는다
> 신호: X-User, X-Member, X-Role, X-Auth-User, X-Account, X-Remote-User, X-Forwarded-User, X-Employee, X-Login
- **확인**: 이 헤더를 채우는 코드를 앞단에서 찾는다. 이 주소로 오는 **모든 길**에서 손님이 보낸 같은 이름의 헤더를 지우거나 덮어쓰는지 본다.
- **뚫림**: 채우는 코드를 못 찾았거나, 일부 길에서는 덮어쓰지 않거나, 서비스가 앞단 없이 불린다. 헤더에 남의 번호를 적으면 그 사람이 된다.
- **막힘**: 모든 길에서 덮어쓰고 서비스는 밖에서 직접 닿지 않는다. 또는 서비스가 서명된 토큰을 스스로 확인한다.

## identity.client-ip — 접속 주소로 내부 사람을 가린다
> 신호: getRemoteAddr, remote_addr, REMOTE_ADDR, req.ip, X-Forwarded-For, X-Real-IP, request.client.host, RemoteIpAddress
- **확인**: 어떤 값을 비교하는지 본다. 앞단 뒤에서는 `getRemoteAddr()` 이 **앞단의 주소**다.
- **뚫림**: 앞단이 같은 서버라 늘 `127.0.0.1` 이고 그 주소를 허용한다. 또는 `X-Forwarded-For` 의 첫 번째 값을 비교한다(손님이 적은 값).
- **막힘**: 앞단이 덮어쓴 값만 읽고, 앞단을 거치지 않고는 닿지 않는다.

## identity.internal-path — 내부용이라 확인을 안 한 주소
> 신호: /internal, /private, /batch, /callback, /system, permitAll
- **확인**: 밖에서 이 주소로 오는 길을 찾는다. 넓은 라우트(`/**`, `path: /`, `location /`)가 이 주소를 포함하는지 본다.
- **뚫림**: 넓은 라우트가 그대로 넘겨준다. 앞단에서 이 주소를 막는 줄이 없다.
- **막힘**: 밖으로 연 주소 목록에 없거나 앞단이 막는다. 서비스끼리 쓰는 비밀값을 확인한다.

## identity.empty-secret — 비밀값이 비어 있으면 통과한다
> 신호: API_KEY, api_key, apiKey, internal-token, INTERNAL_TOKEN, X-Api-Key, x-api-key, WEBHOOK_SECRET, internalToken
- **확인**: 비교하는 비밀값이 어디서 오는지, 설정이 없을 때 무엇이 되는지 본다. 기본값(`${KEY:}`, `os.getenv("KEY", "")`)도 본다.
- **뚫림**: 설정이 없으면 빈 글자끼리 비교해 같다고 한다. `if (key && ...)` 라서 설정이 없으면 검사를 건너뛴다. 기본값이 코드에 적혀 있다.
- **막힘**: 비어 있으면 시작하지 않거나 거절한다.

## identity.body-user — 요청이 보낸 사용자 번호를 쓴다
> 신호: userId, user_id, memberId, memberNo, ownerId, accountId
- **확인**: 이 처리에서 쓰는 사용자 번호가 세션·토큰에서 온 것인지, 주소·본문·쿼리에서 온 것인지 적는다. 주인을 비교하는 줄이 있으면 양쪽 값이 각각 어디서 왔는지 부르는 쪽까지 올라가 적는다. 이름이 `requestUserId`, `currentUserId` 여도 본문·쿼리에서 받았으면 요청이 보낸 값이다. 자바의 `dto.getUserId()` 는 요청이 적은 번호, `order.getUserId()` 는 그 주문의 주인이고, 로그인한 사람은 `SecurityUtils.getUserId()` 나 세션에서 꺼낸 객체다.
- **뚫림**: 요청이 보낸 번호로 찾거나 바꾸고, 로그인한 사람의 번호와 비교하지 않는다. 찾아 온 기록의 주인을 요청이 보낸 번호와 비교한다(`if (entry.userId !== requestUserId) throw …`): 주인의 번호를 적어 보내면 지나간다.
- **막힘**: 세션·토큰의 번호를 쓰거나, 요청의 번호를 세션·토큰의 번호와 비교해 다르면 거절한다. 앞의 미들웨어가 그 칸을 토큰의 번호로 덮어써도(`req.body.userId = decoded.id`) 막힌 것이다.

## identity.both-empty — 둘 다 비어 있으면 같다고 나온다
> 신호: null=True, nullable=True, nullable: true, allowNull: true, ->nullable(), 비어 있을 수 있는 칸, organizationId, organization_id, orgId, teamId, team_id, tenantId, companyId, company_id
- **확인**: 소속(회사 · 팀 · 조직 · 지점)이 같은지 비교하는 줄에서, 그 칸이 **양쪽 모두** 비어 있을 수 있는지 데이터 모델을 열어 적는다: Django `null=True`, Prisma `String?`, TypeORM `nullable: true`, 라라벨 `->nullable()`, 코틀린 `Long?`. 소속 없이 가입하거나 소속을 잃는 길(탈퇴 · 조직 삭제의 `SET_NULL`)이 있는지도 본다.
- **뚫림**: 둘 다 비어 있을 수 있고 먼저 확인하지 않는다. `if (me.orgId !== doc.orgId) throw …` 에서 둘 다 `null` 이면 같다고 나와, 소속이 없는 사람이 소속이 없는 기록과 사람을 모두 연다.
- **막힘**: 비교하기 전에 비어 있으면 거절한다(`if (!me.orgId) throw …`, `me.org_id is not None and …`). 또는 한쪽 칸이라도 비어 있을 수 없다(`NOT NULL`, `String` 뒤에 `?` 가 없다).

## identity.settings-list — 열어 둘 주소가 코드가 아니라 설정 파일에 있다
> 신호: 위 문이 묻는 설정, 저장소의 설정 파일에서 못 찾은 설정
- **확인**: 문의 코드가 목록을 이름으로만 묻는다: `@Value("${auth.open}")`, `@ConfigurationProperties`, `getInitParameter`, `config('gate.open')`, `GetSection("Auth:Open")`, `IOptions<…>`, `process.env.OPEN_PATHS`, `settings.OPEN_PATHS`, `viper.GetStringSlice`. 그 이름이 적힌 설정 줄을 찾아, 적힌 주소를 하나씩 이 주소에 대 본다. 비교하는 방법은 코드에서 읽는다(똑같은지, 앞부분만인지, `*`·`**` 모양인지). 환경마다 파일이 따로 있으면(`application-prod.yml`, `appsettings.Production.json`, `.env.production`) 그 값이 앞의 것을 덮어쓴다.
- **뚫림**: 이 주소가 목록의 모양에 들어간다. 목록에 `/`, `/api/**`, `/**/list` 처럼 넓은 것이 있다. 앞부분만 비교하는데 `/open` 이라고 적어 `/open-admin` 까지 열린다. 운영 설정에만 넓은 주소가 더 적혀 있다.
- **막힘**: 이 주소가 들어가는 것이 목록에 없다. 목록을 저장소에서 못 찾았으면 막힌다고 적지 말고 `UNSURE` 로 두고, 확인할 설정 이름을 적는다.

## identity.only-loads — 누구인지 읽기만 하고 거절하지 않는 검사
> 신호: req.user =, request.user =, g.user =, ctx.state.user, c.Set("user, setAttribute("user, jwt.decode(, ParseUnverified, decodeToken, atob(, verify_signature
- **확인**: 이름이 auth·login·token 인 검사의 본문을 열어, 토큰이 **없을 때**와 **틀렸을 때** 각각 몇 번 줄에서 끝나는지 적는다. 하나라도 다음으로 넘어가면 그 경우는 열려 있다.
- **뚫림**: 없으면 사용자 정보만 비운 채 넘긴다. 헤더가 있는지만 본다. 서명은 안 보고 내용만 푼다(Node 의 `jwt.decode`, PyJWT 의 `verify_signature: False`, Go 의 `ParseUnverified`, 직접 base64 풀기). 오류를 잡아 기록만 하고 넘긴다.
- **막힘**: 두 경우 모두 거절한다. 또는 그 뒤의 검사나 본문이 사용자가 비어 있으면 거절한다.

## identity.method-skip — 요청 방식에 따라 검사를 건너뛴다
> 신호: "OPTIONS", 'OPTIONS', SAFE_METHODS, req.method, request.method, .getMethod(), r.Method, REQUEST_METHOD
- **확인**: 검사 첫머리의 조건에 이 요청의 방식을 넣어 본다.
- **뚫림**: `GET` 을 통째로 통과시키는데 이 기능이 `GET` 으로 남의 정보를 주거나 값을 바꾼다. 검사는 `POST` 만 보는데 처리기는 모든 방식을 받는다. `OPTIONS` 를 통과시키는데 처리기가 `OPTIONS` 로도 돈다(`app.all`, 방식을 안 가리는 PHP 파일).
- **막힘**: 이 요청의 방식은 건너뛰는 조건에 들지 않는다. 또는 `OPTIONS` 만 통과시키고 처리기는 그 방식을 받지 않는다.

## identity.other-door — 같은 일을 하는 다른 문
> 신호: v1, v2, mobile, export, download, batch, /graphql, WebSocket, SseEmitter, MessageMapping
- **확인**: 같은 서비스 함수를 부르는 다른 진입점(옛 버전, 모바일, 내보내기, 웹소켓, GraphQL)을 찾아 확인하는 줄을 나란히 적는다.
- **뚫림**: 한쪽에는 권한 확인이 있는데 다른 쪽에는 없다. 웹소켓은 처음 연결할 때만 확인하고 그 뒤의 메시지는 확인하지 않는다.
- **막힘**: 확인이 서비스 함수 안에 있어 어느 문으로 와도 걸린다.
