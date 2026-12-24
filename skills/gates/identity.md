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
- **확인**: 이 처리에서 쓰는 사용자 번호가 세션·토큰에서 온 것인지, 주소·본문·쿼리에서 온 것인지 적는다.
- **뚫림**: 요청이 보낸 번호로 찾거나 바꾸고, 로그인한 사람의 번호와 비교하지 않는다.
- **막힘**: 세션·토큰의 번호를 쓰거나, 요청의 번호와 같은지 비교해 다르면 거절한다.

## identity.other-door — 같은 일을 하는 다른 문
> 신호: v1, v2, mobile, export, download, batch, /graphql, WebSocket, SseEmitter, MessageMapping
- **확인**: 같은 서비스 함수를 부르는 다른 진입점(옛 버전, 모바일, 내보내기, 웹소켓, GraphQL)을 찾아 확인하는 줄을 나란히 적는다.
- **뚫림**: 한쪽에는 권한 확인이 있는데 다른 쪽에는 없다. 웹소켓은 처음 연결할 때만 확인하고 그 뒤의 메시지는 확인하지 않는다.
- **막힘**: 확인이 서비스 함수 안에 있어 어느 문으로 와도 걸린다.
