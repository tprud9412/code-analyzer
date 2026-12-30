# Express · Koa · Fastify · NestJS · Next.js
> 확장자: .js, .ts, .mjs, .cjs, .jsx, .tsx, .json
> 신호: express(), .use(, new Koa(, fastify(, Fastify(, @UseGuards, CanActivate, APP_GUARD, useGlobalGuards, NextResponse, middleware.ts, getServerSession, "use server", 'use server', MiddlewareConsumer
> 층: 5
> 문: .use(, canActivate(, APP_GUARD, useGlobalGuards, function middleware(, export default withAuth, export default auth(, export const config, addHook(, .unless(, consumer.apply, .apply(, clerkMiddleware(
> 순서: 전역 미들웨어(적힌 순서대로) → 라우터 미들웨어 → 라우트에 적은 것 → 본문. NestJS 는 전역 가드 → 클래스 가드 → 메서드 가드

## node.order — 인증 미들웨어보다 먼저 붙인 라우터는 지나친다
> 신호: .use(
> 제외: @Controller(, @Resolver(, rocedure
- **확인**: `app.use(...)` 를 적힌 순서대로 나열하고, 이 라우트를 단 줄과 인증을 단 줄 중 어느 것이 먼저인지 줄 번호로 비교한다.
- **뚫림**: 라우트(또는 그 라우터)를 단 줄이 인증보다 위에 있다. 같은 라우터를 `/api` 와 `/v1` 처럼 두 번 달았는데 한쪽에는 인증이 없거나 인증보다 위에 있다.
- **막힘**: 인증이 먼저이고 앞부분(`app.use('/api', auth)`)이 이 주소를 포함한다. 또는 라우트 자체에 인증이 적혀 있다.

## node.per-method — 메서드마다 따로 단다
> 신호: .get(, .post(, .put(, .delete(, .patch(
> 제외: @Controller(, @Resolver(, rocedure
- **확인**: 이 라우트 한 줄에 적힌 미들웨어를 왼쪽부터 나열한다. 같은 주소의 다른 메서드에 붙은 것은 이 요청에 걸리지 않는다.
- **뚫림**: 형제 메서드에는 `requireAdmin` 이 있는데 이 줄에는 없다.
- **막힘**: 이 줄이나 이 라우터 전체에 붙어 있다.

## node.trpc — tRPC 는 프로시저마다 막는 정도가 다르다
> 신호: publicProcedure, protectedProcedure, authenticatedProcedure, adminProcedure, .procedure.use(, createTRPCRouter, withPermission(
- **확인**: 이 이름에 쓴 프로시저의 본문과 그 뒤에 `.use(` 로 건 것을 적는다. 로그인만 보는지, 역할까지 보는지, 요청이 고른 번호(`input`)까지 보는지 가른다. 다른 이름에 건 `.use(` 는 이 요청에 걸리지 않는다.
- **뚫림**: `publicProcedure` 다. 또는 로그인만 보는 프로시저인데 본문이 `input` 의 번호를 그대로 쓴다.
- **막힘**: 이 일에 맞는 역할을 보는 프로시저다. 또는 본문이나 본문이 부르는 검사가 `input` 의 번호를 요청자의 것과 견준다.

## node.no-return — 401 을 보내고도 다음으로 넘어간다
> 신호: status(401), status(403), sendStatus(401), sendStatus(403), next()
- **확인**: 거절하는 줄에 `return` 이 있는지, 그 뒤에 `next()` 가 또 불리는지 본다.
- **뚫림**: `if (!user) res.status(401).json(...)` 뒤에 `return` 없이 `next()` 가 불린다. 뒤의 처리는 그대로 실행된다.
- **막힘**: `return res.status(401)...` 이거나 `next()` 가 `else` 안에 있다.

## node.path-compare — 미들웨어가 주소를 직접 비교한다
> 신호: req.path, req.url, req.originalUrl, ctx.path, nextUrl.pathname, .unless(, publicPaths, PUBLIC_PATHS, whitelist, includes(
- **확인**: 예외를 비교하는 식에 이 주소를 넣어 본다. Express 는 라우트를 고를 때 대소문자와 끝의 `/` 를 구분하지 않지만(`/Admin`, `/admin/` 도 같은 라우트) `startsWith('/admin')`·`=== '/admin'` 은 구분한다. `req.originalUrl`·`req.url` 에는 물음표 뒤도 들어 있고 `req.path` 에는 없다.
- **뚫림**: 막을 주소만 골라 막으면 `/Admin/users` 는 검사를 지나치고 라우트에는 맞는다. `=== '/admin'` 은 `/admin/` 으로 지나간다. `originalUrl.includes('/public')` 은 `?x=/public` 으로 통과한다. 정규식에 `^` 가 없다.
- **막힘**: `req.path` 를 **열어 둘** 정확한 목록과 비교하고 나머지는 전부 막는다.

## node.mount-path — 앞부분을 두고 붙인 미들웨어 안에서는 req.path 가 짧다
> 신호: req.path, req.baseUrl
- **확인**: 이 검사를 `app.use('/api', 검사)` 처럼 앞부분을 두고 붙였는지, 그 앞부분이 붙은 라우터 안에서 쓰는지 본다. 그 안의 `req.path` 는 `/api` 를 **뺀** 주소다(`req.originalUrl` 은 전체).
- **뚫림**: 막을 주소를 `/api/admin` 처럼 전체로 적어 한 번도 맞지 않는다.
- **막힘**: 앞부분 없이 붙였거나, 뺀 주소로 적혀 있다. 예외 목록을 전체로 적어 맞지 않는 것은 더 막힐 뿐 뚫리는 것이 아니다.

## node.not-a-check — 이름은 인증 같지만 아무도 막지 않는 미들웨어
> 신호: passport.initialize, passport.session, clerkMiddleware(, auth as middleware, express-session, helmet(, cors(
- **확인**: 이 주소에 걸린 미들웨어마다 **거절하는 줄**(401·403·로그인 화면으로 보내기·예외)을 찾는다. `passport.initialize()`·`passport.session()`·`express-session`·`helmet`·`cors` 는 거절하지 않는다. `clerkMiddleware()` 는 안에서 `auth.protect()` 를 부르는 주소만 막고, Auth.js 의 `export { auth as middleware }` 는 설정에 `callbacks.authorized` 가 있어야 막는다. 인자가 넷인 `(err, req, res, next)` 는 오류가 났을 때만 도는 처리기다.
- **뚫림**: 걸린 것이 전부 이런 것이고, 본문도 `req.user`·세션을 보지 않는다.
- **막힘**: 거절하는 미들웨어가 하나라도 이 주소에 걸린다.

## node.optional — 토큰이 없어도 지나가는 설정
> 신호: credentialsRequired: false, passthrough, optionalAuth, anonymous, auto_error, jwtOptional
- **확인**: 인증 미들웨어가 토큰이 없을 때 거절하는지, 사용자 정보만 비워 두고 넘기는지 본다.
- **뚫림**: 비워 두고 넘기는데 본문이 `req.user` 가 있는지 보지 않는다.
- **막힘**: 본문이나 다음 미들웨어가 `req.user` 가 없으면 거절한다.

## node.trust-proxy — 접속 주소로 허용한다
> 신호: trust proxy, req.ip, x-forwarded-for, X-Forwarded-For, trustProxy
- **확인**: `trust proxy` 값과 허용 비교가 읽는 값을 본다.
- **뚫림**: `trust proxy` 가 `true` 이고 `req.ip` 로 허용한다. 손님이 `X-Forwarded-For` 에 적은 값이 그대로 `req.ip` 가 된다.
- **막힘**: 앞단 개수(숫자)나 앞단 주소만 믿는다.

## node.nest-guard — 이 메서드에 걸리는 가드를 모은다
> 신호: @UseGuards, APP_GUARD, useGlobalGuards, CanActivate
- **확인**: 전역(`APP_GUARD`, `useGlobalGuards`), 클래스, 메서드의 가드를 모두 적는다. 모두 통과해야 한다. `@Public()` 같은 표시가 이 메서드나 **클래스**에 있으면 전역 가드가 비켜 준다.
- **뚫림**: 어디에도 없다. 클래스에 붙은 `@Public()` 이 이 메서드까지 열었다.
- **막힘**: 하나라도 거절한다. `canActivate` 가 `false` 나 예외를 내는지 본문을 연다.

## node.nest-roles — 역할 표시가 없으면 통과시키는 가드
> 신호: RolesGuard, Reflector, reflector.get, getAllAndOverride, SetMetadata, @Roles
- **확인**: 역할 가드 본문에서 표시가 없을 때(`if (!roles) return true`) 어떻게 하는지, 표시를 메서드에서만 읽는지(`reflector.get(..., context.getHandler())`) 클래스까지 읽는지(`getAllAndOverride`) 본다.
- **뚫림**: 이 메서드에 `@Roles` 가 없다. 클래스에만 `@Roles('admin')` 이 있는데 가드는 메서드만 읽는다. 로그인만 하면 누구나 쓴다.
- **막힘**: 메서드에 `@Roles` 가 있거나, 가드가 클래스까지 읽는다.

## node.nest-order — 역할 가드가 로그인 가드보다 먼저 돈다
> 신호: RolesGuard, RoleGuard, AdminGuard, PermissionGuard, PermissionsGuard, PoliciesGuard, AclGuard, AbilityGuard
- **확인**: `@UseGuards(A, B)` 는 왼쪽부터 돈다. 역할 가드가 읽는 `request.user` 를 누가 채우는지 본다.
- **뚫림**: 역할 가드가 먼저 돌고, 사용자가 없을 때 통과시킨다.
- **막힘**: 로그인 가드가 먼저이거나, 역할 가드가 사용자가 없으면 거절한다.

## node.next-matcher — Next.js 미들웨어가 이 주소에서 돌기는 하나
> 신호: matcher, middleware.ts, middleware.js, NextResponse.redirect, withAuth
- **확인**: `config.matcher` 에 이 주소를 넣어 본다. 흔한 모양 `/((?!api|_next/static|favicon.ico).*)` 은 `/api` 로 시작하는 주소를 **전부 뺀다**. 파일이 프로젝트 맨 위(또는 `src` 바로 아래, `app`·`pages` 와 같은 층)에 있어야 돈다.
- **뚫림**: `/api/...` 가 빠져 있고, 그 처리기(`route.ts`, `pages/api/...`)가 스스로 세션을 확인하지 않는다.
- **막힘**: 이 주소가 들어가고 미들웨어가 거절한다. 또는 처리기가 `getServerSession()`·`auth()` 결과가 없으면 끝낸다.

## node.next-version — 미들웨어를 건너뛰는 옛 버전
> 신호: "next":, middleware.ts, middleware.js, NextResponse
> 제외: rocedure
- **확인**: `package.json` 의 Next.js 버전을 적는다. 12.3.5, 13.5.9, 14.2.25, 15.2.3 보다 낮으면 `x-middleware-subrequest` 헤더로 미들웨어를 건너뛰는 문제(CVE-2025-29927)가 있다.
- **뚫림**: 낮은 버전이고, 막는 일을 미들웨어만 하며, 직접 띄운 서버다.
- **막힘**: 고친 버전이거나 처리기가 스스로 확인한다.

## node.next-action — 화면에서 한 확인은 서버 액션과 route.ts 에 걸리지 않는다
> 신호: "use server", 'use server', export async function GET(, export async function POST(, export async function PUT(, export async function PATCH(, export async function DELETE(
- **확인**: 서버 액션 함수나 `route.ts` 의 처리기 안에서 세션과 권한을 다시 확인하는지 본다. 둘 다 누구나 바로 부를 수 있는 주소이고, 페이지·레이아웃에서 한 확인은 걸리지 않는다.
- **뚫림**: 화면에서만 확인하고 여기서는 받은 `id` 로 바로 처리한다.
- **막힘**: 첫머리에서 세션을 읽고 없거나 권한이 없으면 끝낸다. 또는 미들웨어가 이 주소를 막는다.

## node.fastify-scope — Fastify 훅은 그 플러그인 안에만 걸린다
> 신호: addHook(, .register(, fastify-plugin, onRequest, preHandler
- **확인**: 인증 훅을 단 자리와 이 라우트를 단 자리가 같은 플러그인(또는 그 안쪽)인지 본다. `fastify-plugin` 으로 감싸면 바깥에도 걸린다.
- **뚫림**: 훅은 한 플러그인 안에, 라우트는 옆 플러그인에 있다.
- **막힘**: 바깥에 달았거나 `fastify-plugin` 으로 감쌌다. 또는 라우트에 `preHandler`·`onRequest` 가 적혀 있다.
