# Django · DRF · Flask · FastAPI
> 확장자: .py, .toml, .cfg, .txt
> 신호: rest_framework, permission_classes, MIDDLEWARE, login_required, LoginRequiredMixin, before_request, @app.route, Blueprint(, APIRouter(, FastAPI(, Depends(, jwt_required
> 층: 5
> 문: MIDDLEWARE, REST_FRAMEWORK, before_request, before_app_request, include_router(, def has_permission(, def has_object_permission(, @app.middleware(, BaseHTTPMiddleware, FastAPI(, APIRouter(, .mount(, process_view(, process_request(, add_middleware(, register_blueprint(
> 순서: 미들웨어 → 라우트(먼저 맞는 것) → 데코레이터·의존성·권한 클래스 → 본문

## python.drf-default — 권한 클래스를 안 적으면 설정의 기본값이다
> 신호: rest_framework, APIView, ViewSet, api_view, permission_classes, authentication_classes, REST_FRAMEWORK
- **확인**: 이 뷰에 `permission_classes` 가 있는지 본다. 없으면 `settings` 의 `DEFAULT_PERMISSION_CLASSES` 를 찾는다. 그것도 없으면 `AllowAny` 다. 뷰에 적은 것은 기본값에 더하는 것이 아니라 **대신한다**.
- **뚫림**: 둘 다 없다. 빈 목록 `[]` 이거나 `AllowAny`, 읽기 요청에 `...OrReadOnly` 다. `authentication_classes` 만 적혀 있다(누구인지 읽기만 하고 토큰 없는 요청을 거절하지 않는다).
- **막힘**: `IsAuthenticated` 류가 걸린다(소유자 확인은 따로 본다).

## python.drf-object — 객체 권한은 get_object() 를 불러야 돈다
> 신호: has_object_permission, get_object, check_object_permissions
- **확인**: 이 뷰가 대상을 `self.get_object()` 로 가져오는지, `Model.objects.get(pk=...)` 로 직접 가져오는지 본다.
- **뚫림**: 직접 가져온다. `has_object_permission` 은 불리지 않는다. 목록 요청에도 불리지 않는다.
- **막힘**: `get_object()` 를 쓰거나 `check_object_permissions` 를 부른다. 또는 `get_queryset()` 이 로그인 사용자 것만 돌려준다.

## python.drf-action — 액션마다 권한이 달라진다
> 신호: @action, get_permissions, self.action
- **확인**: 이 요청이 어느 액션(`list`, `retrieve`, `update`, 이름 붙인 액션)인지 정하고, `@action(permission_classes=...)` 와 `get_permissions()` 의 가지에서 그 액션을 찾는다.
- **뚫림**: 그 액션의 가지가 없어 느슨한 기본 가지로 간다. `@action` 에 적은 것이 클래스의 것을 대신했다.
- **막힘**: 그 액션에 맞는 가지가 권한을 요구한다.

## python.decorator-order — 데코레이터는 아래에서 위로 감싼다
> 신호: login_required, permission_classes(, jwt_required, @app.route, .route(, @api_view, admin_required
- **확인**: 라우트 등록(`@app.route`, `@bp.get`, `@api_view`)과 인증 데코레이터 중 어느 것이 위에 있는지 본다.
- **뚫림**: 인증이 라우트 등록보다 **위**에 있다. 등록된 함수에는 인증이 걸리지 않는다. DRF 의 `@permission_classes` 도 `@api_view` 보다 아래에 있어야 한다.
- **막힘**: 라우트 등록이 맨 위이고 인증이 그 아래다.

## python.django-class — 클래스 뷰의 섞어 쓰기 순서
> 신호: LoginRequiredMixin, PermissionRequiredMixin, UserPassesTestMixin, method_decorator, dispatch
- **확인**: `LoginRequiredMixin` 이 상속 목록의 **맨 앞**에 있는지 본다. `method_decorator` 는 `dispatch` 에 걸려야 모든 메서드에 걸린다. `permission_required` 는 `PermissionRequiredMixin` 이 있어야 쓰인다.
- **뚫림**: `class X(DetailView, LoginRequiredMixin)` 처럼 뒤에 있다. `name="get"` 에만 걸었는데 이 요청은 `post` 다.
- **막힘**: 맨 앞에 있거나 `dispatch` 에 걸려 있다.

## python.flask-before — before_request 가 걸리는 범위
> 신호: before_request, before_app_request, request.endpoint, request.path
- **확인**: 블루프린트의 `before_request` 는 그 블루프린트의 라우트에만 걸린다. 응답을 `return` 하거나 `abort` 해야 멈춘다. 예외 목록(`request.path.startswith`, `request.endpoint in`)에 이 주소를 넣어 본다.
- **뚫림**: 이 라우트는 다른 블루프린트에 있다. 검사 함수가 `g.user` 만 채우고 거절하지 않거나, 결과를 돌려주지 않는다. 예외 모양에 이 주소가 들어간다. `"/login" in request.url`(`full_path`)은 `?x=/login` 으로 통과한다(물음표 뒤까지 들어 있다).
- **막힘**: `app.before_request` 이거나 같은 블루프린트이고, 거절하면 `return`·`abort` 한다.

## python.fastapi-scope — 의존성이 이 라우트까지 내려오나
> 신호: Depends(, dependencies=, include_router(, APIRouter(, .mount(
- **확인**: 이 함수의 인자, 라우트 데코레이터, `APIRouter(...)`, `include_router(...)`, `FastAPI(...)` 의 `dependencies` 를 차례로 본다.
- **뚫림**: 같은 라우터를 두 번 `include_router` 했는데 한쪽에 `dependencies` 가 없다. `app.mount()` 로 붙인 앱에는 바깥의 의존성이 내려오지 않는다.
- **막힘**: 다섯 자리 중 하나가 이 라우트에 걸리고, 그 함수가 실패하면 예외를 낸다.

## python.optional-token — 토큰이 없으면 None 을 주는 의존성
> 신호: auto_error=False, optional=True, verify_jwt_in_request, get_jwt_identity
- **확인**: `HTTPBearer(auto_error=False)`, `@jwt_required(optional=True)` 처럼 토큰이 없어도 통과하는 설정인지 본다. 그렇다면 뒤에서 `None` 을 거절하는지 본다.
- **뚫림**: `None` 인 채로 처리한다.
- **막힘**: `None` 이면 401 을 낸다.

## python.token-only — 토큰을 꺼내기만 하고 맞는지는 보지 않는다
> 신호: OAuth2PasswordBearer, HTTPBearer(, APIKeyHeader(, HTTPAuthorizationCredentials, AuthenticationMiddleware
- **확인**: `OAuth2PasswordBearer`·`HTTPBearer`·`APIKeyHeader` 는 헤더에서 글자를 꺼내 줄 뿐이다. 그 글자를 서명까지 확인하거나 저장된 값과 비교하는 함수가 이 라우트에 걸리는지 본다. Starlette 의 `AuthenticationMiddleware` 도 `request.user` 를 채우기만 한다.
- **뚫림**: `Depends(oauth2_scheme)` 만 있다. 아무 글자나 적은 `Authorization: Bearer x` 로 지나간다. 확인하는 함수가 `verify_signature: False` 로 내용만 푼다.
- **막힘**: 확인하는 함수가 걸려 있고 실패하면 예외를 낸다. Starlette 는 `@requires(...)` 가 붙어 있다.

## python.login-required-middleware — 전체에 건 로그인 확인이 DRF 에는 걸리지 않는다
> 신호: LoginRequiredMiddleware, login_not_required
- **확인**: Django 5.1 의 `LoginRequiredMiddleware` 가 `MIDDLEWARE` 에 있는지, 이 뷰에 `@login_not_required` 가 있는지 본다. DRF 의 뷰(`APIView`, `@api_view`)는 이 미들웨어의 대상이 아니다.
- **뚫림**: DRF 뷰인데 권한 클래스도 기본 권한도 없다. `@login_not_required` 가 붙어 있다.
- **막힘**: 보통의 Django 뷰이고 표시가 없다. DRF 뷰면 권한 클래스가 따로 걸린다.

## python.middleware-list — 직접 만든 미들웨어의 예외
> 신호: MIDDLEWARE, process_request, process_view, BaseHTTPMiddleware, @app.middleware, EXEMPT, exempt
- **확인**: 미들웨어가 등록돼 있는지(`MIDDLEWARE` 목록, `add_middleware`), 예외 비교에 이 주소를 넣어 본다. 거절할 때 응답을 돌려주는지 본다.
- **뚫림**: 클래스는 있는데 등록하지 않았다. `if "public" in request.path` 처럼 일부만 맞아도 통과한다. 거절하는 가지가 `call_next` 로 이어진다.
- **막힘**: 등록돼 있고 예외에 안 들어가며 거절하면 응답을 돌려준다.
