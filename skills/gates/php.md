# Laravel · Symfony · CodeIgniter · 순수 PHP · WordPress
> 확장자: .php, .yaml, .yml, .xml, .htaccess, .json
> 신호: Route::, ->middleware(, access_control, security.yaml, $_SESSION, session_start, add_action(, register_rest_route, permission_callback, CodeIgniter, Illuminate
> 층: 5
> 문: Route::middleware(, ->group(, Route::group(, access_control:, firewalls:, public $globals, $routeMiddleware, $middlewareGroups, ->withMiddleware(, add_action(, register_rest_route(, setAutoRoute(, function handle(
> 순서: 라우트 파일의 묶음 → 라우트·컨트롤러 미들웨어 → 폼 요청·정책 → 본문

## php.laravel-group — 라우트가 어느 묶음 안에 있나
> 신호: Route::, ->group(, ->middleware(, withoutMiddleware
- **확인**: 이 라우트를 감싼 묶음(`Route::middleware([...])->group`)을 안쪽부터 바깥으로 적는다. `routes/api.php` 에 있다고 인증이 걸리는 것은 아니다. 묶음의 `}` 가 어디서 닫히는지 줄 번호로 확인한다.
- **뚫림**: 묶음이 닫힌 뒤에 적혀 있다. `withoutMiddleware('auth')` 가 붙었다. 같은 메서드와 주소를 두 번 적으면 **뒤에 적은 것**이 이긴다.
- **막힘**: `auth`·`auth:sanctum` 묶음 안에 있다(역할·소유자는 따로 본다).

## php.laravel-except — 컨트롤러 생성자의 only / except
> 신호: $this->middleware(, ->except(, ->only(, HasMiddleware
- **확인**: 생성자의 `middleware('auth')` 에 붙은 `except`·`only` 목록에서 이 메서드 이름을 찾는다.
- **뚫림**: `except` 에 이 메서드가 있다. `only` 목록에서 이 메서드(`update` 는 있는데 `destroy` 는 없음)가 빠졌다.
- **막힘**: 목록이 이 메서드를 포함한다.

## php.laravel-policy — 폼 요청과 정책이 정말 확인하나
> 신호: FormRequest, authorize(, Gate::, can:, Policy, ->authorizeResource
- **확인**: 폼 요청의 `authorize()` 본문, 정책의 해당 메서드 본문을 연다. `Gate::before` 가 먼저 참을 돌려주는지도 본다.
- **뚫림**: `authorize()` 가 `return true;` 다. 정책은 있는데 부르는 줄이 없다. 라우트가 `{order}` 로 받은 모델은 **아무나의 것**이 온다.
- **막힘**: `$this->authorize('update', $order)`·`can:update,order` 가 있고 정책이 소유자를 비교한다.

## php.symfony — access_control 은 처음 맞는 줄 하나만 본다
> 신호: access_control, firewalls:, IsGranted, denyAccessUnlessGranted, PUBLIC_ACCESS
- **확인**: `access_control` 을 위에서부터 이 주소에 대 본다. `firewalls` 에서 이 주소가 `security: false` 인 구역에 들어가는지 먼저 본다.
- **뚫림**: 넓은 `PUBLIC_ACCESS` 가 위에 있다. `^/admin` 앞에 `^/` 가 있다.
- **막힘**: 처음 맞는 줄이 역할을 요구한다. 또는 컨트롤러에 `#[IsGranted]` 가 있다.

## php.codeigniter — 자동 라우팅으로 필터를 비켜 간다
> 신호: autoRoute, setAutoRoute, Filters.php, CI_Controller, $globals, 'filter' =>
- **확인**: `$autoRoute = true`(또는 CI3)인지 본다. 켜져 있으면 컨트롤러의 모든 public 메서드가 `/컨트롤러/메서드` 로도 열린다.
- **뚫림**: 필터를 라우트에만 달았는데 자동 주소로 부를 수 있다. `$globals` 의 `except` 에 이 주소가 들어간다.
- **막힘**: 필터가 `$globals['before']` 에 있고 예외에 없다. 또는 생성자가 확인한다.

## php.no-exit — header('Location') 뒤에도 코드는 계속 돈다
> 신호: header(, Location:, wp_redirect
- **확인**: 로그인 화면으로 보내는 줄 바로 뒤에 `exit`·`die` 가 있는지 본다.
- **뚫림**: 없다. 브라우저는 옮겨 가지만 서버는 아래 코드를 끝까지 실행한다.
- **막힘**: `exit` 가 있다.

## php.include — 확인 파일을 부르지 않은 페이지
> 신호: include, require, session_start, $_SESSION
- **확인**: 이 파일의 첫머리에서 확인 파일을 부르는지, 부른 파일이 정말 멈추는지 본다. 직접 요청할 수 있는 조각 파일(`inc/`, `ajax/`)인지도 본다.
- **뚫림**: 형제 파일은 부르는데 이 파일은 부르지 않는다. `isset($_SESSION)` 처럼 늘 참인 조건이다.
- **막힘**: 확인 파일이 첫 줄에 있고 실패하면 끝낸다.

## php.wp-hook — WordPress 훅마다 부를 수 있는 사람이 다르다
> 신호: wp_ajax_, wp_ajax_nopriv_, admin_post_, admin_init, add_action(
- **확인**: 훅 이름으로 부를 수 있는 사람을 정한다. `wp_ajax_nopriv_`·`admin_post_nopriv_` 는 누구나, `wp_ajax_`·`admin_post_` 는 로그인한 **모든** 회원(구독자 포함)이다. `admin_init` 은 `admin-ajax.php` 로 로그인 없이도 돈다.
- **뚫림**: 본문에 `current_user_can(...)` 이 없다. 넌스 확인(`check_ajax_referer`)과 `is_admin()` 은 권한 확인이 아니다.
- **막힘**: 이 동작에 맞는 권한으로 `current_user_can` 을 부르고 실패하면 끝낸다.

## php.wp-rest — REST 라우트의 permission_callback
> 신호: register_rest_route, permission_callback
- **확인**: `permission_callback` 이 무엇을 돌려주는지 본문을 연다.
- **뚫림**: 없거나 `__return_true` 다. `is_user_logged_in` 만 보는데 관리 기능이다.
- **막힘**: `current_user_can('manage_options')` 처럼 동작에 맞는 권한을 본다. 남의 글이면 그 글에 대한 권한(`edit_post`, $id)을 본다.
