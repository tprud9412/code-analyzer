# Laravel · Symfony · CodeIgniter · 순수 PHP · WordPress
> 확장자: .php, .yaml, .yml, .xml, .htaccess, .json
> 신호: Route::, ->middleware(, access_control, security.yaml, $_SESSION, session_start, add_action(, register_rest_route, permission_callback, CodeIgniter, Illuminate, AccessControl, getSubscribedEvents, addListener(, Livewire
> 층: 5
> 문: Route::middleware(, ->group(, Route::group(, access_control:, firewalls:, public $globals, $routeMiddleware, $middlewareGroups, ->withMiddleware(, add_action(, register_rest_route(, setAutoRoute(, function handle(, function behaviors(, getSubscribedEvents(, addListener(, allowUnauthenticated(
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

## php.laravel-nested — 주소에 모델이 둘이면 서로의 것인지 따로 확인해야 한다
> 신호: scopeBindings, withoutScopedBindings, }/orders/{, }/posts/{, }/comments/{, }/items/{, }/files/{, }/members/{
- **확인**: `/users/{user}/orders/{order}` 에서 `$order` 가 `$user` 의 것인지 확인되는지 본다. Laravel 은 `{order:slug}` 처럼 열쇠를 적거나 `scopeBindings()` 를 붙였을 때만 그것을 확인한다.
- **뚫림**: 둘 다 없다. 권한은 `$user` 로만 보고 `$order` 는 남의 것이 와도 그대로 쓴다.
- **막힘**: `scopeBindings()` 가 있다. 또는 `$user->orders()->findOrFail(...)` 로 다시 찾거나 정책이 `$order` 의 주인을 본다.

## php.livewire — Livewire 는 버튼이 없는 메서드도 부를 수 있다
> 신호: Livewire, wire:click, #[Locked], #[On(, @livewire(, <livewire:
- **확인**: 컴포넌트의 public 메서드는 화면에 버튼이 없어도 브라우저가 이름을 적어 부를 수 있다. 로그인은 그 컴포넌트를 보여 주는 화면의 라우트를 따른다. 여러 화면에 놓였으면 로그인 없이 열리는 화면이 하나라도 있는지 본다. 소유자는 **바꾸는 메서드 안에서** 확인하는지 본다.
- **뚫림**: `authorize` 가 `mount()` 에만 있다(`mount` 는 처음 열 때 한 번만 돈다). `#[Locked]` 없는 public 속성에 번호·금액·단계를 담아 두고 그대로 믿는다. 브라우저가 고쳐 보낼 수 있다. 메서드가 받은 번호로 바로 찾는다: `delete($id) { Post::find($id)->delete(); }`.
- **막힘**: 바꾸는 메서드 안에서 `$this->authorize(...)` 를 부르거나 `Auth::user()->orders()->findOrFail($id)` 로 다시 찾는다. 번호를 담은 속성에 `#[Locked]` 가 있거나, 속성이 모델이다(담긴 모델의 번호는 바꿔 보낼 수 없다).

## php.symfony — access_control 은 처음 맞는 줄 하나만 본다
> 신호: access_control, firewalls:, IsGranted, denyAccessUnlessGranted, PUBLIC_ACCESS
- **확인**: `access_control` 을 위에서부터 이 주소에 대 본다. `firewalls` 에서 이 주소가 `security: false` 인 구역에 들어가는지 먼저 본다.
- **뚫림**: 넓은 `PUBLIC_ACCESS` 가 위에 있다. `^/admin` 앞에 `^/` 가 있다.
- **막힘**: 처음 맞는 줄이 역할을 요구한다. 또는 컨트롤러에 `#[IsGranted]` 가 있다.

## php.events — 이벤트에 걸어 둔 공통 확인은 언제 도는가
> 신호: getSubscribedEvents, AsEventListener, addListener(, kernel.request, beforeExecuteRoute, EVENT_DISPATCH
- **확인**: 로그인 확인이 처리 함수보다 **먼저** 도는 때(`kernel.request`·`kernel.controller`·`beforeExecuteRoute`·`EVENT_DISPATCH`)에 걸려 있는지 본다. 거절하는 방법도 본다: Symfony 는 예외나 `$event->setResponse()`, Phalcon 은 `return false`, Laminas 는 응답 객체를 돌려준다.
- **뚫림**: `kernel.response`·`kernel.terminate` 처럼 일이 끝난 뒤에 돈다. 기록만 하거나, 옮겨 갈 주소만 적고 위의 방법으로 끝내지 않는다. 앞쪽의 `return` 조건에 이 주소가 들어간다.
- **막힘**: 먼저 도는 때에 걸려 있고, 로그인하지 않은 요청이 거기서 끝난다.

## php.mvc-list — Yii2 의 AccessControl, CakePHP 의 allowUnauthenticated
> 신호: AccessControl, function behaviors(, allowUnauthenticated, addUnauthenticatedActions, Authentication.Authentication
- **확인**: Yii2 는 `behaviors()` 의 `only` 에서 이 액션(`actionUpdateTitle` 은 `update-title`)을 찾고, `rules` 를 위에서부터 대 본다. `?` 는 손님, `@` 는 로그인한 사람이다. CakePHP 는 `allowUnauthenticated([...])` 목록을 본다.
- **뚫림**: `only` 에 없는 액션은 아무도 확인하지 않는다. 처음 맞는 규칙에 `roles` 가 없거나 `?` 가 있다. 자식의 `behaviors()` 가 `parent::behaviors()` 를 부르지 않는다. CakePHP 목록에 이 액션이 있다.
- **막힘**: 이 액션이 확인 대상이고 처음 맞는 규칙이 `@` 나 역할을 요구한다. 맞는 규칙이 하나도 없으면 거절한다.

## php.codeigniter — 자동 라우팅으로 필터를 비켜 간다
> 신호: autoRoute, setAutoRoute, Filters.php, CI_Controller, $globals, 'filter' =>
- **확인**: `$autoRoute = true`(또는 CI3)인지 본다. 켜져 있으면 컨트롤러의 모든 public 메서드가 `/컨트롤러/메서드` 로도 열린다.
- **뚫림**: 필터를 라우트에만 달았는데 자동 주소로 부를 수 있다. `$globals` 의 `except` 에 이 주소가 들어간다.
- **막힘**: 필터가 `$globals['before']` 에 있고 예외에 없다. 또는 생성자가 확인한다.

## php.ci-hooks — CodeIgniter 3 의 훅은 켜야 돈다
> 신호: post_controller_constructor, pre_controller, enable_hooks, $hook[
- **확인**: 로그인 확인이 `config/hooks.php` 의 훅에 있으면 `config.php` 의 `$config['enable_hooks']` 가 `TRUE` 인지 본다.
- **뚫림**: `FALSE` 다(처음 값). 훅 안의 예외 목록에 이 컨트롤러가 들어간다.
- **막힘**: `TRUE` 이고, 이 컨트롤러가 예외가 아니며, 거절할 때 `redirect()`·`exit` 로 끝낸다.

## php.htaccess — .htaccess 로 막은 폴더는 nginx 에서 열린다
> 신호: .htaccess, Require all denied, Deny from all, fastcgi_pass
- **확인**: 이 앱을 무엇으로 띄우는지 본다. nginx 가 PHP 를 직접 부르면(`fastcgi_pass`) `.htaccess` 는 아무도 읽지 않는다. nginx 뒤에 Apache 가 있으면(`proxy_pass`) Apache 가 읽는다. Apache 여도 `AllowOverride None` 이면 읽지 않는다. `<Files>`·`<FilesMatch>`·`<Limit>` 안의 줄은 그 파일이나 메서드만 닫는다.
- **뚫림**: 막는 것이 `.htaccess` 뿐인데 읽는 서버가 없다. 업로드 폴더라면 올린 `.php` 가 그대로 돈다. 프레임워크의 `application/.htaccess` 는 코드 파일을 직접 여는 것만 막고, 주소는 `index.php` 로 들어온다.
- **막힘**: Apache 가 읽고 있다. 또는 nginx 에 같은 주소를 막는 `location` 이 있다.

## php.self-path — 지금 페이지가 어디인지를 주소의 글자로 정한다
> 신호: PHP_SELF, REQUEST_URI, fullUrl(
- **확인**: 공통 파일이 로그인 화면을 빼 줄 때 `PHP_SELF`·`REQUEST_URI` 에 `strpos`·`basename` 을 쓰는지 본다. `PHP_SELF` 에는 파일 이름 뒤에 덧붙인 주소가, `REQUEST_URI` 와 Laravel 의 `fullUrl()` 에는 물음표 뒤까지 들어 있다.
- **뚫림**: `strpos($_SERVER['REQUEST_URI'], 'login') !== false` 는 `/admin.php?x=login` 으로, `basename($_SERVER['PHP_SELF']) == 'login.php'` 는 `/admin.php/login.php` 로 지나간다. 도는 것은 앞의 `admin.php` 다.
- **막힘**: `SCRIPT_NAME`·`SCRIPT_FILENAME` 을 정확한 이름과 비교한다. 또는 페이지마다 상수로 정한다.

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
