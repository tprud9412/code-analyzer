# Ruby on Rails
> 확장자: .rb, .yml, .erb
> 신호: before_action, ApplicationController, ActionController, Rails.application.routes, authenticate_user!, load_and_authorize_resource, Pundit
> 층: 5
> 문: before_action, skip_before_action, mount , authenticate :, authenticated :
> 순서: 라우트 → 부모 컨트롤러의 before_action → 이 컨트롤러의 before_action → 본문

## rails.skip — 물려받은 확인을 이 컨트롤러가 껐나
> 신호: skip_before_action, before_action, skip_authorization_check
- **확인**: 부모 클래스를 끝까지 따라가 `before_action` 을 모으고, `skip_before_action` 과 `only`·`except` 목록에서 이 액션을 찾는다. `if:`·`unless:` 가 붙었으면 이 요청에서 어느 쪽인지도 정한다. 부모가 `ApplicationController` 인지 `ActionController::API` 인지도 본다.
- **뚫림**: `skip_before_action :authenticate_user!` 에 이 액션이 들어간다. `if: -> { request.format.html? }` 라서 `.json` 으로 부르면 돌지 않는다. `only: [:edit]` 뿐이라 실제로 저장하는 `update` 가 빠졌다. **같은 이름**의 `before_action` 을 `only:` 를 달아 다시 적었다(뒤에 적은 것이 앞의 것을 대신해서, 전체에 걸려 있던 확인이 그 액션만 남는다).
- **막힘**: 이 액션에 확인이 걸리고, 그 메서드가 실패하면 `redirect_to`·`render`·`head` 를 부른다.

## rails.halt — before_action 은 응답을 만들어야 멈춘다
> 신호: before_action, return false, return unless
- **확인**: 확인 메서드가 실패할 때 `render`·`redirect_to`·`head`·예외 중 하나로 끝나는지 본다. 확인을 **액션 본문 안에서** 하면 `redirect_to` 뒤에 `return` 이 있는지 본다(본문에서는 `redirect_to` 가 멈추지 않는다).
- **뚫림**: `return false` 나 `return` 만 한다. 본문에서 `redirect_to` 만 하고 아래 줄이 이어진다. 액션이 그대로 실행된다.
- **막힘**: 응답을 만들거나 예외를 낸다.

## rails.scope — 누구의 것에서 찾나
> 신호: .find(params, find_by(id, .where(id
- **확인**: 대상을 `current_user.orders.find(params[:id])` 로 찾는지 `Order.find(params[:id])` 로 찾는지 본다.
- **뚫림**: 전체에서 찾고 그 뒤에 소유자 비교나 `authorize` 가 없다.
- **막힘**: 로그인 사용자의 것에서 찾거나 `authorize @order` 가 있다.

## rails.policy — 정책을 부르는 줄이 있나
> 신호: authorize, Pundit, policy_scope, load_and_authorize_resource, can?, verify_authorized, CanCan
- **확인**: `authorize`·`load_and_authorize_resource` 가 이 액션에서 불리는지, 정책 메서드가 무엇을 비교하는지 본다.
- **뚫림**: 정책 파일은 있는데 이 액션에서 부르지 않는다. 화면의 `can?` 로 단추만 감췄다.
- **막힘**: 이 액션에 걸리고 소유자나 역할을 비교한다.

## rails.mount — 라우트에 붙인 관리 화면
> 신호: mount Sidekiq, mount GraphiQL, mount RailsAdmin, mount Flipper, mount Blazer, mount GoodJob, Sidekiq::Web, PgHero, authenticate :
- **확인**: `mount` 가 `authenticate :user, ->(u) { u.admin? } do` 같은 묶음 안에 있는지, 따로 비밀번호를 거는지 본다.
- **뚫림**: 묶음 밖에 있고 `Rack::Auth::Basic` 도 없다.
- **막힘**: 관리자 묶음 안에 있다.
