"""함수를 돌려 보고 '로그인하지 않은 요청이 지나가는가' 를 맞히는가 (analyzer/code/anon.py · passes.py)

  python tests/anon_test.py          python tests/anon_test.py go      (한 언어만, 답을 모두 찍는다)

CASES: 언어 → [(함수 이름, 답, 글)]. 답: 열림(누구나 지나간다) · 막음(로그인한 요청만 지나간다) · 모름(글만으로는 정할 수 없다).
열린 것을 막혔다고 하거나 막힌 것을 열렸다고 하면 안 된다. 모르는 것을 안다고 해서도 안 된다.
"""
import contextlib, io, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import tmpdir

OPEN, SHUT, WHO = "열림", "막음", "모름"
_JF = "class {n} extends OncePerRequestFilter {{\n  protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain) throws Exception {{\n    {b}\n  }}\n}}"
_KF = "class {n} : OncePerRequestFilter() {{\n  override fun doFilterInternal(request: HttpServletRequest, response: HttpServletResponse, chain: FilterChain) {{\n    {b}\n  }}\n}}"
_KI = "class {n} : HandlerInterceptor {{\n  override fun preHandle(request: HttpServletRequest, response: HttpServletResponse, handler: Any): Boolean {b}\n}}"
_CS = "public class {n} {{\n  private readonly RequestDelegate _next;\n  public async Task InvokeAsync(HttpContext context) {{\n    {b}\n  }}\n}}"
_CF = "public class {n} : ActionFilterAttribute {{\n  public override void OnActionExecuting(ActionExecutingContext context) {{\n    {b}\n  }}\n}}"
_GO = "func {n}(next http.Handler) http.Handler {{\n\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {{\n\t\t{b}\n\t}})\n}}"
_EC = "func {n}(next echo.HandlerFunc) echo.HandlerFunc {{\n\treturn func(c echo.Context) error {{\n\t\t{b}\n\t}}\n}}"

CASES = {
    "java": [
        ("JwtFill", OPEN, _JF, "String t = resolve(request);\n    if (t != null && provider.validate(t)) { SecurityContextHolder.getContext().setAuthentication(provider.of(t)); }\n    chain.doFilter(request, response);\n  }\n"
                               "  private String resolve(HttpServletRequest request) {\n    String h = request.getHeader(\"Authorization\");\n    return h != null && h.startsWith(\"Bearer \") ? h.substring(7) : null;"),
        ("SessionGate", SHUT, _JF, "HttpSession s = request.getSession(false);\n    if (s == null || s.getAttribute(\"user\") == null) { response.sendRedirect(\"/login\"); return; }\n    chain.doFilter(request, response);"),
        ("SessionNoReturn", OPEN, _JF, "if (request.getSession().getAttribute(\"user\") == null) { response.sendRedirect(\"/login\"); }\n    chain.doFilter(request, response);"),
        ("OptionalHeader", OPEN, _JF, "String t = Optional.ofNullable(request.getHeader(\"Authorization\")).orElseThrow(() -> new IllegalStateException());\n    chain.doFilter(request, response);"),
        ("ApiKey", SHUT, _JF, "String k = request.getHeader(\"X-Api-Key\");\n    if (k == null || !k.equals(apiKey)) { response.sendError(401); return; }\n    chain.doFilter(request, response);"),
        ("SkipSome", WHO, _JF, "if (request.getRequestURI().startsWith(\"/open\")) { chain.doFilter(request, response); return; }\n    if (request.getSession().getAttribute(\"user\") == null) { response.sendError(401); return; }\n    chain.doFilter(request, response);"),
        ("Swallow", OPEN, _JF, "try { LoginHolder.set(jwt.parseClaimsJws(request.getHeader(\"Authorization\"))); } catch (JwtException e) { log.warn(\"bad token\"); }\n    chain.doFilter(request, response);"),
        ("FluxHeader", OPEN, "class {n} implements WebFilter {{\n  public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {{\n    {b}\n  }}\n}}",
         "String t = exchange.getRequest().getHeaders().getFirst(\"Authorization\");\n    if (t == null) { exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED); return exchange.getResponse().setComplete(); }\n    return chain.filter(exchange);"),
        ("FluxVerify", SHUT, "class {n} implements GlobalFilter {{\n  public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {{\n    {b}\n  }}\n}}",
         "String t = exchange.getRequest().getHeaders().getFirst(\"Authorization\");\n    if (t == null || !tokens.validate(t)) { exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED); return exchange.getResponse().setComplete(); }\n    return chain.filter(exchange);"),
    ],
    "kotlin": [
        ("KtHeader", OPEN, _KF, "val t = request.getHeader(\"Authorization\")?.removePrefix(\"Bearer \")\n    if (t.isNullOrBlank()) { response.sendError(401); return }\n    chain.doFilter(request, response)"),
        ("KtLookup", SHUT, _KF, "val t = request.getHeader(\"Authorization\") ?: return response.sendError(401)\n    val m = members.find(t) ?: throw LoginException()\n    LoginHolder.set(m)\n    chain.doFilter(request, response)"),
        ("KtIfToken", OPEN, _KF, "val t = request.getHeader(\"Authorization\")\n    if (t != null) { LoginHolder.set(tokens.verify(t)) }\n    chain.doFilter(request, response)"),
        ("KtSession", SHUT, _KI, "= request.session.getAttribute(\"member\") != null"),
        ("KtRedirect", SHUT, _KI, "{ val m = request.getSession(false)?.getAttribute(\"member\")\n    if (m == null) { response.sendRedirect(\"/login\"); return false }\n    return true }"),
        ("KtTrue", OPEN, _KI, "{ log.info(\"req\")\n    return true }"),
    ],
    "csharp": [
        ("CsUser", SHUT, _CS, "if (!context.User.Identity.IsAuthenticated) { context.Response.StatusCode = 401; return; }\n    await _next(context);"),
        ("CsHeader", OPEN, _CS, "var t = context.Request.Headers[\"Authorization\"].ToString();\n    if (string.IsNullOrEmpty(t)) { context.Response.StatusCode = 401; return; }\n    await _next(context);"),
        ("CsKey", SHUT, _CS, "if (!context.Request.Headers.TryGetValue(\"X-Api-Key\", out var key) || key != _options.Key) { context.Response.StatusCode = 401; return; }\n    await _next(context);"),
        ("CsSession", SHUT, _CF, "if (context.HttpContext.Session.GetInt32(\"uid\") == null) { context.Result = new RedirectToActionResult(\"Login\", \"Account\", null); }"),
        ("CsLog", OPEN, _CF, "if (context.HttpContext.Session.GetString(\"uid\") == null) { _log.LogInformation(\"no login\"); }"),
        ("CsForget", OPEN, _CS, "if (context.Session.GetString(\"uid\") == null) { context.Response.Redirect(\"/login\"); }\n    await _next(context);"),
    ],
    "go": [
        ("NetNoReturn", OPEN, _GO, "if r.Header.Get(\"Authorization\") == \"\" {\n\t\t\thttp.Error(w, \"no\", 401)\n\t\t}\n\t\tnext.ServeHTTP(w, r)"),
        ("NetVerify", SHUT, _GO, "claims, err := parse(strings.TrimPrefix(r.Header.Get(\"Authorization\"), \"Bearer \"))\n\t\tif err != nil {\n\t\t\thttp.Error(w, \"no\", 401)\n\t\t\treturn\n\t\t}\n\t\tnext.ServeHTTP(w, r.WithContext(with(r.Context(), claims)))"),
        ("NetCookie", SHUT, _GO, "c, err := r.Cookie(\"sid\")\n\t\tif err != nil {\n\t\t\thttp.Redirect(w, r, \"/login\", 302)\n\t\t\treturn\n\t\t}\n\t\tif _, ok := sessions[c.Value]; !ok {\n\t\t\thttp.Error(w, \"no\", 401)\n\t\t\treturn\n\t\t}\n\t\tnext.ServeHTTP(w, r)"),
        ("NetParts", OPEN, _GO, "parts := strings.Split(r.Header.Get(\"Authorization\"), \" \")\n\t\tif len(parts) != 2 {\n\t\t\thttp.Error(w, \"no\", 401)\n\t\t\treturn\n\t\t}\n\t\tnext.ServeHTTP(w, r)"),
        ("NetKey", SHUT, _GO, "if r.Header.Get(\"X-API-Key\") != cfg.Key {\n\t\t\thttp.Error(w, \"no\", 401)\n\t\t\treturn\n\t\t}\n\t\tnext.ServeHTTP(w, r)"),
        ("NetKeyUnset", SHUT, _GO, "if key == \"\" || r.Header.Get(\"X-API-Key\") != key {\n\t\t\thttp.Error(w, \"no\", 401)\n\t\t\treturn\n\t\t}\n\t\tnext.ServeHTTP(w, r)"),
        ("NetKeyThere", OPEN, _GO, "if r.Header.Get(\"X-API-Key\") == \"\" {\n\t\t\thttp.Error(w, \"no\", 401)\n\t\t\treturn\n\t\t}\n\t\tnext.ServeHTTP(w, r)"),
        ("EchoUser", SHUT, _EC, "if c.Get(\"user\") == nil {\n\t\t\treturn echo.NewHTTPError(401)\n\t\t}\n\t\treturn next(c)"),
        ("EchoFill", OPEN, _EC, "c.Set(\"user\", lookup(c.Request().Header.Get(\"Authorization\")))\n\t\treturn next(c)"),
        ("FiberHeader", OPEN, "func {n}(c *fiber.Ctx) error {{\n\t{b}\n}}", "if c.Get(\"Authorization\") == \"\" {\n\t\treturn c.SendStatus(401)\n\t}\n\treturn c.Next()"),
        ("FiberLocal", SHUT, "func {n}(c *fiber.Ctx) error {{\n\t{b}\n}}", "if c.Locals(\"user\") == nil {\n\t\treturn c.SendStatus(401)\n\t}\n\treturn c.Next()"),
    ],
    "javascript": [
        ("koaThrow", SHUT, "const {n} = async (ctx, next) => {{\n  {b}\n}};", "if (!ctx.session.user) { ctx.throw(401); }\n  await next();"),
        ("koaStatus", SHUT, "const {n} = async (ctx, next) => {{\n  {b}\n}};", "if (!ctx.state.user) { ctx.status = 401; return; }\n  await next();"),
        ("koaForget", OPEN, "const {n} = async (ctx, next) => {{\n  {b}\n}};", "if (!ctx.headers.authorization) ctx.status = 401;\n  await next();"),
        ("fastSession", SHUT, "async function {n}(request, reply) {{\n  {b}\n}}", "if (!request.session.user) { return reply.code(401).send({}); }"),
        ("fastJwt", SHUT, "async function {n}(request, reply) {{\n  {b}\n}}", "try { await request.jwtVerify(); } catch (e) { reply.send(e); }"),
        ("fastCode", OPEN, "async function {n}(request, reply) {{\n  {b}\n}}", "if (!request.session.user) { reply.code(401); }"),
        ("withSession", SHUT, "const {n} = (handler) => async (req, res) => {{\n  {b}\n}};", "const session = await getServerSession(req, res, options);\n  if (!session) return res.status(401).end();\n  return handler(req, res);"),
        ("withMember", OPEN, "function {n}(handler) {{\n  return async (req, res) => {{\n    {b}\n  }};\n}}", "req.member = await members.bySid(req.cookies.sid);\n    return handler(req, res);"),
        ("honoHeader", OPEN, "const {n} = async (c, next) => {{\n  {b}\n}};", "if (!c.req.header('Authorization')) return c.json({}, 401);\n  await next();"),
        ("roleOf", SHUT, "function {n}(...roles) {{\n  return (req, res, next) => {{\n    {b}\n  }};\n}}", "if (!req.user || !roles.includes(req.user.role)) return res.status(403).end();\n    next();"),
        ("typeofUser", SHUT, "function {n}(req, res, next) {{\n  {b}\n}}", "if (typeof req.user === 'undefined') return res.status(401).end();\n  next();"),
        ("byPath", WHO, "function {n}(req, res, next) {{\n  {b}\n}}", "if (req.path === '/health') return next();\n  if (!req.user) return res.status(401).end();\n  next();"),
        ("byEnv", WHO, "function {n}(req, res, next) {{\n  {b}\n}}", "if (process.env.NODE_ENV !== 'production') return next();\n  if (!req.user) return res.status(401).end();\n  next();"),
        ("byFinder", SHUT, "async function {n}(req, res, next) {{\n  {b}\n}}", "const token = req.headers.authorization;\n  const row = await Session.findOne({ where: { token } });\n  if (!row) return res.status(401).end();\n  req.member = row.member;\n  next();"),
        ("destructured", OPEN, "function {n}(req, res, next) {{\n  {b}\n}}", "const { authorization } = req.headers;\n  if (!authorization) return res.status(401).end();\n  next();"),
        ("nullOnly", WHO, "function {n}(req, res, next) {{\n  {b}\n}}", "if (req.user === null) return res.status(401).end();\n  next();"),
    ],
    "python": [
        ("DjGate", SHUT, "class {n}:\n    def __call__(self, request):\n        {b}\n# django", "if not request.user.is_authenticated:\n            return redirect('/login')\n        return self.get_response(request)"),
        ("DjTruthy", OPEN, "from django.shortcuts import redirect\n\n\ndef {n}(view):\n    def inner(request, *a, **k):\n        {b}\n    return inner", "if request.user:\n            return view(request, *a, **k)\n        return redirect('/login')"),
        ("DjStaff", SHUT, "from django.core.exceptions import PermissionDenied\n\n\ndef {n}(view):\n    @wraps(view)\n    def inner(request, *a, **k):\n        {b}\n    return inner", "if not request.user.is_staff:\n            raise PermissionDenied\n        return view(request, *a, **k)"),
        ("DjProcess", SHUT, "class {n}:\n    def process_request(self, request):\n        {b}", "if not request.session.get('uid'):\n            return redirect('/login')"),
        ("DjFill", OPEN, "class {n}:\n    def process_request(self, request):\n        {b}", "request.member = Member.objects.filter(token=request.META.get('HTTP_AUTHORIZATION')).first()"),
        ("DrfReal", SHUT, "from rest_framework.permissions import BasePermission\n\n\nclass {n}(BasePermission):\n    def has_permission(self, request, view):\n        {b}", "return bool(request.user and request.user.is_authenticated)"),
        ("DrfTrue", OPEN, "class {n}:\n    def has_permission(self, request, view):\n        {b}", "return True"),
        ("DrfSafe", WHO, "from rest_framework.permissions import SAFE_METHODS\n\n\nclass {n}:\n    def has_permission(self, request, view):\n        {b}", "return request.method in SAFE_METHODS or request.user.is_authenticated"),
        ("StarHeader", OPEN, "class {n}(BaseHTTPMiddleware):\n    async def dispatch(self, request, call_next):\n        {b}", "if not request.headers.get('Authorization'):\n            return JSONResponse({}, 401)\n        return await call_next(request)"),
        ("before_gate", SHUT, "@app.before_request\ndef {n}():\n    {b}", "if 'uid' not in session:\n        return redirect('/login')"),
        ("before_fill", OPEN, "@app.before_request\ndef {n}():\n    {b}", "g.user = db.users.find_one({'uid': session.get('uid')})"),
        ("ensure_sync_deco", SHUT, "def {n}(f):\n    @wraps(f)\n    def inner(*a, **k):\n        {b}\n    return inner", "if not current_user.is_authenticated:\n            return current_app.login_manager.unauthorized()\n        return current_app.ensure_sync(f)(*a, **k)"),
        ("role_factory", SHUT, "def {n}(role):\n    def deco(f):\n        @wraps(f)\n        def inner(*a, **k):\n            {b}\n        return inner\n    return deco", "if session.get('role') != role:\n                abort(403)\n            return f(*a, **k)"),
    ],
    "php": [
        ("CiGate", SHUT, "class {n} implements FilterInterface\n{{\n    public function before(RequestInterface $request, $arguments = null)\n    {{\n        {b}\n    }}\n}}", "if (!session()->get('logged_in')) { return redirect()->to('/login'); }"),
        ("CiLog", OPEN, "class {n} implements FilterInterface\n{{\n    public function before(RequestInterface $request, $arguments = null)\n    {{\n        {b}\n    }}\n}}", "if (!session()->get('logged_in')) { log_message('info', 'no login'); }"),
        ("PsrHeader", OPEN, "class {n} implements MiddlewareInterface\n{{\n    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface\n    {{\n        {b}\n    }}\n}}",
         "if (!$request->getHeaderLine('Authorization')) { return new Response(401); }\n        return $handler->handle($request);"),
        ("LaraRole", SHUT, "namespace App\\Http\\Middleware;\nclass {n}\n{{\n    public function handle(Request $request, Closure $next, ...$roles)\n    {{\n        {b}\n    }}\n}}", "abort_unless($request->user() && $request->user()->hasRole($roles), 403);\n        return $next($request);"),
        ("LaraGuest", SHUT, "namespace App\\Http\\Middleware;\nclass {n}\n{{\n    public function handle($request, Closure $next)\n    {{\n        {b}\n    }}\n}}", "if (Auth::guest()) { return redirect()->guest('login'); }\n        return $next($request);"),
    ],
    "ruby": [
        ("RackHeader", OPEN, "class {n}\n  def initialize(app)\n    @app = app\n  end\n\n  def call(env)\n    {b}\n  end\nend", "return [401, {}, []] if env['HTTP_AUTHORIZATION'].nil?\n    @app.call(env)"),
        ("require_staff", SHUT, "class ApplicationController < ActionController::Base\n  def {n}\n    {b}\n  end\nend", "raise ActionController::RoutingError, 'x' unless current_user&.staff?"),
        ("set_member", OPEN, "class BaseController < ActionController::Base\n  def {n}\n    {b}\n  end\nend", "@member = Member.find_by(id: session[:member_id])"),
        ("basic_auth", SHUT, "class AdminController < ActionController::Base\n  def {n}\n    {b}\n  end\nend", "authenticate_or_request_with_http_basic { |u, p| u == ENV['U'] && p == ENV['P'] }"),
        ("helper_gate", SHUT, "class ShopController < ActionController::Base\n  def {n}\n    {b}\n  end\n\n  def signed?\n    session[:uid].present?\n  end\nend", "redirect_to login_path unless signed?"),
    ],
}
EXT = {"java": "java", "kotlin": "kt", "csharp": "cs", "go": "go", "javascript": "js", "python": "py", "php": "php", "ruby": "rb"}
HOOK = {"DjGate": "__call__", "StarHeader": "dispatch", "PsrHeader": "process", "RackHeader": "call"}


def main() -> int:
    from analyzer.code import graph as G
    from analyzer.code.auth import AuthDetector
    from analyzer.inventory import scan_repo
    from analyzer.repos import find_repos
    td, only, bad, n = tmpdir.make("ca_anon_"), sys.argv[1:], [], 0
    for lang, cases in CASES.items():
        if only and lang not in only:
            continue
        top = td / lang
        for name, _, tpl, b in cases:
            p = top / "app" / (f"m_{name}." + EXT[lang])
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(("<?php\n" if lang == "php" else "package m\n\n" if lang == "go" else "") + tpl.format(n=name, b=b) + "\n", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            repos = find_repos(top)
            files = [Path(G.extract_repo(str(r), str(top), str(td / ("cache_" + lang)))) for r in repos]
            g = G.Graph(top, {r.relative_to(top).as_posix(): scan_repo(r, top) for r in repos})
            g.load(files)
            g.build()
        passes = AuthDetector(g).off.passes
        for name, want, _, _ in cases:
            n += 1
            fs = [f for f in g.funcs.values() if f["file"].endswith(f"m_{name}." + EXT[lang]) and f["kind"] != "file"]
            f = next((f for f in fs if f["name"] in (name, HOOK.get(name))), None) or next((f for f in fs if f["cls"] == name and f["name"] not in ("initialize", "resolve")), None)
            got = "찾지 못함" if f is None else OPEN if passes.passes(f) else SHUT if passes.blocks(f) else WHO
            if only:
                r = {w: passes.run(f, *w).out for w in (("none",), ("fake",), ("member",), ("none", True), ("fake", True))} if f else {}
                print(f"  {name:18} {want} → {got}   " + " ".join(f"{w[0]}{'!' if len(w) > 1 else ''}=" + "".join(c for b, c in ((1, "G"), (2, "S"), (8, "T")) if o & b) for w, o in r.items()))
            if got != want:
                bad.append(f"{lang} {name}: {want} → {got}")
    print(f"함수를 돌려 본 답: {n}개 가운데 틀린 것 {len(bad)}")
    for b in bad:
        print("  ✘", b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
