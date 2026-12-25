"""이름은 로그인 확인인데 본문이 아무도 막지 않는 것을 가리는가. 막는 것을 막지 않는다고 하면 안 된다 (그쪽이 더 나쁘다)

  python tests/never_stops_test.py          python tests/never_stops_test.py express      (하나만, 판정을 모두 찍는다)

CASES: 스택 → [(이름, 검사의 본문, 막는가)]. 검사 하나에 주소 하나를 붙여 돌린다. 막는 것은 REQUIRED, 막지 않는 것은 REQUIRED 가 아니면서 never-stops 라고 적어야 한다.
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import tmpdir
from gate_off_test import judge, write

CASES = {
    "express": [
        ("requireSession", "req.member = req.session.member;\n  next();", False),
        ("requireToken", "try { req.member = jwt.verify(req.headers.authorization, KEY); } catch (e) { /* 무시 */ }\n  next();", False),
        ("checkLogin", "if (!req.session.member) { console.log('로그인하지 않은 요청'); }\n  next();", False),
        ("ensureLogin", "findMember(req.cookies.sid).then((m) => { req.member = m; next(); });", False),
        ("requireRedirect", "if (!req.session.member) return res.redirect('/login');\n  next();", True),
        ("verifyLogin", "req.member = jwt.verify(req.headers.authorization, KEY);\n  next();", True),
        ("authBranch", "if (req.session.member) { next(); }", True),
        ("authPassport", "passport.authenticate('jwt', { session: false })(req, res, next);", True),
        ("authOwn", "req.uid = req.member.id;\n  next();", True),
        ("authNextErr", "next(req.session.member ? undefined : new Error('no'));", True),
        ("authHelper", "if (!allowed(req, res)) return;\n  next();", True),
        ("requireAuth", "if (!req.session.member) { res.statusCode = 403; return res.end(); }\n  next();", True),
        ("requireLoginOrFail", "loginOrFail(req);\n  next();", True),
        ("requireJwt", "const t = req.headers.authorization;\n  if (t) { req.member = jwt.verify(t, KEY); }\n  next();", False),                       # 토큰이 없으면 건너뛴다
        ("requireJwtEarly", "const t = req.headers.authorization;\n  if (!t) return next();\n  jwt.verify(t, KEY, (err, m) => { if (err) return res.sendStatus(401); req.member = m; next(); });", False),
        ("requireHeader", "if (!req.headers.authorization) return res.sendStatus(401);\n  next();", False),                                              # 있는지만 본다
        ("requireBearer", "const h = req.headers.authorization || '';\n  if (!h.startsWith('Bearer ')) return res.sendStatus(401);\n  next();", False),
        ("requireDecoded", "const m = jwt.decode((req.headers.authorization || '').split(' ')[1]);\n  if (!m) return res.sendStatus(401);\n  req.member = m;\n  next();", False),
        ("requireAdminHeader", "if (req.headers['x-user-role'] !== 'admin') return res.sendStatus(403);\n  next();", False),
        ("requireLoginPage", "if (!req.session.member) res.redirect('/login');\n  next();", False),                                                       # return 이 빠졌다
        ("verifyJwtCallback", "jwt.verify(req.headers.authorization, KEY, (err, m) => { if (err) return res.sendStatus(401); req.member = m; next(); });", True),
        ("requireApiKey", "if (req.headers['x-api-key'] !== process.env.API_KEY) return res.sendStatus(401);\n  next();", True),
        ("requireMember", "findMember(req.cookies.sid).then((m) => { if (!m) return res.sendStatus(401); req.member = m; next(); }).catch(next);", True),
    ],
    "nest": [
        ("OpenLoginGuard", "canActivate(ctx) { this.log(ctx); return true; }\n  log(ctx) { console.log(ctx.switchToHttp().getRequest().url); }", False),
        ("SoftJwtGuard", "handleRequest(err, user) { return user; }", False, "AuthGuard('jwt')"),
        ("SessionLoginGuard", "canActivate(ctx) { return !!ctx.switchToHttp().getRequest().session.member; }", True),
        ("HardJwtGuard", "handleRequest(err, user) { if (err || !user) throw err || new UnauthorizedException(); return user; }", True, "AuthGuard('jwt')"),
        ("PlainJwtGuard", "canActivate(ctx) { return super.canActivate(ctx); }", True, "AuthGuard('jwt')"),
        ("AskLoginGuard", "canActivate(ctx) { return this.members.isLoggedIn(ctx.switchToHttp().getRequest()); }", True),
        ("AuthHeaderGuard", "canActivate(ctx) { const req = ctx.switchToHttp().getRequest(); if (!req.headers.authorization) throw new UnauthorizedException(); return true; }", False),
        ("JwtTokenGuard", "async canActivate(ctx) { const req = ctx.switchToHttp().getRequest(); const [type, token] = req.headers.authorization?.split(' ') ?? []; if (!token) throw new UnauthorizedException(); "
                          "try { req.user = await this.jwt.verifyAsync(token); } catch { throw new UnauthorizedException(); } return true; }", True),
        ("RolesAuthGuard", "canActivate(ctx) { const { user } = ctx.switchToHttp().getRequest(); return user.roles.includes('admin'); }", True),
    ],
    "flask": [
        ("login_required", "g.member = find_member(session.get('uid'))\n        return f(*a, **k)", False),
        ("require_login", "if not session.get('uid'):\n            app.logger.warning('로그인하지 않은 요청')\n        return f(*a, **k)", False),
        ("login_needed", "try:\n            g.member = decode_token(request.headers['Authorization'])\n        except Exception:\n            g.member = None\n        return f(*a, **k)", False),
        ("login_redirect", "if not session.get('uid'):\n            return redirect('/login')\n        return f(*a, **k)", True),
        ("login_key", "g.uid = session['uid']\n        return f(*a, **k)", True),
        ("login_branch", "if session.get('uid'):\n            return f(*a, **k)", True),
        ("login_ternary", "return f(*a, **k) if session.get('uid') else login_page()", True),
        ("login_or_404", "g.member = member_or_404(session.get('uid'))\n        return f(*a, **k)", True),
        ("login_assert", "assert session.get('uid')\n        return f(*a, **k)", True),
        ("login_jwt", "t = request.headers.get('Authorization')\n        if t:\n            g.member = jwt.decode(t, KEY, algorithms=['HS256'])\n        return f(*a, **k)", False),
        ("login_header", "if not request.headers.get('Authorization'):\n            abort(401)\n        return f(*a, **k)", False),
        ("login_unsigned", "try:\n            g.member = jwt.decode(request.headers['Authorization'], options={'verify_signature': False})\n        except Exception:\n            abort(401)\n        return f(*a, **k)", False),
        ("login_strict", "try:\n            g.member = jwt.decode(request.headers['Authorization'], KEY, algorithms=['HS256'])\n        except Exception:\n            abort(401)\n        return f(*a, **k)", True),
    ],
    "fastapi": [
        ("current_user", "def current_user(sid: str | None = Cookie(None)):\n    return MEMBERS.get(sid)", False),
        ("auth_user", "async def auth_user(authorization: str = Header(None)):\n    member = MEMBERS.get(authorization)\n    if member is None:\n        print('모르는 토큰')\n    return member", False),
        ("login_user", "def login_user(base=Depends(current_user)):\n    return base", False),
        ("current_member", "def current_member(sid: str | None = Cookie(None)):\n    if sid not in MEMBERS:\n        raise HTTPException(401)\n    return MEMBERS[sid]", True),
        ("login_member", "def login_member(token: str = Depends(oauth2_scheme)):\n    return MEMBERS.get(token)", False),                              # 모르는 토큰이면 None 을 줄 뿐이다
        ("strict_member", "def strict_member(token: str = Depends(oauth2_scheme)):\n    member = MEMBERS.get(token)\n    if not member:\n        raise HTTPException(401)\n    return member", True),
        ("jwt_member", "def jwt_member(authorization: str = Header(None)):\n    if authorization:\n        return jwt.decode(authorization, KEY, algorithms=['HS256'])\n    return None", False),
        ("login_token", "def login_token(x_token: str = Header(...)):\n    return x_token", False),
        ("auth_member", "def auth_member(base=Depends(current_member)):\n    return base", True),
    ],
    "rails": [
        ("authenticate_token!", "@member = Member.find_by(token: request.headers['X-Token'])", False),
        ("require_login", "logger.info('로그인하지 않은 요청') unless session[:uid]", False),
        ("authenticate_member!", "redirect_to '/login' unless session[:uid]", True),
        ("require_session", "head :unauthorized if session[:uid].nil?", True),
        ("authenticate_found!", "@member = Member.find(session[:uid])", True),
        ("authenticate_bang!", "@member = Member.find_by!(token: request.headers['X-Token'])", True),
        ("authenticate_api!", "head :unauthorized if request.headers['Authorization'].blank?", False),
        ("require_token", "token = request.headers['Authorization']\n    @member = JsonWebToken.decode(token) if token", False),
        ("authenticate_key!", "head :unauthorized unless request.headers['X-Api-Key'] == ENV['API_KEY']", True),
        ("require_member", "@member = Member.find_by(token: request.headers['X-Token'])\n    head :unauthorized unless @member", True),
    ],
    "laravel": [
        ("CheckLogin", "$request->attributes->set('member', Member::where('sid', session('sid'))->first());\n        return $next($request);", False),
        ("RequireLogin", "if (!session('uid')) { Log::info('로그인하지 않은 요청'); }\n        return $next($request);", False),
        ("EnsureLogin", "if (!session('uid')) { return redirect('/login'); }\n        return $next($request);", True),
        ("AuthAbort", "abort_if(!session('uid'), 403);\n        return $next($request);", True),
        ("AuthHeader", "if (!$request->header('Authorization')) { return response()->json([], 401); }\n        return $next($request);", False),
        ("AuthJwt", "$t = $request->bearerToken();\n        if ($t) { $request->attributes->set('member', JWT::decode($t, $this->key)); }\n        return $next($request);", False),
        ("AuthKey", "if ($request->header('X-Api-Key') !== config('app.partner_key')) { abort(401); }\n        return $next($request);", True),
        ("AuthMember", "$m = Member::where('token', $request->bearerToken())->first();\n        if (!$m) { return response()->json([], 401); }\n        return $next($request);", True),
        ("AuthOwner", "$request->attributes->set('uid', $request->user()->id);\n        return $next($request);", True),
    ],
    "spring": [
        ("LoginInterceptor", "LoginHolder.set(request.getSession().getAttribute(\"member\"));\n    return true;", False),
        ("AuthInterceptor", "if (request.getSession().getAttribute(\"member\") == null) { log.info(\"로그인하지 않은 요청\"); }\n    return true;", False),
        ("SessionInterceptor", "return request.getSession().getAttribute(\"member\") != null;", True),
        ("TokenInterceptor", "Member member = members.verify(request.getHeader(\"Authorization\"));\n    LoginHolder.set(member);\n    return true;", True),
        ("LoginRedirectInterceptor", "if (request.getSession().getAttribute(\"member\") == null) { response.sendRedirect(\"/login\"); return false; }\n    return true;", True),
        ("JwtInterceptor", "String t = request.getHeader(\"Authorization\");\n    if (t != null) { LoginHolder.set(members.verify(t)); }\n    return true;", False),
        ("TokenHeaderInterceptor", "if (!StringUtils.hasText(request.getHeader(\"Authorization\"))) { response.setStatus(401); return false; }\n    return true;", False),
        ("LoginPageInterceptor", "if (request.getSession().getAttribute(\"member\") == null) { response.sendRedirect(\"/login\"); }\n    return true;", False),
        ("ApiKeyAuthInterceptor", "if (!apiKey.equals(request.getHeader(\"X-Api-Key\"))) { response.sendError(401); return false; }\n    return true;", True),
        ("LoginOwnerInterceptor", "Member member = members.of(request.getHeader(\"Authorization\"));\n    LoginHolder.set(member.getId());\n    return true;", True),
    ],
    "gin": [
        ("AuthRequired", "member := sessions.Default(c).Get(\"member\")\n\t\tc.Set(\"member\", member)\n\t\tc.Next()", False),
        ("LoginRequired", "if sessions.Default(c).Get(\"member\") == nil {\n\t\t\tlog.Println(\"로그인하지 않은 요청\")\n\t\t}\n\t\tc.Next()", False),
        ("AuthAbort", "if sessions.Default(c).Get(\"member\") == nil {\n\t\t\tc.AbortWithStatus(401)\n\t\t\treturn\n\t\t}\n\t\tc.Next()", True),
        ("AuthJSON", "if sessions.Default(c).Get(\"member\") == nil {\n\t\t\tc.JSON(401, gin.H{\"error\": \"login\"})\n\t\t\treturn\n\t\t}\n\t\tc.Next()", False),                   # Abort 가 없으면 다음 처리기가 돈다
        ("AuthHeader", "if c.GetHeader(\"Authorization\") == \"\" {\n\t\t\tc.AbortWithStatus(401)\n\t\t\treturn\n\t\t}\n\t\tc.Next()", False),
        ("AuthJwt", "t := strings.TrimPrefix(c.GetHeader(\"Authorization\"), \"Bearer \")\n\t\tif t == \"\" {\n\t\t\tc.Next()\n\t\t\treturn\n\t\t}\n\t\tclaims, err := parseToken(t)\n\t\tif err != nil {\n\t\t\tc.AbortWithStatus(401)\n\t\t\treturn\n\t\t}\n\t\tc.Set(\"member\", claims)\n\t\tc.Next()", False),
        ("AuthKey", "if c.GetHeader(\"X-Api-Key\") != os.Getenv(\"API_KEY\") {\n\t\t\tc.AbortWithStatus(401)\n\t\t\treturn\n\t\t}\n\t\tc.Next()", True),
        ("LoginMust", "c.Set(\"uid\", c.MustGet(\"member\"))\n\t\tc.Next()", True),
    ],
}


def app(stack: str, cases: list) -> str:
    """검사 하나에 주소 /c<번호> 하나"""
    out = {}
    if stack == "express":
        out["package.json"] = '{"name": "shop", "dependencies": {"express": "4.19.2", "jsonwebtoken": "9.0.2", "passport": "0.7.0"}}'
        out["checks.js"] = "const jwt = require('jsonwebtoken');\nconst passport = require('passport');\nconst KEY = process.env.KEY;\n" + \
            "function allowed(req, res) { if (req.session.member) return true; res.redirect('/login'); return false; }\nfunction loginOrFail(req) { if (!req.session.member) throw new Error('no'); }\n" + \
            "async function findMember(sid) { return db.collection('members').findOne({ sid }); }\n" + \
            "\n".join(f"function {n}(req, res, next) {{\n  {b}\n}}" for n, b, _ in cases) + "\nmodule.exports = { " + ", ".join(c[0] for c in cases) + " };"
        out["app.js"] = "const express = require('express');\nconst checks = require('./checks');\nconst app = express();\n" + \
            "\n".join(f"app.get('/c{i}', checks.{c[0]}, async (req, res) => {{ res.json(await db.collection('orders').find({{}}).toArray()); }});" for i, c in enumerate(cases)) + "\napp.listen(3000);"
    elif stack == "nest":
        out["package.json"] = '{"name": "shop", "dependencies": {"@nestjs/core": "10.3.0", "@nestjs/passport": "10.0.3"}}'
        out["src/guards.ts"] = "import { CanActivate, Injectable, UnauthorizedException } from '@nestjs/common';\nimport { AuthGuard } from '@nestjs/passport';\n" + \
            "\n".join(f"@Injectable()\nexport class {c[0]} {'extends ' + c[3] if len(c) > 3 else 'implements CanActivate'} {{\n  {c[1]}\n}}" for c in cases)
        out["src/orders.controller.ts"] = "import { Controller, Get, UseGuards } from '@nestjs/common';\nimport { " + ", ".join(c[0] for c in cases) + " } from './guards';\n@Controller()\nexport class OrdersController {\n  constructor(private readonly orders: OrderRepository) {}\n" + \
            "\n".join(f"  @UseGuards({c[0]})\n  @Get('c{i}')\n  list{i}() {{ return this.orders.find(); }}" for i, c in enumerate(cases)) + "\n}"
    elif stack == "flask":
        out["requirements.txt"] = "flask==3.0.3"
        out["checks.py"] = "from functools import wraps\nfrom flask import abort, g, redirect, request, session\nfrom app import app\n\n\ndef find_member(uid):\n    return db.members.find_one({'uid': uid})\n\n\ndef member_or_404(uid):\n    return find_member(uid) or abort(404)\n\n\n" + \
            "\n\n\n".join(f"def {n}(f):\n    @wraps(f)\n    def inner(*a, **k):\n        {b}\n    return inner" for n, b, _ in cases)
        out["app.py"] = "from flask import Flask, jsonify\nfrom checks import " + ", ".join(c[0] for c in cases) + "\n\napp = Flask(__name__)\n\n\n" + \
            "\n\n\n".join(f"@app.get('/c{i}')\n@{c[0]}\ndef list{i}():\n    return jsonify(db.orders.find({{}}))" for i, c in enumerate(cases))
    elif stack == "fastapi":
        out["requirements.txt"] = "fastapi==0.111.0"
        out["main.py"] = "from fastapi import Cookie, Depends, FastAPI, Header, HTTPException\nfrom fastapi.security import OAuth2PasswordBearer\n\napp = FastAPI()\nMEMBERS = {}\noauth2_scheme = OAuth2PasswordBearer(tokenUrl='token')\n\n\n" + \
            "\n\n\n".join(c[1] for c in cases) + "\n\n\n" + "\n\n\n".join(f"@app.get('/c{i}')\ndef list{i}(who=Depends({c[0]})):\n    return db.query(Order).all()" for i, c in enumerate(cases))
    elif stack == "rails":
        out["Gemfile"] = "gem 'rails', '7.1.3'"
        out["config/routes.rb"] = "Rails.application.routes.draw do\n" + "\n".join(f"  get '/c{i}', to: 'c{i}#index'" for i, _ in enumerate(cases)) + "\nend"
        for i, (n, b, _) in enumerate(cases):
            out[f"app/controllers/c{i}_controller.rb"] = f"class C{i}Controller < ActionController::Base\n  before_action :{n}\n\n  def index\n    render json: Order.all\n  end\n\n  private\n\n  def {n}\n    {b}\n  end\nend"
    elif stack == "laravel":
        out["composer.json"] = '{"require": {"laravel/framework": "^11.0"}}'
        for n, b, _ in cases:
            out[f"app/Http/Middleware/{n}.php"] = f"<?php\nnamespace App\\Http\\Middleware;\nuse Closure;\nuse Illuminate\\Http\\Request;\nclass {n}\n{{\n    public function handle(Request $request, Closure $next)\n    {{\n        {b}\n    }}\n}}"
        out["app/Http/Controllers/OrderController.php"] = "<?php\nnamespace App\\Http\\Controllers;\nuse App\\Models\\Order;\nclass OrderController extends Controller\n{\n" + "\n".join(f"    public function list{i}() {{ return Order::all(); }}" for i, _ in enumerate(cases)) + "\n}"
        out["routes/web.php"] = "<?php\nuse App\\Http\\Controllers\\OrderController;\nuse Illuminate\\Support\\Facades\\Route;\n" + "\n".join(f"use App\\Http\\Middleware\\{c[0]};" for c in cases) + "\n" + \
            "\n".join(f"Route::get('/c{i}', [OrderController::class, 'list{i}'])->middleware({c[0]}::class);" for i, c in enumerate(cases))
    elif stack == "spring":
        out["build.gradle"] = "dependencies { implementation 'org.springframework.boot:spring-boot-starter-web:3.2.5' }"
        out["src/main/java/kr/shop/ShopApplication.java"] = "package kr.shop;\n@SpringBootApplication\npublic class ShopApplication { public static void main(String[] a) { SpringApplication.run(ShopApplication.class, a); } }"
        for n, b, _ in cases:
            out[f"src/main/java/kr/shop/{n}.java"] = f"package kr.shop;\nimport org.springframework.web.servlet.HandlerInterceptor;\n@Component\npublic class {n} implements HandlerInterceptor {{\n  private final MemberClient members;\n  @Override\n  public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {{\n    {b}\n  }}\n}}"
        out["src/main/java/kr/shop/WebConfig.java"] = "package kr.shop;\nimport org.springframework.web.servlet.config.annotation.*;\n@Configuration\npublic class WebConfig implements WebMvcConfigurer {\n  @Override\n  public void addInterceptors(InterceptorRegistry registry) {\n" + \
            "\n".join(f"    registry.addInterceptor(new {c[0]}()).addPathPatterns(\"/c{i}\");" for i, c in enumerate(cases)) + "\n  }\n}"
        out["src/main/java/kr/shop/OrderController.java"] = "package kr.shop;\nimport org.springframework.web.bind.annotation.*;\n@RestController\npublic class OrderController {\n  private final OrderRepository orders;\n" + \
            "\n".join(f"  @GetMapping(\"/c{i}\")\n  public List<Order> list{i}() {{ return orders.findAll(); }}" for i, _ in enumerate(cases)) + "\n}"
    elif stack == "gin":
        out["go.mod"] = "module shop\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.10.0"
        out["main.go"] = "package main\n\nimport (\n\t\"log\"\n\n\t\"github.com/gin-contrib/sessions\"\n\t\"github.com/gin-gonic/gin\"\n)\n\n" + \
            "\n\n".join(f"func {n}() gin.HandlerFunc {{\n\treturn func(c *gin.Context) {{\n\t\t{b}\n\t}}\n}}" for n, b, _ in cases) + \
            "\n\n" + "\n\n".join(f"func list{i}(c *gin.Context) {{\n\tvar rows []Order\n\tdb.Find(&rows)\n\tc.JSON(200, rows)\n}}" for i, _ in enumerate(cases)) + \
            "\n\nfunc main() {\n\tr := gin.Default()\n" + "\n".join(f"\tr.GET(\"/c{i}\", {c[0]}(), list{i})" for i, c in enumerate(cases)) + "\n\tr.Run()\n}"
    return "".join(f"\n=== {k}\n{v}" for k, v in out.items()) + "\n"


def main() -> int:
    td, bad, n, only = tmpdir.make("ca_idle_"), [], 0, sys.argv[1:]
    for stack, cases in CASES.items():
        if only and stack not in only:
            continue
        write(td / stack, app(stack, cases))
        got = {k.split(" ", 1)[1].strip("/"): v for k, v in judge(td / stack, td / ("cache_" + stack)).items()}
        for i, c in enumerate(cases):
            n += 1
            have = got.get(f"c{i}") or got.get(f"c{i}/")
            if only:
                print(f"  c{i} {c[0]:26} {'막는다' if c[2] else '막지 않는다'} → {have and have[:3]}")
            ok = have and (have[0] == "REQUIRED" and "never-stops" not in have[1] if c[2] else have[0] != "REQUIRED" and "never-stops" in have[1])
            if not ok:
                bad.append(f"{stack} {c[0]}: {'막는다' if c[2] else '막지 않는다'} → {have and have[:3]}")
    print(f"막지 않는 검사를 가리는가: {n}개 가운데 틀린 것 {len(bad)}")
    for b in bad:
        print("  ✘", b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
