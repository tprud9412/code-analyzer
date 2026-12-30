"""요청이 지나는 문(analyzer/review/gates.py · skills/gates) — 서비스 밖의 설정까지 순서대로 찾는지, 이 요청과 상관없는 문은 빼는지, 안내 카드가 신호가 있을 때만 붙는지."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "skills")]
from analyzer.review import gates as G  # noqa: E402

F = {
    "gw/build.gradle": "implementation 'org.springframework.cloud:spring-cloud-starter-gateway:3.1.4'\n",
    "gw/src/main/resources/application.yml": """spring:
  cloud:
    gateway:
      routes:
        - id: order
          uri: http://order-service:8080
          predicates:
            - Path=/api/orders/**
          filters:
            - JwtAuth
""",
    "gw/src/main/java/a/JwtAuthGatewayFilterFactory.java": """package a;
@Component
public class JwtAuthGatewayFilterFactory extends AbstractGatewayFilterFactory<Object> {
    private static final List<String> SKIP_PATHS = List.of("/login");
    public GatewayFilter apply(Object config) {
        return (exchange, chain) -> {
            String p = exchange.getRequest().getURI().getPath();
            for (String w : SKIP_PATHS) { if (p.contains(w)) return chain.filter(exchange); }
            return deny(exchange, HttpStatus.UNAUTHORIZED);
        };
    }
}
""",
    "order-service/pom.xml": "<parent>\n<artifactId>spring-boot-starter-parent</artifactId>\n<version>2.7.18</version>\n</parent>\n",
    "order-service/src/main/java/b/SecurityConfig.java": """package b;
@Configuration
public class SecurityConfig {
    private static final String[] OPEN_URLS = {
        "/health", "/orders/public/**"
    };

    @Bean
    public SecurityFilterChain chain(HttpSecurity http) throws Exception {
        http.authorizeRequests()
            .antMatchers(OPEN_URLS).permitAll()
            .antMatchers(HttpMethod.GET, "/orders/**").permitAll()
            .anyRequest().authenticated();
        return http.build();
    }
}
""",
    "order-service/src/main/java/b/OrderController.java": """package b;
@RestController
@RequestMapping("/orders")
public class OrderController {
    @PreAuthorize("hasRole('ADMIN')")
    @DeleteMapping("/{id}")
    public void delete(@PathVariable Long id) {
        orderService.delete(id);
    }
}
""",
    "deploy/ingress.yaml": """apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: front
spec:
  rules:
    - http:
        paths:
          - path: /
            backend: { service: { name: gw } }
""",
    "blog/package.json": '{ "dependencies": { "express": "4.18.2" } }\n',
    "blog/app.js": """const app = require('express')();
app.use('/posts', posts);
app.use(requireLogin);
app.use('/admin', admin);
""",
    "blog/auth.js": """function requireLogin(req, res, next) {
  if (!req.headers.authorization) {
    res.status(401).json({});
  }
  next();
}
""",
    "blog/posts.js": """router.delete('/:id', requireLogin, (req, res) => {
  Post.remove(req.params.id);
});
""",
    "blog/nginx.conf": "server {\n  location /admin/ {\n    deny all;\n  }\n}\n",
    "team/api/composer.json": '{ "require": { "laravel/framework": "^9.0" } }\n',
    "team/api/routes/api.php": """<?php
Route::middleware(['auth:sanctum'])->group(function () {
    Route::get('/coupons', [CouponController::class, 'index']);
});
Route::delete('/coupons/{id}', [CouponController::class, 'destroy']);
""",
    "team/api/app/Http/Controllers/CouponController.php": """<?php
class CouponController extends Controller
{
    public function destroy($id)
    {
        Coupon::destroy($id);
    }
}
""",
    "team/deploy/nginx.conf": "server {\n  location / {\n    proxy_pass http://127.0.0.1:9000;\n    auth_basic on;\n  }\n}\n",
}


# 열어 둘 주소를 설정에서 받는 문. 비밀값은 싣지 않고, 저장소에 없는 설정은 없다고 적는다
IGNORES = {
    "gw/IgnoreWhites.java": """@ConfigurationProperties(prefix = "security.ignore")
public class IgnoreWhites {
    private List<String> whites = new ArrayList<>();
    public List<String> getWhites() { return whites; }
}
""",
    "gw/AuthFilter.java": """public class AuthFilter extends OncePerRequestFilter {
    @Autowired private IgnoreWhites ignoreWhite;
    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain) throws IOException {
        if (StringUtils.matches(request.getServletPath(), ignoreWhite.getWhites())) { chain.doFilter(request, response); return; }
        if (tokens.read(request.getHeader("Authorization")) == null) { response.sendError(401); return; }
        chain.doFilter(request, response);
    }
}
""",
    "gw/RowController.java": "@RestController\nclass RowController {\n}\n",
}
IGNORES_YML = {"gw/application.yml": "security:\n  jwt-secret: AAA/BBB\n  ignore:\n    whites:\n      - /auth/login\n      - /*/v2/api-docs\n",
               "gw/application-dev.yml": "security:\n  ignore:\n    whites:\n      - /dev/**\n"}
GATE_KEYS = {"gate.js": "const auth = config.get('auth');\nmodule.exports = (req, res, next) => {\n  if (auth.open.includes(req.path)) return next();\n  if (!req.session.uid) return res.status(401).end();\n  next();\n};\n",
             "app.js": "const gate = require('./gate');\napp.use(gate);\napp.post('/rows', save);\n", "package.json": '{"dependencies": {"express": "4.18.2"}}\n',
             "config/default.json": '{\n  "auth": {\n    "open": ["/login", "/' + "x" * 260 + '"],\n    "secret": "CCC/DDD"\n  }\n}\n'}


def told(files: dict, ctl: str) -> str:
    """이 파일들의 문 점검 글"""
    with tempfile.TemporaryDirectory(prefix="ca_gate_") as d:
        for f, t in files.items():
            (Path(d) / f).parent.mkdir(parents=True, exist_ok=True)
            (Path(d) / f).write_text(t, encoding="utf-8", newline="\n")
        gm = G.GateMap(Path(d))
        ctl = next((f for f in gm.files if ctl in f or "rows_controller" in f), None) or next((f for f in gm.files if f.rsplit("/", 1)[-1].startswith(("app.", "main.", "Program", "views", "server"))), gm.files[0])
        gs = G.groups(gm, [{"method": "POST", "path": "/rows/{id}/memo", "file": ctl, "line": 3, "auth": "REQUIRED"}])[0]
        one = G.Request(gm, ctl, 3, 3, "POST", "/rows/{id}/memo").text()
        return "\n".join(G.group_text(gm, g).split("## 이 문을 지나는 주소")[0] + "".join(f"[{c['id']}]" for c, _n in g["cards"]) for g in gs) + "\n=====\n" + one


# 실제 NestJS · tRPC 앱에서 엉뚱하게 붙던 것과, 붙어야 하는데 빠지던 것
NODE = {
    "package.json": '{"dependencies": {"@nestjs/core": "10.0.0", "@trpc/server": "11.0.0"}}\n',
    "src/app.module.ts": """import { APP_GUARD } from '@nestjs/core';
import { SignedInGuard } from './auth/signed-in.guard';
@Module({
  providers: [
    { provide: APP_GUARD, useClass: SignedInGuard },
  ],
})
export class AppModule {}
""",
    "src/auth/signed-in.guard.ts": """@Injectable()
export class SignedInGuard implements CanActivate {
  canActivate(context: ExecutionContext) {
    return this.checkToken(context.switchToHttp().getRequest());
  }

  private checkToken(req: Request) {
    if (!req.headers.authorization) throw new UnauthorizedException('no token here');
    return true;
  }
}
""",
    "src/auth/google-login.guard.ts": """@Injectable()
export class GoogleLoginGuard extends AuthGuard('google') implements CanActivate {
  async canActivate(context: ExecutionContext) {
    const ssoAllowed = await this.config.googleAuthEnabled();
    return ssoAllowed && super.canActivate(context);
  }
}
""",
    "src/auth/auth.decorator.ts": """export function StaffOnly() {
  return applyDecorators(UseGuards(StaffAuthGuard));
}
""",
    "src/auth/staff-auth.guard.ts": """@Injectable()
export class StaffAuthGuard implements CanActivate {
  canActivate(context: ExecutionContext) {
    return context.switchToHttp().getRequest().user.role === 'staff';
  }
}
""",
    "src/auth/signed-in.guard.spec.ts": "describe('x', () => { it('y', () => { new SignedInGuard().canActivate(ctx) }) });\nconst specAuth = 'SPEC';\n",
    "src/store/drizzle/0001_snapshot.json": '{"ports:": "services:", "auth": "SNAP"}\n',
    "src/live/socket.ts": "export const live = (io) => {\n  io.use((socket, next) => { if (!socket.auth) next(new Error('SOCKET')); next(); });\n  store.use('query', (ctx, done) => done(ctx.auth, 'EVENT'));\n};\n",
    "src/http/axios.ts": "client.interceptors.request.use((config) => { config.headers.authorization = 'AXIOS'; return config; });\n",
    "docker-compose.yml": "services:\n  db:\n    image: postgres:16\n    ports:\n      - \"5432:5432\"\n    environment:\n      AUTH: DBAUTH\n  app:\n    build: .\n    ports:\n      - \"3000:3000\"\n",
    "src/notes/notes.controller.ts": """@Controller('notes')
export class NotesUserController {
  constructor(private readonly notes: NotesService) {}

  @StaffOnly()
  @ApiOperation({
    summary: 'remove a note',
    description: 'SWAGGER TEXT',
  })
  @Delete(':id')
  async removeNote(
    @Param('id') id: string,
    @Query('why') why: string,
  ): Promise<void> {
    await this.notes.remove(id, why);
  }
}
""",
    "src/shop/shop.resolver.ts": """@Resolver(() => Shop)
export class ShopResolver {
  @Query(() => Shop, { description: 'mine' })
  @UseGuards(StaffAuthGuard)
  shop() {
    return {};
  }

  @ResolveField(() => Number, {
    description: 'how many',
  })
  async countOf(
    @Args({ name: 'teamID', type: () => ID })
    teamID: string,
  ) {
    return this.shops.countOf(teamID);
  }
}
""",
    "src/trpc.ts": """const t = initTRPC.create();
const isSignedIn = t.middleware(({ ctx, next }) => {
  if (!ctx.user) throw new TRPCError({ code: 'UNAUTHORIZED' });
  return next();
});
export const memberProcedure = t.procedure
  .use(isSignedIn);
""",
    "src/routers/post.ts": """import { memberProcedure, createTRPCRouter } from '../trpc';
export const postRouter = createTRPCRouter({
  other: memberProcedure
    .use(async ({ ctx, next }) => { if (!ctx.licensed) throw new TRPCError({ code: 'FORBIDDEN', message: 'OTHERSTEP' }); return next(); })
    .query(() => 1),
  drop: memberProcedure
    .input(z.object({
      id: z.string(),
    }))
    .mutation(async ({ input, ctx }) => {
      const isAdminUser = await roleOf(ctx.user);
      await db.post.delete({ where: { id: input.id } });
      return isAdminUser;
    }),
});
""",
}


def node_doors(check) -> None:
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        for f, t in NODE.items():
            (td / f).parent.mkdir(parents=True, exist_ok=True)
            (td / f).write_text(t, encoding="utf-8", newline="\n")
        gm = G.GateMap(td)
        ls = gm.lines("src/routers/post.ts")
        check(G.around(td, "src/routers/post.ts", ls, 11) == (6, 14, "drop"), f"이름 없는 콜백은 그것이 든 문장의 첫 줄부터 {G.around(td, 'src/routers/post.ts', ls, 11)}")
        ctl = "src/notes/notes.controller.ts"
        a = G.around(td, ctl, gm.lines(ctl), 15)
        check(a and a[1:] == (16, "removeNote"), f"인자를 여러 줄로 풀어 적은 함수의 범위 {a}")

        t = G.Request(gm, ctl, 11, 16, "DELETE", "/notes/:id").text()
        check("모든 요청에 도는 가드 `SignedInGuard`" in t and "no token here" in t, "전역으로 건 가드와, 그것이 같은 파일의 다른 메서드에 맡긴 판단")
        check("useClass: SignedInGuard" in t and "googleAuthEnabled" not in t, "이 요청에 걸지 않은 가드는 붙이지 않는다")
        check("role === 'staff'" in t and "@StaffOnly()" in t, "@StaffOnly() 처럼 묶어 만든 표시 안의 가드, 여러 줄로 적은 @ApiOperation 위에 있는 표시")
        check("SWAGGER TEXT" not in t and "class NotesUserController" in t and "검사 `NotesUserController`" not in t, "설명뿐인 표시는 첫 줄만, 검토할 함수가 든 클래스는 검사가 아니다")
        check(not any(w in t for w in ("SPEC", "SNAP", "SOCKET", "EVENT", "AXIOS")), "시험 파일 · DB 스냅숏 · 웹소켓 · 남에게 보내는 요청은 문이 아니다")
        check("3000:3000" not in t and "DBAUTH" not in t, "앞단도 없고 앞단이 넘긴 값도 믿지 않으면 밖에 연 포트는 붙이지 않는다")
        check("[node.order]" not in t and "[node.nest-guard]" in t, "NestJS 컨트롤러에는 app.use 순서를 묻지 않는다")

        t = G.Request(gm, "src/shop/shop.resolver.ts", 12, 17, "POST", "/graphql").text()
        check(G.PARENT in t and "role === 'staff'" in t, "@ResolveField 에는 그 필드를 품은 값을 돌려주는 질의와 거기 걸린 가드")

        t = G.Request(gm, "src/routers/post.ts", 6, 14, "POST", "/trpc/post.drop").text()
        check("검사 `memberProcedure` 의 본문" in t and "검사 `isSignedIn` 의 본문" in t and "[node.trpc]" in t, "tRPC 절차의 본문과 그 안에서 건 검사")
        check("OTHERSTEP" not in t and "검사 `isAdminUser`" not in t, "다른 절차에 건 .use( 와 함수 안의 지역 변수는 이 요청의 검사가 아니다")

        (td / "nginx.conf").write_text("server {\n  location / {\n    auth_request /check;\n    proxy_pass http://app:3000;\n  }\n}\n", encoding="utf-8")
        t = G.Request(G.GateMap(td), ctl, 11, 16, "DELETE", "/notes/:id").text()
        check("3000:3000" in t and "5432" not in t and "DBAUTH" not in t and "auth_request" in t, "앞단이 있으면 앱이 밖에 연 포트만 (자료를 담는 서비스는 뺀다)")


def main() -> int:
    fails = 0

    def check(ok, msg):
        nonlocal fails
        fails += not ok
        print(("OK   " if ok else "FAIL ") + msg)

    # ---- 안내 카드 파일
    st = G.stacks()
    cards = [c for s in st.values() for c in s["cards"]]
    check(len(st) >= 14 and all(set(c["text"]) >= {"확인", "뚫림", "막힘"} and c["signals"] for c in cards), f"스택 {len(st)}개, 카드 {len(cards)}장: 확인·뚫림·막힘과 신호가 다 있다")
    check(all(w == w.lstrip() and w.strip() for s in st.values() for w in s["doors"] + [x for c in s["cards"] for x in c["signals"]]), "신호 낱말에 빈 것이나 앞 공백이 없다")
    check(len({c["id"] for c in cards}) == len(cards), "카드 이름이 겹치지 않는다")

    node_doors(check)

    # ---- 열어 둘 주소가 코드가 아니라 설정 파일에 있는 문 (표본은 filled_test 와 같다)
    from filled_test import SRC
    lone = {"db_list", "lv_absent"}                            # 목록이 DB 에 있는 것, 이름만 있고 설정이 없는 것
    texts = {k: told(v, "RowController") for k, v in SRC.items() if k not in lone}
    miss = [k for k, t in texts.items() if not all(("/open" in p or "open/" in p or G.GONE in p) for p in t.replace("/open/rows", "").split("\n=====\n"))]
    check(not miss, f"설정에 적힌 주소가 문 점검과 후보 글에 다 보인다 ({len(texts)}가지) {miss}")
    t = told({**IGNORES, **IGNORES_YML}, "RowController")
    check("/*/v2/api-docs" in t and "/dev/**" not in t and "AAA" not in t and "identity.settings-list" in t, "설정 클래스(@ConfigurationProperties)가 받는 목록: 모든 환경에 걸리는 파일 것만, 비밀값은 빼고")
    t = told(IGNORES, "RowController")
    check(G.GONE in t and "`security.ignore.whites`" in t and "막힌다' 고 적지 말고" in t, "저장소에 없는 설정은 이름을 적어 확인할 것으로 남긴다")
    t = told(GATE_KEYS, "app.js")
    check("CCC" not in t and '"open": ["/login"' in t and "res.status(401)" in t and "자 생략)" not in t, "이름에 인증 낱말이 없는 미들웨어(gate)의 본문과 그것이 묻는 설정, 긴 줄도 끝까지")

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        for f, t in F.items():
            (td / f).parent.mkdir(parents=True, exist_ok=True)
            (td / f).write_text(t, encoding="utf-8", newline="\n")
        gm = G.GateMap(td)

        # ---- 스프링: 배포 → 게이트웨이 → 보안 설정 → 컨트롤러가 서로 다른 폴더에 있다
        ctl = "order-service/src/main/java/b/OrderController.java"
        r = G.Request(gm, ctl, 7, 9, "DELETE", "/orders/{id}")
        fs = [f for _t, f, _rs, _o in r.parts]
        want = ["deploy/ingress.yaml", "gw/src/main/java/a/JwtAuthGatewayFilterFactory.java", "gw/src/main/resources/application.yml", "order-service/src/main/java/b/SecurityConfig.java", ctl]
        check([f for f in dict.fromkeys(fs)] == want, f"바깥에서 안쪽 순서: {[x.rsplit('/', 1)[-1] for x in dict.fromkeys(fs)]}")
        t = r.text()
        check('"/health", "/orders/public/**"' in t and "SKIP_PATHS = List.of" in t, "규칙이 이름만 쓴 목록(OPEN_URLS)의 내용도 보인다")
        check('@PreAuthorize("hasRole' in t and '@RequestMapping("/orders")' in t, "함수에 붙은 표시와 클래스에 붙은 표시")
        check("spring-boot-starter-parent" in t and "2.7.18" in t, "버전 줄")
        ids = [c["id"] for c, _n in r.cards]
        check({"spring-security.first-match", "spring-security.http-method", "spring-security.method-off"} <= set(ids), f"보안 설정 카드가 바깥 층 카드에 밀리지 않는다 {ids}")
        check("찾지 못했다" in t, "애너테이션을 켜는 설정이 없다는 사실을 알려 준다")
        check("DELETE /orders/{id}" in t and "blog/" not in t and "team/" not in t, "다른 서비스의 문은 섞이지 않는다")
        short = r.text("P001")
        check("P001 에 실은 것과 같다" in short and len(short) < len(t) * 0.7 and "뚫림" in short, f"같은 문을 다시 실을 때는 짧게 ({len(t)} → {len(short)}자)")

        # ---- 익스프레스: 라우트에 이름만 적힌 검사의 본문, 순서
        r = G.Request(gm, "blog/posts.js", 1, 3, "DELETE", "/posts/:id", ("blog/posts.js", 1))
        t, ids = r.text(), [c["id"] for c, _n in r.cards]
        check("res.status(401)" in t and "app.use('/posts', posts);" in t and "node.no-return" in ids, f"이름만 적힌 검사 함수의 본문과 app.use 순서 {ids}")
        check([f for _t, f, _r, _o in r.parts][0] == "blog/nginx.conf", "앞단 설정이 먼저 온다")

        # ---- 라라벨: 묶음 폴더 안의 레포, 대상 이름을 알 수 없는 옆 폴더의 nginx
        r = G.Request(gm, "team/api/app/Http/Controllers/CouponController.php", 4, 7, "DELETE", "/coupons/{id}", ("team/api/routes/api.php", 5))
        fs = [f for _t, f, _r, _o in r.parts]
        check("team/deploy/nginx.conf" in fs and "blog/nginx.conf" not in fs and "deploy/ingress.yaml" not in fs, f"같은 묶음의 배포 폴더만 붙는다 {fs}")
        check("class CouponController extends Controller" in r.text() and "Route::delete('/coupons/{id}'" in r.text(), "여는 중괄호가 다음 줄에 있어도 클래스 줄이 보인다")

        # ---- 문이 하나도 없는 서비스: "없다" 는 사실을 알려 준다
        (td / "bare").mkdir()
        (td / "bare" / "main.go").write_text("package main\n\nfunc main() {\n\thttp.HandleFunc(\"/del\", del)\n}\n\nfunc del(w http.ResponseWriter, r *http.Request) {\n\tdb.Exec(\"delete from t where id = ?\", r.FormValue(\"id\"))\n}\n", encoding="utf-8", newline="\n")
        r = G.Request(G.GateMap(td / "bare"), "main.go", 7, 9, "", "/del")
        check(bool(r) and not r.parts and "도구가 찾은 문이 없다" in r.text() and not r.sig(), "문이 없으면 없다고 적는다")
        check(not G.Request(gm, "없는/파일.java", 1, 3), "파일이 없으면 붙이지 않는다")

        # ---- 서비스 하나로 오는 요청이 지나는 문을 한꺼번에 (분석기가 본 결과가 없는 목록: 주소만 적는다)
        es = [{"method": "DELETE", "path": "/orders/{id}", "file": ctl, "line": 6}, {"method": "DELETE", "path": "/posts/:id", "file": "blog/posts.js", "line": 1}]
        gs, left, quiet = G.groups(gm, es)
        by = {next(x for x in ("order-service", "blog") if x in g["title"]): g for g in gs}
        check(left == 0 and quiet == 0 and {k: [e["path"] for e in g["entries"]] for k, g in by.items()} == {"order-service": ["/orders/{id}"], "blog": ["/posts/:id"]}, "서비스마다 한 묶음, 자기 주소만")
        fs = [f for _t, f, _r in by["order-service"]["parts"]]
        check(fs[:3] == ["deploy/ingress.yaml", "gw/src/main/java/a/JwtAuthGatewayFilterFactory.java", "gw/src/main/resources/application.yml"] and any("SecurityConfig" in f for f in fs), f"바깥 → 안쪽 순서로 한데 모인다 {[f.rsplit('/', 1)[-1] for f in fs]}")
        gt = G.group_text(gm, by["order-service"])
        check("OPEN_URLS" in gt and "`DELETE /orders/{id}`" in gt and "위 주소를 그대로" in gt, "문 점검 글: 코드 · 주소 · 확인할 것")

        # ---- 분석기가 본 결과를 주소마다 붙인다: 막는다고 본 것(근거 줄마다) · 돌지 않는다고 확인한 검사 · 막는 것을 찾지 못한 것
        sec, why = "order-service/src/main/java/b/SecurityConfig.java", "/** → authenticated()"
        base = {"file": ctl, "line": 6, "ways": [], "off": [], "at": "", "why": ""}
        held = {**base, "method": "DELETE", "path": "/orders/{id}", "auth": "REQUIRED", "at": sec + ":13", "why": why, "ways": [{"kind": "spring-cloud-gateway", "at": "gw/src/main/resources/application.yml:9", "path": "/api/orders/{id}", "auth": []}]}
        dead = {**base, "method": "POST", "path": "/orders/bulk", "auth": "REQUIRED", "off": [{"what": "이 클래스의 @PreAuthorize 는 돌지 않는다", "at": ctl + ":5"}]}
        free = {**base, "method": "GET", "path": "/orders/{id}", "auth": "PUBLIC"}
        gt = G.group_text(gm, G.groups(gm, [held, dead, free])[0][0])
        a, b, c = (gt.index(x) for x in ("**막는다고 본 것**", "**적혀 있지만 이 주소에는 돌지 않는다고 확인한 검사**", "**막는 것을 찾지 못한 것**"))
        check(a < gt.index("`DELETE /orders/{id}`") < b < gt.index("`POST /orders/bulk`") < c < gt.index("`GET /orders/{id}`"), "분석기가 본 결과에 따라 셋으로 나뉜다")
        check(f"`{sec}:13` {why}" in gt and "바깥 주소 `/api/orders/{id}`" in gt and "@PreAuthorize 는 돌지 않는다" in gt[b:c], "근거 줄, 바깥 주소, 돌지 않는 까닭을 적는다")
        check(G.groups(gm, [dead, free])[0] == [] and G.groups(gm, [dead, free])[2] == 1, "막는다고 본 주소가 하나도 없으면 묻지 않는다 (이미 후보로 올라가 있다)")

        # ---- 여러 서비스가 같이 지나는 게이트웨이의 필터는 따로 한 묶음, 이름이 같은 서비스가 여럿이면 가까운 것
        m = td / "msa"
        for f, t in {"shop/gw/pom.xml": "<artifactId>spring-cloud-starter-gateway</artifactId>\n", "shop/gw/src/main/resources/application.yml": F["gw/src/main/resources/application.yml"].replace("            - JwtAuth\n", """            - JwtAuth
        - id: member
          uri: http://member-service:8080
          predicates:
            - Path=/api/members/**
"""), "shop/gw/src/main/java/a/JwtAuthGatewayFilterFactory.java": F["gw/src/main/java/a/JwtAuthGatewayFilterFactory.java"],
                     "shop/order-service/pom.xml": "", "shop/order-service/src/main/java/b/OrderController.java": F["order-service/src/main/java/b/OrderController.java"],
                     "shop/member-service/pom.xml": "", "shop/member-service/src/main/java/b/MemberController.java": "class MemberController {\n}\n",
                     "other/order-service/pom.xml": "", "other/order-service/src/main/java/b/OrderController.java": F["order-service/src/main/java/b/OrderController.java"],
                     "shop/web/pom.xml": "", "shop/web/src/main/java/b/LoginFilter.java": """package b;
public class LoginFilter extends OncePerRequestFilter {
    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
        throws ServletException, IOException {
        if (req.getRequestURI().contains("/open") || req.getSession().getAttribute("login") != null) {
            chain.doFilter(req, res);
            return;
        }
        res.sendError(401);
    }
}
""", "shop/web/src/main/java/b/HomeController.java": "class HomeController {\n}\n"}.items():
            (m / f).parent.mkdir(parents=True, exist_ok=True)
            (m / f).write_text(t, encoding="utf-8", newline="\n")
        g2 = G.GateMap(m)
        rows = [{"method": "GET", "path": p, "file": f, "line": 1} for p, f in (("/orders/{id}", "shop/order-service/src/main/java/b/OrderController.java"), ("/members/me", "shop/member-service/src/main/java/b/MemberController.java"),
                                                                             ("/orders/{id}", "other/order-service/src/main/java/b/OrderController.java"), ("/home", "shop/web/src/main/java/b/HomeController.java"))]
        gs = {g["title"]: g for g in G.groups(g2, rows)[0]}
        shared = next((g for t, g in gs.items() if "게이트웨이" in t), None)
        check(shared and sorted(e["path"] for e in shared["entries"]) == ["/members/me", "/orders/{id}"] and "SKIP_PATHS" in G.group_text(g2, shared), "같이 지나는 게이트웨이의 필터는 따로 한 번")
        check(not any("other/order-service" in t for t in gs), "이름이 같은 다른 묶음의 서비스에는 이 게이트웨이를 붙이지 않는다")
        web = next((G.group_text(g2, g) for t, g in gs.items() if "shop/web" in t), "")
        check('contains("/open")' in web and "sendError(401)" in web, "선언이 다음 줄의 throws 로 이어지는 필터의 본문이 보인다")
        check(not G.points(["points"], "entrypoints: [web]") and G.points(["points"], "proxy_pass http://points:8080;"), "이름은 낱말 전체로 견준다")

        # ---- 검토 팩: 인가 후보 옆에 문이 붙고, 문 점검 묶음이 생긴다
        out, pack = td.parent / (td.name + "_o"), td.parent / (td.name + "_p")
        import shutil
        env = {**__import__("os").environ, "PYTHONIOENCODING": "utf-8", "CA_NO_HISTORY": "1"}
        try:
            subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td), "--out", str(out), "--workers", "1"], env=env, capture_output=True, check=True)
            subprocess.run([sys.executable, str(ROOT / "skills" / "review_pack.py"), str(td), "--analysis", str(out), "--out", str(pack)], env=env, capture_output=True, check=True)
            ix = json.loads((pack / "index.json").read_text(encoding="utf-8"))
            text = {json.loads(x)["id"]: json.loads(x)["text"] for x in (pack / "packets.jsonl").read_text(encoding="utf-8").splitlines()}
            a = [p for p in ix["packets"] if p["kind"] == "A" and "AUTHZ" in p["cats"]]
            b0 = [p for p in ix["packets"] if p["kind"] == "B0"]
            check(a and all("## 이 요청이 지나는 문" in text[p["id"]] and "문 N: 막힘 / 통과" in text[p["id"]] for p in a), f"인가 후보 {len(a)}묶음에 문과 절차가 붙는다")
            check(b0 and all("## 이 문을 지나는 주소" in text[p["id"]] and "`FINDING`" in text[p["id"]] and "막는다고 본 것" in text[p["id"]] for p in b0), f"문 점검 {len(b0)}묶음")
            check(all("분석기의 인증 판정" in text[p["id"]] for p in a), "인가 후보에 분석기가 본 인증 판정과 근거 줄이 보인다")
            check(all("이 요청이 지나는 문" not in text[p["id"]].split("## 할 일")[0] for p in ix["packets"] if not {"AUTHZ"} & set(p["cats"])), "다른 유형의 묶음에는 붙이지 않는다")
            subprocess.run([sys.executable, str(ROOT / "skills" / "review_pack.py"), str(td), "--analysis", str(out), "--out", str(pack), "--without", "GATES,B0"], env=env, capture_output=True, check=True)
            check("이 요청이 지나는 문" not in "".join(p.read_text(encoding="utf-8") for p in pack.glob("batch_*.md")), "--without GATES,B0 로 끌 수 있다")
        finally:
            shutil.rmtree(out, ignore_errors=True)
            shutil.rmtree(pack, ignore_errors=True)
    print(f"\n실패 {fails}건")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
