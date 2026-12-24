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

        # ---- 문 하나에 주소 여럿
        es = [{"method": "DELETE", "path": "/orders/{id}", "file": ctl, "line": 6}, {"method": "DELETE", "path": "/posts/:id", "file": "blog/posts.js", "line": 1}]
        gs, left = G.groups(gm, es)
        by = {g["stack"]: g for g in gs if g["file"].split("/")[0] in ("gw", "order-service", "deploy", "blog")}
        check(left == 0 and [e["path"] for e in by["spring-security"]["entries"]] == ["/orders/{id}"] and [e["path"] for e in by["node"]["entries"]] == ["/posts/:id"], "문마다 자기를 지나는 주소만")
        check([e["path"] for e in by["kubernetes"]["entries"]] == ["/orders/{id}"], "Ingress → 게이트웨이 → 서비스로 이어진 주소")
        gt = G.group_text(gm, by["spring-security"])
        check("OPEN_URLS" in gt and "`DELETE /orders/{id}`" in gt and "위 주소를 그대로" in gt, "문 점검 글: 코드 · 주소 · 확인할 것")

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
            check(len(b0) >= 3 and all("## 이 문을 지나는 주소" in text[p["id"]] and "`FINDING`" in text[p["id"]] for p in b0), f"문 점검 {len(b0)}묶음")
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
