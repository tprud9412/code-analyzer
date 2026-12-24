"""주소마다 인증을 정하는 규칙(analyzer/code/pathrules.py · auth.py): 메서드가 정해진 규칙, 이름만 적은 주소 목록, 여러 보안 체인, 아주 긴 설정, 따로 뜨는 서비스.

  python tests/path_rules_test.py

레포 하나에 서비스 여러 개를 두고, 주소마다 공개(PUBLIC) · 필요(REQUIRED) 가 맞는지 분석 결과(entries.csv)로 확인한다.
"""
from __future__ import annotations

import csv
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from analyzer.code import pathrules as PR  # noqa: E402
from analyzer.code.auth import DECISIONS  # noqa: E402

LONG = "\n".join(f'            .antMatchers("/zz{i:03d}/some/long/path/{{id}}/detail").hasRole("ROLE_NUMBER_{i:03d}")' for i in range(60))


def ctl(pkg, base, *eps):
    """eps: (메서드, 주소)"""
    return f"package {pkg};\n@RestController\n@RequestMapping(\"{base}\")\npublic class C{pkg.title()}{abs(hash(base)) % 999} {{\n" + "".join(
        f"    @{m}Mapping(\"{p}\")\n    public String m{i}(@PathVariable Long id) {{ return svc.run{i}(id); }}\n" for i, (m, p) in enumerate(eps)) + "}\n"


def cfg(body, extra="", head=""):
    return ("package x;\n@Configuration\n@EnableWebSecurity\npublic class SecurityConfig {\n" + extra + head + "    @Bean\n    public SecurityFilterChain chain(HttpSecurity http) throws Exception {\n"
            "        http" + body + ";\n        return http.build();\n    }\n}\n")


APP = "package x;\n@SpringBootApplication\npublic class App { public static void main(String[] a) { SpringApplication.run(App.class, a); } }\n"
J = "src/main/java/x/"
FILES = {
    # ---- 레포 하나에 모듈 여럿 (한 폴더 = 한 레포)
    "shop/.git/HEAD": "ref: refs/heads/main\n",
    # 메서드가 정해진 규칙 + 모든 주소의 OPTIONS 공개 (CORS 설정에서 흔하다)
    f"shop/order/{J}App.java": APP,
    f"shop/order/{J}SecurityConfig.java": cfg("""
            .csrf().disable()                      // "/ghost/**" 주석 속 주소는 규칙이 아니다
            .authorizeRequests()
            .antMatchers(HttpMethod.OPTIONS, "/**").permitAll()
            .antMatchers(OPEN_URLS).permitAll()
            .antMatchers(HttpMethod.GET, "/orders/**").permitAll()
            .antMatchers(HttpMethod.POST, "/reviews/**").hasRole("USER")
            .antMatchers("/reviews/**").permitAll()
            .anyRequest().authenticated()""", '    private static final String[] OPEN_URLS = { "/health/**", "/notice/**" };\n'),
    f"shop/order/{J}Order.java": ctl("x", "/orders", ("Get", "/{id}"), ("Delete", "/{id}")),
    f"shop/order/{J}Review.java": ctl("y", "/reviews", ("Get", "/{id}"), ("Post", "/{id}")),
    f"shop/order/{J}Notice.java": ctl("z", "/notice", ("Get", "/{id}")),
    f"shop/order/{J}Ghost.java": ctl("w", "/ghost", ("Get", "/{id}")),
    # 여러 체인: @Order 와 맡은 주소, 람다 방식
    f"shop/member/{J}App.java": APP,
    f"shop/member/{J}SecurityConfig.java": """package x;
@Configuration
public class SecurityConfig {
    @Bean
    @Order(2)
    public SecurityFilterChain web(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).formLogin(f -> f.loginPage("/login").permitAll()).build();
    }

    @Bean
    @Order(1)
    public SecurityFilterChain open(HttpSecurity http) throws Exception {
        return http.securityMatcher("/open/**").authorizeHttpRequests(a -> a
            .requestMatchers(new AntPathRequestMatcher("/open/admin/**", "DELETE")).hasRole("ADMIN")
            .requestMatchers("/open/secret/**").hasRole("ADMIN")
            .anyRequest().permitAll()).build();
    }

    @Bean
    public WebSecurityCustomizer ignoring() {
        return web -> web.ignoring().requestMatchers(HttpMethod.OPTIONS, "/**").requestMatchers("/static/**");
    }
}
""",
    f"shop/member/{J}Open.java": ctl("x", "/open", ("Get", "/{id}"), ("Get", "/secret/{id}"), ("Get", "/admin/{id}"), ("Delete", "/admin/{id}")),
    f"shop/member/{J}Me.java": ctl("y", "/me", ("Get", "/{id}")),
    f"shop/member/{J}Static.java": ctl("z", "/static", ("Get", "/{id}")),
    # 설정이 아주 길다: 뒤쪽 규칙도 제대로 읽는다
    f"shop/long/{J}App.java": APP,
    f"shop/long/{J}SecurityConfig.java": cfg(f"\n            .authorizeRequests()\n{LONG}\n            .antMatchers(\"/tail/open/**\").permitAll()\n            .anyRequest().authenticated()"),
    f"shop/long/{J}Tail.java": ctl("x", "/tail", ("Get", "/open/{id}"), ("Get", "/shut/{id}")),
    # 따로 뜨는 서비스인데 보안 설정이 없다: 옆 서비스의 설정이 막아 주지 않는다
    f"shop/none/{J}App.java": APP,
    f"shop/none/{J}Bare.java": ctl("x", "/bare", ("Get", "/{id}")),
    # 스프링 XML: 메서드와 묶음(<http pattern>)
    "legacy/.git/HEAD": "ref: refs/heads/main\n",
    "legacy/src/main/webapp/WEB-INF/security.xml": """<beans>
  <http pattern="/pub/**"><intercept-url pattern="/**" access="permitAll"/></http>
  <http>
    <intercept-url pattern="/board/**" access="hasRole('USER')" method="POST"/>
    <intercept-url pattern="/board/**" access="permitAll"/>
    <intercept-url pattern="/**" access="hasRole('USER')"/>
  </http>
</beans>
""",
    f"legacy/{J}Board.java": ctl("x", "/board", ("Get", "/{id}"), ("Post", "/{id}")),
    f"legacy/{J}Pub.java": ctl("y", "/pub", ("Get", "/{id}")),
    f"legacy/{J}Etc.java": ctl("z", "/etc", ("Get", "/{id}")),
    # 코틀린 DSL
    "kt/.git/HEAD": "ref: refs/heads/main\n",
    "kt/src/main/kotlin/x/Sec.kt": """package x
@Configuration
class Sec {
    @Bean
    fun chain(http: HttpSecurity): SecurityFilterChain {
        http {
            securityMatcher("/api/**")
            authorizeHttpRequests {
                authorize(HttpMethod.GET, "/api/items/**", permitAll)
                authorize("/api/admin/**", hasRole("ADMIN"))
                authorize(anyRequest, authenticated)
            }
        }
        return http.build()
    }
}
""",
    "kt/src/main/kotlin/x/Items.kt": """package x
@RestController
@RequestMapping("/api/items")
class Items(private val svc: Svc) {
    @GetMapping("/{id}")
    fun one(@PathVariable id: Long): String { return svc.one(id) }
    @DeleteMapping("/{id}")
    fun del(@PathVariable id: Long) { svc.del(id) }
}
""",
}
WANT = {
    ("GET", "/orders/{id}"): "PUBLIC", ("DELETE", "/orders/{id}"): "REQUIRED",
    ("GET", "/reviews/{id}"): "PUBLIC", ("POST", "/reviews/{id}"): "REQUIRED",
    ("GET", "/notice/{id}"): "PUBLIC", ("GET", "/ghost/{id}"): "REQUIRED",
    ("GET", "/open/{id}"): "PUBLIC", ("GET", "/open/secret/{id}"): "REQUIRED", ("GET", "/open/admin/{id}"): "PUBLIC", ("DELETE", "/open/admin/{id}"): "REQUIRED",
    ("GET", "/me/{id}"): "REQUIRED", ("GET", "/static/{id}"): "PUBLIC",
    ("GET", "/tail/open/{id}"): "PUBLIC", ("GET", "/tail/shut/{id}"): "REQUIRED",
    ("GET", "/bare/{id}"): "UNKNOWN",
    ("GET", "/board/{id}"): "PUBLIC", ("POST", "/board/{id}"): "REQUIRED", ("GET", "/pub/{id}"): "PUBLIC", ("GET", "/etc/{id}"): "REQUIRED",
    ("GET", "/api/items/{id}"): "PUBLIC", ("DELETE", "/api/items/{id}"): "REQUIRED",
}


def main() -> int:
    bad = 0

    def check(ok, msg):
        nonlocal bad
        bad += not ok
        print(("OK   " if ok else "FAIL ") + msg)
    # ---- 규칙 읽기
    res = lambda a: [a.strip('"')] if a.startswith('"') else {"OPEN": ["/a", "/b"]}.get(a, [])  # noqa: E731
    sc, rules, ign = PR.spring_chain('http.antMatcher("/api/**").authorizeRequests().antMatchers(OPEN, "/c").permitAll()\n .antMatchers(HttpMethod.POST).denyAll()\n'
                                     ' .antMatchers(MYSTERY).permitAll().antMatchers("/x").access("isAnonymous()").anyRequest().authenticated().and().formLogin().loginPage("/login").permitAll();', res, DECISIONS)
    check(sc == ["/api/**"] and [(r[0], r[1], sorted(r[2])) for r in rules] ==
          [(["/a", "/b", "/c"], "PUBLIC", []), (["/**"], "REQUIRED", ["POST"]), (["/x"], "PUBLIC", []), (["/**"], "REQUIRED", [])],
          "차례 · 상수 목록 · 메서드만 적은 규칙 · 모르는 목록은 건너뜀 · access 식 · loginPage 는 규칙이 아님")
    sc, rules, ign = PR.spring_chain('http.requestMatchers().antMatchers("/a/**", "/b/**").and().authorizeRequests().antMatchers("/a/x").permitAll();', res, DECISIONS)
    check(sc == ["/a/**", "/b/**"] and len(rules) == 1, "requestMatchers().antMatchers(…) 는 체인이 맡은 주소")
    sc, _r, _i = PR.spring_chain("http.securityMatcher(new HeaderMatcher()).authorizeHttpRequests(a -> a.anyRequest().permitAll());", res, DECISIONS)
    check(sc is None, "맡은 주소를 코드로 알 수 없으면 모른다고 둔다")
    r = lambda dec, *v: PR.Rule(["/x"], dec, {}, frozenset(v))  # noqa: E731
    check(PR.hits(r("PUBLIC", "GET"), "GET") and not PR.hits(r("PUBLIC", "GET"), "POST") and PR.hits(r("PUBLIC", "GET"), "ANY") and not PR.hits(r("REQUIRED", "POST"), "ANY")
          and not PR.hits(r("PUBLIC", "OPTIONS"), "ANY") and PR.hits(r("REQUIRED"), "ANY") and PR.hits(r("REQUIRED", "GET", "POST"), "GET,POST") and not PR.hits(r("REQUIRED", "GET"), "GET,POST"),
          "메서드를 가리지 않는 진입점은 공격자가 메서드를 고른다")
    check(PR.blank('a("/api/**"); // x\nb(); /* "/q" \n */ c()') == 'a("/api/**"); \nb(); \n c()', "주소 속의 /** 는 주석이 아니다")
    check(len(PR.calls("f(" * 3000)) == 3000 and PR.close("((", 0) == 2, "짝이 안 맞는 괄호에서도 멈추지 않는다")

    # ---- 분석 결과
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        for f, t in FILES.items():
            (td / "s" / f).parent.mkdir(parents=True, exist_ok=True)
            (td / "s" / f).write_text(t, encoding="utf-8", newline="\n")
        env = {**__import__("os").environ, "PYTHONIOENCODING": "utf-8", "CA_NO_HISTORY": "1"}
        p = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "s"), "--out", str(td / "o"), "--workers", "1"], env=env, capture_output=True, text=True, encoding="utf-8")
        got = {}
        if p.returncode == 0:
            for row in csv.DictReader(open(td / "o" / "entries.csv", encoding="utf-8-sig")):
                got[(row["method"], row["path"])] = (row["auth"], row.get("auth_detail", ""))
        else:
            print(p.stdout[-800:], p.stderr[-1500:])
        for k, want in WANT.items():
            a, why = got.get(k, ("없음", ""))
            check(a == want or want == "UNKNOWN" and a not in ("PUBLIC", "REQUIRED"), f"{k[0]:6} {k[1]:22} {a:8} {why[:90]}")
    print(f"\n실패 {bad}건")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
