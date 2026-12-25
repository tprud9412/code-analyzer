"""로그인 확인에서 빼 줄 주소를 코드가 아니라 설정에 적은 것을 읽는가
(application.yml · .properties · 스프링 XML · web.xml · appsettings.json · config/*.php · config/default.json · config.yaml · .env …)

  python tests/filled_test.py            python tests/filled_test.py val_ctor      (하나만, 판정을 모두 찍는다)

SRC: 묶음 → {경로: 글}. WANT: 묶음 → {"메서드 주소": 판정}. 못 읽는 설정이면 '로그인 필요' 라고 잘라 말하지 않아야 한다.
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import tmpdir

sys.stdout.reconfigure(encoding="utf-8")
R, U, P, L = "REQUIRED", "UNKNOWN", "PUBLIC", "LIKELY"
SRC, WANT = {}, {}


def pom(*names):
    return "<project>" + ("<packaging>war</packaging>" if "war" in names else "") + "<dependencies>" + "".join(
        f"<dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-{n}</artifactId></dependency>" for n in names if n != "war") + "</dependencies></project>"


J = "src/main/java/app/"
CTL = """package app;
import org.springframework.web.bind.annotation.*;
@RestController
public class RowController {
    private final RowRepository rows;
    public RowController(RowRepository rows) { this.rows = rows; }
    @PostMapping("/rows/{id}/memo")
    public void memo(@PathVariable Long id, @RequestBody String memo) { rows.updateMemo(id, memo); }
    @PostMapping("/open/rows/{id}/memo")
    public void openMemo(@PathVariable Long id, @RequestBody String memo) { rows.updateMemo(id, memo); }
}
"""
SHUT, OPEN = "POST /rows/{id}/memo", "POST /open/rows/{id}/memo"
IMPORTS = """package app;
import java.io.IOException;
import java.util.*;
import javax.servlet.*;
import javax.servlet.http.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.*;
import org.springframework.stereotype.Component;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.config.annotation.*;
"""


def filt(fields: str, over: str = "open", head: str = "@Component\n", more: str = "") -> str:
    """주소 목록을 보고 건너뛰는 필터"""
    return IMPORTS + f"""{head}public class LoginFilter extends OncePerRequestFilter {{
    {fields}
    private final AntPathMatcher matcher = new AntPathMatcher();
    {more}
    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain) throws ServletException, IOException {{
        for (String p : {over}) {{
            if (matcher.match(p, request.getRequestURI())) {{
                chain.doFilter(request, response);
                return;
            }}
        }}
        if (request.getSession().getAttribute("member") == null) {{
            response.sendError(401);
            return;
        }}
        chain.doFilter(request, response);
    }}
}}
"""


def inter(fields: str, over: str, head: str = "", more: str = "") -> str:
    """주소 목록을 보고 건너뛰는 인터셉터"""
    return IMPORTS + f"""{head}public class LoginInterceptor implements HandlerInterceptor {{
    {fields}
    {more}
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {{
        if ({over}.stream().anyMatch(p -> new AntPathMatcher().match(p, request.getRequestURI()))) {{
            return true;
        }}
        if (request.getSession().getAttribute("member") == null) {{
            response.sendError(401);
            return false;
        }}
        return true;
    }}
}}
"""


PLAIN_INTER = IMPORTS + """public class LoginInterceptor implements HandlerInterceptor {
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        if (request.getSession().getAttribute("member") == null) {
            response.sendError(401);
            return false;
        }
        return true;
    }
}
"""


def conf(fields: str, line: str) -> str:
    return IMPORTS + f"""@Configuration
public class WebConfig implements WebMvcConfigurer {{
    {fields}
    @Override
    public void addInterceptors(InterceptorRegistry registry) {{
        {line}
    }}
}}
"""


def secure(fields: str, args: str) -> str:
    return f"""package app;
import java.util.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.*;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
@Configuration
public class SecurityConfig {{
    {fields}
    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {{
        http.authorizeHttpRequests(a -> a
            .requestMatchers({args}).permitAll()
            .anyRequest().authenticated());
        return http.build();
    }}
}}
"""


PROPS = """package app;
import java.util.*;
import org.springframework.boot.context.properties.ConfigurationProperties;
@ConfigurationProperties(prefix = "security")
public class SecurityProps {
    private List<String> permitAll = new ArrayList<>();
    public List<String> getPermitAll() { return permitAll; }
    public void setPermitAll(List<String> permitAll) { this.permitAll = permitAll; }
}
"""
LOMBOK = PROPS.replace("@ConfigurationProperties(prefix", "@lombok.Data\n@ConfigurationProperties(prefix").replace(
    "    public List<String> getPermitAll() { return permitAll; }\n    public void setPermitAll(List<String> permitAll) { this.permitAll = permitAll; }\n", "")
YML = "security:\n  permit-all:\n    - /open/**\n    - /login\n"
ONE = "server:\n  port: 8080\nauth:\n  open-paths: /open/**,/login\n"
RES = "src/main/resources/"


APP = {J + "App.java": "package app;\n@org.springframework.boot.autoconfigure.SpringBootApplication\npublic class App { public static void main(String[] a) {} }\n"}


def boot(name: str, files: dict, shut=R, opened=P, deps=("web",)):
    SRC[name] = {"pom.xml": pom(*deps), J + "RowController.java": CTL, **({} if "war" in deps else APP), **files}
    WANT[name] = {SHUT: shut, OPEN: opened}


# ------------------------------------------------------------------ @Value
boot("val_array", {RES + "application.yml": ONE, J + "LoginFilter.java": filt('@Value("${auth.open-paths}")\n    private String[] open;')})
boot("val_list", {RES + "application.properties": "auth.openPaths=/open/**, /login\n", J + "LoginFilter.java": filt('@Value("${auth.open-paths}")\n    private List<String> open;')})
boot("val_spel", {RES + "application.yml": ONE, J + "LoginFilter.java": filt("@Value(\"#{'${auth.open-paths}'.split(',')}\")\n    private List<String> open;")})
boot("val_default", {RES + "application.yml": "server:\n  port: 8080\n", J + "LoginFilter.java": filt('@Value("${auth.open-paths:/open/**,/login}")\n    private String[] open;')})
boot("val_split", {RES + "application.yml": ONE, J + "LoginFilter.java": filt('@Value("${auth.open-paths}")\n    private String open;', 'open.split(",")')})
boot("val_ctor", {RES + "application.yml": ONE, J + "LoginFilter.java": filt("private final List<String> open;", more='public LoginFilter(@Value("${auth.open-paths}") List<String> open) {\n        this.open = open;\n    }')})
boot("val_env", {RES + "application.yml": "auth:\n  open-paths: ${OPEN_PATHS:/open/**,/login}\n", J + "LoginFilter.java": filt('@Value("${auth.open-paths}")\n    private String[] open;')})
boot("val_more", {RES + "application.properties": "auth.open-paths=/login,\\\n  /open/**\n", J + "LoginFilter.java": filt('@Value("${auth.open-paths}")\n    private String[] open;')})
boot("val_other_file", {RES + "gate.properties": "auth.open-paths=/open/**,/login\n", J + "LoginFilter.java": filt('@Value("${auth.open-paths}")\n    private String[] open;', head='@PropertySource("classpath:gate.properties")\n@Component\n')})
# 환경마다 다르면 모든 환경에 걸리는 것을 본다
boot("val_profile", {RES + "application-dev.yml": "auth:\n  open-paths: /open/**,/rows/**\n", RES + "application.yml": ONE, J + "LoginFilter.java": filt('@Value("${auth.open-paths}")\n    private String[] open;')})
# 값이 저장소에 없다: 무엇을 빼 주는지 모른다
boot("val_absent", {RES + "application.yml": "server:\n  port: 8080\n", J + "LoginFilter.java": filt('@Value("${auth.open-paths}")\n    private String[] open;')}, L, L)
boot("db_list", {RES + "application.yml": "server:\n  port: 8080\n", J + "WebConfig.java": conf("private final OpenPathMapper mapper;", 'registry.addInterceptor(new LoginInterceptor(mapper.findOpenPaths())).addPathPatterns("/**");'),
                 J + "LoginInterceptor.java": inter("private final List<String> open;", "open", more="public LoginInterceptor(List<String> open) {\n        this.open = open;\n    }")}, L, L)
# ------------------------------------------------------------------ @ConfigurationProperties
boot("props_getter", {RES + "application.yml": YML, J + "SecurityProps.java": PROPS, J + "SecurityConfig.java": secure("private final SecurityProps props;\n    public SecurityConfig(SecurityProps props) { this.props = props; }", "props.getPermitAll().toArray(new String[0])")},
     deps=("web", "security"))
boot("props_lombok", {RES + "application.yml": YML, J + "SecurityProps.java": LOMBOK, J + "SecurityConfig.java": secure("private final SecurityProps props;\n    public SecurityConfig(SecurityProps props) { this.props = props; }", "props.getPermitAll().toArray(String[]::new)")},
     deps=("web", "security"))
boot("props_filter", {RES + "application.yml": YML, J + "SecurityProps.java": LOMBOK, J + "LoginFilter.java": filt("private final SecurityProps props;\n    public LoginFilter(SecurityProps props) { this.props = props; }", "props.getPermitAll()")})
boot("props_nested", {RES + "application.yml": "app:\n  login:\n    open:\n      - /open/**\n",
                      J + "AppProps.java": "package app;\nimport java.util.*;\n@lombok.Data\n@org.springframework.boot.context.properties.ConfigurationProperties(\"app\")\npublic class AppProps {\n    private Login login = new Login();\n"
                      "    @lombok.Data\n    public static class Login {\n        private List<String> open = new ArrayList<>();\n    }\n}\n",
                      J + "LoginFilter.java": filt("private final AppProps.Login login;\n    public LoginFilter(AppProps props) { this.login = props.getLogin(); }", "login.getOpen()")})
boot("props_handed", {RES + "application.yml": YML, J + "SecurityProps.java": LOMBOK, J + "WebConfig.java": conf("private final SecurityProps props;\n    public WebConfig(SecurityProps props) { this.props = props; }",
                                                                                                                  'registry.addInterceptor(new LoginInterceptor(props.getPermitAll())).addPathPatterns("/**");'),
                      J + "LoginInterceptor.java": inter("private final List<String> open;", "open", more="public LoginInterceptor(List<String> open) {\n        this.open = open;\n    }")})
# ------------------------------------------------------------------ 등록할 때 넘기는 것
boot("exclude_field", {RES + "application.properties": "login.exclude=/open/**,/health\n", J + "LoginInterceptor.java": PLAIN_INTER,
                       J + "WebConfig.java": conf('@Value("${login.exclude}")\n    private List<String> excludes;', 'registry.addInterceptor(new LoginInterceptor()).addPathPatterns("/**").excludePathPatterns(excludes);')})
boot("matchers_field", {RES + "application.properties": "app.white=/open/**,/login\n", J + "SecurityConfig.java": secure('@Value("${app.white}")\n    private String[] white;', "white")}, deps=("web", "security"))
boot("matchers_env", {RES + "application.properties": "app.white=/open/**,/login\n", J + "SecurityConfig.java": secure('private final org.springframework.core.env.Environment env;\n    public SecurityConfig(org.springframework.core.env.Environment env) { this.env = env; }',
                                                                                                                 'env.getProperty("app.white").split(",")')}, deps=("web", "security"))
# ------------------------------------------------------------------ 코틀린
KT = "src/main/kotlin/app/"
KCTL = """package app
import org.springframework.web.bind.annotation.*
@RestController
class RowController(private val rows: RowRepository) {
    @PostMapping("/rows/{id}/memo")
    fun memo(@PathVariable id: Long, @RequestBody memo: String) { rows.updateMemo(id, memo) }
    @PostMapping("/open/rows/{id}/memo")
    fun openMemo(@PathVariable id: Long, @RequestBody memo: String) { rows.updateMemo(id, memo) }
}
"""
KFILT = """package app
import jakarta.servlet.FilterChain
import jakarta.servlet.http.*
import org.springframework.beans.factory.annotation.Value
import org.springframework.stereotype.Component
import org.springframework.util.AntPathMatcher
import org.springframework.web.filter.OncePerRequestFilter
@Component
class LoginFilter(%s) : OncePerRequestFilter() {
    private val matcher = AntPathMatcher()
    override fun doFilterInternal(request: HttpServletRequest, response: HttpServletResponse, chain: FilterChain) {
        if (%s.any { matcher.match(it, request.requestURI) }) {
            chain.doFilter(request, response)
            return
        }
        if (request.session.getAttribute("member") == null) {
            response.sendError(401)
            return
        }
        chain.doFilter(request, response)
    }
}
"""
SRC["kt_value"] = {"pom.xml": pom("web"), RES + "application.yml": ONE, KT + "RowController.kt": KCTL, KT + "LoginFilter.kt": KFILT % ('@Value("\\${auth.open-paths}") private val open: List<String>', "open")}
SRC["kt_props"] = {"pom.xml": pom("web"), RES + "application.yml": YML, KT + "RowController.kt": KCTL, KT + "LoginFilter.kt": KFILT % ("private val props: SecurityProps", "props.permitAll"),
                   KT + "SecurityProps.kt": 'package app\nimport org.springframework.boot.context.properties.ConfigurationProperties\n@ConfigurationProperties(prefix = "security")\ndata class SecurityProps(val permitAll: List<String> = emptyList())\n'}
for k in ("kt_value", "kt_props"):
    SRC[k][KT + "App.kt"] = "package app\n@org.springframework.boot.autoconfigure.SpringBootApplication\nclass App\n"
    WANT[k] = {SHUT: R, OPEN: P}
# ------------------------------------------------------------------ 서비스마다 다른 설정: 이웃 서비스의 값을 쓰지 않는다
SRC["two_services"] = {"pom.xml": "<project><modules><module>a</module><module>b</module></modules></project>"}
for m, v in (("a", "/open/**"), ("b", "/none/**")):
    SRC["two_services"].update({f"{m}/pom.xml": pom("web"), f"{m}/{RES}application.yml": f"auth:\n  open-paths: {v}\n", f"{m}/{J}LoginFilter.java": filt('@Value("${auth.open-paths}")\n    private String[] open;'),
                                f"{m}/{J}App.java": "package app;\n@org.springframework.boot.autoconfigure.SpringBootApplication\npublic class App { public static void main(String[] a) {} }\n",
                                f"{m}/{J}RowController.java": CTL.replace('"/rows', f'"/{m}/rows').replace('"/open', f'"/open/{m}' if m == "a" else '"/open')})
WANT["two_services"] = {"POST /a/rows/{id}/memo": R, "POST /open/a/rows/{id}/memo": P, "POST /b/rows/{id}/memo": R, "POST /open/rows/{id}/memo": R}
# ------------------------------------------------------------------ web.xml
WEB = "src/main/webapp/WEB-INF/"
INIT = """package app;
import java.io.IOException;
import javax.servlet.*;
import javax.servlet.annotation.*;
import javax.servlet.http.*;
%spublic class LoginFilter implements Filter {
    private String[] excludes;
    public void init(FilterConfig config) { excludes = config.getInitParameter("excludes").split(","); }
    public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain) throws IOException, ServletException {
        HttpServletRequest request = (HttpServletRequest) req;
        String uri = request.getRequestURI().substring(request.getContextPath().length());
        for (String x : excludes) {
            if (uri.startsWith(x)) {
                chain.doFilter(req, res);
                return;
            }
        }
        if (request.getSession().getAttribute("member") == null) {
            ((HttpServletResponse) res).sendRedirect(request.getContextPath() + "/login.do");
            return;
        }
        chain.doFilter(req, res);
    }
    public void destroy() {}
}
"""
XML = """<web-app>
  <filter%s>
    <filter-name>loginFilter</filter-name>
    <filter-class>app.LoginFilter</filter-class>
    <init-param><param-name>excludes</param-name><param-value>/login.do,/open/</param-value></init-param>
  </filter>
  %s<filter-mapping>
    <filter-name>loginFilter</filter-name>
    <url-pattern>/*</url-pattern>
  </filter-mapping>%s
</web-app>
"""
boot("init_param", {WEB + "web.xml": XML % ("", "", ""), J + "LoginFilter.java": INIT % ""}, deps=("war", "web"))
boot("init_param_id", {WEB + "web.xml": XML % (' id="f1"', "", ""), J + "LoginFilter.java": INIT % ""}, deps=("war", "web"))
boot("init_mark", {J + "LoginFilter.java": INIT % '@WebFilter(urlPatterns = "/*", initParams = @WebInitParam(name = "excludes", value = "/login.do,/open/"))\n'}, deps=("war", "web"))
boot("init_bean", {J + "LoginFilter.java": INIT % "", J + "WebConfig.java": IMPORTS + """@Configuration
public class WebConfig {
    @Bean
    public FilterRegistrationBean<LoginFilter> login() {
        FilterRegistrationBean<LoginFilter> reg = new FilterRegistrationBean<>(new LoginFilter());
        reg.addUrlPatterns("/*");
        reg.addInitParameter("excludes", "/login.do,/open/");
        return reg;
    }
}
"""})
# 주석 처리한 필터는 걸려 있지 않다
boot("xml_comment", {WEB + "web.xml": XML % ("", "<!-- ", " -->"), J + "LoginFilter.java": INIT % ""}, U, U, deps=("war", "web"))
# ------------------------------------------------------------------ 스프링 XML
EG = "src/main/java/egovframework/com/cmm/interceptor/"
EGOV = """package egovframework.com.cmm.interceptor;
import java.util.*;
import java.util.regex.Pattern;
import javax.servlet.http.*;
import org.springframework.web.servlet.ModelAndView;
import org.springframework.web.servlet.ModelAndViewDefiningException;
import org.springframework.web.servlet.handler.HandlerInterceptorAdapter;
public class AuthenticInterceptor extends HandlerInterceptorAdapter {
    private Set<String> permittedURL;
    public void setPermittedURL(Set<String> permittedURL) { this.permittedURL = permittedURL; }
    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        String requestURI = request.getRequestURI();
        boolean isPermittedURL = false;
        LoginVO loginVO = (LoginVO) request.getSession().getAttribute("loginVO");
        if (loginVO != null) {
            return true;
        }
        for (Iterator<String> it = this.permittedURL.iterator(); it.hasNext();) {
            String urlPattern = request.getContextPath() + (String) it.next();
            if (Pattern.matches(urlPattern, requestURI)) {
                isPermittedURL = true;
            }
        }
        if (!isPermittedURL) {
            ModelAndView modelAndView = new ModelAndView("redirect:/uat/uia/egovLoginUsr.do");
            throw new ModelAndViewDefiningException(modelAndView);
        }
        return true;
    }
}
"""
BEANS = """<beans xmlns:util="http://www.springframework.org/schema/util">
  %s
  <mvc:interceptors>
    %s
  </mvc:interceptors>
</beans>
"""
WRAP = '<mvc:interceptor><mvc:mapping path="/**"/>%s</mvc:interceptor>'
BEAN = '<bean class="egovframework.com.cmm.interceptor.AuthenticInterceptor"><property name="permittedURL"%s</bean>'
SET = "><set><value>/login</value><value>/open/.*</value></set></property>"
XC = WEB + "config/egov-com-servlet.xml"
for name, xml in {
    "egov_set": BEANS % ("", WRAP % (BEAN % SET)),
    "egov_value": BEANS % ("", WRAP % (BEAN % ' value="/login,/open/.*"/>')),
    "egov_util": BEANS % ('<util:list id="openUrls"><value>/login</value><value>/open/.*</value></util:list>', WRAP % (BEAN % ' ref="openUrls"/>')),
    "egov_cdata": BEANS % ("", WRAP % (BEAN % "><list><value><![CDATA[/open/.*]]></value></list></property>")),
    "egov_bare": BEANS % ("", BEAN % SET),                    # <mvc:interceptor> 로 감싸지 않은 것은 모든 요청에 걸린다
    "egov_ref": BEANS % ((BEAN % SET).replace("<bean ", '<bean id="gate" '), WRAP % '<ref bean="gate"/>'),
    "egov_old": '<beans>\n' + (BEAN % SET).replace("<bean ", '<bean id="gate" ') + '\n<bean class="org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping">'
                '<property name="interceptors"><list><ref bean="gate"/></list></property></bean>\n</beans>\n',
}.items():
    boot(name, {XC: xml, EG + "AuthenticInterceptor.java": EGOV}, deps=("war", "web"))
boot("egov_comment", {XC: BEANS % ("", "<!-- " + WRAP % (BEAN % SET) + " -->"), EG + "AuthenticInterceptor.java": EGOV}, U, U, deps=("war", "web"))
# DelegatingFilterProxy 는 이름이 같은 빈에게 넘긴다
boot("proxy_bean", {WEB + "web.xml": """<web-app>
  <filter><filter-name>gate</filter-name><filter-class>org.springframework.web.filter.DelegatingFilterProxy</filter-class></filter>
  <filter-mapping><filter-name>gate</filter-name><url-pattern>/*</url-pattern></filter-mapping>
</web-app>
""", XC: '<beans><bean id="gate" class="app.LoginFilter"><property name="open"><list><value>/open/**</value></list></property></bean></beans>\n',
                    J + "LoginFilter.java": filt("private List<String> open;\n    public void setOpen(List<String> open) { this.open = open; }", head="")}, deps=("war", "web"))

# ================================================================== 자바 밖: 이름으로 묻는 설정
def plain(name: str, files: dict, shut: str, opened: str, a=R, b=P):
    SRC[name], WANT[name] = files, {shut: a, opened: b}


FLASK = """from flask import Flask, request, session, redirect, current_app
{imports}
app = Flask(__name__)
{setup}

@app.before_request
def gate():
    if any(request.path.startswith(p) for p in {ask}):
        return
    if 'uid' not in session:
        return redirect('/login')

@app.route('/rows/<int:rid>', methods=['POST'])
def edit(rid):
    db.session.query(Row).filter_by(id=rid).update({{'n': request.form['n']}})
    return 'ok'

@app.route('/open/rows/<int:rid>', methods=['POST'])
def free(rid):
    db.session.query(Row).filter_by(id=rid).update({{'n': request.form['n']}})
    return 'ok'
"""


def flask(name, setup, ask, more=None, imports="", **kw):
    plain(name, {"requirements.txt": "flask\n", "app.py": FLASK.format(setup=setup, ask=ask, imports=imports), **(more or {})}, "POST /rows/<int:rid>", "POST /open/rows/<int:rid>", **kw)


flask("fk_class", "app.config.from_object(Config)", "app.config['OPEN_PATHS']", {"config.py": "class Config:\n    OPEN_PATHS = ['/login', '/open/']\n"}, "from config import Config")
flask("fk_module", "app.config.from_object('config')", "current_app.config.get('OPEN_PATHS', [])", {"config.py": "OPEN_PATHS = ('/login', '/open/')\n"})
flask("fk_set", "app.config['OPEN_PATHS'] = ['/login', '/open/']", "app.config['OPEN_PATHS']")
flask("fk_mapping", "app.config.from_mapping(TTL=3, OPEN_PATHS=['/login', '/open/'])", "app.config['OPEN_PATHS']")
flask("fk_env", "", "os.getenv('OPEN_PATHS', '/login,/open/').split(',')", imports="import os")
flask("fk_dotenv", "", "os.environ['OPEN_PATHS'].split(',')", {".env": "OPEN_PATHS=/login,/open/\n"}, "import os")
flask("fk_default", "", "app.config.get('OPEN_PATHS', ['/login', '/open/'])")
flask("fk_absent", "app.config.from_envvar('APP_SETTINGS')", "app.config['OPEN_PATHS']", a=L, b=L)
# 환경마다 값이 다르면 모른다
flask("fk_two", "app.config.from_object(ProdConfig)", "app.config['OPEN_PATHS']", {"config.py": "class DevConfig:\n    OPEN_PATHS = ['/']\n\nclass ProdConfig:\n    OPEN_PATHS = ['/login', '/open/']\n"}, "from config import ProdConfig", a=L, b=L)

FAST = """from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
{imports}
app = FastAPI()

@app.middleware('http')
async def gate(request: Request, call_next):
    if any(request.url.path.startswith(p) for p in {ask}):
        return await call_next(request)
    if not request.session.get('uid'):
        return JSONResponse({{'e': 'login'}}, status_code=401)
    return await call_next(request)

@app.post('/rows/{{rid}}')
def edit(rid: int, n: str):
    db.query(Row).filter(Row.id == rid).update({{'n': n}})
    return 'ok'

@app.post('/open/rows/{{rid}}')
def free(rid: int, n: str):
    db.query(Row).filter(Row.id == rid).update({{'n': n}})
    return 'ok'
"""
PYD = "from functools import lru_cache\nfrom pydantic_settings import BaseSettings\n\nclass Settings(BaseSettings):\n    open_paths: list[str] = ['/login', '/open/']\n    ttl: int = 30\n\n"
for name, imports, tail, ask in (("fa_object", "from settings import settings", "settings = Settings()\n", "settings.open_paths"),
                                 ("fa_cached", "from settings import get_settings\nsettings = get_settings()", "@lru_cache\ndef get_settings():\n    return Settings()\n", "settings.open_paths")):
    plain(name, {"requirements.txt": "fastapi\npydantic-settings\n", "settings.py": PYD + tail, "main.py": FAST.format(imports=imports, ask=ask)}, "POST /rows/{rid}", "POST /open/rows/{rid}")
plain("fa_const", {"requirements.txt": "fastapi\n", "core/config.py": "OPEN_PATHS = ['/login', '/open/']\n", "core/__init__.py": "", "main.py": FAST.format(imports="from core import config", ask="config.OPEN_PATHS")}, "POST /rows/{rid}", "POST /open/rows/{rid}")

EXP = """{head}
const express = require('express');
const db = require('./db');
const app = express();

app.use((req, res, next) => {{
  if ({ask}.some((p) => req.path.startsWith(p))) return next();
  if (!req.session.uid) return res.status(401).end();
  next();
}});
app.post('/rows/:id', async (req, res) => {{ await db.query('update rows set n = ? where id = ?', [req.body.n, req.params.id]); res.end(); }});
app.post('/open/rows/:id', async (req, res) => {{ await db.query('update rows set n = ? where id = ?', [req.body.n, req.params.id]); res.end(); }});
app.listen(3000);
"""
PKG = '{"dependencies":{"express":"4.18.2","config":"3.3.9"}}'


def node(name, head, ask, more=None, **kw):
    plain(name, {"package.json": PKG, "app.js": EXP.format(head=head, ask=ask), **(more or {})}, "POST /rows/:id", "POST /open/rows/:id", **kw)


LIST = '["/login", "/open/"]'
node("js_json", "const config = require('config');", "config.get('auth.open')", {"config/default.json": '{\n  // 로그인 없이 여는 주소\n  "auth": {"open": %s}\n}\n' % LIST})
node("js_yaml", "const config = require('config');", "config.get('auth.open')", {"config/default.yaml": "auth:\n  open:\n    - /login\n    - /open/\n"})
node("js_js", "const config = require('config');", "config.get('auth.open')", {"config/default.js": "module.exports = {\n  auth: { open: ['/login', '/open/'], ttl: 3 },\n};\n"})
node("js_member", "const config = require('config');", "config.auth.open", {"config/default.json": '{"auth": {"open": %s}}\n' % LIST})
node("js_own", "const config = require('./config');", "config.auth.open", {"config.js": "module.exports = { auth: { open: ['/login', '/open/'] } };\n"})
node("js_file", "const config = require('./config.json');", "config.auth.open", {"config.json": '{"auth": {"open": %s}}\n' % LIST})
node("js_nconf", "const nconf = require('nconf');\nnconf.file('config.json');", "nconf.get('auth:open')", {"config.json": '{"auth": {"open": %s}}\n' % LIST})
node("js_env", "require('dotenv').config();", "process.env.OPEN_PATHS.split(',')", {".env": "PORT=3000\nOPEN_PATHS=/login,/open/\n"})
node("js_or", "", "(process.env.OPEN_PATHS || '/login,/open/').split(',')")
node("js_absent", "", "process.env.OPEN_PATHS.split(',')", a=L, b=L)
plain("nest", {"package.json": '{"dependencies":{"@nestjs/common":"10","@nestjs/core":"10","@nestjs/config":"3"}}',
               "src/config/configuration.ts": "export default () => ({\n  port: 3000,\n  auth: { open: ['/login', '/open/'] },\n});\n",
               "src/main.ts": "import { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\nimport { LoginGuard } from './login.guard';\nimport { ConfigService } from '@nestjs/config';\n"
                              "async function bootstrap() {\n  const app = await NestFactory.create(AppModule);\n  app.useGlobalGuards(new LoginGuard(app.get(ConfigService)));\n  await app.listen(3000);\n}\nbootstrap();\n",
               "src/login.guard.ts": "import { CanActivate, ExecutionContext, Injectable, UnauthorizedException } from '@nestjs/common';\nimport { ConfigService } from '@nestjs/config';\n@Injectable()\nexport class LoginGuard implements CanActivate {\n"
                                     "  constructor(private readonly configService: ConfigService) {}\n  canActivate(context: ExecutionContext): boolean {\n    const req = context.switchToHttp().getRequest();\n"
                                     "    if (this.configService.get<string[]>('auth.open').some((p) => req.path.startsWith(p))) return true;\n    if (!req.session.uid) throw new UnauthorizedException();\n    return true;\n  }\n}\n",
               "src/rows.controller.ts": "import { Body, Controller, Param, Post } from '@nestjs/common';\n@Controller()\nexport class RowsController {\n  constructor(private readonly rows: RowsService) {}\n"
                                         "  @Post('rows/:id')\n  edit(@Param('id') id: string, @Body() body: any) { return this.repo.update(id, body); }\n  @Post('open/rows/:id')\n  free(@Param('id') id: string, @Body() body: any) { return this.repo.update(id, body); }\n}\n"},
      "POST /rows/:id", "POST /open/rows/:id")

CS = {"app.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n', "appsettings.json": '{ "Auth": { "OpenPaths": ["/login", "/open"], "Line": "/login,/open" }, "AllowedHosts": "*" }\n',
      "RowsController.cs": """using Microsoft.AspNetCore.Mvc;
[ApiController]
public class RowsController : ControllerBase
{
    private readonly AppDb _db;
    public RowsController(AppDb db) { _db = db; }
    [HttpPost("/rows/{id}")]
    public IActionResult Edit(int id, [FromBody] string n) { var r = _db.Rows.Find(id); r.N = n; _db.SaveChanges(); return Ok(); }
    [HttpPost("/open/rows/{id}")]
    public IActionResult Free(int id, [FromBody] string n) { var r = _db.Rows.Find(id); r.N = n; _db.SaveChanges(); return Ok(); }
}
"""}
GATE = """using System.Linq;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;
public class Gate
{
    private readonly RequestDelegate _next;
    %s
    public Gate(RequestDelegate next, %s)
    {
        _next = next;
        %s
    }
    public async Task InvokeAsync(HttpContext context)
    {
        if (%s.Any(p => context.Request.Path.StartsWithSegments(p)))
        {
            await _next(context);
            return;
        }
        if (context.Session.GetString("uid") == null)
        {
            context.Response.StatusCode = 401;
            return;
        }
        await _next(context);
    }
}
"""
START = "var builder = WebApplication.CreateBuilder(args);\nbuilder.Services.AddControllers();\n%svar app = builder.Build();\napp.UseMiddleware<Gate>();\napp.MapControllers();\napp.Run();\n"
OPTS = {"AuthOptions.cs": "public class AuthOptions\n{\n    public string[] OpenPaths { get; set; } = System.Array.Empty<string>();\n    public string Line { get; set; }\n}\n"}
BIND = 'builder.Services.Configure<AuthOptions>(builder.Configuration.GetSection("Auth"));\n'
for name, field, arg, put, ask, setup in (
        ("cs_section", "private readonly string[] _open;", "IConfiguration config", '_open = config.GetSection("Auth:OpenPaths").Get<string[]>();', "_open", ""),
        ("cs_asked", "private readonly IConfiguration _config;", "IConfiguration config", "_config = config;", '_config.GetSection("Auth:OpenPaths").Get<string[]>()', ""),
        ("cs_index", "private readonly string[] _open;", "IConfiguration config", "_open = config[\"Auth:Line\"].Split(',');", "_open", ""),
        ("cs_value", "private readonly string[] _open;", "IConfiguration config", "_open = config.GetValue<string>(\"Auth:Line\").Split(',');", "_open", ""),
        ("cs_options", "private readonly AuthOptions _options;", "IOptions<AuthOptions> options", "_options = options.Value;", "_options.OpenPaths", BIND),
        ("cs_wrapped", "private readonly IOptions<AuthOptions> _options;", "IOptions<AuthOptions> options", "_options = options;", "_options.Value.OpenPaths", BIND),
        ("cs_named", "private readonly AuthOptions _options;", "IOptions<AuthOptions> options", "_options = options.Value;", "_options.OpenPaths", 'builder.Services.AddOptions<AuthOptions>().BindConfiguration("Auth");\n')):
    plain(name, {**CS, **OPTS, "Gate.cs": GATE % (field, arg, put, ask), "Program.cs": START % setup}, "POST /rows/{id}", "POST /open/rows/{id}")

GO = """package main

import (
	"os"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/spf13/viper"
)

func Gate(%s) gin.HandlerFunc {
	open := %s
	return func(c *gin.Context) {
		for _, p := range open {
			if strings.HasPrefix(c.Request.URL.Path, p) {
				c.Next()
				return
			}
		}
		if c.GetString("uid") == "" {
			c.AbortWithStatus(401)
			return
		}
		c.Next()
	}
}

func edit(c *gin.Context) { db.Exec("update rows set n = ? where id = ?", c.PostForm("n"), c.Param("id")) }
func free(c *gin.Context) { db.Exec("update rows set n = ? where id = ?", c.PostForm("n"), c.Param("id")) }

func main() {
	%s
	r := gin.Default()
	r.Use(Gate(%s))
	r.POST("/rows/:id", edit)
	r.POST("/open/rows/:id", free)
	r.Run()
}
"""
YAML = {"config.yaml": "auth:\n  open:\n    - /login\n    - /open/\n  line: /login,/open/\nport: 8080\n"}
CFG = {"config.go": "package main\n\ntype Config struct {\n\tAuth struct {\n\t\tOpen []string `yaml:\"open\"`\n\t} `yaml:\"auth\"`\n}\n\nfunc load() Config {\n\tvar c Config\n\tb, _ := os.ReadFile(\"config.yaml\")\n\tyaml.Unmarshal(b, &c)\n\treturn c\n}\n"}
for name, take, ask, setup, give, more in (
        ("go_viper", "", 'viper.GetStringSlice("auth.open")', 'viper.SetConfigFile("config.yaml")', "", YAML),
        ("go_split", "", 'strings.Split(viper.GetString("auth.line"), ",")', 'viper.SetConfigFile("config.yaml")', "", YAML),
        ("go_struct", "cfg Config", "cfg.Auth.Open", "cfg := load()", "cfg", {**YAML, **CFG}),
        ("go_env", "", 'strings.Split(os.Getenv("OPEN_PATHS"), ",")', "godotenv.Load()", "", {".env": "OPEN_PATHS=/login,/open/\n"})):
    plain(name, {"go.mod": "module shop\n\ngo 1.21\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n\tgithub.com/spf13/viper v1.18.0\n)\n", "main.go": GO % (take, ask, setup, give), **more}, "POST /rows/{id}", "POST /open/rows/{id}")

LARA = {"composer.json": '{"require":{"laravel/framework":"^10.0"}}',
        "app/Http/Kernel.php": "<?php\nnamespace App\\Http;\nclass Kernel extends HttpKernel\n{\n    protected $middleware = [\n        \\App\\Http\\Middleware\\Gate::class,\n    ];\n}\n",
        "routes/web.php": "<?php\nuse Illuminate\\Support\\Facades\\Route;\nRoute::post('/rows/{id}', [\\App\\Http\\Controllers\\RowController::class, 'store']);\nRoute::post('/open/rows/{id}', [\\App\\Http\\Controllers\\RowController::class, 'free']);\n",
        "app/Http/Controllers/RowController.php": """<?php
namespace App\\Http\\Controllers;
use App\\Models\\Row;
use Illuminate\\Http\\Request;
class RowController extends Controller
{
    public function store(Request $request, $id) { Row::where('id', $id)->update(['n' => $request->input('n')]); return 'ok'; }
    public function free(Request $request, $id) { Row::where('id', $id)->update(['n' => $request->input('n')]); return 'ok'; }
}
"""}
MW = """<?php
namespace App\\Http\\Middleware;
use Closure;
class Gate
{
    public function handle($request, Closure $next)
    {
        if (%s) {
            return $next($request);
        }
        if (!$request->session()->has('uid')) {
            return redirect('/login');
        }
        return $next($request);
    }
}
"""
CONF = "<?php\nreturn [\n    'open' => ['open/*', 'login'],\n    'line' => env('GATE_OPEN', 'open/*,login'),\n    'ttl' => 30,\n];\n"
for name, ask, conf_, a, b in (("lv_spread", "$request->is(...config('gate.open'))", CONF, R, P), ("lv_list", "$request->is(config('gate.open'))", CONF, R, P), ("lv_facade", "$request->is(Config::get('gate.open'))", CONF, R, P),
                               ("lv_index", "$request->is(config('gate')['open'])", CONF, R, P), ("lv_env", "$request->is(explode(',', config('gate.line')))", CONF, R, P), ("lv_str", "Str::is(config('gate.open'), $request->path())", CONF, R, P),
                               ("lv_default", "$request->is(config('gate.none', ['open/*']))", CONF, R, P), ("lv_absent", "$request->is(config('gate.none'))", CONF, L, L)):
    plain(name, {**LARA, "config/gate.php": conf_, "app/Http/Middleware/Gate.php": MW % ask}, "POST /rows/{id}", "POST /open/rows/{id}", a, b)

RAILS = {"Gemfile": "gem 'rails'\n", "config/routes.rb": "Rails.application.routes.draw do\n  post '/rows/:id', to: 'rows#edit'\n  post '/open/rows/:id', to: 'rows#free'\nend\n",
         "app/controllers/rows_controller.rb": "class RowsController < ApplicationController\n  def edit\n    Row.find(params[:id]).update(n: params[:n])\n  end\n\n  def free\n    Row.find(params[:id]).update(n: params[:n])\n  end\nend\n"}
for name, ask, more in (("rb_env", "ENV.fetch('OPEN_PATHS', '/login,/open/').split(',')", {}), ("rb_dotenv", "ENV['OPEN_PATHS'].split(',')", {".env": "OPEN_PATHS=/login,/open/\n"}),
                        ("rb_config", "Rails.application.config.open_paths", {"config/application.rb": "module Shop\n  class Application < Rails::Application\n    config.open_paths = ['/login', '/open/']\n  end\nend\n"}),
                        ("rb_x", "Rails.configuration.x.open_paths", {"config/initializers/gate.rb": "Rails.application.config.x.open_paths = %w[/login /open/]\n"}),
                        ("rb_settings", "Settings.auth.open", {"config/settings.yml": "auth:\n  open:\n    - /login\n    - /open/\n"})):
    plain(name, {**RAILS, "app/controllers/application_controller.rb": f"class ApplicationController < ActionController::Base\n  before_action :need_login\n\n  def need_login\n    return if {ask}.any? {{ |p| request.path.start_with?(p) }}\n"
                                                                       "    redirect_to '/login' unless session[:uid]\n  end\nend\n", **more}, "POST /rows/{id}", "POST /open/rows/{id}")

DJ = {"requirements.txt": "django\n", "manage.py": "import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'shop.settings')\n", "shop/__init__.py": "", "shop/settings.py": "MIDDLEWARE = ['shop.gate.Gate']\nOPEN_PATHS = ['/login/', '/open/']\nROOT_URLCONF = 'shop.urls'\n",
      "shop/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [\n    path('rows/<int:rid>/', views.edit),\n    path('open/rows/<int:rid>/', views.free),\n]\n",
      "shop/views.py": "from .models import Row\n\ndef edit(request, rid):\n    Row.objects.filter(pk=rid).update(n=request.POST['n'])\n\ndef free(request, rid):\n    Row.objects.filter(pk=rid).update(n=request.POST['n'])\n"}
for name, ask in (("dj_plain", "settings.OPEN_PATHS"), ("dj_getattr", "getattr(settings, 'OPEN_PATHS', [])"), ("dj_missing", "getattr(settings, 'FREE_PATHS', ['/open/'])")):
    plain(name, {**DJ, "shop/gate.py": f"from django.conf import settings\nfrom django.shortcuts import redirect\n\nclass Gate:\n    def __init__(self, get_response):\n        self.get_response = get_response\n\n    def __call__(self, request):\n"
                                       f"        if any(request.path.startswith(p) for p in {ask}):\n            return self.get_response(request)\n        if not request.user.is_authenticated:\n            return redirect('/login/')\n        return self.get_response(request)\n"},
          "ANY /rows/<int:rid>", "ANY /open/rows/<int:rid>")


def main() -> int:
    from gate_off_test import judge
    from analyzer.common import FAULTS
    td, bad, n = tmpdir.make("ca_filled_"), [], 0
    only = sys.argv[1:]
    for name, files in SRC.items():
        if only and name not in only:
            continue
        for p, t in files.items():
            f = td / name / p
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(t, encoding="utf-8", newline="\n")
        del FAULTS[:]
        got = judge(td / name, td / ("cache_" + name))
        if only:
            print(name, *(f"\n  {k:34} {v}" for k, v in got.items()), sep="")
        for k, st in WANT[name].items():
            n += 1
            if (got.get(k) or ("없음",))[0] != st:
                bad.append(f"{name}: {k} — {st} 이어야 하는데 {got.get(k)}")
        if FAULTS:
            bad.append(f"{name}: 분석 중 실패 {FAULTS[:2]}")
    print("\n".join(bad))
    print(f"설정 파일이 정한 제외 주소: 묶음 {len(only or SRC)}개, 주소 {n}개 가운데 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
