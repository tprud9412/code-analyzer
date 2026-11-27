"""SSTI(서버측 템플릿 인젝션) 규칙: 언어 · 템플릿 엔진별.

엔진마다 세 가지 위험 패턴을 본다.
  1) source : 외부 값이 '템플릿 문자열' 자체가 되는 곳 (가장 위험, 대부분 RCE 가능)
  2) name   : 외부 값이 '템플릿 이름/경로'를 정하는 곳 (다른 템플릿/파일 렌더링, 엔진에 따라 SSTI)
  3) options: 요청 객체를 통째로 렌더 데이터/옵션으로 넘기는 곳 (EJS outputFunctionName, Pug/Handlebars 옵션 오염)
각 엔진의 DAST 확인용 페이로드(probe)를 같이 둔다 (sink detail / 내보내기 payload_hint 로 전달).
"""
from __future__ import annotations

# (엔진, 언어군, 패턴, 호출 이름들, 수신자 정규식, kind, 인자 위치, 추가 조건(code 정규식), 심각도, probe)
ENGINES = [
    # ------------------------------------------------------------------ Python
    ("Jinja2", "python", "source", ["Template"], r"^(jinja2|Template|)$|jinja", "call", [0], None, "critical", "{{7*7}} → 49, {{config}}, {{''.__class__.__mro__}}"),
    ("Jinja2", "python", "source", ["from_string", "compile", "parse"], r"(?i)env|environment|jinja|^e$|sandbox", "call", [0], None, "critical", "{{7*7}}"),
    ("Flask", "python", "source", ["render_template_string"], None, "call", [0], None, "critical", "{{7*7}}, {{config.items()}}"),
    ("Flask/Jinja2", "python", "name", ["render_template", "get_template", "select_template"], None, "call", [0], None, "medium", "다른 템플릿 이름(../ 포함) 렌더링 여부"),
    ("Mako", "python", "source", ["Template"], r"(?i)mako|template$", "call", [0], None, "critical", "${7*7}, <% import os %>"),
    ("Django", "python", "source", ["Template", "from_string"], r"(?i)django|engine|engines|template$", "call", [0], None, "high", "{{7|add:7}}, {{settings.SECRET_KEY}} (디버그 정보)"),
    ("Tornado", "python", "source", ["Template"], r"(?i)tornado|template$", "call", [0], None, "critical", "{{7*7}}, {% import os %}"),
    ("Chameleon", "python", "source", ["PageTemplate", "PageTextTemplate"], None, "call", [0], None, "critical", "${7*7}"),
    ("Genshi", "python", "source", ["MarkupTemplate", "NewTextTemplate", "TextTemplate", "OldTextTemplate"], None, "call", [0], None, "critical", "${7*7}"),
    ("Cheetah", "python", "source", ["Template"], r"(?i)cheetah", "call", [0], None, "critical", "${7*7}, #import os"),
    ("str.format", "python", "source", ["format", "format_map"], r"^(?!['\"]).+", "call", [-2], None, "medium", "{0.__class__.__init__.__globals__} (형식 문자열로 객체 속성 노출)"),
    # ------------------------------------------------------------------ Java (Kotlin 공유)
    ("Velocity", "java", "source", ["evaluate"], r"(?i)velocity|engine|ve$|runtime", "call", [3], None, "critical", "#set($x=7*7)$x, $class.inspect(...)"),
    ("Velocity", "java", "source", ["parse"], r"(?i)runtime|rsvc|velocity", "call", [0], None, "critical", "#set($x=7*7)$x"),
    ("Velocity", "java", "name", ["getTemplate", "mergeTemplate"], r"(?i)velocity|engine|ve$", "call", [0], None, "medium", "다른 템플릿 이름"),
    ("FreeMarker", "java", "source", ["Template"], "new", "new", [1, 2], r"StringReader|new\s+StringReader|\w+Reader", "critical", "${7*7}, <#assign ex=\"freemarker.template.utility.Execute\"?new()>${ex(\"id\")}"),
    ("FreeMarker", "java", "source", ["putTemplate"], r"(?i)loader|stringtemplate", "call", [1], None, "critical", "${7*7}"),
    ("FreeMarker", "java", "name", ["getTemplate"], r"(?i)cfg|config|freemarker|configuration", "call", [0], None, "medium", "다른 템플릿 이름"),
    ("Thymeleaf", "java", "source", ["process"], r"(?i)templateEngine|engine|thymeleaf", "call", [0], None, "high", "[[${7*7}]], __${T(java.lang.Runtime).getRuntime().exec('id')}__::.x"),
    ("Pebble", "java", "source", ["getLiteralTemplate"], r"(?i)engine|pebble", "call", [0], None, "critical", "{{ 7*7 }}"),
    ("Pebble", "java", "name", ["getTemplate"], r"(?i)pebble", "call", [0], None, "medium", "다른 템플릿 이름"),
    ("Jinjava", "java", "source", ["render", "renderForResult"], r"(?i)jinjava", "call", [0], None, "critical", "{{7*7}}"),
    ("Groovy", "java", "source", ["createTemplate"], r"(?i)engine|template|groovy", "call", [0], None, "critical", "${7*7}, <% 'id'.execute() %>"),
    ("StringTemplate", "java", "source", ["ST"], "new", "new", [0], None, "high", "<x>"),
    ("Handlebars.java", "java", "source", ["compileInline"], r"(?i)handlebars|hbs", "call", [0], None, "high", "{{7}}"),
    ("Mustache.java", "java", "source", ["compile"], r"(?i)mustache|mf$|factory", "call", [0], r"StringReader", "medium", "{{x}}"),
    ("Bean Validation EL", "java", "source", ["buildConstraintViolationWithTemplate"], None, "call", [0], None, "critical", "${7*7} (Hibernate Validator 메시지 EL)"),
    ("Jakarta EL", "java", "source", ["eval", "getValue", "setValue"], r"(?i)ELProcessor|elp$|processor", "call", [0], None, "critical", "${7*7}"),
    ("SpEL", "java", "source", ["parseExpression", "parseRaw"], r"(?i)parser|spel|expression", "call", [0], None, "critical", "T(java.lang.Runtime).getRuntime().exec('id')"),
    ("OGNL", "java", "source", ["getValue", "parseExpression", "setValue"], r"(?i)^Ognl$|ognl", "call", [0], None, "critical", "@java.lang.Runtime@getRuntime().exec('id')"),
    ("MVEL", "java", "source", ["eval", "compileExpression", "executeExpression"], r"(?i)^MVEL$|mvel", "call", [0], None, "critical", "Runtime.getRuntime().exec('id')"),
    ("JEXL", "java", "source", ["createExpression", "createScript"], r"(?i)jexl|engine", "call", [0], None, "critical", "''.getClass().forName('java.lang.Runtime')"),
    # ------------------------------------------------------------------ Node / TS
    ("EJS", "js", "source", ["render", "compile"], r"(?i)^ejs$", "call", [0], None, "critical", "<%= 7*7 %>, <%= process.mainModule.require('child_process').execSync('id') %>"),
    ("EJS/Express", "js", "options", ["render"], r"(?i)^(res|response|reply|ctx)$", "call", [1],
     r"(req|request|ctx\.request)\.(query|body|params)(?![\w.$\[])", "critical",
     "?settings[view options][outputFunctionName]=x;process.mainModule.require('child_process').execSync('id');s"),
    ("Express", "js", "name", ["render"], r"(?i)^(res|response|reply)$", "call", [0], None, "medium", "다른 뷰 이름(../ 포함)"),
    ("Pug/Jade", "js", "source", ["render", "compile", "compileClient"], r"(?i)^(pug|jade)$", "call", [0], None, "critical", "#{7*7}, #{function(){return global.process.mainModule.require('child_process').execSync('id')}()}"),
    ("Handlebars", "js", "source", ["compile", "precompile"], r"(?i)^(handlebars|hbs|Handlebars)$", "call", [0], None, "critical", "{{#with \"s\" as |string|}}...{{/with}} (생성자 체인)"),
    ("Nunjucks", "js", "source", ["renderString", "compile"], r"(?i)nunjucks|env$|environment", "call", [0], None, "critical", "{{7*7}}, {{range.constructor(\"return global.process\")()}}"),
    ("Nunjucks", "js", "source", ["Template"], "new", "new", [0], r"nunjucks", "critical", "{{7*7}}"),
    ("Lodash/Underscore", "js", "source", ["template"], r"^(_|lodash|underscore)$", "call", [0], None, "critical", "<%= 7*7 %>, ${7*7}"),
    ("doT", "js", "source", ["template", "compile"], r"(?i)^dot$", "call", [0], None, "critical", "{{=7*7}}"),
    ("Mustache/Hogan", "js", "source", ["render", "compile"], r"(?i)^(mustache|hogan)$", "call", [0], None, "medium", "{{x}} (로직 없음: 정보 노출 위주)"),
    ("Eta", "js", "source", ["renderString", "compile"], r"(?i)^eta$", "call", [0], None, "critical", "<%= 7*7 %>"),
    ("Liquid", "js", "source", ["parseAndRender", "parse"], r"(?i)liquid|engine", "call", [0], None, "high", "{{7 | plus: 7}}"),
    ("Twig.js", "js", "source", ["twig"], r"^$", "call", [0], r"data\s*:", "high", "{{7*7}}"),
    ("Squirrelly", "js", "source", ["render", "compile"], r"(?i)^sqrl$|squirrelly", "call", [0], None, "critical", "{{7*7}}"),
    ("Swig", "js", "source", ["render", "compile"], r"(?i)^swig$", "call", [0], None, "critical", "{{7*7}}"),
    ("Dust", "js", "source", ["compile", "renderSource"], r"(?i)^dust$", "call", [0], None, "high", "{x}"),
    ("Vue SSR", "js", "source", ["compileToFunctions", "compile"], r"(?i)vue|compiler", "call", [0], None, "high", "{{constructor.constructor('return process')()}}"),
    # ------------------------------------------------------------------ PHP
    ("Twig", "php", "source", ["createTemplate"], r"(?i)twig|env", "call", [0], None, "critical", "{{7*7}}, {{_self.env.registerUndefinedFilterCallback('exec')}}"),
    ("Twig", "php", "source", ["ArrayLoader", "Twig_Loader_Array", "Twig_Loader_String"], "new", "new", [0], None, "critical", "{{7*7}}"),
    ("Twig", "php", "name", ["render", "load", "display"], r"(?i)twig", "call", [0], None, "medium", "다른 템플릿 이름"),
    ("Smarty", "php", "source", ["fetch", "display"], r"(?i)smarty|tpl", "call", [0], r"['\"](string|eval):", "critical", "{7*7}, {system('id')}"),
    ("Smarty", "php", "name", ["fetch", "display"], r"(?i)smarty|tpl", "call", [0], None, "medium", "string:/eval: 접두어로 템플릿 소스 주입"),
    ("Blade", "php", "source", ["render", "compileString"], r"(?i)^Blade$|blade", "call", [0], None, "critical", "{{7*7}}, @php system('id') @endphp"),
    ("Laravel view", "php", "name", ["view", "make"], r"(?i)^$|^(View|view\(\))$", "call", [0], None, "medium", "다른 뷰 이름"),
    ("Mustache.php", "php", "source", ["render"], r"(?i)mustache|\$m$", "call", [0], None, "medium", "{{x}}"),
    ("Latte", "php", "source", ["renderToString", "render", "createTemplate"], r"(?i)latte", "call", [0], r"StringLoader|string", "high", "{=7*7}"),
    ("Plates", "php", "name", ["render", "make"], r"(?i)plates|templates", "call", [0], None, "medium", "다른 템플릿 이름"),
    # ------------------------------------------------------------------ Swift
    ("Stencil", "swift", "source", ["Template"], "new", "new", [0], r"templateString", "high", "{{ 7 }}"),
    ("Leaf", "swift", "name", ["render"], r"(?i)leaf|view|renderer", "call", [0], None, "medium", "다른 템플릿 이름"),
]


def register(rule_fn) -> None:
    """sinks.rule() 로 등록. id: ssti-<언어>-<엔진>-<패턴>"""
    for i, (eng, fam, pat, names, recv, kind, args, code, sev, probe) in enumerate(ENGINES):
        rid = f"ssti-{fam}-{eng.lower().replace('/', '-').replace(' ', '-').replace('.', '')}-{pat}-{i}"
        kw = {"engine": eng, "pattern": pat, "probe": probe}
        if code and pat == "options":
            kw["ctx"] = code                  # 여러 줄 호출: 인자 전체 문맥에서 확인
        elif code:
            kw["code"] = code
        if pat in ("name", "options"):
            kw["require_source"] = True       # 이름/옵션 패턴은 외부 값이 확인될 때만
        if eng == "str.format":
            kw["require_source"] = True
            kw["recv_arg"] = True
            args = ()
        cat = "SSTI"
        rule_fn(rid, cat, sev, fam, names, recv=recv, kind=kind, args=args, **kw)
