"""템플릿/SFC 처리.

1) .vue / .svelte 의 <script> 블록만 남기고 나머지는 공백으로 바꿔서 (줄 번호 유지) TS/JS 파서로 넘긴다.
2) 템플릿 파일에서 이스케이프 없이 출력하는 구문(XSS)과 템플릿 엔진 동적 평가(SSTI)를 정규식으로 찾는다.
   - 파서가 없는 영역이라 '후보'로만 남기고, 값 흐름은 AI/사람이 확인한다 (놓치지 않는 것이 목적).
"""
from __future__ import annotations

import re
from pathlib import Path

SFC_EXT = {".vue", ".svelte"}
_SCRIPT_RE = re.compile(rb"(<script\b[^>]*>)(.*?)(</script\s*>)", re.S | re.I)


def sfc_script(src: bytes) -> tuple[bytes, str] | None:
    """SFC 에서 script 블록만 남긴 소스(같은 길이/같은 줄 번호)와 언어."""
    blocks = list(_SCRIPT_RE.finditer(src))
    if not blocks:
        return None
    out = bytearray(b" " * len(src))
    for i, ch in enumerate(src):
        if ch == 0x0A:
            out[i] = 0x0A
    lang = "javascript"
    for m in blocks:
        s, e = m.start(2), m.end(2)
        out[s:e] = src[s:e]
        if re.search(rb"lang\s*=\s*[\"'](ts|tsx|typescript)[\"']", m.group(1)):
            lang = "typescript"
    return bytes(out), lang


# (확장자 집합 또는 None=모든 템플릿 파일, 카테고리, 규칙 id, 정규식, 설명)
TEMPLATE_EXT = {".jsp", ".jspx", ".jspf", ".tag", ".html", ".htm", ".vue", ".svelte", ".php", ".phtml", ".twig",
                ".blade.php", ".ejs", ".hbs", ".handlebars", ".mustache", ".ftl", ".ftlh", ".vm", ".j2", ".jinja",
                ".jinja2", ".njk", ".erb", ".tpl", ".pug", ".jade", ".cshtml", ".xhtml", ".thtml"}
TEMPLATE_RULES = [
    ({".jsp", ".jspx", ".jspf", ".tag"}, "XSS", "jsp-expr-request", re.compile(r"<%=\s*[^%]*request\.getParameter"),
     "JSP 표현식으로 요청 파라미터 직접 출력"),
    ({".jsp", ".jspx", ".jspf", ".tag"}, "XSS", "jsp-el-param", re.compile(r"^(?!.*(c:out|escapeXml\()).*\$\{\s*(param|header|cookie)[.\[]"),
     "EL 로 요청 값 직접 출력 (c:out/fn:escapeXml 없음)"),
    ({".jsp", ".jspx", ".jspf", ".tag"}, "XSS", "jsp-expr", re.compile(r"<%=(?![^%]*(escape|encode|cleanXSS|htmlEscape))"),
     "JSP 표현식 출력 (이스케이프 함수 없음)"),
    ({".jsp", ".jspx", ".jspf", ".tag"}, "XSS", "jsp-escape-off", re.compile(r"escapeXml\s*=\s*[\"']false"),
     "c:out escapeXml=false"),
    ({".jsp", ".jspx", ".jspf"}, "MISC", "jsp-scriptlet", re.compile(r"<%(?![=@\-!])"),
     "JSP 스크립틀릿 (Java 코드, 파서 미적용: 직접 확인 필요)"),
    (None, "XSS", "thymeleaf-utext", re.compile(r"th:utext\s*="), "Thymeleaf th:utext (이스케이프 없음)"),
    (None, "SSTI", "thymeleaf-preprocess", re.compile(r"__\$\{"), "Thymeleaf 전처리 식 __${...}__ (SSTI 가능)"),
    ({".php", ".phtml", ".blade.php"}, "XSS", "blade-raw", re.compile(r"\{!!"), "Blade {!! !!} (이스케이프 없음)"),
    ({".twig", ".j2", ".jinja", ".jinja2", ".njk", ".html", ".htm"}, "XSS", "jinja-safe",
     re.compile(r"\|\s*(safe|raw)\b|autoescape\s+(false|off)|\{%\s*autoescape\s+false"), "Jinja/Twig |safe, |raw, autoescape off"),
    ({".vue", ".html", ".htm"}, "XSS", "vue-v-html", re.compile(r"\bv-html\s*="), "Vue v-html"),
    ({".svelte"}, "XSS", "svelte-html", re.compile(r"\{@html\b"), "Svelte {@html}"),
    ({".hbs", ".handlebars", ".mustache", ".html"}, "XSS", "handlebars-triple", re.compile(r"\{\{\{"),
     "Handlebars/Mustache {{{ }}} (이스케이프 없음)"),
    ({".ejs"}, "XSS", "ejs-raw", re.compile(r"<%-"), "EJS <%- (이스케이프 없음)"),
    ({".pug", ".jade"}, "XSS", "pug-raw", re.compile(r"!=|!\{"), "Pug != / !{} (이스케이프 없음)"),
    ({".ftl", ".ftlh"}, "XSS", "ftl-noesc", re.compile(r"\?no_esc|<#noautoesc|\?interpret|\?eval"),
     "FreeMarker no_esc / interpret / eval"),
    ({".ftl", ".ftlh"}, "SSTI", "ftl-new", re.compile(r"\?new\s*\("), "FreeMarker ?new() (클래스 실행 가능)"),
    ({".vm"}, "SSTI", "velocity-eval", re.compile(r"#evaluate\s*\(|\$class\.|\.getClass\(\)"), "Velocity #evaluate / 리플렉션"),
    ({".erb"}, "XSS", "erb-raw", re.compile(r"<%==|\.html_safe|raw\s*\("), "ERB raw/html_safe"),
    ({".cshtml"}, "XSS", "razor-raw", re.compile(r"Html\.Raw\s*\("), "Razor Html.Raw"),
    ({".html", ".htm", ".jsp", ".vue", ".php"}, "XSS", "inline-dom-sink",
     re.compile(r"\.innerHTML\s*=|document\.write\s*\(|\beval\s*\(|location\.(hash|search)"),
     "인라인 스크립트의 DOM sink / 위치 값 사용"),
]
SKIP_LINE = re.compile(r"^\s*(//|<!--|\*|#)")


def template_ext(path: Path) -> str:
    n = path.name.lower()
    if n.endswith(".blade.php"):
        return ".blade.php"
    return path.suffix.lower()


def is_template(path: Path) -> bool:
    return template_ext(path) in TEMPLATE_EXT


def scan_template(repo: str, rel: str, path: Path, text: str) -> list[dict]:
    ext = template_ext(path)
    out = []
    is_php = ext in (".php", ".phtml")
    for no, line in enumerate(text.splitlines(), 1):
        if len(line) > 4000 or SKIP_LINE.match(line):
            continue
        for exts, cat, rid, rx, desc in TEMPLATE_RULES:
            if exts is not None and ext not in exts:
                continue
            if exts is None and is_php:
                continue
            if rx.search(line):
                out.append({"repo": repo, "file": rel, "line": no, "cat": cat, "rule": rid, "desc": desc,
                            "code": line.strip()[:300]})
                break
    return out
