"""코드가 아닌 설정 파일/SQL 에서 연결 정보를 뽑는다.

  web.xml               : 서블릿 URL 매핑, 필터(인증 필터) URL 패턴
  struts.xml / struts-config.xml : 액션 경로 → 클래스.메서드
  Spring XML            : <bean name="/x.do">, SimpleUrlHandlerMapping, <bean id class>
  Spring Security XML   : <intercept-url>, <http pattern security="none">
  *.sql 등              : 저장 프로시저/함수 정의, 내부 동적 SQL, 다른 프로시저 호출
"""
from __future__ import annotations

import re
from pathlib import Path

from .. import mesh
from ..common import expand_dotted, load_yaml_docs, parse_properties, read_text, walk_files
from . import serverless, sqlkeys, struts
from .pathrules import VERBS

SQL_EXT = (".sql", ".prc", ".pks", ".pkb", ".pkg", ".fnc", ".trg", ".pls", ".plsql", ".ddl", ".tsql", ".psql")


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _tag(block: str, name: str) -> list[str]:
    return [m.strip() for m in re.findall(rf"<{name}>\s*(.*?)\s*</{name}>", block, re.S)]


def _attr(tag_text: str, name: str) -> str:
    m = re.search(rf"\b{name}\s*=\s*[\"']([^\"']*)[\"']", tag_text)
    return m.group(1) if m else ""


def bean_props(text: str) -> list:
    """<bean class="…AuthInterceptor"><property name="permittedURL"><set><value>/open/.*</value>… → [{cls, name, vals}]. <util:list id=…> 를 가리키는 것도 따라간다"""
    out, beans, lists, at, box, start = [], [], {}, None, None, 0
    for m in struts._TAG.finditer(text):
        body = m.group()[1:-1].strip()
        shut, own, tag = body.startswith("/"), body.endswith("/"), body.strip("/ ").split(None, 1)[0].split(":")[-1] if body.strip("/ ") else ""
        if tag == "bean":
            if shut:
                beans = beans[:-1]
            elif not own:
                beans = [*beans, _attr(body, "class").split(".")[-1]]
        elif tag in ("list", "set") and body.startswith("util:"):
            box = lists.setdefault(_attr(body, "id"), [])
        elif tag == "list" and shut and body.startswith("/util:"):
            box = None
        elif tag in ("property", "constructor-arg"):
            if shut:
                at = box = None
            elif beans and beans[-1]:
                box, to = [], _attr(body, "ref")
                if (v := _attr(body, "value")):
                    box.append(v)
                at = {"cls": beans[-1], "name": _attr(body, "name") or "#" + _attr(body, "index"), "vals": box, "to": to}
                out.append(at)
                if own:
                    at = box = None
        elif tag == "ref" and at is not None:
            at["to"] = _attr(body, "bean")
        elif tag == "value" and box is not None:
            if not shut:
                start = m.end()
            elif len(box) < 300:
                box.append(text[start:m.start()].strip().removeprefix("<![CDATA[").removesuffix("]]>").strip()[:300])
        elif tag in ("entry", "prop", "map", "props"):
            box = None
    for x in out:
        x["vals"] = x["vals"] or lists.get(x.pop("to", ""), [])
    return [{k: x[k] for k in ("cls", "name", "vals")} for x in out if x["vals"]][:4000]


def _blocks(text: str, tag: str):
    """<tag …>안</tag> 들 → (시작 자리, 여는 태그의 속성, 안). 같은 태그가 안에 또 있으면 바깥 것의 끝까지"""
    def opens(i: int) -> tuple:
        """i 부터 첫 여는 태그 → (시작, 여는 태그가 끝나는 자리, 비어 있는가)"""
        while (i := text.find("<" + tag, i)) >= 0:
            z = text.find(">", i)
            if z >= 0 and text[i + len(tag) + 1] in "> \t\r\n/":
                return i, z, text[z - 1] == "/"
            i += 1
        return -1, -1, False

    i, a, empty = opens(0)
    while i >= 0:
        depth, at, z = 0 if empty else 1, a, -1
        j, b, void = opens(a)
        while depth:
            z = z if z >= at else text.find(f"</{tag}>", at)
            if z < 0:
                return
            if 0 <= j < z:
                depth, at = depth + (not void), b
                j, b, void = opens(b)
            else:
                depth, at = depth - 1, z + 1
        if not empty:
            yield i, text[i + len(tag) + 1:a], text[a + 1:at - 1]
        i, a, empty = opens(at)


def parse_webxml(text: str, rel: str) -> dict:
    out = {"servlets": [], "filters": [], "init_params": []}
    cls_by_name, served = {}, {}
    for at, _a, blk in _blocks(text, "servlet"):
        n, c = _tag(blk, "servlet-name"), _tag(blk, "servlet-class")
        if n and c:
            cls_by_name[n[0]] = (c[0], _line(text, at))
    for at, _a, blk in _blocks(text, "servlet-mapping"):
        n = _tag(blk, "servlet-name")
        if n:
            served.setdefault(n[0], []).extend(_tag(blk, "url-pattern"))
        if n and n[0] in cls_by_name:
            cls, _ = cls_by_name[n[0]]
            out["servlets"].append({"cls": cls.split(".")[-1], "fqcn": cls, "paths": _tag(blk, "url-pattern"),
                                    "file": rel, "line": _line(text, at), "name": n[0]})
    fcls = {}
    for _at, _a, blk in _blocks(text, "filter"):
        n, c = _tag(blk, "filter-name"), _tag(blk, "filter-class")
        ps = {k[0]: v[0] for p in _tag(blk, "init-param") if (k := _tag(p, "param-name")) and (v := _tag(p, "param-value"))}
        if n:                                                # DelegatingFilterProxy 는 이름이 같은 빈에게 넘긴다
            fcls[n[0]] = c[0] if c and not c[0].endswith(".DelegatingFilterProxy") else "bean:" + ps.get("targetBeanName", n[0]) if c else ""
            if ps:
                out["init_params"].append({"cls": fcls[n[0]].split(".")[-1], "params": ps})
    for at, _a, blk in _blocks(text, "filter-mapping"):
        n = _tag(blk, "filter-name")
        if n:
            to = [p for s in _tag(blk, "servlet-name") for p in served.get(s, [])]
            out["filters"].append({"name": n[0], "cls": fcls.get(n[0], ""), "paths": _tag(blk, "url-pattern") + to,
                                   "file": rel, "line": _line(text, at)})
    return out


def parse_struts1(text: str, rel: str) -> list[dict]:
    """Struts 1: <action path="/login" type="com.x.LoginAction" parameter="method">"""
    out = []
    for am in re.finditer(r"<action\b([^>]*\bpath\s*=[^>]*)>", text):
        a = am.group(1)
        path, cls = _attr(a, "path"), _attr(a, "type")
        if path and cls:
            out.append({"path": path + ".do", "cls": cls.split(".")[-1], "method": "execute", "file": rel,
                        "line": _line(text, am.start()), "framework": "struts1",
                        "dispatch": _attr(a, "parameter")})
    return out


def parse_spring_xml(text: str, rel: str) -> dict:
    beans, urls, security = {}, [], []
    for m in re.finditer(r"<bean\b([^>]*)>", text):
        a = m.group(1)
        bid, name, cls = _attr(a, "id"), _attr(a, "name"), _attr(a, "class")
        if cls:
            for b in filter(None, [bid] + re.split(r"[,\s]+", name)):
                beans[b] = cls.split(".")[-1]
                if b.startswith("/"):
                    urls.append({"path": b, "cls": cls.split(".")[-1], "file": rel, "line": _line(text, m.start()),
                                 "framework": "spring-xml"})
    for m in re.finditer(r"<prop\s+key\s*=\s*[\"'](/[^\"']*)[\"']\s*>\s*([\w.\-]+)\s*</prop>", text):
        urls.append({"path": m.group(1), "bean": m.group(2), "file": rel, "line": _line(text, m.start()),
                     "framework": "spring-xml"})
    for m in re.finditer(r"<entry\s+key\s*=\s*[\"'](/[^\"']*)[\"']\s+value-ref\s*=\s*[\"']([\w.\-]+)[\"']", text):
        urls.append({"path": m.group(1), "bean": m.group(2), "file": rel, "line": _line(text, m.start()),
                     "framework": "spring-xml"})
    for m in re.finditer(r"<(?:security:)?intercept-url\b([^>]*)>", text):
        a = m.group(1)
        pat, acc, verb = _attr(a, "pattern"), _attr(a, "access"), _attr(a, "method").upper()
        if pat:
            public = bool(re.search(r"(?i)permitAll|IS_AUTHENTICATED_ANONYMOUSLY|ROLE_ANONYMOUS|isAnonymous", acc))
            at = max(text.rfind("<http ", 0, m.start()), text.rfind("<security:http ", 0, m.start()), text.rfind("<http>", 0, m.start()))
            scope = _attr(text[at:text.find(">", at) + 1], "pattern") if at >= 0 else ""         # 이 규칙이 든 <http pattern="/api/**"> 묶음: 먼저 맞는 묶음 하나만 쓴다
            security.append({"patterns": [pat], "decision": "PUBLIC" if public else "REQUIRED", "file": rel,
                             "line": _line(text, m.start()), "code": f"<intercept-url pattern=\"{pat}\" access=\"{acc}\"" + (f" method=\"{verb}\"" if verb else "") + ">",
                             "kind": "spring-security-xml", "verbs": [verb] if verb else [], "scope": [scope] if scope else [],
                             "chain": f"{rel}:{max(0, at)}", "order": max(0, at)})
    for m in re.finditer(r"<(?:security:)?http\b([^>]*\bsecurity\s*=\s*[\"']none[\"'][^>]*)>", text):
        pat = _attr(m.group(1), "pattern")
        if pat:
            security.append({"patterns": [pat], "decision": "PUBLIC", "file": rel, "line": _line(text, m.start()),
                             "code": f"<http pattern=\"{pat}\" security=\"none\">", "kind": "spring-security-xml"})
    interceptors = []
    for at, a, blk in [*_blocks(text, "mvc:interceptors"), *(x for x in _blocks(text, "property") if _attr(x[1], "name") == "interceptors")]:                       # 주소를 적지 않고 바로 넣은 것: 모든 요청
        for _i, _b, one in _blocks(blk, "mvc:interceptor"):
            blk = blk.replace(one, "")
        for part in blk.split("<")[1:]:
            to = _attr(part, "class") if part.startswith("bean ") else _attr(part, "bean") if part.startswith("ref ") else ""
            if to:
                interceptors.append({"cls": to.split(".")[-1], "include": ["/**"], "exclude": [], "file": rel, "line": _line(text, at)})
    for at, _a, blk in _blocks(text, "mvc:interceptor"):
        cm = re.search(r"<bean\b[^>]*class\s*=\s*[\"']([^\"']+)", blk) or re.search(r"<ref\b[^>]*bean\s*=\s*[\"']([^\"']+)", blk)
        if cm:
            interceptors.append({"cls": cm.group(1).split(".")[-1],
                                 "include": re.findall(r"<mvc:mapping\s+path\s*=\s*[\"']([^\"']+)", blk),
                                 "exclude": re.findall(r"<mvc:exclude-mapping\s+path\s*=\s*[\"']([^\"']+)", blk),
                                 "file": rel, "line": _line(text, at)})
    msec = []
    for m in re.finditer(r"<(?:security:|sec:)?(global-)?method-security\b", text):
        a, old = text[m.end():].partition(">")[0], bool(m.group(1))
        on = lambda k, dflt: (_attr(a, k) or dflt).lower() in ("enabled", "true")
        msec.append({"file": rel, "line": _line(text, m.start()), "aspectj": _attr(a, "mode") == "aspectj",
                     "on": {"pre": on("pre-post-annotations", "disabled") if old else on("pre-post-enabled", "true"),
                            "secured": on("secured-annotations", "disabled") if old else on("secured-enabled", "false"),
                            "jsr": on("jsr250-annotations", "disabled") if old else on("jsr250-enabled", "false")}})
    return {"beans": beans, "urls": urls, "security": security, "interceptors": interceptors, "method_sec": msec, "bean_props": bean_props(text)}


_CTX_KEYS = ("server.servlet.context-path", "server.servlet.contextpath", "server.context-path", "server.contextpath", "spring.webflux.base-path")


def context_paths(text: str, rel: str, low: str) -> list:
    """application*.yml·properties 에 적힌 서비스의 기본 주소 → [(파일, 값)]"""
    out = []
    for d in [parse_properties(text)] if low.endswith(".properties") else load_yaml_docs(text):
        for k in _CTX_KEYS:
            v = expand_dotted(d) if isinstance(d, dict) else None
            for part in k.split("."):
                v = next((x for kk, x in v.items() if str(kk).lower().replace("_", "-") == part), None) if isinstance(v, dict) else None
            v = str(v or "").strip().strip("'\"") if not isinstance(v, dict) else ""
            if v.startswith("${"):                           # ${BASE:/api} → 적힌 기본값
                v = v[2:].rstrip("}").partition(":")[2]
            if v.startswith("/") and v.strip("/") and "$" not in v:
                out.append((rel, "/" + v.strip("/")))
                break
    return out


# ----------------------------------------------------------------- 저장 프로시저

_PROC_HEAD = re.compile(
    r"(?im)^[ \t]*(?:CREATE\s+(?:OR\s+(?:REPLACE|ALTER)\s+)?|ALTER\s+)?(?:DEFINER\s*=\s*\S+\s+)?"
    r"(PROCEDURE|PROC|FUNCTION)\s+([\w.\[\]\"`]+)")
_Q = r"N?'(?:[^']|'')*'"      # SQL 문자열 리터럴 ('' 이스케이프 포함)
_DYN = [
    (re.compile(r"(?i)\bEXEC(?:UTE)?\s*\(\s*(@\w+|" + _Q + r"\s*\+)"), "EXEC(동적 문자열)"),
    (re.compile(r"(?i)\bsp_executesql\s+(@\w+|" + _Q + r"\s*\+)"), "sp_executesql"),
    (re.compile(r"(?i)\bEXECUTE\s+IMMEDIATE\b"), "EXECUTE IMMEDIATE"),
    (re.compile(r"(?i)\bDBMS_SQL\.PARSE\b"), "DBMS_SQL.PARSE"),
    (re.compile(r"(?i)\bOPEN\s+\w+\s+FOR\s+(?!SELECT\b)(?:[\w@:]+|" + _Q + r"\s*\|\|)"), "OPEN cursor FOR 변수"),
    (re.compile(r"(?i)\bPREPARE\s+\w+\s+FROM\s+@?\w+"), "PREPARE FROM 변수"),
    (re.compile(r"(?i)\bEXECUTE\s+(?:format\s*\(|" + _Q + r"\s*\|\||[a-z_]\w*\s*(?:;|USING|INTO))"), "EXECUTE 동적 SQL"),
]
# 안전하게 바인딩/인용하는 형태: 동적 SQL 이라도 값이 파라미터로 전달되거나 식별자로 인용됨
_SAFE_DYN = re.compile(r"(?i)\bUSING\b|sp_executesql\s+@\w+\s*,\s*N?'@|QUOTENAME\s*\(|quote_ident\s*\(|quote_literal\s*\(|"
                       r"quote_nullable\s*\(|DBMS_ASSERT\.|format\s*\(\s*'[^']*%[IL][^']*'(?![^)]*%s)")


def _strip_sql_comments(text: str) -> str:
    """-- 주석과 /* */ 주석을 같은 길이의 공백으로 (줄 번호 유지)"""
    text = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.S)
    return re.sub(r"--[^\n]*", lambda m: " " * len(m.group(0)), text)
_PROC_CALL = re.compile(r"(?i)\b(?:EXEC(?:UTE)?|CALL)\s+(?!IMMEDIATE\b)(?!sp_executesql\b)([\w.\[\]\"`]+)")


def _norm_proc(name: str) -> str:
    return re.sub(r"[\[\]\"`]", "", name).split(".")[-1].lower()


def parse_procedures(text: str, rel: str) -> list[dict]:
    text = _strip_sql_comments(text)
    heads = list(_PROC_HEAD.finditer(text))
    out = []
    for i, h in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
        body = text[h.start():end]
        name = re.sub(r"[\[\]\"`]", "", h.group(2))
        line0 = _line(text, h.start())
        # 헤더(파라미터 선언부): 첫 AS/IS/BEGIN/RETURNS 전까지 (대소문자 무관, 단어 경계)
        hm = re.search(r"(?i)\b(AS|IS|BEGIN|RETURNS|LANGUAGE)\b", body[len(h.group(0)):2500])
        header = body[:len(h.group(0)) + (hm.start() if hm else 400)]
        # 파라미터: MSSQL @p (헤더에서만), 그 외 괄호 안 첫 토큰
        params = list(dict.fromkeys(re.findall(r"@(\w+)", header)))
        if not params:
            pm = re.search(r"\(([^()]*(?:\([^()]*\)[^()]*)*)\)", body[:1500])
            if pm:
                for part in pm.group(1).split(","):
                    toks = [t for t in re.split(r"\s+", part.strip()) if t and t.upper() not in ("IN", "OUT", "INOUT",
                                                                                                    "NOCOPY")]
                    if toks:
                        params.append(toks[0].strip("\"`"))
        lines = body.splitlines()
        assigns: dict[str, list[str]] = {}
        # 여러 줄에 걸친 대입(+, || 로 이어짐)을 한 줄로 합쳐서 해석
        joined, buf = [], ""
        for ln in lines:
            buf = (buf + " " + ln.strip()) if buf else ln
            if re.search(r"(\+|\|\||,|\()\s*$", ln.strip()) and len(buf) < 4000:
                continue
            joined.append(buf)
            buf = ""
        if buf:
            joined.append(buf)
        for ln in joined:
            m = re.match(r"(?i)\s*(?:SET|SELECT)\s+@(\w+)\s*=\s*(.*)", ln) or \
                re.match(r"(?i)\s*DECLARE\s+@(\w+)\s+[\w()]+(?:\s*\([^)]*\))?\s*=\s*(.*)", ln) or \
                re.match(r"\s*([a-z_]\w*)\s*:=\s*(.*)", ln, re.I) or \
                re.match(r"(?i)\s*SET\s+@(\w+)\s*=\s*(.*)", ln)
            if m:
                assigns.setdefault(m.group(1).lower(), []).append(m.group(2))
        dyn, calls = [], []
        for j, ln in enumerate(lines):
            for rx, label in _DYN:
                if rx.search(ln):
                    if _SAFE_DYN.search(ln):
                        break      # 파라미터 바인딩 / 인용 함수 사용
                    def _ids(e):
                        # 인용 함수 안의 값은 제외 (QUOTENAME(@c), quote_ident(p), format('%I', p))
                        e = re.sub(r"(?i)(QUOTENAME|quote_ident|quote_literal|quote_nullable|DBMS_ASSERT\.\w+)\s*\([^)]*\)", "", e)
                        e = re.sub(r"'(?:[^']|'')*'", "", e)
                        return {x.lower() for x in re.findall(r"@?([a-z_]\w*)", e, re.I)}
                    idents = _ids(ln)
                    seen, work, flows = set(), list(idents), set()
                    while work:
                        v = work.pop()
                        if v in seen:
                            continue
                        seen.add(v)
                        if v in {p.lower() for p in params}:
                            flows.add(v)
                        for expr in assigns.get(v, []):
                            work.extend(_ids(expr))
                    if not flows:
                        break      # 파라미터 값이 흘러들지 않는 동적 SQL (상수/인용 처리/USING 바인딩)
                    dyn.append({"line": line0 + j, "code": ln.strip()[:200], "kind": label,
                                "params": [p for p in params if p.lower() in flows]})
                    break
            for cm in _PROC_CALL.finditer(ln):
                callee = _norm_proc(cm.group(1))
                if callee and callee != _norm_proc(name) and not callee.startswith("@"):
                    calls.append({"name": callee, "line": line0 + j, "code": ln.strip()[:200]})
        out.append({"name": name, "norm": _norm_proc(name), "kind": h.group(1).upper(), "params": params[:40],
                    "file": rel, "line": line0, "end_line": line0 + len(lines) - 1, "dyn": dyn, "calls": calls})
    return out


def _env_pairs(obj) -> dict:
    """k8s env 리스트 [{name, value}] / dict / docker-compose environment 리스트 "K=V" → dict"""
    out = {}
    if isinstance(obj, list):
        for e in obj:
            if isinstance(e, dict) and "name" in e and "value" in e:
                out[str(e["name"])] = str(e["value"])
            elif isinstance(e, str) and "=" in e:
                k, _, v = e.partition("=")
                out[k.strip()] = v.strip()
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (str, int, float)):
                out[str(k)] = str(v)
    return out


def _find_envs(obj, depth=0) -> dict:
    out = {}
    if depth > 8:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("env", "extraEnv", "environment", "envVars", "extraEnvVars"):
                out.update(_env_pairs(v))
            elif isinstance(v, (dict, list)):
                out.update(_find_envs(v, depth + 1))
    elif isinstance(obj, list):
        for x in obj:
            out.update(_find_envs(x, depth + 1))
    return out


def _find_images(obj) -> list[str]:
    if isinstance(obj, list):
        return [x for o in obj for x in _find_images(o)]
    if not isinstance(obj, dict):
        return []
    return [str(v) for k, v in obj.items() if k == "image" and isinstance(v, str)] + [x for k, v in obj.items() if k != "image" for x in _find_images(v)]


def scan_deploy_env(repo_dir: Path) -> list[dict]:
    """배포 설정에서 '워크로드 이름 → 환경변수' 를 모은다.
    다른 레포(인프라/배포 레포)에 정의된 값이 서비스 코드의 ${X}, process.env.X 해석에 쓰인다."""
    from ..common import load_yaml_docs
    out = []
    chart_names = {}
    for f in walk_files(repo_dir):
        if f.name == "Chart.yaml":
            for d in load_yaml_docs(read_text(f) or ""):
                if isinstance(d, dict) and d.get("name"):
                    chart_names[f.parent] = str(d["name"])
    for f in walk_files(repo_dir):
        low = f.name.lower()
        if not low.endswith((".yml", ".yaml")):
            continue
        rel = f.relative_to(repo_dir).as_posix()
        text = read_text(f) or ""
        if "env" not in text and "environment" not in text and "image" not in text and "build" not in text:
            continue
        docs = load_yaml_docs(text)
        for d in docs:
            if not isinstance(d, dict):
                continue
            # k8s 워크로드
            if d.get("kind") in ("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Rollout"):
                name = str((d.get("metadata") or {}).get("name", ""))
                env = _find_envs(d.get("spec") or {})
                images = _find_images(d.get("spec"))         # 이 문서의 것만: 한 파일에 배포가 여럿이면 서로의 이미지가 섞인다
                if name and "HELM:" not in name:
                    out.append({"workload": name, "env": env, "file": rel, "kind": d["kind"],
                                "images": [i.split("/")[-1].split(":")[0] for i in images]})
            # docker-compose
            elif isinstance(d.get("services"), dict) and low.startswith(("docker-compose", "compose")):
                for sname, s in d["services"].items():
                    if isinstance(s, dict):
                        img = str(s.get("image", "")).split("/")[-1].split(":")[0]
                        b = s.get("build")
                        b = b.get("context", ".") if isinstance(b, dict) else b
                        out.append({"workload": str(sname), "env": _env_pairs(s.get("environment") or {}),
                                    "file": rel, "kind": "compose", "images": [img] if img else [], "build": str(b) if b else "",
                                    "names": [str(sname), *([str(s["container_name"])] if s.get("container_name") else [])],
                                    "ports": [str(p) for p in (s.get("ports") if isinstance(s.get("ports"), list) else []) if isinstance(p, (str, int)) and not str(p).startswith(("127.", "localhost"))]})
            # helm values
            elif low.startswith("values"):
                chart = chart_names.get(f.parent) or chart_names.get(f.parent.parent) or ""
                name = str(d.get("fullnameOverride") or d.get("nameOverride") or chart or
                           re.sub(r"^values[-_.]?|\.ya?ml$", "", low) or "")
                img = ((d.get("image") or {}).get("repository") if isinstance(d.get("image"), dict) else "") or ""
                env = _find_envs(d)
                if name and (env or img):
                    out.append({"workload": name, "env": env, "file": rel, "kind": "helm-values",
                                "images": [str(img).split("/")[-1]] if img else []})
    return out


def _load_jsonc(text: str):
    """주석과 끝 쉼표가 든 JSON. 따옴표 안은 건드리지 않는다: "@/*" 의 /* 는 주석이 아니다"""
    import json
    for plain in (text, None):
        try:
            d = json.loads(_no_notes(text) if plain is None else plain)
            return d if isinstance(d, dict) else None      # 픽스처에는 배열·문자열뿐인 package.json/tsconfig 도 있다
        except ValueError:
            continue
    return None


def _no_notes(text: str) -> str:
    out, i, n = [], 0, len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        elif ch == "/" and text[i + 1:i + 2] in ("/", "*"):
            j = text.find("\n" if text[i + 1] == "/" else "*/", i + 2)
            i = n if j < 0 else j + (0 if text[i + 1] == "/" else 2)
        else:
            if ch in "}]":                                   # [1, 2, ] → [1, 2]
                k = len(out) - 1
                while k >= 0 and out[k].isspace():
                    k -= 1
                if k >= 0 and out[k] == ",":
                    out[k] = ""
            out.append(ch)
            i += 1
    return "".join(out)


def _servlet_pat(p: str) -> list[str]:
    p = p.strip()
    if p.startswith("*."):
        return []
    if p in ("/", "/*"):
        return ["/**"]
    return [p[:-2] + "/**", p[:-2]] if p.endswith("/*") else [p]


def _rx_prefix(p: str) -> list[str]:
    """Symfony access_control path 정규식(^/admin) → ant 패턴"""
    p = p.strip().strip("'\"")
    if not p.startswith("^"):
        return ["/**"] if p in ("", "/") else [p.rstrip("$"), p.rstrip("$").rstrip("/") + "/**"]
    core = re.sub(r"\(\?.*?\)|[()]", "", p[1:])
    m = re.match(r"^(/[\w/-]*)", core)
    if not m:
        return ["/**"] if core in ("", "/", ".*") else []
    base = m.group(1)
    return [base] if core.endswith("$") and core[:-1] == base else [base, base.rstrip("/") + "/**"]


_CI4_NONAUTH = {"csrf", "cors", "honeypot", "toolbar", "throttle", "throttler", "secureheaders", "invalidchars", "forcehttps",
                "pagecache", "performance", "debugbar", "locale"}


def parse_security_conf(text: str, rel: str, low: str) -> list[dict]:
    """설정 파일의 경로 단위 인증 규칙 (먼저 나온 규칙 우선)
      web.xml <security-constraint> / Quarkus quarkus.http.auth.permission.* / Micronaut intercept-url-map /
      Symfony security.yaml access_control / CodeIgniter4 Config/Filters.php $filters·$globals"""
    out = []

    def add(pats, dec, kind, code, pos, verbs=()):
        """verbs: 이 규칙이 걸리는 메서드. 비었으면 전부 — 적혀 있으면 다른 메서드로 보낸 요청은 이 규칙을 지나간다"""
        if pats:
            out.append({"patterns": pats, "decision": dec, "kind": kind, "code": code[:160], "file": rel, "line": _line(text, pos),
                        "verbs": sorted({v.strip().strip("'\"").upper() for v in verbs} & VERBS)})
    if low.endswith(".xml") and "<security-constraint" in text:
        for m in re.finditer(r"<security-constraint>(.*?)</security-constraint>", text, re.S):
            blk = m.group(1)
            pats = [x for p in _tag(blk, "url-pattern") for x in _servlet_pat(p)]
            if "<auth-constraint" in blk:
                roles = _tag(blk, "role-name")
                only, but = _tag(blk, "http-method"), {v.upper() for v in _tag(blk, "http-method-omission")}
                add(pats, "REQUIRED", "web.xml", f"<security-constraint> {pats} roles={roles}" + (f" {'/'.join(only)} 만" if only else ""), m.start(), only or (VERBS - but if but else ()))
    if low.endswith(".properties") and "quarkus.http.auth.permission" in text:
        perms = {}
        pos = 0
        for ln in text.split("\n"):                          # quarkus.http.auth.permission.<이름>.paths|policy|methods = 값
            k, eq, v = ln.partition("=")
            name, _, what = k.strip().removeprefix("quarkus.http.auth.permission.").rpartition(".")
            if eq and v.strip() and k.strip().startswith("quarkus.http.auth.permission.") and what in ("paths", "policy", "methods") and name:
                perms.setdefault(name.strip('"'), {"pos": pos})[what] = v.strip()
            pos += len(ln) + 1
        for name, d in perms.items():
            pats = [x.strip() for x in d.get("paths", "").split(",") if x.strip()]
            pats = [p[:-2] + "/**" if p.endswith("/*") else p for p in pats]
            pol = d.get("policy", "")
            dec = "PUBLIC" if pol == "permit" else "REQUIRED" if pol else None
            if dec:
                add(pats, dec, "quarkus", f"quarkus.http.auth.permission.{name} paths={pats} policy={pol}", d["pos"],
                    d["methods"].split(",") if dec == "PUBLIC" and d.get("methods") else ())           # 막는 규칙은 적지 않은 메서드도 거절한다 (Quarkus)
    if low.endswith((".yml", ".yaml")) and "intercept-url-map" in text:
        for m in re.finditer(r"-\s*pattern\s*:\s*['\"]?([^\s'\"]+)['\"]?\s*\n(?:\s*http-method\s*:.*\n)?\s*access\s*:\s*\n((?:\s*-\s*.+\n?)+)", text):
            acc = m.group(2)
            dec = "PUBLIC" if re.search(r"isAnonymous\(\)|IS_ANONYMOUS", acc) else "REQUIRED"
            hm = m.group(0).split("access")[0].partition("http-method")[2].partition(":")[2].split()
            add([m.group(1)], dec, "micronaut", f"intercept-url-map {m.group(1)} → {acc.strip()[:60]}", m.start(), hm[:1])
    if low.endswith((".yml", ".yaml")) and "access_control" in text:
        for m in re.finditer(r"-\s*\{\s*path\s*:\s*([^,}]+)\s*,(.*?)\}", text):
            roles = m.group(2)
            if "roles" not in roles:
                continue
            dec = "PUBLIC" if re.search(r"PUBLIC_ACCESS|IS_AUTHENTICATED_ANONYMOUSLY", roles) else "REQUIRED"
            vs = roles.partition("methods")[2].partition("[")[2].partition("]")[0]
            add(_rx_prefix(m.group(1)), dec, "symfony-access_control", m.group(0), m.start(), vs.split(",") if vs else ())
    if low.endswith(".php") and re.search(r"class\s+Filters\b", text) and "$filters" in text:
        # public array $filters = ['auth' => ['before' => ['admin/*']]]   /   $globals = ['before' => ['session' => ['except' => [...]]]]
        fm = re.search(r"\$filters\s*=\s*\[(.*?)\];", text, re.S)
        if fm:
            for am in re.finditer(r"['\"]([\w:-]+)['\"]\s*=>\s*\[\s*['\"]before['\"]\s*=>\s*\[([^\]]*)\]", fm.group(1)):
                if am.group(1).split(":")[0].lower() in _CI4_NONAUTH:
                    continue
                pats = ["/" + p.strip().lstrip("/").replace("*", "**") for p in re.findall(r"['\"]([^'\"]+)['\"]", am.group(2))]
                add(pats, "REQUIRED", "ci4-filters", f"Filters::$filters {am.group(1)} before {pats}", fm.start())
        gm = re.search(r"\$globals\s*=\s*\[\s*['\"]before['\"]\s*=>\s*\[(.*?)\]\s*,\s*['\"]after", text, re.S)
        if gm:
            for am in re.finditer(r"['\"]([\w:-]+)['\"]\s*(=>\s*\[\s*['\"]except['\"]\s*=>\s*\[([^\]]*)\])?", gm.group(1)):
                if am.group(1).split(":")[0].lower() in _CI4_NONAUTH or am.group(1) in ("except", "before"):
                    continue
                exc = ["/" + p.strip().lstrip("/").replace("*", "**") for p in re.findall(r"['\"]([^'\"]+)['\"]", am.group(3) or "")]
                add(exc, "PUBLIC", "ci4-filters", f"Filters::$globals {am.group(1)} except {exc}", gm.start())
                add(["/**"], "REQUIRED", "ci4-filters", f"Filters::$globals before {am.group(1)}", gm.start())
    if ".ini" in low and "[urls]" in text:
        # Apache Shiro shiro.ini [urls]: /api/version = anon / /api/** = authc (먼저 나온 규칙 우선)
        sm = re.search(r"(?ms)^\[urls\]\s*$(.*?)(?=^\[|\Z)", text)
        for m in re.finditer(r"(?m)^\s*(/[^\s=#]*)\s*=\s*([^#\n]+)$", sm.group(1) if sm else ""):
            dec = _shiro_decision(m.group(2))
            if dec:
                add([m.group(1)], dec, "shiro.ini", f"[urls] {m.group(1)} = {m.group(2).strip()}", (sm.start(1) if sm else 0) + m.start())
    return out


def _shiro_decision(chain: str):
    """Shiro 필터 체인 문자열 → 인증 판정: anon = 공개, logout/noSessionCreation 만 = 판단 안 함, 그 밖(authc/user/roles[..]/perms[..]/사용자 정의) = 필요"""
    names = [re.split(r"[\[\s]", x.strip())[0] for x in re.split(r",(?![^\[]*\])", chain) if x.strip()]
    if not names:
        return None
    if "anon" in names:
        return "PUBLIC"
    if all(n in ("logout", "noSessionCreation", "ssl", "port", "rest", "cors") for n in names):
        return None
    return "REQUIRED"


def scan_configs(repo_dir: Path) -> dict:
    res = {"servlets": [], "filters": [], "struts": [], "beans": {}, "xml_urls": [], "security": [], "procedures": [],
           "interceptors": []}
    res.update({k: [] for k in ("init_params", "bean_props", "tsconfig", "npm", "method_sec", "context_paths", "serverless", "mesh", "htaccess", "web_server", "php_prepend", "sql_ns", "sql_map", "azure_prefix", "struts_packs", "struts_ext")})
    for f in walk_files(repo_dir):
        low = f.name.lower()
        rel = f.relative_to(repo_dir).as_posix()
        if (low.startswith("tsconfig") or low.startswith("jsconfig")) and low.endswith(".json"):
            cfg = _load_jsonc(read_text(f) or "")
            co = (cfg or {}).get("compilerOptions") or {}
            if not isinstance(co, dict) or not isinstance(co.get("paths") or {}, dict) or not isinstance(co.get("baseUrl") or "", str):
                continue
            if co.get("paths") or co.get("baseUrl"):
                d = Path(rel).parent.as_posix()
                res["tsconfig"].append({"dir": "" if d == "." else d,
                                        "baseUrl": co.get("baseUrl", ""), "paths": co.get("paths") or {}})
            continue
        if low == "package.json":
            cfg = _load_jsonc(read_text(f) or "") or {}
            if cfg.get("name") and isinstance(cfg["name"], str):
                d = Path(rel).parent.as_posix()
                res["npm"].append({"name": cfg["name"], "dir": "" if d == "." else d,
                                   "main": cfg.get("main") or cfg.get("module") or cfg.get("types") or ""})
            continue
        if low.endswith((".ini", ".htaccess", ".conf")) or low.startswith("dockerfile"):
            for n, l in enumerate((read_text(f) or "").split("\n"), 1):          # 모든 PHP 파일보다 먼저 도는 공통 파일
                v = l.partition("auto_prepend_file")[2].strip(" =\t\"'").replace('"', " ").replace("'", " ").split()[:1] if l.lstrip()[:1] not in (";", "#") else []
                if v and v[0].rstrip(";").endswith((".php", ".inc")):
                    res["php_prepend"].append({"dir": rel.rpartition("/")[0] if low in (".htaccess", ".user.ini") else "", "file": rel, "line": n, "to": v[0].rstrip(";")})
        if low == ".htaccess":
            part, seen = None, set()                         # <Files "a.php"> 안의 줄은 그 파일만, <FilesMatch …> · <Limit …> 안의 줄은 일부만 닫는다 (폴더 전체가 아니다)
            for n, l in enumerate((read_text(f) or "").split("\n"), 1):
                w = l.strip().lower().split()
                if w[:1] and w[0] in ("<files", "<filesmatch", "<limit", "<limitexcept", "<if"):
                    name = l.strip().rstrip(">").partition(" ")[2].strip(" \"'")
                    part = name if w[0] == "<files" and re.fullmatch(r"[\w.-]+", name) else ""
                elif w[:1] and w[0] in ("</files>", "</filesmatch>", "</limit>", "</limitexcept>", "</if>"):
                    part = None
                elif part != "" and part not in seen and (w[:1] == ["require"] and w[1:2] != ["not"] or w == ["deny", "from", "all"] or w == ["allow", "from", "all"]):
                    seen.add(part)
                    res["htaccess"].append({"dir": rel.rpartition("/")[0], "only": part, "open": w[-1] == "granted" or w[0] == "allow", "file": rel, "line": n, "text": l.strip()[:80]})
            continue
        if low.startswith("dockerfile") or low.endswith(".conf"):
            text = read_text(f) or ""
            if "fastcgi_pass" in text:
                res["web_server"].append(["nginx", rel])
            elif "apache" in text.lower() or "<VirtualHost" in text:
                res["web_server"].append(["apache", rel])
            continue
        if (low.endswith(".ini") or ".ini." in low) and "shiro" in low:
            text = read_text(f) or ""
            if "[urls]" in text:
                res["security"] += parse_security_conf(text, rel, low)
            continue
        if low.endswith(SQL_EXT):
            text = read_text(f)
            if text and re.search(r"(?i)\b(PROCEDURE|FUNCTION)\b", text):
                res["procedures"] += parse_procedures(text, rel)
            continue
        if low == "struts.properties":
            res["struts_ext"] += [l.partition("=")[2].split(",")[0].strip() for l in (read_text(f) or "").split("\n") if l.replace(" ", "").startswith("struts.action.extension=")]
        if low.endswith((".properties", ".yml", ".yaml")) or (low == "filters.php" and "config" in rel.lower()):
            text = read_text(f) or ""
            if re.search(r"quarkus\.http\.auth\.permission|intercept-url-map|access_control|class\s+Filters\b", text):
                res["security"] += parse_security_conf(text, rel, low)
            if low.startswith(("application", "bootstrap")) and any(w in text.lower() for w in ("context-path", "contextpath", "context_path", "base-path")):
                res["context_paths"] += context_paths(text, rel, low)
            if serverless.wants(low, text):
                res["serverless"] += serverless.parse(text, rel)
            if "security.istio.io" in text:
                res["mesh"] += [x for d in load_yaml_docs(text) if isinstance(d, dict) and (x := mesh.parse(d, rel, text))]
            continue
        if low == "host.json":                               # Azure Functions: 주소 앞부분 (기본 api)
            v = _load_jsonc(read_text(f) or "")
            for k in ("extensions", "http", "routePrefix"):
                v = v.get(k) if isinstance(v, dict) else None
            if isinstance(v, str):
                res["azure_prefix"].append([rel.rpartition("/")[0], v.strip("/")])
            continue
        if low == "function.json":
            text = read_text(f) or ""
            if serverless.wants(low, text):
                res["serverless"] += serverless.parse(text, rel)
            continue
        if not low.endswith(".xml"):
            continue
        text = struts.plain(read_text(f) or "")              # 주석 처리한 필터 · 인터셉터는 걸려 있지 않다
        if not text:
            continue
        if "<security-constraint" in text:
            res["security"] += parse_security_conf(text, rel, low)
        for tag in ("<mapper", "<sqlMap"):                   # 매퍼 파일의 이름공간: 이 저장소에 있는 구문인지 가릴 때 쓴다
            head = text.partition(tag)[2].partition(">")[0]
            if "namespace" in head:
                res["sql_ns"].append(head.partition("namespace")[2].strip(" =\t\r\n").strip("\"'").split("\"")[0].split("'")[0])
                res["sql_map"] += sqlkeys.statements(text, rel)
        if low == "web.xml" or "<web-app" in text[:3000]:
            w = parse_webxml(text, rel)
            res["servlets"] += w["servlets"]
            res["filters"] += w["filters"]
            res["init_params"] += w["init_params"]
        if "<struts" in text[:3000] or "struts-config" in low:
            acts, packs, ext = struts.parse(text, rel)
            res["struts"] += acts + parse_struts1(text, rel)
            res["struts_packs"] += packs
            res["struts_ext"] += [ext] if ext else []
        if "<beans" in text[:5000] or "springframework" in text[:5000]:
            sx = parse_spring_xml(text, rel)
            res["beans"].update(sx["beans"])
            res["xml_urls"] += sx["urls"]
            res["security"] += sx["security"]
            res["interceptors"] += sx["interceptors"]
            res["method_sec"] += sx["method_sec"]
            res["bean_props"] += sx["bean_props"]
    for x in res["filters"] + res["init_params"]:
        if x["cls"].startswith("bean:"):
            x["cls"] = res["beans"].get(x["cls"][5:], "org.springframework.web.filter.DelegatingFilterProxy")
    res["context_paths"].sort(key=lambda x: (len(x[0].rsplit("/", 1)[-1]), x[0]))      # application.yml 이 application-dev.yml 보다 먼저
    return res
