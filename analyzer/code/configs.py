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

from ..common import read_text, walk_files
from .pathrules import VERBS

SQL_EXT = (".sql", ".prc", ".pks", ".pkb", ".pkg", ".fnc", ".trg", ".pls", ".plsql", ".ddl", ".tsql", ".psql")


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _tag(block: str, name: str) -> list[str]:
    return [m.strip() for m in re.findall(rf"<{name}>\s*(.*?)\s*</{name}>", block, re.S)]


def _attr(tag_text: str, name: str) -> str:
    m = re.search(rf"\b{name}\s*=\s*[\"']([^\"']*)[\"']", tag_text)
    return m.group(1) if m else ""


def parse_webxml(text: str, rel: str) -> dict:
    out = {"servlets": [], "filters": []}
    cls_by_name = {}
    for m in re.finditer(r"<servlet>(.*?)</servlet>", text, re.S):
        n, c = _tag(m.group(1), "servlet-name"), _tag(m.group(1), "servlet-class")
        if n and c:
            cls_by_name[n[0]] = (c[0], _line(text, m.start()))
    for m in re.finditer(r"<servlet-mapping>(.*?)</servlet-mapping>", text, re.S):
        n = _tag(m.group(1), "servlet-name")
        if n and n[0] in cls_by_name:
            cls, _ = cls_by_name[n[0]]
            out["servlets"].append({"cls": cls.split(".")[-1], "fqcn": cls, "paths": _tag(m.group(1), "url-pattern"),
                                    "file": rel, "line": _line(text, m.start()), "name": n[0]})
    fcls = {}
    for m in re.finditer(r"<filter>(.*?)</filter>", text, re.S):
        n, c = _tag(m.group(1), "filter-name"), _tag(m.group(1), "filter-class")
        if n:
            fcls[n[0]] = c[0] if c else ""
    for m in re.finditer(r"<filter-mapping>(.*?)</filter-mapping>", text, re.S):
        n = _tag(m.group(1), "filter-name")
        if n:
            out["filters"].append({"name": n[0], "cls": fcls.get(n[0], ""), "paths": _tag(m.group(1), "url-pattern"),
                                   "file": rel, "line": _line(text, m.start())})
    return out


def parse_struts(text: str, rel: str) -> list[dict]:
    out = []
    # Struts2: <package namespace="/x"> <action name="login" class="..." method="...">
    for pm in re.finditer(r"<package\b([^>]*)>(.*?)</package>", text, re.S):
        ns = _attr(pm.group(1), "namespace").rstrip("/")
        for am in re.finditer(r"<action\b([^>]*)>", pm.group(2)):
            a = am.group(1)
            name, cls = _attr(a, "name"), _attr(a, "class")
            if name and cls:
                out.append({"path": f"{ns}/{name}.action", "cls": cls.split(".")[-1],
                            "method": _attr(a, "method") or "execute", "file": rel,
                            "line": _line(text, pm.start(2) + am.start()), "framework": "struts2"})
    # Struts1: <action path="/login" type="com.x.LoginAction" parameter="method">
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
    for m in re.finditer(r"<mvc:interceptor>(.*?)</mvc:interceptor>", text, re.S):
        blk = m.group(1)
        cm = re.search(r"<bean\b[^>]*class\s*=\s*[\"']([^\"']+)", blk) or re.search(r"<ref\b[^>]*bean\s*=\s*[\"']([^\"']+)", blk)
        if cm:
            interceptors.append({"cls": cm.group(1).split(".")[-1],
                                 "include": re.findall(r"<mvc:mapping\s+path\s*=\s*[\"']([^\"']+)", blk),
                                 "exclude": re.findall(r"<mvc:exclude-mapping\s+path\s*=\s*[\"']([^\"']+)", blk),
                                 "file": rel, "line": _line(text, m.start())})
    return {"beans": beans, "urls": urls, "security": security, "interceptors": interceptors}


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
        if "env" not in text and "environment" not in text and "image" not in text:
            continue
        docs = load_yaml_docs(text)
        for d in docs:
            if not isinstance(d, dict):
                continue
            # k8s 워크로드
            if d.get("kind") in ("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Rollout"):
                name = str((d.get("metadata") or {}).get("name", ""))
                env = _find_envs(d.get("spec") or {})
                images = re.findall(r"image:\s*['\"]?([^\s'\"]+)", text)
                if name and "HELM:" not in name:
                    out.append({"workload": name, "env": env, "file": rel, "kind": d["kind"],
                                "images": [i.split("/")[-1].split(":")[0] for i in images]})
            # docker-compose
            elif isinstance(d.get("services"), dict) and low.startswith(("docker-compose", "compose")):
                for sname, s in d["services"].items():
                    if isinstance(s, dict):
                        img = str(s.get("image", "")).split("/")[-1].split(":")[0]
                        out.append({"workload": str(sname), "env": _env_pairs(s.get("environment") or {}),
                                    "file": rel, "kind": "compose", "images": [img] if img else []})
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
    import json
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"(?m)^\s*//.*$|(?<=[,{\[\s])//[^\n\"]*$", "", text)
    text = re.sub(r",\s*([}\]])", r"\1", text)
    try:
        d = json.loads(text)
    except ValueError:
        return None
    return d if isinstance(d, dict) else None      # 픽스처에는 배열·문자열뿐인 package.json/tsconfig 도 있다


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
    res["tsconfig"], res["npm"] = [], []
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
        if low.endswith((".properties", ".yml", ".yaml")) or (low == "filters.php" and "config" in rel.lower()):
            text = read_text(f) or ""
            if re.search(r"quarkus\.http\.auth\.permission|intercept-url-map|access_control|class\s+Filters\b", text):
                res["security"] += parse_security_conf(text, rel, low)
            continue
        if not low.endswith(".xml"):
            continue
        text = read_text(f)
        if not text:
            continue
        if "<security-constraint" in text:
            res["security"] += parse_security_conf(text, rel, low)
        if low == "web.xml" or "<web-app" in text[:3000]:
            w = parse_webxml(text, rel)
            res["servlets"] += w["servlets"]
            res["filters"] += w["filters"]
        if "<struts" in text[:3000] or "struts-config" in low:
            res["struts"] += parse_struts(text, rel)
        if "<beans" in text[:5000] or "springframework" in text[:5000]:
            sx = parse_spring_xml(text, rel)
            res["beans"].update(sx["beans"])
            res["xml_urls"] += sx["urls"]
            res["security"] += sx["security"]
            res["interceptors"] += sx["interceptors"]
    return res
