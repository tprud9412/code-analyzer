"""주소마다 인증을 정하는 규칙 읽기: 어떤 주소·메서드에 걸리고, 보안 체인이 여럿이면 어느 체인의 규칙을 쓰는가.

스프링 시큐리티 설정(자바·코틀린)은 호출 목록이 아니라 함수 본문을 순서대로 읽는다. 규칙은 적힌 차례가 곧 적용 차례이고,
설정이 길면 호출 하나하나에 붙은 앞부분이 잘려 어느 주소의 규칙인지 알 수 없다.
"""
from __future__ import annotations

import re
from typing import NamedTuple

VERBS = frozenset(("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"))
PLAIN = VERBS - {"HEAD", "OPTIONS", "TRACE"}                 # 메서드를 정하지 않은 진입점에 공격자가 골라 보낼 수 있는 것
MATCHERS = frozenset(("antMatchers", "requestMatchers", "mvcMatchers", "pathMatchers", "regexMatchers", "anyRequest", "anyExchange"))
LAST = 10 ** 9


class Rule(NamedTuple):
    pats: list
    dec: str                                                 # PUBLIC | REQUIRED
    ev: dict
    verbs: frozenset = frozenset()                           # 비었으면 모든 메서드
    chain: object = None                                     # Chain. 없으면 레포 전체에 걸리는 설정(web.xml, Shiro …)


class Chain(NamedTuple):
    id: str
    scope: list | None                                       # 이 체인이 맡는 주소. 빈 목록 = 전부, None = 코드로는 알 수 없음
    order: int = LAST
    mod: str = ""


def hits(rule: Rule, method: str) -> bool:
    """이 요청의 메서드에 걸리는 규칙인가. 진입점이 메서드를 가리지 않으면 공격자가 고른다: 공개 규칙은 하나만 맞아도, 막는 규칙은 전부 맞아야 걸린 것이다"""
    if not rule.verbs:
        return True
    mine = {m for m in (method or "").upper().split(",") if m in VERBS} or PLAIN
    return bool(mine & rule.verbs) if rule.dec == "PUBLIC" else mine <= rule.verbs


def blank(t: str) -> str:
    """주석을 뺀 글 (줄 수는 그대로). 따옴표 안의 // 와 /* 는 주석이 아니다 — "/api/**" 가 깨지지 않게"""
    out, i, n = [], 0, len(t)
    while i < n:
        c = t[i]
        if c in "\"'":
            j = i + 1
            while j < n and t[j] != c and t[j] != "\n":
                j += 2 if t[j] == "\\" else 1
            out.append(t[i:j + 1])
            i = j + 1
        elif t.startswith("//", i):
            j = t.find("\n", i)
            i = n if j < 0 else j
        elif t.startswith("/*", i):
            j = t.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("\n" * t.count("\n", i, j))
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def close(t: str, at: int) -> int:
    """t[at] 의 여는 괄호와 짝이 되는 자리. 짝이 없으면 글의 끝"""
    d, i, n = 0, at, len(t)
    while i < n:
        c = t[i]
        if c in "\"'":
            i += 1
            while i < n and t[i] != c and t[i] != "\n":
                i += 2 if t[i] == "\\" else 1
        elif c in "([{":
            d += 1
        elif c in ")]}":
            d -= 1
            if d <= 0:
                return i
        i += 1
    return n


def heads(text: str) -> list:
    """(staff_of(admin=True)) · [never_cache, member_only()] 에 적힌 것들의 이름. 부르면서 넘긴 값은 세지 않는다"""
    out, name, deep = [], "", 0
    for ch in text + " ":
        if deep:
            deep += (ch in "([{") - (ch in ")]}")
        elif ch.isalnum() or ch in "_.":
            name += ch
        else:
            if name and not name[0].isdigit():
                out.append(name)
            name, deep = "", int(ch == "(" and bool(name))
    return out


def split(t: str) -> list:
    """맨 바깥 쉼표로 나눈 인자들"""
    out, start, i, n = [], 0, 0, len(t)
    while i < n:
        c = t[i]
        if c in "([{\"'":
            if c in "\"'":
                i += 1
                while i < n and t[i] != c and t[i] != "\n":
                    i += 2 if t[i] == "\\" else 1
            else:
                i = close(t, i)
        elif c == ",":
            out.append(t[start:i])
            start = i + 1
        i += 1
    return [x.strip() for x in out + [t[start:]] if x.strip()]


def quoted(t: str) -> list:
    out, i = [], t.find('"')
    while i >= 0:
        j = t.find('"', i + 1)
        if j < 0:
            break
        out.append(t[i + 1:j])
        i = t.find('"', j + 1)
    return out


def calls(t: str) -> list:
    """글에 나온 호출 전부, 적힌 차례대로 → [(이름, 이름 자리, 여는 괄호, 닫는 괄호)]"""
    out, i, n = [], 0, len(t)
    while i < n:
        c = t[i]
        if c in "\"'":
            i += 1
            while i < n and t[i] != c and t[i] != "\n":
                i += 2 if t[i] == "\\" else 1
        elif c.isalpha() or c == "_":
            j = i
            while j < n and (t[j].isalnum() or t[j] == "_"):
                j += 1
            k = j
            while k < n and t[k] in " \t\r\n":
                k += 1
            if k < n and t[k] == "(":
                out.append((t[i:j], i, k, close(t, k)))
            i = j
            continue
        i += 1
    return out


def after(t: str, end: int) -> str:
    """닫는 괄호 뒤에 점으로 이어지는 이름 ('.permitAll()' → permitAll)"""
    i, n = end + 1, len(t)
    while i < n and t[i] in " \t\r\n":
        i += 1
    if i >= n or t[i] != ".":
        return ""
    i += 1
    while i < n and t[i] in " \t\r\n":
        i += 1
    j = i
    while j < n and (t[j].isalnum() or t[j] == "_"):
        j += 1
    return t[i:j]


def _named_verbs(a: str) -> frozenset:
    """인자 글 안에 적힌 메서드: HttpMethod.GET, "POST" """
    out = {v for v in VERBS if "HttpMethod." + v in a}
    return frozenset(out | {q for q in quoted(a) if q in VERBS})


def matcher(args: str, resolve) -> list:
    """주소 고르기 호출의 인자 → [(주소들, 메서드들)]. resolve: 글(상수 이름 · 따옴표) → 주소 목록"""
    verbs, plain, out, unknown = frozenset(), [], [], False
    for a in split(args):
        w = a.rsplit(".", 1)[-1]
        if w in VERBS and '"' not in a:                      # HttpMethod.GET · (static import) GET
            verbs |= {w}
        elif a.startswith('"') or "(" not in a:
            got = resolve(a)
            plain += got
            unknown |= not got
        else:                                                # new AntPathRequestMatcher("/x", "POST") · antMatcher(HttpMethod.GET, "/x")
            got = [p for p in quoted(a) if p.startswith("/")]
            if not got and (more := resolve(a)):             # props.getPermitAll().toArray(new String[0])
                plain += more
                continue
            if got:
                out.append((got, _named_verbs(a)))
            unknown |= not got
    if plain:
        out.insert(0, (plain, verbs))
    elif verbs and not out and not unknown:                  # antMatchers(HttpMethod.POST): 모든 주소
        out.append((["/**"], verbs))
    return out


def spring_chain(text: str, resolve, decisions: dict) -> tuple:
    """보안 설정 함수 하나의 본문 → (맡은 주소 | None, [(주소들, 판정, 메서드들, 줄, 적힌 글, 매처 이름)], [무시하는 주소 — 같은 모양])"""
    t = blank(text)
    scope, rules, ignored = [], [], []
    cs = calls(t)
    skip = set()

    def line(at):
        return t.count("\n", 0, at)
    for name, at, op, cl in cs:
        if at in skip:
            continue
        args = t[op + 1:cl]
        if name == "ignoring":                               # web.ignoring().antMatchers("/a").antMatchers(HttpMethod.OPTIONS, "/**")
            end = cl
            while True:
                nx = after(t, end)
                hit = next((c for c in cs if c[0] == nx and c[1] > end), None) if nx else None
                if not hit:
                    break
                skip.add(hit[1])
                if nx in MATCHERS:
                    ignored += [(p, "PUBLIC", v, line(hit[1]), "web.ignoring()", nx) for p, v in matcher(t[hit[2] + 1:hit[3]], resolve)]
                end = hit[3]
            continue
        before = t[:at].rstrip()
        if name in ("securityMatcher", "securityMatchers") or name in ("antMatcher", "mvcMatcher", "regexMatcher") and before.endswith(".") and not _type_before(before):
            got = [p for a in split(args) for p in (resolve(a) if a.startswith('"') or "(" not in a else quoted(a)) if p.startswith("/")]
            if "EndpointRequest" in args:
                got.append("/actuator/**")
            scope = None if not got else (scope or []) + got
        elif name in MATCHERS and not args.strip() and name == "requestMatchers":           # http.requestMatchers().antMatchers("/api/**").and()…
            end = cl
            while (nx := after(t, end)) in MATCHERS:
                hit = next((c for c in cs if c[0] == nx and c[1] > end), None)
                if not hit or after(t, hit[3]) in decisions:
                    break
                skip.add(hit[1])
                scope = (scope or []) + [p for ps, _v in matcher(t[hit[2] + 1:hit[3]], resolve) for p in ps]
                end = hit[3]
        elif name in MATCHERS:
            d = after(t, cl)
            if d not in decisions:
                continue
            dec = decisions[d]
            da = next((t[c[2] + 1:c[3]] for c in cs if c[0] == d and c[1] > cl), "")
            if d == "access" and ("permitAll" in da or "isAnonymous" in da):
                dec = "PUBLIC"
            for ps, vs in [(["/**"], frozenset())] if name.startswith("any") else matcher(args, resolve):
                rules.append((ps, dec, vs, line(at), f"{d}({' '.join(da.split())[:60]})", name))
        elif name == "authorize":                            # 코틀린: authorize("/api/public/**", permitAll) · authorize(HttpMethod.GET, "/x", hasRole("A"))
            a = split(args)
            if len(a) < 2:
                continue
            word = a[-1].split("(")[0].strip()
            dec = decisions.get(word) or ("REQUIRED" if word.startswith("has") else None)
            if not dec:
                continue
            for ps, vs in [(["/**"], frozenset())] if a[0] in ("anyRequest", "anyExchange") else matcher(", ".join(a[:-1]), resolve):
                rules.append((ps, dec, vs, line(at), " ".join(a[-1].split())[:80], name))
    return scope, rules, ignored


def _type_before(before: str) -> bool:
    """'AntPathRequestMatcher.' 처럼 점 앞이 클래스 이름인가 (http 설정이 아니라 조건을 만드는 호출)"""
    i = len(before) - 1
    j = i
    while j > 0 and (before[j - 1].isalnum() or before[j - 1] == "_"):
        j -= 1
    return j < i and before[j].isupper()


def module_of(file: str) -> str:
    """빌드 모듈 폴더: order-service/src/main/java/… → order-service"""
    return file.split("/src/")[0] if "/src/" in file else ""


def pick(rules: list, path_ok, mod: str = "", apps: frozenset = frozenset()) -> list:
    """이 요청에 적용할 규칙을 보는 차례대로. path_ok(주소 목록) → 이 요청의 주소가 드는가.
    따로 뜨는 다른 서비스(apps)의 체인은 빼고, 자기 모듈의 체인부터 @Order 차례로 본다. 맡은 주소가 맞는 체인을 만나면 그 뒤의 체인은 보지 않는다"""
    out, chains = [r for r in rules if r.chain is None], {}
    for r in rules:
        if r.chain is not None and (r.chain.mod == mod or mod not in apps or r.chain.mod not in apps):
            chains.setdefault(r.chain.id, []).append(r)
    order = sorted(chains.values(), key=lambda rs: (rs[0].chain.mod != mod, rs[0].chain.scope is None, rs[0].chain.order))
    for rs in order:
        sc = rs[0].chain.scope
        if sc and not path_ok(sc):
            continue
        out += rs
        if sc:                                               # 처음 맞는 체인 하나만 쓴다
            break
    return out


# ------------------------------------------------------------ 주소와 무늬
def ant_regex(p: str) -> re.Pattern:
    p = p.strip()
    out, i = "", 0
    while i < len(p):
        if p.startswith("/**/", i):
            out += "(?:/.*)?/"             # Ant: /**/ 는 0개 이상 디렉터리 (/**/* 는 /queues 와도 맞음)
            i += 4
        elif p.startswith("**", i):
            out += ".*"
            i += 2
        elif p[i] == "*":
            out += "[^/]*"
            i += 1
        elif p[i] == "?":
            out += "."
            i += 1
        elif p[i] == "{":
            j = p.find("}", i)
            out += "[^/]+"
            i = j + 1 if j > 0 else i + 1
        else:
            out += re.escape(p[i])
            i += 1
    return re.compile("^" + out + "$")


_VAR = re.compile(r"\{[^{}]{0,120}\}|:\w{1,80}|<[^<>]{0,120}>")


def texts_of(text: str, key: str) -> list:
    """'ignore' => ['/a', '/b'] · 'path' => '/a' 의 글자들"""
    i = max(text.find(f"'{key}'"), text.find(f'"{key}"'))
    rest = text[i + len(key) + 2:].partition("=>")[2].lstrip() if i >= 0 else ""
    rest = rest[:close(rest, 0)] if rest[:1] == "[" else rest[:rest.find(rest[0], 1) + 1] if rest[:1] in ("'", '"') else ""
    return [x for x in rest.replace('"', "'").split("'")[1::2] if x]


def listed(text: str, key: str) -> list:
    """'middleware' => ['web', Lock::class, 'role:a,b'] · 'middleware' => 'auth' 의 항목들을 적힌 그대로"""
    i = max(text.find(f"'{key}'"), text.find(f'"{key}"'))
    rest = text[i + len(key) + 2:].partition("=>")[2].lstrip() if i >= 0 else ""
    if rest.startswith("array("):
        rest = rest[5:]
    return split(rest[1:close(rest, 0)]) if rest[:1] in ("[", "(") else [x.rstrip(")] ") for x in split(rest)[:1]]


def outside(args: list) -> list:
    """라우트 묶음을 만드는 부르기의 인자 가운데 함수가 아닌 것의 글. 함수 본문에 적힌 주소와 미들웨어는 안쪽 묶음의 것이다"""
    return [a["text"] for a in args if not a["text"].lstrip().removeprefix("static ").lstrip().startswith(("function", "fn"))]


def path_match(pattern: str, path: str) -> bool:
    if not pattern:
        return False
    norm = _VAR.sub("VAR", path or "/")
    rx = ant_regex(pattern if pattern.startswith("/") else "/" + pattern)
    return bool(rx.match(norm) or rx.match(norm.rstrip("/") + "/") or
                (pattern.endswith("/**") and norm.rstrip("/") == pattern[:-3].rstrip("/")))
