"""nginx 설정 읽기: 글을 블록 나무로 만들어 location 마다 실제로 걸리는 것(인증, 헤더 덮어쓰기)을 셈한다.

글자만 찾으면 틀리는 nginx 의 규칙:
  - 주소 고르기: 똑같은 글자(=) → 가장 긴 접두어(^~ 이면 여기서 끝) → 정규식(적힌 차례) → 가장 긴 접두어.
    그래서 /reports/ 에 인증이 있어도 `~ \\.csv$` 가 있으면 /reports/a.csv 는 그쪽으로 간다
  - auth_request · auth_basic · auth_jwt · satisfy 는 바깥 블록에서 물려받고, 안에서 다시 적으면 그것만 쓴다
  - proxy_set_header 는 그 블록에 하나라도 적으면 바깥에서 적은 것을 전부 버린다
"""
from __future__ import annotations

import fnmatch
import functools
import re
from typing import NamedTuple

AUTH = ("auth_request", "auth_basic", "auth_jwt", "auth_digest", "auth_pam", "auth_ldap", "auth_ldap_servers")
PASS = ("proxy_pass", "grpc_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "http_pass")
MAX_DEPTH = 6


class Node(NamedTuple):
    name: str
    args: list
    kids: list | None                                        # 블록이면 목록, 한 줄짜리면 None
    line: int
    file: str


def _words(text: str):
    """(글자, 줄, 기호인가)"""
    i, n, line = 0, len(text), 1
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif c in " \t\r":
            i += 1
        elif c == "#":
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif c in "{};":
            yield c, line, True
            i += 1
        else:
            out, at = [], line
            while i < n and text[i] not in " \t\r\n;":
                c = text[i]
                if c in "\"'" and not out:
                    j = i + 1
                    while j < n and text[j] != c:
                        j += 2 if text[j] == "\\" else 1
                    out.append(text[i + 1:j])
                    line += text.count("\n", i, j)
                    i = j + 1
                    break
                if c == "$" and text.startswith("${", i):    # ${변수} 의 괄호는 블록이 아니다
                    j = text.find("}", i)
                    j = n if j < 0 else j + 1
                    out.append(text[i:j])
                    i = j
                    continue
                if c in "{}":
                    break
                if c == "\\" and i + 1 < n:
                    out.append(text[i:i + 2])
                    i += 2
                    continue
                out.append(c)
                i += 1
            w = "".join(out)
            if w.endswith("_by_lua_block"):                  # 안은 다른 언어(Lua)다 → 통째로 건너뛴다
                j = _lua_end(text, text.find("{", i))
                line += text.count("\n", i, j)
                i = j
                yield ";", line, True
                continue
            yield w, at, False


def _lua_end(text: str, i: int) -> int:
    """Lua 블록의 닫는 괄호 다음 자리. 따옴표와 -- 주석 안의 괄호는 세지 않는다"""
    d, n = 0, len(text)
    while 0 <= i < n:
        c = text[i]
        if c in "\"'":
            i += 1
            while i < n and text[i] != c and text[i] != "\n":
                i += 2 if text[i] == "\\" else 1
        elif text.startswith("--", i):
            i = text.find("\n", i)
            if i < 0:
                return n
        elif c == "{":
            d += 1
        elif c == "}":
            d -= 1
            if d <= 0:
                return i + 1
        i += 1
    return n


def parse(text: str, file: str = "") -> list:
    """설정 글 → [Node]. 짝이 맞지 않거나 모르는 글이 섞여도 읽은 데까지 돌려준다"""
    root: list = []
    stack, cur, at = [root], [], 1
    for w, line, sign in _words(text):
        if not sign:
            if not cur:
                at = line
            cur.append(w)
        elif w == ";":
            if cur:
                stack[-1].append(Node(cur[0], cur[1:], None, at, file))
            cur = []
        elif w == "{":
            kids: list = []
            stack[-1].append(Node(cur[0] if cur else "", cur[1:], kids, at, file))
            stack.append(kids)
            cur = []
        else:
            if len(stack) > 1:
                stack.pop()
            cur = []
    return root


def _match_file(pattern: str, files) -> list:
    """include 에 적힌 이름과 맞는 저장소 안의 파일. 서버에 놓인 자리(/etc/nginx/…)와 저장소의 폴더는 다르므로 뒤쪽 이름으로 맞춘다"""
    tail = [p for p in pattern.replace("\\", "/").split("/") if p not in ("", ".", "..")]
    for n in range(min(3, len(tail)), 0, -1):
        want = "/".join(tail[-n:])
        got = [f for f in files if fnmatch.fnmatch("/".join(f.split("/")[-n:]), want)]
        if got:
            return sorted(got)
    return []


def expand(trees: dict) -> tuple:
    """include 를 그 자리에 펼친다 → (파일 → 나무, 다른 파일에 들어간 파일들)"""
    used: set = set()

    def go(nodes, depth, seen):
        out = []
        for x in nodes:
            if x.name == "include" and x.args and depth < MAX_DEPTH:
                for f in _match_file(x.args[0], [f for f in trees if f not in seen]):
                    used.add(f)
                    out += go(trees[f], depth + 1, seen | {f})
                continue
            out.append(x if x.kids is None else x._replace(kids=go(x.kids, depth, seen)))
        return out
    return {f: go(t, 0, {f}) for f, t in trees.items()}, used


class Loc(NamedTuple):
    """주소 하나를 맡는 location. 물려받은 것까지 셈한 상태"""
    mod: str                                                 # = | ^~ | ~ | ~* | prefix | @ (이름만 있는 것: 안에서 넘겨받을 때만 쓴다)
    path: str
    auth: list                                               # ["auth_request=/auth", …]
    any_ok: bool                                             # satisfy any: IP 허용만 통과해도 된다
    ip: bool                                                 # deny all 이 있다 (정해 둔 IP 만)
    headers: dict                                            # 뒤로 보낼 때 덮어쓰는 헤더 {소문자 이름: 값}
    passes: list                                             # [(지시어, 대상)]
    internal: bool
    line: int
    file: str
    server: tuple                                            # (파일, 줄) — 같은 서버 블록끼리 주소를 겨룬다
    hosts: str
    listens: str
    jump: str = ""                                           # 파일이 없으면 넘기는 곳 (try_files 의 마지막 값: @app · /index.php?$query_string)
    root: str = ""


def _own(nodes: list, up: dict) -> dict:
    """이 블록에서 걸리는 것 = 물려받은 것 + 여기 적힌 것"""
    st = dict(up)
    here = {}
    for x in nodes:
        if x.kids is None and x.name in AUTH and x.args:
            here[x.name] = "" if x.args[0].strip("\"'").lower() == "off" else x.args[0]
    if here:
        st["auth"] = {**st["auth"], **here}
    for x in nodes:
        if x.name == "satisfy" and x.args:
            st["any"] = x.args[0] == "any"
    acl = [x.name for x in nodes if x.kids is None and x.name in ("allow", "deny")]
    if acl:
        st["ip"] = any(x.name == "deny" and x.args[:1] == ["all"] for x in nodes)
    hdr = {x.args[0].lower(): " ".join(x.args[1:]) for x in nodes if x.name in ("proxy_set_header", "grpc_set_header") and x.args}
    hdr.update({x.args[1].lower(): " ".join(x.args[2:]) for x in nodes if x.name in ("fastcgi_param", "uwsgi_param") and len(x.args) > 1 and x.args[0].startswith("HTTP_")})
    if hdr:
        st["hdr"] = hdr
    st["root"] = next((x.args[0] for x in nodes if x.name in ("root", "alias") and x.args), up.get("root", ""))
    return st


def locations(tree: list, file: str) -> list:
    """나무 하나 → [Loc] (적힌 차례)"""
    out: list = []

    def walk(nodes, st, server, names, listens):
        for x in nodes:
            if x.kids is None:
                continue
            if x.name == "server":
                walk(x.kids, _own(x.kids, st), (x.file, x.line), " ".join(a for y in x.kids if y.name == "server_name" for a in y.args),
                     ",".join(" ".join(y.args) for y in x.kids if y.name == "listen"))
            elif x.name == "location" and x.args:
                mod, path = (x.args[0], x.args[1]) if len(x.args) > 1 and x.args[0] in ("=", "~", "~*", "^~") else ("prefix", x.args[0])
                if mod == "prefix" and path[:2] in ("~*", "^~"):       # location ~*\.jsp$ 처럼 붙여 쓴 것
                    mod, path = path[:2], path[2:]
                elif mod == "prefix" and path[:1] in ("~", "=") and len(path) > 1:
                    mod, path = path[:1], path[1:]
                here = _own(x.kids, st)
                passes = [(y.name, " ".join(y.args)) for y in _flat(x.kids) if y.name in PASS and y.args]
                jump = next((y.args[-1] for y in x.kids if y.name == "try_files" and len(y.args) > 1), "")
                out.append(Loc("@" if path.startswith("@") else mod, path, [f"{k}={v}" for k, v in here["auth"].items() if v], here["any"], here["ip"], here["hdr"], passes,
                               any(y.name == "internal" for y in x.kids), x.line, x.file or file, server, ",".join(names.split()), listens, jump, here["root"]))
                walk(x.kids, here, server, names, listens)
            else:                                            # http · stream · if · 그 밖의 묶음
                walk(x.kids, _own(x.kids, st) if x.name in ("http", "") else st, server, names, listens)
    walk(tree, _own(tree, {"auth": {}, "any": False, "ip": False, "hdr": {}}), (file, 0), "", "")
    return out


def _flat(nodes: list):
    """이 location 이 직접 거느린 지시어 (안쪽 location 은 빼고, if·limit_except 는 넣는다)"""
    for x in nodes:
        if x.kids is None:
            yield x
        elif x.name != "location":
            yield from _flat(x.kids)


def handoff(x: Loc, locs: list) -> Loc:
    """스스로 넘기지 않고 try_files 로 다른 location 에 맡기는 것 → 맡은 쪽의 대상까지 채운 상태. 양쪽의 접근 검사를 다 지나야 한다"""
    if x.passes or not x.jump:
        return x
    same = [y for y in locs if y.server == x.server]
    to = next((y for y in same if y.mod == "@" and y.path == x.jump), None) if x.jump.startswith("@") else \
        pick([y for y in same if y.mod != "@"], x.jump.split("?")[0]) if x.jump.startswith("/") else None
    if to is None or to is x or not to.passes:
        return x
    return x._replace(passes=to.passes, headers=to.headers, auth=x.auth + [a for a in to.auth if a not in x.auth], ip=x.ip or to.ip, any_ok=x.any_ok and (to.any_ok or not to.auth),
                      root=to.root or x.root)


def upstreams(tree: list) -> dict:
    out = {}
    for x in tree:
        if x.kids is None:
            continue
        if x.name == "upstream" and x.args:
            out[x.args[0]] = [y.args[0] for y in x.kids if y.name == "server" and y.args]
        elif x.name in ("http", "stream", ""):
            out.update(upstreams(x.kids))
    return out


def pick(locs: list, path: str):
    """이 주소를 맡는 location (nginx 의 고르는 차례 그대로). 맡는 것이 없으면 None"""
    best = None
    for x in locs:
        if x.mod == "=" and x.path == path:
            return x
        if x.mod in ("prefix", "^~") and path.startswith(x.path) and (best is None or len(x.path) > len(best.path)):
            best = x
    if best is not None and best.mod == "^~":
        return best
    for x in locs:
        if x.mod in ("~", "~*") and rx_hit(x.path, path, x.mod == "~*"):
            return x
    return best


@functools.lru_cache(maxsize=2000)
def _rx(pattern: str, fold: bool):
    """분석 대상에 적힌 정규식이므로 끝없이 도는 모양은 쓰지 않는다"""
    from .code import redos
    try:
        return None if redos.analyze(pattern, "")["kind"] == "EXP" else re.compile(pattern, re.I if fold else 0)
    except (re.error, RecursionError, ValueError):
        return None


def rx_hit(pattern: str, path: str, fold: bool = False) -> bool:
    rx = _rx(pattern, fold)
    return bool(rx and len(path) < 400 and rx.search(path))


def rx_tail(pattern: str) -> str:
    """'\\.(csv|xlsx)$' 처럼 끝에만 걸리는 정규식에 맞는 꼬리 하나 (.csv). 다른 모양이면 "" """
    if not pattern.endswith("$") or "\\." not in pattern:
        return ""
    t = pattern[pattern.rindex("\\.") + 2:-1].replace("(?:", "(")
    word = t.strip("()").split("|")[0]
    return "." + word if word.isalnum() and t.count("(") == t.count(")") <= 1 else ""
