"""자바스크립트 라우터에 건 검사를 모은다 (익스프레스 · Koa · Fastify · Hono).

  app.use(lock) · router.use('/api', lock)             뒤에 적은 라우트에만 걸린다
  app.all('/api/*', lock)                              같은 일을 한다
  fastify.addHook('onRequest', lock)                   적은 순서와 상관없이 그 묶음과 안쪽 묶음에 걸린다
  app.use(jwt({ … }).unless({ path: ['/login'] }))     적어 둔 주소에는 걸리지 않는다"""
from __future__ import annotations

import re

from ..common import is_test_code
from . import pathrules as PR
from . import redos
from . import sinks as S
from .mounts import before, covers, join

_HOOKS = ("onRequest", "preParsing", "preValidation", "preHandler")
_LAMBDAS = ("arrow_function", "function_expression", "function", "generator_function")


def _ev(*a):
    from .auth import _ev as ev
    return ev(*a)


def sample(path: str) -> str:
    """주소의 변수 자리를 채운 보기: /docs/:page → /docs/1"""
    return "/".join("1" if x[:1] in (":", "{", "<") else x for x in path.split("/"))


class JsGates:
    def __init__(self, det):
        self.det, self.g, self.off = det, det.g, det.off
        self.own: set[tuple] = set()                         # (레포, 파일, 줄): 처리 함수 자리에 적은 것이 곧 검사인 줄
        self.seen: list[tuple] = []                          # 로그인 확인이 아닌 것까지 모두: (레포, 파일, 호출, 건 것들, 자리) (before.py)

    # ------------------------------------------------------------ 모으기
    def collect(self, repo: str, fn: dict, c: dict) -> None:
        g, off, file, args, recv = self.g, self.off, fn["file"], c["args"], c.get("top") or (c["recv"] or "")
        if not args or is_test_code(file):                   # 시험이 만든 앱에 건 것은 서비스의 주소와 상관없다
            return
        first = args[0]["text"].strip()
        hook = c["name"] == "addHook"
        if hook and first.strip("'\"`") not in _HOOKS or c["name"] == "all" and not args[0]["literal"]:
            return
        rest = args[1:] if hook else args[-1:] if c["name"] == "all" else args          # app.all('/x', lock, handler): 마지막이 다음으로 넘기는 것일 때만 문이다
        mws = [m for a in rest if not a["literal"] for m in self._flat(repo, fn, a["text"])]
        there = {"file": file, "recv": recv, "line": c["line"], "app": recv.split(".")[-1] in ("app", "server", "fastify") and c["name"] != "all", "pfx": "", "exact": False, "any": hook, "skip": []}
        deny = self._deny_helpers(repo, file)
        fulls = {m: self._inline(repo, file, c["line"], m) for m in mws}
        inl = [m for m in mws if fulls[m][0] and self._stops(fulls[m][0], fulls[m][1], deny)]
        named = [m for m in mws if not fulls[m][0] and off.is_gate(repo, file, m)]
        pfx = "" if hook else self._prefix(repo, file, args[0])
        if pfx is None:
            return                                           # 어디에 거는지 풀지 못하면 전체에 걸린 것으로 넓히지 않는다
        there["exact"], there["use"] = c["name"] == "all" and "*" not in pfx, c["name"] == "use"
        there["pfx"] = pfx.rstrip("*")
        self.seen.append((repo, file, c, mws, there))
        if inl or named:
            ev = _ev("middleware", f"{recv}.{c['name']}({', '.join(m[:40] for m in mws)})", file, c["line"], repo, c["code"])
            if any(re.search(r"(?i)admin\w{0,20}(?:token|key|secret|password|credential)", fulls[x][1]) for x in inl):
                ev["detail"] += " [관리자 자격 증명]"
            runs = [fulls[m][0] for m in inl] + [f for m in named for f in off.passes.defs(repo, file, m)]
            if runs:
                self.det.hooks[id(ev)] = runs
            self.det.router_mw[repo].append({**there, "ev": ev, "trail": g.routed.trail(repo, file, recv, c["line"]), "skip": self._except(repo, fn, c)})
            if c["name"] != "addHook":
                self.own.add((repo, file, c["line"]))
        elif c["name"] != "all":
            for note in filter(None, (off.idle_note(repo, file, m, True) for m in mws if S.auth_like(m) or off.passes.present(repo, file, m))):
                self.det.idle_mw[repo].append((["/**"], [], note, {**there, "trail": g.routed.trail(repo, file, recv, c["line"])}))

    def _flat(self, repo: str, fn: dict, text: str) -> list:
        """[audit, lock] → 둘"""
        t = text.strip()
        return [x.strip() for x in PR.split(t[1:].rstrip().removesuffix("]")) if x.strip()] if t.startswith("[") else [t]

    def _prefix(self, repo: str, file: str, a: dict) -> str | None:
        t = a["text"].strip()
        if a["literal"]:
            return t.strip("'\"`") if t[:1] in "'\"`" else ""
        return self._template(repo, file, t) if t[:1] == "`" else ""

    def _stops(self, f: dict, full: str, deny: set) -> bool:
        """그 자리에 적은 함수가 로그인하지 않은 요청을 막는가. 인자가 넷이면 오류 처리기다: (err, req, res, next)"""
        ps = self.off.passes
        if len(f.get("params") or ()) == 4:
            return False
        return ps.guards(f) or self._inline_auth_mw(full, deny) and not ps.passes(f)

    @staticmethod
    def _inline_auth_mw(text: str, deny_helpers=()) -> bool:
        """인라인 미들웨어 함수 본문이 자격 증명(토큰·Authorization·세션)을 확인하고 401/403 으로 거부함.
        거부 응답을 같은 파일의 도우미(adminApiUnauthorized(res) → res.status(401))에 맡기는 경우도 거부로 본다"""
        # 문자열 리터럴 안의 단어(CORS 'Access-Control-Allow-Headers: Authorization' 등)는 근거에서 제외
        code = re.sub(r"'[^'\n]*'|\"[^\"\n]*\"", "''", text)
        deny = bool(re.search(r"\b40[13]\b|[Uu]nauthori[sz]ed|[Ff]orbidden", code)) or \
            any(re.search(r"(?<![\w$.])" + re.escape(h) + r"\s*\(", code) for h in deny_helpers)
        return deny and bool(re.search(r"(?i)authori[sz]ation|bearer|token|jwt|api_?key|session|credential", code))

    def _deny_helpers(self, repo: str, file: str) -> set:
        """같은 파일에서 401/403 응답만 보내는 거부 도우미 함수 이름 (next() 로 통과시키지 않음)"""
        out, ls = set(), self.g._file_lines(repo, file) or []
        for f in self.g.funcs_in_file(repo, file):
            if f.get("kind") in ("file", "anon") or not f.get("name"):
                continue
            code = re.sub(r"'[^'\n]*'|\"[^\"\n]*\"", "''", "\n".join(ls[f["line"] - 1:(f.get("end_line") or f["line"])]))
            if re.search(r"\b40[13]\b", code) and not re.search(r"\bnext\s*\(", code):
                out.add(f["name"])
        return out

    def _inline(self, repo: str, file: str, line: int, text: str) -> tuple:
        """그 자리에 적은 함수면 (함수, 본문 전체). 인자의 글은 잘려 있으므로 소스에서 함수 범위를 읽는다"""
        s = (text or "").lstrip()
        if s.startswith(("(", "async", "function")) and ("=>" in s or "function" in s[:16]) or s.split("=>", 1)[0].strip().isidentifier() and "=>" in s:
            for f in self.g.funcs_in_file(repo, file):
                if f.get("kind") == "anon" and line <= f["line"] <= line + 3:
                    full = "\n".join((self.g._file_lines(repo, file) or [])[f["line"] - 1:(f.get("end_line") or f["line"])])
                    i = full.find(s[:12])
                    if i >= 0:
                        return f, full[i:]
        return None, text

    def _template(self, repo: str, file: str, tpl: str) -> str | None:
        """`${adminApiPrefix}*` → 같은 파일 const 문자열로 풀이. 못 풀면 None"""
        val = tpl.strip().strip("`")
        lines = self.g._file_lines(repo, file) or []
        for _ in range(4):
            j = val.find("${")
            if j < 0:
                return val
            k = val.find("}", j)
            name, got = val[j + 2:k].strip(), None
            for s in map(str.strip, lines) if k > 0 else ():
                head = s.removeprefix("export ").partition("=")
                if head[0].split()[-1:] == [name] and head[0].split()[0] in ("const", "let", "var") and head[2].strip()[:1] in ("'", '"', "`"):
                    rest = head[2].strip()
                    got = rest[1:rest.find(rest[0], 1)] if rest.find(rest[0], 1) > 0 else None
                    break
            if got is None:
                return None
            val = val[:j] + got + val[k + 1:]
        return val

    # ------------------------------------------------------------ 빼는 주소
    def _except(self, repo: str, fn: dict, c: dict) -> list | None:
        """….unless({ path: ['/login', /^\\/docs/, { url: '/x', methods: ['GET'] }] }) → [(종류, 글, 요청 방식들)]. 없으면 빈 것, 있는데 읽지 못하면 None"""
        got = self.off.passes._tree(repo, fn["file"], fn["lang"])
        if got is None:
            return []
        (tree, src), (a, z) = got, map(int, c["cid"].split(":"))
        txt = lambda n: src[n.start_byte:n.end_byte].decode("utf-8", "replace") if n is not None else ""          # noqa: E731
        if b".unless" not in src[a:z]:
            return []
        stack = [tree.root_node.descendant_for_byte_range(a, z)]
        while stack:
            n = stack.pop()
            f = n.child_by_field_name("function") if n.type == "call_expression" else None
            if f is not None and f.type == "member_expression" and txt(f.child_by_field_name("property")) == "unless":
                obj = next((x for x in n.child_by_field_name("arguments").named_children if x.type == "object"), None)
                out = []
                for p in obj.named_children if obj is not None else ():
                    if p.type == "pair" and txt(p.child_by_field_name("key")).strip("'\"") in ("path", "paths"):
                        out.append(self._paths(repo, fn, p.child_by_field_name("value"), txt, []))
                return None if not out or any(x is None for x in out) else [y for x in out for y in x]
            stack.extend(x for x in n.named_children if x.type not in _LAMBDAS)
        return []

    def _paths(self, repo: str, fn: dict, n, txt, verbs: list) -> list | None:
        if n is None:
            return None
        if n.type in ("string", "template_string") and "${" not in txt(n):
            return [("is", txt(n).strip("'\"`"), verbs)]
        if n.type == "regex":
            pat = txt(n.child_by_field_name("pattern"))
            return [("rx", ("(?i)" if "i" in txt(n.child_by_field_name("flags")) else "") + pat, verbs)] if redos.analyze(pat, "")["kind"] == "SAFE" else None
        if n.type == "array":
            got = [self._paths(repo, fn, x, txt, verbs) for x in n.named_children if x.type != "comment"]
            return None if any(x is None for x in got) else [y for x in got for y in x]
        if n.type == "object":
            kv = {txt(p.child_by_field_name("key")).strip("'\""): p.child_by_field_name("value") for p in n.named_children if p.type == "pair"}
            on = [txt(x).strip("'\"`").upper() for x in kv["methods"].named_children] if "methods" in kv else []
            return self._paths(repo, fn, kv.get("url") or kv.get("path"), txt, on)
        if n.type in ("identifier", "member_expression"):    # .unless({ path: OPEN })
            cs = self.off.passes.consts
            at = cs.find(fn, txt(n).split("."))
            node, _fixed, loose, src = cs.scan(*at[:3])[at[3:]] if at else (None, False, True, b"")
            return None if loose else self._paths(repo, fn, node, lambda x: src[x.start_byte:x.end_byte].decode("utf-8", "replace") if x is not None else "", verbs)
        return None

    def let_go(self, x: dict, path: str, verb: str) -> bool:
        """이 주소를 빼 두었는가"""
        one = sample(path)
        for kind, text, verbs in x.get("skip") or ():
            if verbs and verb not in verbs:
                continue
            try:
                if text.rstrip("/") == one.rstrip("/") if kind == "is" else re.search(text, one):
                    return True
            except re.error:
                continue
        return False

    # ------------------------------------------------------------ 라우트에 걸리는가
    @staticmethod
    def passed(there: dict, e: dict, path: str) -> tuple:
        """이 라우트에 걸리는가 → (답, 그 검사가 보는 req.path 에서 빠져 있는 앞 주소). 라우트보다 뒤에 적혔으면 False, 앞뒤를 견줄 수 없으면 None, 다른 주소나 다른 묶음에 건 것이면 빈 글"""
        if e["framework"] == "nestjs":                       # main.ts 의 app.use(…) 는 모든 컨트롤러보다 먼저 돈다
            got, base = there["app"] or None, ""
        elif e.get("on"):
            got, base = before(there["trail"], e["on"], there["any"])
        else:                                                # 프레임워크별 규칙이 만든 진입점: 라우트를 적은 글의 첫 이름만 안다
            segs = (e.get("code") or "").strip()[:200].split(".")
            recv = ".".join(segs[:2] if segs[0] == "this" else segs[:1])
            same = (there["file"], there["recv"]) == (e["file"], recv)
            got, base = (there["any"] or there["line"] < e["line"], "") if same else (None, "")
        full = join(base, there["pfx"])
        seat = full if there.get("use") else base
        if there["any"] and e.get("on") and got is None or got is not None and not (covers(full, path) and (not there["exact"] or len(full.strip("/").split("/")) == len(path.strip("/").split("/")))):
            return "", seat                                  # 다른 묶음에 건 훅은 그 묶음 안에만 걸린다
        return got, seat
