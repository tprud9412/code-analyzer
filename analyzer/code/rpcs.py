"""이름이 곧 주소인 부르기: tRPC · oRPC 의 절차와 서버 액션(next-safe-action · zsa)

주소는 절차를 담은 이름들을 이어 붙인 것이다. 라우터가 여러 파일에 나뉘어 있어도 담은 자리를 따라 올라간다.
  appRouter = router({ deployment: deploymentRouter })            deploymentRouter = router({ killProcess: adminProcedure.input(…).mutation(fn) })
    → /trpc/deployment.killProcess
  export const saveAction = authClient.inputSchema(Z).action(async ({ ctx, parsedInput }) => …)
    → /_action/saveAction
절차를 만들어 주는 함수(withPermission("server", "read").query(fn))도 절차다. 무엇이 앞에서 확인하는지는 이름 사슬로 남긴다.
"""
from __future__ import annotations

from collections import defaultdict

_ENDS = {"query": "GET", "mutation": "POST", "subscription": "GET"}
_STOP = frozenset(("program", "statement_block", "arrow_function", "function_expression", "function", "function_declaration", "method_definition", "class_body"))
_OPEN = frozenset(("t", "trpc", "publicProcedure", "procedure", "baseProcedure", "os", "base", "o", "orpc", "router", ""))
_DEEP = 6


class Rpcs:
    def __init__(self, J):
        self.J, self.F, self.g = J, J.F, J.g
        self.found, self.links = [], []                      # 절차 · 라우터를 담은 자리
        self.boxes: dict = defaultdict(dict)                 # (저장소, 파일) → {줄: 라우터를 담은 이름}
        self.up: dict = defaultdict(list)

    # ------------------------------------------------------------------ 파일 하나
    def trpc(self, T) -> None:
        for n in T.calls:
            f, name, args = T.callee(n)
            if name not in _ENDS or not args or f is None or f.type != "member_expression":
                continue
            base, made, uses = self.chain(T, f.child_by_field_name("object"))
            keys, var, line, inside = self.box(T, n)
            if "rocedure" not in base and not (inside and base and (made or uses)):
                continue
            h, wraps = self.J.target(T, args[0])
            self.found.append((T, h, _ENDS[name], "trpc", keys, var, n, [*self.F._trpc_chain(T.repo, base), *uses, *wraps]))
        self.held(T)

    def held(self, T) -> None:
        """다른 라우터를 담은 자리: { deployment: deploymentRouter, auth } · mergeRouters(a, b)"""
        for o in T.objs:
            keys, var, line, inside = self.box(T, o)
            if not var or not inside and "outer" not in var:
                continue
            for k, v in T.cells(o).items():
                if v.type in ("identifier", "shorthand_property_identifier", "member_expression"):
                    self.links.append((T.repo, T.file, var, [*keys, k], T.t(v)))
        for n in T.calls:
            f, name, args = T.callee(n)
            if name == "mergeRouters":
                keys, var, line, _in = self.box(T, n)
                self.links += [(T.repo, T.file, var, keys, T.t(a)) for a in args if a.type == "identifier"] if var else []

    def chain(self, T, x) -> tuple:
        """protectedProcedure.input(…).use(a) → (protectedProcedure, 함수를 불러 만든 것인가, [a])"""
        made, uses = False, []
        while x is not None and x.type == "call_expression":
            g, nm, a = T.callee(x)
            if g is None or g.type != "member_expression":   # withPermission("server", "read")
                return (T.t(g).split("<")[0] if g is not None else ""), True, uses[::-1]
            if nm == "use" and a:
                uses.append(T.t(a[0]).split("(")[0].strip()[:40])
            x = g.child_by_field_name("object")
        base = T.t(x).rsplit(".", 1)[-1].strip() if x is not None and x.type in ("identifier", "member_expression") else ""
        return base, made, [u for u in uses[::-1] if u.replace(".", "").replace("_", "").isalnum()]

    def box(self, T, n) -> tuple:
        """이것을 담은 자리 → (안에서의 이름들, 담은 이름, 그 줄, 라우터 안인가)"""
        keys, inside, up, was = [], False, n.parent, n
        while up is not None and up.type not in _STOP:
            if up.type == "pair":
                keys.insert(0, T.t(up.child_by_field_name("key")).strip("\"'`[] "))
            elif up.type == "call_expression" and was.type == "arguments":
                inside = inside or "outer" in T.callee(up)[1]
            elif up.type in ("variable_declarator", "export_statement", "assignment_expression"):
                name = T.t(up.child_by_field_name("name")) if up.type == "variable_declarator" else "default"
                line = up.start_point[0] + 1
                self.boxes[(T.repo, T.file)][line] = name
                return keys, name, line, inside
            was, up = up, up.parent
        return keys, "", 0, inside

    # ------------------------------------------------------------------ 이어 붙이기
    def done(self) -> None:
        """파일을 다 읽은 뒤: 담은 자리를 따라 주소를 정한다"""
        have = {(T.repo, T.file, var) for T, _h, _v, _fw, _k, var, _n, _w in self.found}
        near = {k[2] for k in have} | {var for _r, _f, var, _k, _c in self.links}
        for repo, file, var, keys, child in self.links:
            if child.rsplit(".", 1)[-1] in near or child.rsplit(".", 1)[-1] == "router" or self._imports(repo, file, child):
                to = self.where(repo, file, child)
                if to and to != (repo, file, var):
                    self.up[to].append(((repo, file, var), keys))
        for T, h, verb, fw, keys, var, n, wraps in self.found:
            path = [*self.path((T.repo, T.file, var)), *keys] if var else keys
            sep = "." if fw == "trpc" else "/"
            path = path or [var if var not in ("", "default") else str(n.start_point[0] + 1)]
            self.J.put(T, h, verb, ("/trpc/" if fw == "trpc" else "/rpc/") + sep.join(path), fw, n, [w for w in dict.fromkeys(wraps) if w not in _OPEN])

    def _imports(self, repo: str, file: str, child: str) -> bool:
        top = self.g.funcs.get(self.g.file_scope.get((repo, file)) or "") or {}
        return child.split(".")[0] in (top.get("imports") or {})

    def where(self, repo: str, file: str, child: str) -> tuple | None:
        """라우터의 이름이 가리키는 것 → (저장소, 파일, 담은 이름)"""
        top = self.g.funcs.get(self.g.file_scope.get((repo, file)) or "")
        got = self.g.resolver.imported.expr(top, child.split(".")[-2:]) if top else None
        if not got:
            return None
        rows = self.boxes.get((repo, got[0]["file"])) or {}
        name = rows.get(got[2]) or next((v for v in rows.values() if v == child.rsplit(".", 1)[-1]), "")
        return (repo, got[0]["file"], name) if name else None

    def path(self, at: tuple, deep: int = 0) -> list:
        """이 라우터가 놓인 자리의 이름들"""
        ups = self.up.get(at) or []
        if not ups or deep > _DEEP:
            return []
        to, keys = min(ups, key=lambda x: (x[0][1], x[1]))
        return [*self.path(to, deep + 1), *keys]

    # ------------------------------------------------------------------ 서버 액션
    def actions(self, T) -> None:
        """'use server' 파일에서 내보낸 것: export const save = authClient.inputSchema(Z).action(fn) · authed.createServerAction().input(Z).handler(fn)"""
        for n in T.calls:
            f, name, args = T.callee(n)
            if name not in ("action", "stateAction", "handler") or not args or f is None or f.type != "member_expression":
                continue
            if name == "handler" and "createServerAction" not in T.t(f):
                continue
            base, made, uses = self.chain(T, f.child_by_field_name("object"))
            keys, var, line, _in = self.box(T, n)
            if not base or not var or keys or not T.exported(n):
                continue
            h, wraps = self.J.target(T, args[0])
            self.J.put(T, h, "POST", f"/_action/{var}", "nextjs", n, [w for w in dict.fromkeys([base, *uses, *wraps]) if w not in _OPEN])
