"""ASP.NET Minimal API 의 문법: app.MapGroup("/x").RequireAuthorization() 과, 묶음을 받아 라우트를 등록하는 확장 메서드 MapBoats(this RouteGroupBuilder g).

묶음에 건 규칙은 적은 순서와 상관없이 그 묶음의 모든 라우트에 걸린다. AllowAnonymous 는 어디에 적든 이긴다."""
from __future__ import annotations

from .extract import _t
from .routers import Router, Routers, lit, named

_RULES = ("RequireAuthorization", "AllowAnonymous", "AddEndpointFilter", "WithMetadata", "RequireRateLimiting", "RequireCors")
_VERB = {"Map": "ANY", "MapGet": "GET", "MapPost": "POST", "MapPut": "PUT", "MapDelete": "DELETE", "MapPatch": "PATCH", "MapMethods": "ANY"}
_ELSE = ("Use", "Run", "Add", "Build", "Start", "Stop", "Get", "Dispose", "MapControllers", "MapRazor", "MapHub", "MapHealth", "MapFallback", "MapDefault", "MapControllerRoute", "MapStatic", "MapBlazor", "MapGrpc")


class CsRouters(Routers):
    def __init__(self, ex, parts, attrs):
        super().__init__(ex)
        self.parts, self.attrs = parts, attrs

    def text(self, n) -> str:
        return _t(n, self.ex.src) if n is not None else ""

    def late(self, r: Router) -> list:
        return [m for x in reversed(r.chain()) for m in x.mws]

    def rule(self, node, name: str, args: list) -> list:
        """묶음이나 라우트에 건 규칙의 이름. 필터는 그 클래스나 익명 함수가 하는 일을 본다"""
        if name in ("AddEndpointFilter", "WithMetadata"):
            made = self.text(node.child_by_field_name("function")).rpartition("<")[2].rstrip(">") if ">" in self.text(node.child_by_field_name("function")).rpartition(".")[2] else ""
            if not made and args and args[0].type == "lambda_expression":
                return [f"func@{args[0].start_point[0] + 1}"]
            made = made or (self.text(args[0].child_by_field_name("type")) if args and args[0].type == "object_creation_expression" else "")
            return [made.split(".")[-1].removesuffix("Attribute")] if made else []
        return [name + ("(" + " ".join(self.text(a) for a in args).replace(",", " ")[:80] + ")" if args else "")]

    # ------------------------------------------------------------ 식 → 라우터
    def value(self, n, asked: int = 0) -> Router | None:
        while n is not None and n.type in ("parenthesized_expression", "await_expression"):
            n = next(iter(named(n)), None)
        if n is None or n.type not in ("identifier", "member_access_expression", "invocation_expression"):
            return None
        if n.type != "invocation_expression":
            name = self.text(n)
            return self.find(name, asked) if all(s.isidentifier() for s in name.split(".")) else None
        key = self.ex.cid(n)
        if key not in self.seen:
            self.seen[key] = None
            self.seen[key] = self._made(n, key)
        return self.seen[key]

    def _made(self, n, key: str) -> Router | None:
        name, recv, args, _names = self.parts(self.ex, n)
        if name == "MapGroup":
            return Router(self.value(recv, 2) or Router(root=self.own()), self.path(args[0]) or "" if args else "")
        on = self.value(recv, 1) if recv is not None and name not in _VERB else None
        if on is None:                                       # Groups.Admin(app)
            inner = next((x for a in args if (x := self.value(a)) is not None), None)
            return Router(root=["call", key, self.fn["id"]], sure=False) if inner is not None else None
        if name in _RULES:
            on.mws += self.rule(n, name, args)
            return on
        if name.startswith(("With", "Produces", "Accepts", "Disable", "CacheOutput")):
            return on
        if name.startswith(_ELSE):
            return None
        self.hand(0, on, cid=key, line=n.start_point[0] + 1)                    # app.MapGroup("/boats").MapBoats()
        return Router(root=["call", key, self.fn["id"]], sure=on.sure)

    def path(self, n) -> str | None:
        """주소로 적은 식. 다른 곳의 상수처럼 읽지 못하는 조각은 {이름} 으로 남긴다"""
        if n.type == "binary_expression":
            two = [self.path(x) for x in (n.child_by_field_name("left"), n.child_by_field_name("right"))]
            return "".join(two) if None not in two else None
        if n.type == "interpolated_string_expression":
            return self.text(n).lstrip("$@").strip('"')
        if n.type in ("identifier", "member_access_expression"):
            name = self.text(n).split(".")[-1]
            return next((lit_ for c in self.ex.classes if (lit_ := (c.get("consts") or {}).get(name, "").strip('@"'))), "{" + name + "}")
        return lit(self.ex, n)

    # ------------------------------------------------------------ 부르는 자리
    def call(self, node, name: str, recv, args: list) -> None:
        if name in _VERB and len(args) >= 2 and (path := self.path(args[0])) is not None and (path.startswith(("/", "{", "~/")) or name != "Map" or not path):
            self.route(node, name, recv, args, path)
            return
        self.value(node)
        for i, a in enumerate(args):
            if (got := self.value(a)) is not None:
                self.hand(i, got, cid=self.ex.cid(node), line=node.start_point[0] + 1)

    def route(self, node, name: str, recv, args: list, path: str) -> None:
        ex, line, own = self.ex, node.start_point[0] + 1, []
        up = node.parent                                     # .RequireAuthorization() / .AllowAnonymous() 를 이어 적은 것
        while up is not None and up.type in ("member_access_expression", "invocation_expression"):
            if up.type == "invocation_expression":
                n2, _r, a2, _n = self.parts(ex, up)
                own += self.rule(up, n2, a2) if n2 in _RULES else []
            up = up.parent
        body, verb = args[-1], _VERB[name]
        if name == "MapMethods":
            verb = ",".join(v for v in ("GET", "POST", "PUT", "PATCH", "DELETE") if v in self.text(args[1]).upper()) or verb
        if path and not path.startswith("/"):
            path = "/" + path.lstrip("~/")
        rec = {"framework": "aspnet", "method": verb, "path": path, "file": ex.rel, "line": line, "code": ex.code_line(line), "repo": ex.repo, "at": self.fn["id"]}
        if body.type in ("lambda_expression", "anonymous_method_expression"):
            rec["handler_id"] = ex.cs_closure(body)["id"]
        else:
            rec.update(handler=self.text(body), handler_ref=self.text(body).split(".")[-1])
        on = self.value(recv, 2) if recv is not None else None
        self.made.append((rec, on or Router(root=self.own()), [], own))
        ex.routes.append(rec)

    def finish(self) -> None:
        super().finish()
        for rec, *_x in self.made:                           # {id:int} → {id}
            rec["path"] = "/" + "/".join("{" + s[1:-1].lstrip("*").split(":")[0].split("=")[0].rstrip("?") + "}" if s[:1] == "{" and s[-1:] == "}" else s for s in rec["path"].split("/") if s)
