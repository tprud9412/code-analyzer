"""Javalin · Spark: 부르기로 적는 자바 라우트.

  app.get("/boats", BoatController::list)        get("/boats", BoatController.list)
  path("boats", () -> { get(BoatController::list); delete("{id}", new DropHandler()); })
  crud("boats/{id}", new BoatController())
  before("/staff/*", Filters.staffOnly)

람다로 바로 적은 처리 함수는 extract.py 가 함수로 만들어 둔다. 여기서는 이름으로 가리킨 것과 path() 로 묶은 앞 주소를 잇는다."""
from __future__ import annotations

import re

from .mounts import join

FWS = {"javalin", "sparkjava"}
VERBS = ("get", "post", "put", "delete", "patch", "head", "options")
_CRUD = (("getAll", "GET", False), ("getOne", "GET", True), ("create", "POST", False), ("update", "PATCH", True), ("delete", "DELETE", True))
_ON = ("", "app", "javalin", "server", "router", "routes", "api", "r", "Spark", "spark.Spark", "ApiBuilder", "service", "http", "config.routes")


def _lit(s: str) -> str:
    return s.strip().strip('"')


class Micro:
    def __init__(self, g):
        self.g, self._kinds, self._groups = g, {}, {}

    def kind(self, repo: str, file: str) -> str:
        """이 파일이 쓰는 프레임워크. 아니면 빈 글"""
        k = (repo, file)
        if k not in self._kinds:
            head = "\n".join(self.g._file_lines(repo, file) or []) if file.endswith((".java", ".kt")) else ""
            self._kinds[k] = "javalin" if "import io.javalin" in head or "import static io.javalin" in head else "sparkjava" if "import spark." in head or "import static spark." in head else ""
        return self._kinds[k]

    def prefix(self, repo: str, file: str, cid: str) -> str:
        """이 부르기를 감싼 path("…", () -> { … }) 들의 앞 주소"""
        k = (repo, file)
        if k not in self._groups:
            self._groups[k] = sorted(((*map(int, c["cid"].split(":")), _lit(c["args"][0]["text"])) for c in self.g.calls_in_repo(repo)
                                      if c["name"] == "path" and len(c["args"]) == 2 and c["args"][0]["literal"] and c.get("cid") and self.g.funcs[c["caller"]]["file"] == file), key=lambda x: (x[0], -x[1]))
        a = int(cid.split(":")[0]) if cid else -1
        out = ""
        for s, e, p in self._groups[k]:
            out = join(out, p) if s < a < e else out
        return out

    def handler(self, fn: dict, text: str, method: str = "handle") -> list:
        """BoatController::list · Filters.staffOnly · new DropHandler() · this::drop · handler → 함수들"""
        r, t = self.g.resolver, text.strip()
        if t.startswith("new "):
            who, _, tail = t[4:].partition("(")
            m = tail.rpartition(")")[2].lstrip(".:") or method
        elif "::" in t:
            who, _, m = t.rpartition("::")
        else:
            who, _, m = t.rpartition(".") if "." in t else ("this", "", t)
        who = who.split("<")[0].strip()
        if not m.replace("_", "").isalnum() or not who.replace("_", "").replace(".", "").isalnum():
            return []
        got = r.own_class(fn) if who == "this" else r.resolve_type((fn.get("local_types") or {}).get(who, ""), fn) or r.field_type(r.own_class(fn), who) or r.resolve_type(who, fn)
        ids = r.methods_of(got, m)
        if not ids and who == "this":                        # Handler drop = new DropHandler(); … app.delete("/x", drop)
            ids = r.methods_of(r.resolve_type((fn.get("local_types") or {}).get(m, ""), fn) or r.field_type(r.own_class(fn), m), method)
        return [self.g.funcs[x] for x in ids if x in self.g.funcs][:1]

    @staticmethod
    def is_lambda(text: str) -> bool:
        head = text.lstrip()[:200]
        return "->" in head and (head[0] == "(" or head.split("->")[0].strip().isidentifier()) or head[:1] == "{"

    def calls(self, by_file: dict):
        """(레포, 파일, 부르기) 가운데 이 프레임워크의 것"""
        for (repo, file), cs in by_file.items():
            if file.endswith((".java", ".kt")) and self.kind(repo, file):
                yield from ((repo, file, c) for c in cs if c["args"] and ((c["recv"] or "") in _ON or (c["recv"] or "").startswith("Javalin.create")))

    def routes(self, fw) -> None:
        g = self.g
        for repo, file, c in list(self.calls(fw.calls_by_file)):
            if c["name"] not in VERBS and c["name"] != "crud":
                continue
            args, fn, pre = c["args"], g.funcs[c["caller"]], self.prefix(repo, file, c.get("cid") or "")
            path = join(pre, re.sub(r"[:<](\w+)>?", r"{\1}", _lit(args[0]["text"])) if args[0]["literal"] else "")
            rest = args[1:] if args[0]["literal"] else args
            if not rest:
                continue
            if self.is_lambda(rest[0]["text"]):
                for e in g.entries_in_file(repo, file) if pre else ():
                    if e["line"] == c["line"] and e["framework"] in FWS and not e["path"].startswith(pre + "/") and e["path"] != pre:
                        e["path"] = join(pre, e["path"])
                continue
            for m, verb, one in _CRUD if c["name"] == "crud" else ((None, c["name"].upper(), True),):
                f = self.handler(fn, rest[0]["text"], m or "handle")
                roles = [a["text"].strip() for a in rest[1:] if a["text"].strip().replace(".", "").replace("_", "").isalnum()]
                note = fw.mw(["roles(" + "/".join(roles)[:50] + ")"]) if roles and not all(any(w in r.lower() for w in ("anyone", "public", "anonymous", "everyone", "guest", "open")) for r in roles) else ""
                if f:
                    fw.add(f[0]["id"], verb, path if one else path.rsplit("/", 1)[0], self.kind(repo, file), file, c["line"], c["code"], note)
