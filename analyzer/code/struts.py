"""Struts 2 의 문: 액션마다 어떤 인터셉터가 걸리는가.

패키지는 기본 묶음(default-interceptor-ref)을 정하고 다른 패키지에서 물려받는다. 액션이 <interceptor-ref> 를 하나라도 직접 적으면 기본 묶음은 쓰이지 않는다.
그래서 '이 패키지에는 로그인 확인이 있다' 로는 모자라고, 액션마다 걸리는 것을 펼쳐서 보아야 한다."""
from __future__ import annotations

import re

_TAG = re.compile(r"<[^<>]+>")
_NOT_ACTIONS = ("get", "set", "is", "toString", "hashCode", "validate", "prepare")


def _attr(tag: str, name: str) -> str:
    m = re.search(rf"\b{name}\s*=\s*[\"']([^\"']*)[\"']", tag)
    return m.group(1).strip() if m else ""


def plain(text: str) -> str:
    """주석을 지운 글 (줄 수는 그대로)"""
    out, at = [], 0
    while (a := text.find("<!--", at)) >= 0:
        b = text.find("-->", a)
        b = len(text) if b < 0 else b + 3
        out += [text[at:a], "\n" * text.count("\n", a, b)]
        at = b
    return "".join(out) + text[at:]


def parse(text: str, rel: str) -> tuple[list, list, str]:
    """struts.xml → (액션들, 패키지들, 주소 끝에 붙는 글자)"""
    text, ext, acts, packs = plain(text), "", [], []
    pack = act = stack = inter = ref = None
    line, seen = 1, 0
    for m in _TAG.finditer(text):
        line, seen = line + text.count("\n", seen, m.start()), m.start()
        words = m.group()[1:-1].split(None, 1) or ["?"]
        shut, tag, rest = words[0].startswith("/"), words[0].strip("/"), words[1] if len(words) > 1 else "/" if words[0].endswith("/") else ""
        if shut:
            if tag == "package":
                pack = act = None
            elif tag == "action":
                act = None
            elif tag == "interceptor-stack":
                stack = None
            elif tag == "interceptor":
                inter = None
            elif tag == "interceptor-ref":
                ref = None
            continue
        alone, name = rest.rstrip().endswith("/"), _attr(rest, "name")
        if tag == "constant" and name == "struts.action.extension":
            ext = _attr(rest, "value").split(",")[0]
        elif tag == "package":
            pack = {"name": name, "ns": _attr(rest, "namespace").rstrip("/"), "up": [x.strip() for x in _attr(rest, "extends").split(",") if x.strip()],
                    "file": rel, "line": line, "inter": {}, "stack": {}, "default": ""}
            packs.append(pack)
        elif pack is None:
            continue
        elif tag == "interceptor":
            pack["inter"][name], inter = [_attr(rest, "class"), {}, line], None if alone else name
        elif tag == "interceptor-stack":
            pack["stack"][name], stack = [], None if alone else name
        elif tag == "default-interceptor-ref":
            pack["default"] = name
        elif tag == "interceptor-ref" and (stack is not None or act is not None):
            ref = [name, {}]
            (pack["stack"][stack] if stack is not None else act["refs"]).append(ref)
            ref = None if alone else ref
        elif tag == "param" and not alone:
            to = ref[1] if ref is not None else pack["inter"][inter][1] if inter is not None else None
            if to is not None:
                to[name] = text[m.end():max(m.end(), text.find("<", m.end()))].strip()
        elif tag == "action" and name:
            act = {"path": f"{pack['ns']}/{name}", "cls": _attr(rest, "class"), "method": _attr(rest, "method") or "execute", "file": rel, "line": line,
                   "framework": "struts2", "pack": pack["name"], "refs": []}
            acts.append(act)
            act = None if alone else act
    return [a for a in acts if a["cls"]], packs, ext


def _match(pat: str, name: str) -> bool:
    a, star, b = pat.partition("*")
    return name.startswith(a) and name.endswith(b) and len(name) >= len(a) + len(b) if star else pat == name


def applies(params: dict, method: str) -> bool:
    """excludeMethods · includeMethods 를 적은 인터셉터가 이 메서드에도 도는가 (둘 다 맞으면 include 가 이긴다)"""
    inc, exc = ([x.strip() for x in params.get(k, "").split(",") if x.strip()] for k in ("includeMethods", "excludeMethods"))
    return any(_match(p, method) for p in inc) or not inc and not any(_match(p, method) for p in exc)


class Struts:
    def __init__(self, g, sv):
        self.g, self.sv, self.of, self._beans = g, sv, {}, {}          # of: 기능 → [(주소, 액션)]

    # ------------------------------------------------------------------ 액션이 가리키는 메서드
    def kinds(self, repo: str, name: str) -> list:
        """class="…" 에 적힌 클래스들. 이름이 같은 클래스가 여럿이면 패키지까지 맞는 것 (com.x.example.Login 은 com.x.web.Login 이 아니다)"""
        cs = self.g.classes.get((repo, self.called(repo, name))) or []
        at = name.replace(".", "/") + "."
        return [c for c in cs if ("/" + c["file"]).partition("/" + at)[1]] if "." in name and any(c["file"].endswith(".java") for c in cs) else cs

    def called(self, repo: str, name: str) -> str:
        """class="…" 에 적힌 것의 클래스 이름. 스프링과 함께 쓰면 빈의 이름을 적는다"""
        g, n = self.g, name.split(".")[-1]
        if (repo, n) in g.classes or "." in name:
            return n
        if repo not in self._beans:
            self._beans[repo] = {str((a.get("args") or [""])[0] or (a.get("kv") or {}).get("value", "")).strip("\"'"): c["name"] for (r, _), cs in g.classes.items() if r == repo for c in cs
                                 for a in c.get("annotations") or [] if a["name"] in ("Controller", "Component", "Service", "Named")}
        got = (g.xconf.get(repo, {}).get("beans") or {}).get(name) or self._beans[repo].get(name) or n[:1].upper() + n[1:]
        return got.split(".")[-1]

    def targets(self, repo: str, a: dict) -> list:
        """[(주소, 기능)]. 별표로 적은 액션(<action name="user_*" method="{1}">)은 부를 수 있는 메서드마다 하나씩"""
        g, out, m = self.g, [], a["method"]
        for c in self.kinds(repo, a["cls"])[:2]:
            if "{" not in m:                                 # 없으면 물려받은 것
                own = next((fs for cc in g._chain_of(c) if (fs := [f for f in cc["methods"] if g.funcs[f]["name"] == m])), [])
                out += [(a["path"], f) for f in own]
                continue
            nth, parts, pre, post = m.partition("{")[2][:1], a["path"].split("*"), m.partition("{")[0], m.partition("}")[2]
            if m.count("{") > 1 or not nth.isdigit() or not 0 < int(nth) < len(parts):
                continue
            for f in map(g.funcs.get, c["methods"]):
                head = (g._fn_src(f) or "").partition(f["name"] + "(")[0].split()
                if "public" in head and head[-1] in ("String", "Result") and not f.get("params") and not f["name"].startswith(_NOT_ACTIONS) and f["name"].startswith(pre) and f["name"].endswith(post):
                    out.append(("*".join(parts[:int(nth)]) + f["name"][len(pre):len(f["name"]) - len(post)] + "*".join(parts[int(nth):]), f["id"]))
        return out

    # ------------------------------------------------------------------ 걸리는 인터셉터
    def _packs(self, repo: str, file: str) -> dict:
        return {p["name"]: p for p in self.g.xconf.get(repo, {}).get("struts_packs") or [] if self.sv.same(repo, p["file"], file)}

    @staticmethod
    def _line_of(packs: dict, name: str) -> list:
        """이 패키지와 물려받은 패키지들"""
        out, todo = [], [name]
        while todo and len(out) < 30:
            p = packs.get(todo.pop(0))
            if p is not None and p not in out:
                out.append(p)
                todo += p["up"][::-1]
        return out

    def _spread(self, packs: dict, pack: str, refs: list, depth: int = 0) -> list:
        """묶음을 펼친다 → [(이름, 클래스, 설정값, 적힌 파일, 줄)]. 저장소에 없는 이름(defaultStack …)은 틀이 주는 것이라 뺀다"""
        out = []
        for name, params in refs:
            for p in self._line_of(packs, pack):
                if name in p["inter"]:
                    cls, own, line = p["inter"][name]
                    out.append((name, cls, {**own, **params}, p["file"], line))
                    break
                if name in p["stack"]:
                    for n, c, ps, f, ln in self._spread(packs, p["name"], p["stack"][name], depth + 1) if depth < 8 else []:          # <param name="login.excludeMethods">
                        out.append((n, c, {**ps, **{k[len(n) + 1:]: v for k, v in params.items() if k.startswith(n + ".")}}, f, ln))
                    break
        return out

    def around(self, repo: str, a: dict) -> tuple[list, list, str]:
        """→ (이 액션에 걸리는 것, 직접 적느라 빠진 패키지 기본 묶음, 기본 묶음의 이름)"""
        packs = self._packs(repo, a["file"])
        base = next((p["default"] for p in self._line_of(packs, a["pack"]) if p["default"]), "")
        usual = self._spread(packs, a["pack"], [[base, {}]]) if base else []
        return (self._spread(packs, a["pack"], a["refs"]), usual, base) if a["refs"] else (usual, [], base)
