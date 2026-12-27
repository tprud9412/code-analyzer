"""응답을 내보내는 자리 가운데 호출 규칙(sinks.py)으로 적을 수 없는 것.

  · 칸에 넣는 응답: resp.text = … (Falcon) · res.body = … (WEBrick) · self.response_body = … (Rails) · Label1.Text = … (WebForms)
  · 돌려준 글이 곧 응답인 틀: Sinatra · Laravel
브라우저가 HTML 로 여는지는 respbody.Bodies 가 판단한다."""
from __future__ import annotations

from ..common import read_text
from . import sinks as S
from .benign import html_literal

_BODY = frozenset(("text", "body", "data", "content"))
_MADE = ("HttpResponse(", "Response(", "make_response(", "HTMLResponse(", "web.Response(", "StreamingHttpResponse(")
_SAYS_BODY = frozenset(("sinatra", "roda", "laravel", "lumen", "yii", "codeigniter4"))           # 돌려준 글을 그대로 HTML 로 보내는 틀
_FORMS = (".aspx.cs", ".ascx.cs", ".master.cs")
_RAW = frozenset(("label", "literal", "hyperlink", "linkbutton", "checkbox", "radiobutton", "tablecell", "localize"))      # Text 를 거르지 않고 그리는 컨트롤
_MOST = 40


def joined(text: str, lang: str) -> bool:
    """글 안에 값을 끼워 넣었는가"""
    if lang == "php":
        return bool(S._CONCAT["php"].search(text))
    if lang == "ruby":
        return "#{" in text or " + " in text or " % " in text
    if lang in ("kotlin", "swift"):
        return any(a == "$" and (b.isalpha() or b in "_{") or a == "\\" and b == "(" for a, b in zip(text, text[1:])) or " + " in text or ".format(" in text
    return "+" in text or "%" in text or ".format(" in text or "${" in text or any(q in text for q in ("f'", 'f"', "F'", 'F"')) and "{" in text


class Outputs:
    def __init__(self, g, bodies):
        self.g, self.bodies, self._marks = g, bodies, {}

    def run(self, seen: set) -> list:
        out = []
        for fn in list(self.g.funcs.values()):
            e = self.g.entries.get(fn["id"])
            if fn["lang"] in ("python", "ruby", "csharp"):
                for name, lst in (fn.get("assigns") or {}).items():
                    if "." not in name or not (why := self._slot(fn, e, name)):
                        continue
                    for a in lst[:_MOST]:
                        self._put(out, seen, fn, a, why, "field-response", page=why.startswith("Falcon"))
            if e and e["framework"] in _SAYS_BODY and fn["lang"] in ("ruby", "php"):
                for a in (fn.get("assigns") or {}).get("<return>") or ():
                    t = (a.get("text") or "").strip()
                    if (t[:1] in ('"', "'") or html_literal(t)) and joined(t, fn["lang"]) and not t.endswith(".to_json"):
                        self._put(out, seen, fn, a, "돌려준 글이 그대로 응답이 된다", "return-response")
        return out

    def _put(self, out: list, seen: set, fn: dict, a: dict, why: str, rule: str, page: bool = False) -> None:
        if a.get("dead") or not a.get("idents") and not a.get("sources") or (fn["id"], a["line"], "XSS") in seen:
            return
        call = {"name": "", "recv": "", "line": a["line"], "ctl": a.get("ctl"), "args": [a]}
        if page and self.bodies.declared(fn, call) is not False or self.bodies.plain(fn, call, [a]):
            return
        seen.add((fn["id"], a["line"], "XSS"))
        out.append({"fid": fn["id"], "rule": rule, "cat": "XSS", "sev": "medium", "file": fn["file"], "line": a["line"], "code": self.g._file_lines(fn["repo"], fn["file"])[a["line"] - 1].strip()[:200],
                    "repo": fn["repo"], "args": [{**a, "literal": False}], "require_source": True, "detail": why, "ctl": a.get("ctl")})

    def _slot(self, fn: dict, e: dict | None, name: str) -> str:
        """이 칸에 넣은 글이 화면으로 나가면 그 까닭"""
        root, _, last = name.rpartition(".")
        if fn["lang"] == "python" and last in _BODY and root.isidentifier():
            if e and e["framework"] == "falcon":
                return "Falcon 응답의 본문" if root in fn["params"][1:2] else ""
            asg = fn["assigns"].get(root) or ()
            return "응답 객체의 본문" if any((a.get("text") or "").lstrip().startswith(_MADE) for a in asg) else ""
        if fn["lang"] == "ruby":
            if last == "response_body" and root == "self" or last == "body" and root == "response" and e:
                return "응답의 본문"
            return "응답의 본문" if last == "body" and e and e["framework"] == "webrick" and root in fn["params"][1:2] else ""
        if fn["lang"] == "csharp" and fn["file"].lower().endswith(_FORMS) and root.removeprefix("this.").isidentifier():
            return self._control(fn, root.removeprefix("this."), last)
        return ""

    def _control(self, fn: dict, name: str, last: str) -> str:
        """WebForms: Label · Literal 의 Text 와 InnerHtml 은 거르지 않고 그린다. TextBox · Button 의 Text 는 걸러진다"""
        if last == "InnerHtml":
            return "태그 안쪽을 통째로 바꾼다 (InnerHtml)"
        if last != "Text":
            return ""
        kind = self._markup(fn["repo"], fn["file"][:-3]).get(name.lower())
        low = name.lower()
        if kind in _RAW or kind is None and (low.startswith(("lbl", "lit", "ltl")) or low.endswith(("label", "literal", "lbl", "lit"))):
            return "화면 조각의 Text 는 HTML 로 거르지 않고 그려진다"
        return ""

    def _markup(self, repo: str, file: str) -> dict:
        """화면 파일에 적힌 {컨트롤 이름: 종류}: <asp:Label ID="Msg" runat="server" />"""
        if (repo, file) not in self._marks:
            t, box, i = read_text(self.g.root / repo / file) or "", {}, 0
            while (i := t.find("<asp:", i)) >= 0:
                j = t.find(">", i)
                tag = " ".join(t[i + 5:j if j > 0 else i + 600].split())
                low = tag.lower()
                k = low.find(' id="')
                if k > 0 and (name := tag[k + 5:].partition('"')[0]):
                    kind = low.split()[0].rstrip("/")
                    box[name.lower()] = "encoded" if 'mode="encode"' in low else kind
                i += 5
            self._marks[(repo, file)] = box
        return self._marks[(repo, file)]


def as_json(g, fn: dict) -> bool:
    """이 파일의 Response(…) 는 Django REST framework 의 것인가. 글도 JSON 으로 바꾸어 보내고, 화면으로 열어도 틀이 거른다"""
    t = "\n".join(g._file_lines(fn["repo"], fn["file"]) or [])
    return "rest_framework.response import" in t and "HTMLRenderer" not in t


# 돌려준 값을 제 형식(XML · JSON · 이진)에 담아 보내는 틀: 브라우저가 그 글을 화면으로 그리지 않는다
_WIRED = frozenset(("gwt", "dwr", "jax-ws", "spring-ws", "wcf", "asmx", "grpc", "graphql", "trpc", "orpc", "connect", "thrift", "jsonrpc", "mcp", "llm-tool", "magento-api", "firebase-call", "hilla"))


def goes_out(g, fn: dict, e: dict | None) -> bool:
    """이 함수가 돌려준 글이 화면이 될 수 있는가. Rails 의 도우미가 돌려준 글은 그릴 때 거르고, FastAPI 는 글을 JSON 으로 바꾼다"""
    if e and e.get("framework") in _WIRED:
        return False
    if fn["lang"] in ("ruby", "php"):
        return fn["lang"] == "php" and not e or bool(e) and e["framework"] in _SAYS_BODY
    if fn["lang"] != "python" or not e:
        return True
    if as_json(g, fn):                                       # HttpResponse(…) 는 py-html-response 가 본다
        return False
    t = "\n".join(g._file_lines(fn["repo"], fn["file"]))
    if "fastapi" not in t or "flask" in t.lower() or "HTMLResponse" in " ".join(str(a) for a in fn.get("annotations") or ()):
        return True
    return "default_response_class=HTMLResponse" in t.replace(" ", "")


def pages(asg: list) -> list:
    """이어 붙여 만드는 화면에서 태그 옆에 값을 붙인 자리들: page += "<p>" + q + "</p>" """
    got = [a for a in asg if not a.get("dead") and (a.get("idents") or a.get("sources")) and html_literal(a.get("text") or "") and not escaped(a.get("text") or "")]
    return got[:_MOST]


def escaped(text: str) -> bool:
    low = text.lower().replace(".encode()", "").replace(".encode('", "").replace('.encode("', "")          # 글을 바이트로 바꾸는 것은 거르는 것이 아니다
    return any(w in low for w in ("escape", "encode", "sanitiz", "htmlspecialchars", "textcontent"))
