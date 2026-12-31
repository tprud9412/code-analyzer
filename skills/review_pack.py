"""검토 팩 만들기 — AI 가 저장소 전체를 읽지 않도록, 볼 함수만 잘라 지시와 함께 묶는다.

  python skills/review_pack.py <소스 폴더> --analysis <분석기 결과 폴더> --out <팩 폴더>
         [--max-a 300] [--budget 6000] [--max-lines 110] [--batch-lines 700] [--only A|B] [--wide] [--model small|large] [--without B3,B2] [--memory]

왜: "저장소를 보고 놓친 것을 찾아라" 고 시키면 Sonnet 급 모델은 큰 저장소에서 문제의 줄까지 가지 못하고, 후보를 걸러내라고 시키면
함수 일부만 읽고 닫는다. 그래서 읽을 코드를 결정적으로 줄이고(함수 단위 발췌), 묶음마다 무엇을 넣어 볼지 지시를 붙인다.
팩은 취약점 목록이 아니라 **읽을 순서와 범위**다.

묶음(packet) 하나 = 함수 하나. 그 함수가 팩에 든 이유를 전부 적는다.
  A  분석기가 올린 후보 (candidates.json) — 판정 대상
     인증·인가 후보에는 그 요청이 지나는 문(게이트웨이·프록시·보안 설정·필터·가드)의 코드와 스택별 안내(skills/gates)를 함께 붙인다 (analyzer/review/gates.py).
  B  분석기가 올리지 않은 자리 — 놓친 것을 찾는 대상
     B0 문 점검: 서비스마다 하나 (여러 서비스가 같이 지나는 게이트웨이는 따로 하나). 그 서비스로 오는 요청이 지나는 설정·필터를 바깥 → 안쪽 순서로 모으고, 주소마다 분석기가 본 결과를 붙인다.
        분석기는 설정에 적힌 규칙까지만 대 본다. 직접 짠 필터의 예외 목록이나 헤더를 믿는 코드가 "막는다" 고 본 주소를 빠뜨리는지 묻는다
     B1 값을 끼워 넣어 만든 SQL·명령·동적 코드·이동 대상·내려주는 파일 (find_sinks.py)
     B2 검증·차단·허용 판단 함수 (find_validators.py)
     B3 분석기가 "외부 입력 경로 없음" 으로 탈락시킨 고위험 자리 (dropped.jsonl)
     B4 (--wide 일 때만) 저우선으로 내려간 후보 (candidates_low.json). 분석기가 이미 낮게 본 것이고, 이것만으로 닿는 정답이 없어 기본값에서 뺐다.
     B5 (--wide 일 때만) 위 어디에도 걸리지 않았지만 파일·요청·명령·역직렬화·인증을 다루는 함수. 근거가 약하고 양이 많아 기본값에서 뺐다.
     B6 (--memory 일 때만) C/C++ 에서 크기 계산·가변 길이 복사 등이 있는 함수 상위 50개 (find_memory.py), 그리고 분석기가 탈락시킨 메모리·형식 문자열 자리.
        정답 하나에 드는 묶음이 다른 종류보다 몇 배 많아 기본값에서 뺐다. C/C++ 파서·프로토콜 코드를 볼 때 켠다.
batch 앞머리에 그 파일의 묶음들이 쓰는 절차와 점검 항목을 한 번씩만 싣고, 묶음은 이름으로 가리킨다. --model large 는 batch 를 700줄 대신 2,400줄로 묶어 호출 수를 줄인다.
묶음의 결론은 **그 묶음이 묻는 것 하나**로만 낸다(analyzer/review/settle.py 의 JUDGED). 보다가 눈에 띈 다른 위험은 답의 `extra` 에 따로 적고, cross_check.py 가 그것만 다시 묻는다 —
  결론에 섞으면 무엇을 더 읽었느냐에 따라 같은 묶음의 결론이 볼 때마다 달라진다.
--without B3 처럼 종류를 빼고 만들 수 있다 (검토 비용을 줄일 때. `--without GATES` 는 인가 후보에 붙는 문과 안내를, `B0` 는 문 점검 묶음을 뺀다). 네 CVE 세트 186개 저장소 기준, 그 종류만 닿는 정답:
  B3 4,315묶음 · B2 7,820묶음 · B1 2,920묶음 (검증 함수를 본문 모양으로 거른 뒤. 정답이 팩에 실린 사례 156건은 그대로). B3 는 위험 호출이 든 함수를 보여 줄 뿐이라 묶음당 수익이 가장 낮다.
B1 은 싣기 전에 코드로 한 번 더 거른다: 끼워 넣는 값이 같은 함수 안에서 상수·정수 변환·바인딩으로만
만들어졌거나, 매개변수로만 들어오는데 찾은 호출자가 전부 고정값을 넘기면 버린다. 검사가 보이는 것은 버리지 않고 근거에 그 줄을 적는다.
매개변수·요청·설정에서 온 것을 앞에 둔다. 단계별 개수는 index.json 의 `stages` 에 남는다.
B 는 줄 예산(--budget)까지만 싣는다.
결과는 batch_NN.md (한 번에 읽을 분량, --batch-lines) 로 나뉜다. AI 한 번에 batch 하나를 준다.
답을 다 받으면 cross_check.py <팩 폴더> 로 한 번 더 따로 묻고, 갈린 것은 합의로 정한다.
넣지 못한 것은 index.json 의 `left_out` 에 개수와 함께 남긴다 — 팩이 전부라고 말하지 않는다.
"""
from __future__ import annotations

import io
import ipaddress as IP
import json
import os
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parent.parent)]
import find_memory as FM  # noqa: E402
import find_sinks as FS  # noqa: E402
import find_validators as FV  # noqa: E402
import search as SR  # noqa: E402
import skilllib as L  # noqa: E402
from analyzer.common import folders, in_dirs, trial  # noqa: E402
from analyzer.review import gates, plain, settle  # noqa: E402

MEM_CATS = ("MEMORY", "FORMAT")                              # 탈락 자리 중 --memory 일 때만 싣는 분류
MEM_TOP = 50                                                 # --memory 로 저장소마다 싣는 함수 수
HIGH = ("CMDI", "SQLI", "CODE", "DESER", "SSRF", "PATH", "XXE", "SSTI", "LFI", "UPLOAD", "NOSQLI", "REDIRECT", "JNDI", "REFLECT")
SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3}
AUTHZ_CATS = gates.AUTH_CATS
KIND_ORDER = {"A": 0, "B0": 0.5, "B1": 1, "B2": 2, "B3": 3, "B4": 4, "B5": 5, "B6": 6}
KIND_LABEL = {"A": "분석기 후보", "B0": "요청이 지나는 문", "B1": "값을 끼워 넣는 자리", "B2": "검증 함수", "B3": "분석기가 탈락시킨 자리", "B4": "저우선 후보",
              "B5": "아무 표시도 없지만 위험 동작을 하는 함수", "B6": "메모리를 직접 다루는 C/C++ 함수"}
PRI = {"P1": 0, "P2": 1, "P3": 2}
# B5: 표시가 하나도 없는 함수 중 무엇을 먼저 실을지 정하는 낱말 (본문을 소문자로 바꿔 부분 문자열로 찾는다 — 판정이 아니라 순서)
RISK = {
    "PATH": ("writefile", "readfile", "createwritestream", "createreadstream", "unlink", "rmtree", "os.remove", "mkdir", "path.join(",
             "path.resolve(", "filepath.join(", "os.path.join(", "file_put_contents", "file_get_contents", "fopen(", "move_uploaded_file",
             "extractall", "zipfile", "tarfile", "unzip", "new file(", "files.write", "sendfile", "os.create(", "os.openfile(", "open("),
    "SSRF": ("fetch(", "axios", "requests.", "urlopen", "http.get(", "http.newrequest", "httpx", "curl_", "urllib", "resttemplate",
             "httpclient", "net.dial", "http.request(", "session.get(", "session.post("),
    "CMDI": ("exec(", "spawn(", "subprocess", "os.system", "popen", "exec.command", "getruntime", "processbuilder", "shell_exec", "system("),
    "DESER": ("pickle", "yaml.load", "unserialize", "objectinputstream", "readobject", "unmarshal", "xstream", "deserialize"),
    "XSS": ("innerhtml", "dangerouslysetinnerhtml", "html_safe", "mark_safe", "document.write", "outerhtml", "render_template_string",
            "<script", "<a href", "<img", "<iframe"),
    "CODE": ("eval(", "new function(", "import_module", "__import__", "setattr(", "class.forname", "call_user_func", "vm.run"),
    "AUTH": ("jwt", "hmac", "signature", "password", "token", "session", "cookie", "credential", "permission", "role"),
    "REDIRECT": ("redirect", "location"),
    "SQLI": ("query(", "execute(", "select ", "where "),
    "PROTO": ("__proto__", "object.assign(", "merge(", "prototype"),
}
NAME_WORDS = ("auth", "token", "verif", "valid", "sanitiz", "escape", "permission", "allow", "check", "access", "login", "password", "sign",
              "secret", "origin", "url", "path", "redirect", "host", "quote", "encode", "decode", "parse", "upload", "download", "extract",
              "command", "render", "equal", "compare", "base", "safe", "trust", "filter", "resolve", "normalize", "islocal", "private", "key")


def sol_name(line: str) -> str:
    """솔리디티 한 줄이 함수 · modifier · 생성자의 첫 줄이면 그 이름"""
    w = line.replace("(", " ( ").replace("{", " { ").split()
    if len(w) > 1 and w[0] in ("function", "modifier"):
        return "fallback" if w[1] == "(" else w[1]
    return w[0] if len(w) > 1 and w[0] in ("constructor", "receive", "fallback") and w[1] == "(" else ""


class Src:
    def __init__(self, root: Path):
        self.root = root
        self._t: dict = {}
        self._sp: dict = {}
        self._rs: dict = {}
        self._code: dict = {}

    def resolve(self, rel: str, repo: str = "") -> str:
        """분석 결과의 경로를 이 소스 폴더 기준 경로로 맞춘다. 분석기는 경로를 '분석한 폴더' 기준으로 적으므로, 팩을 만들 때 준 소스 폴더가
        레포 하나(또는 그 위·아래 폴더)면 앞부분이 어긋난다. 그대로 → 앞 폴더를 하나씩 떼어 봄 → 레포 이름을 붙여 봄 순서로 실제 파일을 찾는다.
        못 찾으면 빈 문자열 (조용히 버리지 않도록 호출하는 쪽이 센다)."""
        rel = str(rel or "").replace(chr(92), "/").lstrip("./")
        key = (rel, repo)
        hit = self._rs.get(key)
        if hit is not None:
            return hit
        tries = [rel]
        parts = rel.split("/")
        tries += ["/".join(parts[i:]) for i in range(1, len(parts))]
        rp = str(repo or "").replace(chr(92), "/").strip("/")
        if rp:
            tries += [rp + "/" + rel, rp.split("/")[-1] + "/" + rel]
        out = ""
        for t in tries:
            if t and (self.root / t).is_file():
                out = t
                break
        self._rs[key] = out
        return out

    def lines(self, rel: str) -> list:
        if rel not in self._t:
            p = self.root / rel
            try:
                self._t[rel] = L.read_source(p).split("\n") if p.stat().st_size <= FS.MAX_BYTES else []
            except OSError:
                self._t[rel] = []
        return self._t[rel]

    def code(self, rel: str) -> list:
        """리터럴·주석을 지운 줄들. 자리마다 파일을 다시 읽어 해석하지 않도록 파일당 한 번만 만든다."""
        if rel not in self._code:
            ext = os.path.splitext(rel)[1].lower()
            ls, lang = self.lines(rel), "c" if ext in FM.C_EXT else "js" if ext == ".sol" else FS.EXT.get(ext)
            self._code[rel] = FS.literals("\n".join(ls), lang)[1].split("\n") if ls and lang else ls
        return self._code[rel]

    def spans(self, rel: str) -> list:
        """파일의 함수 범위 [(시작, 끝, 이름)]. 중괄호 언어는 괄호 짝, 파이썬은 들여쓰기."""
        if rel in self._sp:
            return self._sp[rel]
        ls = self.lines(rel)
        ext = os.path.splitext(rel)[1].lower()
        lang = "sol" if ext == ".sol" else FV.EXT.get(ext)
        out = FM.c_spans(self.code(rel)) if ls and ext in FM.C_EXT else []
        if ls and lang and ext not in FM.C_EXT:
            code = self.code(rel)
            for i, line in enumerate(ls):
                if len(line) > 400:
                    continue
                nm = sol_name(code[i]) if lang == "sol" else FV.def_name(line, lang)
                if not nm:
                    continue
                if lang == "py":
                    ind = len(line) - len(line.lstrip())
                    j = i + 1
                    while j < len(ls) and (not ls[j].strip() or len(ls[j]) - len(ls[j].lstrip()) > ind or
                                           (j == i + 1 and ls[j].lstrip().startswith(")"))):
                        j += 1
                    end = j
                    while end > i + 1 and not ls[end - 1].strip():
                        end -= 1
                else:
                    depth, seen, end = 0, False, 0
                    for j in range(i, min(len(code), i + 1500)):
                        for ch in code[j]:
                            if ch == "{":
                                depth += 1
                                seen = True
                            elif ch == "}":
                                depth -= 1
                        if seen and depth <= 0:
                            end = j + 1
                            break
                        if not seen and (j - i > 6 and lang != "sol" or lang == "sol" and (";" in code[j] or j - i > 20)):          # 본문이 없는 선언
                            break
                    if not end:
                        continue
                out.append((i + 1, end, nm))
        self._sp[rel] = out
        return out

    def enclosing(self, rel: str, line: int) -> tuple:
        best = None
        for s, e, nm in self.spans(rel):
            if s <= line <= e and (best is None or s >= best[0]):
                best = (s, e, nm)
        if best:
            return best
        n = len(self.lines(rel))
        return (max(1, line - 30), min(n, line + 30), "<파일 수준>")

    def around(self, rel: str, line: int) -> tuple:
        """enclosing 과 같되, 줄 모양으로 못 찾은 함수(여러 줄로 풀어 적은 인자, 이름 없는 콜백)는 분석기가 구문을 읽어 안 범위로 답한다"""
        got = self.enclosing(rel, line)
        return got if got[2] not in ("<파일 수준>", "async", "function") else gates.around(self.root, rel, self.lines(rel), line) or got


# 검사가 보여도 버리지 않는다 — 그 검사가 거절로 이어지는지는 문자열로 알 수 없다(분기용 비교를 허용 목록으로 잘못 읽어 정답을 버린 적이 있다).
# 값이 목록에 있는지 묻는 꼴만 근거에 적어 AI 가 그 줄부터 보게 한다.
MEMBER = ("in_array(", ".includes(", "switch(", "notin(", "in(", "in[", "in{")
EXTERNAL = ("$_get", "$_post", "$_request", "$_cookie", "$_server", "req.", "request", "params", "query", "body", "header",
            "config", "setting", "option", "input", "form", "cookie", "session", "gpc_get", "payload")


def idents(piece: str) -> list:
    """끼워 넣는 식에서 변수 이름만 (호출 이름·속성 접근의 오른쪽은 뺀다)."""
    out, cur, i = [], "", 0
    p = piece + " "
    while i < len(p):
        ch = p[i]
        if ch.isalnum() or ch in "_$":
            cur += ch
        else:
            if cur and not cur[0].isdigit() and ch != "(" and cur not in out and cur not in ("this", "self", "new", "return", "null", "true", "false"):
                out.append(cur)
            cur = ""
        i += 1
    return out


def refine_piece(src: Src, rel: str, line: int, piece: str) -> tuple:
    """끼워 넣는 값이 같은 함수 안에서 어떻게 만들어졌는지 본다 (문자열 로직, 함수 안만).
    돌려주는 것: (판정, 근거). 판정 = const(상수·정수·바인딩으로만 만들어짐) / guarded(허용 목록·형식 검사를 거침) /
    external(요청·설정·매개변수에서 옴) / unknown(함수 안에서 출처를 못 찾음)."""
    s0, e0, _nm = src.enclosing(rel, line)
    ls = src.lines(rel)
    ext = os.path.splitext(rel)[1].lower()
    code = src.code(rel)
    head = " ".join(code[s0 - 1:min(e0, s0 + 3)])
    head = head[:head.find("{")] if "{" in head else head
    if ext == ".py":
        head = code[s0 - 1] if not code[s0 - 1].rstrip().endswith(("(", ",")) else " ".join(code[s0 - 1:min(e0, s0 + 8)]).split("):")[0]
    verdicts, marked = [], {}
    names = [x for x in idents(piece) if x.isascii()]
    if not names:                                           # 변수 이름을 못 뽑은 자리(형식 문자열 등)는 판단하지 않고 남긴다
        return "unknown", "끼워 넣는 값을 식에서 특정하지 못함", (idents(head), [])
    for v in names:
        if FS.safe_piece(v):
            verdicts.append(("const", v))
            continue
        rhs, guard = [], ""
        for n in range(s0, min(line, e0) + 1):
            c = code[n - 1] if n - 1 < len(code) else ""
            p = c.find(v)
            while p != -1:
                after = c[p + len(v):p + len(v) + 2000]      # 압축된 JS 는 한 줄이 50만 자다 — 줄 끝까지 복사하면 끝나지 않는다
                before_ok = p == 0 or not (c[p - 1].isalnum() or c[p - 1] in "_$")
                if before_ok and not (after[:1].isalnum() or after[:1] == "_"):
                    a = after.lstrip()
                    if a.startswith("[") and "]" in a:
                        a = a[a.find("]") + 1:].lstrip()
                    if (a.startswith("=") and not a.startswith(("==", "=>"))) or a.startswith((":=", ".=", "+=")):
                        rhs.append((n, a.lstrip(":.+=").strip()))
                    elif a.startswith(",") and "=" in a and "==" not in a and "=>" not in a and "(" not in a[:a.find("=")]:
                        rhs.append((n, a[a.find("=") + 1:].strip()))          # 여러 값을 한 번에 받는 대입: a, b = ...
                    elif n < line and not guard and any((g + v) in c.replace(" ", "") or (v + g) in c.replace(" ", "") for g in MEMBER):
                        guard = f"{n}행에 허용 목록 검사가 보임"
                p = c.find(v, p + 1)
        if not rhs and guard:
            verdicts.append(("external", f"`{v}` — {guard}, 무엇을 통과시키는지 볼 것"))
            continue
        if not rhs:
            verdicts.append(("external", f"`{v}` 는 이 함수의 매개변수") if v in idents(head) else ("unknown", f"`{v}` 를 함수 안에서 만든 줄이 없음"))
            continue
        kinds = []
        if guard:
            kinds.append(("external", f"`{v}` — {guard}, 무엇을 통과시키는지 볼 것"))
        for n, r in rhs:
            bare = "".join(ch for ch in r if ch.isalpha())
            raw = ls[n - 1]
            if n not in marked:
                marked[n] = any(t in raw for t in ("${", "#{", "{$", "%s", "%d", "%v", ".format(", "f\"", "f'", "sprintf"))
            mixed = marked[n] or (ext == ".php" and "\"" in raw and "$" in raw[raw.find("=") + 1:].replace("$" + v.lstrip("$"), "", 1) and not bare)
            if mixed:                                       # 리터럴 안에 값을 끼워 넣는 꼴 — 상수가 아니다
                kinds.append(("unknown", f"`{v}` ← {n}행 `{raw.strip()[:90]}`"))
            elif not bare or FS.safe_piece(r.rstrip(";, ")):
                kinds.append("const")
            elif any(k in r.lower() for k in EXTERNAL) or any(x in idents(head) for x in idents(r)):
                kinds.append(("external", f"`{v}` ← {n}행 `{ls[n - 1].strip()[:90]}`"))
            else:
                kinds.append(("unknown", f"`{v}` ← {n}행 `{ls[n - 1].strip()[:90]}`"))
        dyn = [k for k in kinds if k != "const"]
        verdicts.append(sorted(dyn, key=lambda k: k[0] != "external")[0] if dyn else ("const", v))
    hp = idents(head)
    for want in ("external", "unknown", "guarded", "const"):
        hit = [x for x in verdicts if x[0] == want]
        if hit:
            note = "; ".join(x[1] for x in hit[:2])
            via = [x for x in hp[1:] if ("`" + x + "`") in note or (x + ";") in note or (x + "[") in note or note.rstrip("`").endswith(x)]
            return want, note, (hp, via)
    return "unknown", "끼워 넣는 식에서 변수를 못 찾음", (hp, [])


class Calls:
    """함수 이름 → 호출 줄. 매개변수로 들어온 값이 호출자에서 전부 고정값인지 보는 데 쓴다."""

    def __init__(self, src: Src):
        self.src, self.files, self._c = src, None, {}

    def args_at(self, name: str, skip: tuple) -> list:
        if name in self._c:
            return self._c[name]
        if self.files is None:
            self.files = all_files(self.src.root)
        out = []
        for rel in self.files:
            ls = self.src.lines(rel)
            if not ls or (name + "(") not in "\n".join(ls):
                continue
            code = self.src.code(rel)
            for i, c in enumerate(code, 1):
                p = c.find(name + "(")
                if p == -1 or (p > 0 and (c[p - 1].isalnum() or c[p - 1] in "_$")) or (rel == skip[0] and i == skip[1]):
                    continue
                if c[:p].rstrip().endswith(("function", "def", "func")):
                    continue
                text = " ".join(code[i - 1:i + 5])
                q = text.find(name + "(") + len(name) + 1
                depth, cur, args = 0, "", []
                for ch in text[q:]:
                    if ch in "([{":
                        depth += 1
                    elif ch in ")]}":
                        if depth == 0:
                            break
                        depth -= 1
                    if ch == "," and depth == 0:
                        args.append(cur)
                        cur = ""
                    else:
                        cur += ch
                args.append(cur)
                out.append(args)
                if len(out) >= 40:
                    break
        self._c[name] = out
        return out


def fixed_by_callers(calls: Calls, src: Src, rel: str, line: int, info: tuple) -> str:
    """끼워 넣는 값이 매개변수에서만 오고, 찾은 호출자가 전부 그 자리에 고정값을 넘기면 근거 문자열 (아니면 빈 문자열)."""
    hp, via = info
    if not via or len(hp) < 2:
        return ""
    s0, _e0, nm = src.enclosing(rel, line)
    if nm.startswith("<") or len(nm) < 4:
        return ""
    params = [x for x in hp if x != nm and x not in ("function", "def", "func", "public", "private", "protected", "static", "async", "array", "string", "int", "bool")]
    sites = calls.args_at(nm, (rel, s0))
    if not sites:
        return ""
    for v in via:
        if v not in params:
            return ""
        k = params.index(v)
        for args in sites:
            a = args[k].strip() if k < len(args) else ""
            if not a or "".join(ch for ch in a if ch.isalpha()):     # 리터럴 하나만 넘긴 호출만 고정으로 친다 (비었거나 이름이 섞이면 모름)
                return ""
    return f"호출 {len(sites)}곳이 전부 고정값을 넘김"


def load_json(p: Path, default):
    try:
        return json.loads(io.open(p, encoding="utf-8").read())
    except (OSError, ValueError):
        return default


STAGES: dict = {}


PATH_WRITE = ("write", "create", "mkdir", "makedirs", "remove", "unlink", "rmtree", "rmdir", "rename", "move", "copy", "extract",
              "put_contents", "mkdtemp", "save", "chmod", "symlink", "truncate", "unzip", "untar")
OPEN_WRITE = ('"w', "'w", '"a', "'a", '"x', "'x")
NOT_PARAM = frozenset(("self", "this", "cls", "ctx", "context", "err", "error", "req", "res", "request", "response", "string", "int", "bool",
                       "str", "any", "func", "function", "def", "async", "public", "private", "protected", "static", "const", "let", "var",
                       "return", "await", "new", "if", "for", "foreach", "in", "of", "nil", "null", "None", "true", "false", "final"))


def names_in(text: str) -> set:
    """줄에 나오는 이름들 (문자열 로직. `$x` 의 `$` 는 뗀다)."""
    out, cur = set(), []
    for ch in text + " ":
        if ch.isalnum() or ch == "_":
            cur.append(ch)
        else:
            if cur and not cur[0].isdigit():
                out.add("".join(cur))
            cur = []
    return out


def path_write(code: str) -> bool:
    low = code.lower()
    return any(w in low for w in PATH_WRITE) or ("open(" in low and any(m in low for m in OPEN_WRITE))


DB_WORDS = ("query", "exec", "raw(", "where", "select", "prepare", "cursor", "sql", "order", "group", "join", "having", "find(", "update",
            "insert", "delete", "scan(", "rows", "like", "expr", "builder", "qb")
URL_READERS = ("file_get_contents(", "fopen(", "readfile(", "simplexml_load_file(", "copy(", "getimagesize(")


def url_reader(code: str) -> bool:
    """PHP 에서 경로 자리에 주소(`http://`, `php://`, `phar://`)도 받는 읽기 함수에 변수를 그대로 넘기는가 — 파일 읽기이면서 바깥 요청이다."""
    for fn in URL_READERS:
        p = code.find(fn)
        if p != -1 and code[p + len(fn):].lstrip()[:1] == "$":
            return True
    return False


def uses_param(src: Src, rel: str, line: int) -> bool:
    """그 줄이 자기 함수의 매개변수(또는 매개변수에서 대입으로 이어진 값)를 쓰는가. 함수 안만, 문자열 로직."""
    ls = src.lines(rel)
    if not ls or not 1 <= line <= len(ls):
        return False
    s0, e0, nm = src.enclosing(rel, line)
    if nm.startswith("<"):
        return False
    head = " ".join(ls[s0 - 1:min(e0, s0 + 6)])
    a = head.find("(")
    b = head.find("{") if "{" in head else head.find("):") if "):" in head else len(head)
    known = {w for w in names_in(head[a + 1:b if b > a else len(head)]) if w not in NOT_PARAM and len(w) > 1 and not w[0].isupper()}
    if not known:
        return False
    sink = names_in(" ".join(ls[line - 1:line + 2]))
    if sink & known:
        return True
    body = ls[s0:line - 1]
    for _ in range(3):
        for l in body:
            t = l.strip()
            if t.startswith(("for ", "for(", "foreach")):
                ws = names_in(t)
                if ws & known:
                    known |= ws - NOT_PARAM
                continue
            q = t.find("=")
            if q <= 0 or t[q + 1:q + 2] in ("=", ">") or t[q - 1] in "!<>=":
                continue
            lhs = t[:q].rstrip(":+-*/|&. ")
            names = [w for w in lhs.replace("$", " ").replace(",", " ").split() if w]
            if names and names_in(t[q + 1:]) & known:
                known |= names_in(names[-1]) - NOT_PARAM
    return bool(sink & known)


# 이름으로 고른 검증 함수 가운데 **본문에 볼 것이 없는 것**을 코드로 걸러낸다 (묶음 수 = AI 비용).
# 본문에 아래 낱말이 하나도 없으면 비교·치환·경로·주소·비밀값·권한을 다루지 않는 함수다.
SHAPES = {
    "partial": ("startswith", "endswith", "hasprefix", "hassuffix", "includes(", "indexof", "strpos", "stripos", "contains(", "str_contains",
                "str_starts", "str_ends", " in ", "substr", "strstr", "trimprefix", "trimsuffix"),
    "regex": ("regex", "preg_", "re.", ".test(", ".match(", "matches(", "pattern", "regexp"),
    "rewrite": ("replace", "str_replace", ".sub(", "strip", "trim", "escape", "quote", "encode", "decode", "unescape", "htmlspecialchars",
                "sanitize", "filter", "clean"),
    "url": ("url", "host", "origin", "scheme", "protocol", "parse_url", "urlparse", "redirect", "location", "domain"),
    "path": ("path", "join(", "resolve", "normalize", "realpath", "abspath", "clean(", "dirname", "basename", "filename", ".."),
    "secret": ("token", "secret", "signature", "hmac", "jwt", "hash", "password", "expire", "exp", "nonce", "session", "cookie", "verify",
               "credential", "apikey", "api_key", "bearer"),
    "type": ("typeof", "instanceof", "isinstance", "is_array", "is_string", "is_numeric", "array.isarray", "reflect.", "gettype"),
    "key": ("[key]", "[k]", "[name]", "[prop]", "__proto__", "prototype", "constructor", "hasownproperty", "object.keys", "setattr", "getattr", "$$"),
    "perm": ("permission", "role", "owner", "admin", "allow", "deny", "forbidden", "unauthorized", "authorize", "can(", "has_perm", "scope",
             "acl", "policy", "tenant", "organization", "member"),
    "ip": ("ip", "loopback", "private", "localhost", "127.", "cidr", "subnet"),
    "sql": ("select ", "insert ", "update ", "delete ", "where", "query", "sql"),
    "cmd": ("exec", "spawn", "system(", "popen", "shell", "command", "argv", "args"),
    "xml": ("xml", "entity", "doctype", "dtd"),
    "class": ("class", "unserialize", "deserial", "pickle", "loads(", "unmarshal", "readobject"),
}
STUB_VALUES = ("true", "nil", "null", "none", "0", "1")
BRACE_ONLY = ("}", "{", ")", "end", "};", "});", "*/")
DOCQ = (chr(34) * 3, chr(39) * 3)


def validator_shape(src: Src, rel: str, line: int) -> tuple:
    """검증 함수 본문의 꼴 → (거르는 이유 또는 "", 통과만 시키는 함수인가). 문자열 로직.
    거르는 것: 받는 값이 없고 세 문장 이하(상태를 읽는 접근자) / 본문에 SHAPES 낱말이 하나도 없음.
    한 문장으로 다른 함수에 넘기기만 하는 검증 함수는 거르지 않는다 — 빠진 검사가 바로 거기 있다(다른 세트에서 정답 1건을 잃어 뺌).
    통과만 시키는 함수(`return true`, 받은 값을 그대로 돌려줌)는 거르지 않는다 — 검사가 있다고 믿는 호출자가 있으면 그것이 문제다."""
    s0, e0, nm = src.enclosing(rel, line or 1)
    if nm.startswith("<"):
        return "", False
    body = src.lines(rel)[s0 - 1:e0]
    if not body:
        return "", False
    head = body[0]
    params = head[head.find("(") + 1:].split(")")[0].strip() if "(" in head else ""
    stm = [t for t in (l.strip() for l in body[1:]) if t and t not in BRACE_ONLY and not t.startswith(("#", "//", "*", "/*", DOCQ[0], DOCQ[1]))]
    inner = "\n".join(body[1:]).lower()
    shapes = [k for k, ws in SHAPES.items() if any(w in inner for w in ws)]
    if len(stm) == 1:
        t = stm[0].rstrip(";").strip().lower()
        if t.startswith("return"):
            val = t[6:].strip().lstrip("$")
            names = {w.lstrip("$").lower() for w in names_in(params)}
            if val in STUB_VALUES or (val and val in names):
                return "", True
    if (not params or params in ("self", "this", "cls")) and len(stm) <= 3:
        return "받는 값이 없는 세 문장 이하 함수", False
    if not shapes:
        return "본문에 비교·치환·경로·주소·비밀값·권한을 다루는 것이 없음", False
    return "", False


def entry_of(src: Src, c: dict) -> dict:
    """후보의 진입점: 메서드·경로, 라우트를 단 자리, 지나온 게이트웨이·프록시 설정 파일 (소스 폴더 기준 경로)"""
    e, repo = c.get("entry") if isinstance(c.get("entry"), dict) else {}, str(c.get("repo") or "")
    f = src.resolve(str(e.get("file") or ""), repo) if e.get("file") else ""
    return {"method": str(e.get("method") or ""), "path": str(e.get("path") or ""), "route": (f, int(e.get("line") or 0)) if f else (),
            "via": tuple(x for x in (src.resolve(str(v.get("file") or ""), str(v.get("repo") or "")) for v in e.get("via") or [] if isinstance(v, dict)) if x)}


AUTH_SAYS = {"REQUIRED": "로그인 필요", "LIKELY": "로그인이 필요해 보임", "PUBLIC": "공개", "UNKNOWN": "모름", "NONE": "인증 장치를 찾지 못함", "UNPROTECTED": "다른 주소에는 인증이 있는데 여기에는 없음"}
NEXT_CODE = 45                                               # 인증·인가 후보에 이어 붙이는 코드 줄 수 (돌지 않는 검사 · 권한 확인 · 데이터 접근)
DECIDES = ("check", "verify", "ensure", "require", "assert", "authoriz", "permission", "access", "owner", "allow", "guard", "can_")          # 판정을 맡은 함수는 조금 길어도 통째로 보인다


def facts_in(src: Src, c: dict) -> dict:
    """인증·인가 후보에 분석기가 붙인 근거: 의심한 까닭, 인증 판정과 근거 줄, 적혀 있지만 돌지 않는 검사, 이어서 볼 자리 [(파일, 줄)]"""
    repo = str(c.get("repo") or "")
    ev = [(str(e.get("kind") or ""), str(e.get("detail") or ""), src.resolve(str(e.get("file") or ""), str(e.get("repo") or repo)), int(e.get("line") or 0)) for e in c.get("evidence") or [] if isinstance(e, dict)]
    off = [(d, f, n) for k, d, f, n in ev if k.startswith("gate-off:")]
    auth = next(((d, f, n) for k, d, f, n in ev if k.startswith("auth:")), None)
    first = ("gate-off:", "ajar", "late", "feigned", "blank", "owner", "authz", "key", "principal", "data-write", "data-read", "sibling")
    spots = [(f, n) for w in first for k, _d, f, n in ev if k.startswith(w) and f and n]
    e = c.get("entry") if isinstance(c.get("entry"), dict) else {}
    others = [f"`{x.get('method')} {x.get('path')}`({AUTH_SAYS.get(str(x.get('auth')), x.get('auth'))})" for x in e.get("others") or [] if isinstance(x, dict)][:6]
    return {"others": others, "why": [str(x) for x in c.get("flags") or [] if "돌지 않는 검사" not in str(x)][:5], "say": AUTH_SAYS.get(str(e.get("auth") or ""), str(e.get("auth") or "")), "auth": auth, "off": off,
            "spots": list(dict.fromkeys(spots))}


def facts_text(f: dict) -> list:
    at = lambda x: f" (`{x[1]}:{x[2]}`)" if x[1] and x[2] else ""  # noqa: E731
    out = []
    if f["why"]:
        out.append("  - 분석기가 의심한 까닭 (짐작이다. 맞는지 확인하는 것이 이 묶음의 일이다): " + " / ".join(f["why"]))
    if f["say"]:
        out.append(f"  - 분석기의 인증 판정: {f['say']}" + (f" — {f['auth'][0][:160]}{at(f['auth'])}" if f["auth"] else ""))
    if f["others"]:
        out.append("  - 같은 기능을 부르는 다른 주소: " + " / ".join(f["others"]))
    return out + [f"  - **적혀 있지만 이 요청에는 돌지 않는 검사**: {x[0]}{at(x)}" for x in f["off"]]


def judges(src: Src, g: dict) -> list:
    """검증 함수가 판정을 맡긴 같은 파일의 함수 [(시작, 끝, 이름)]: if (isBlockedIp(host)) … → isBlockedIp 의 본문"""
    if not any(i["kind"] == "B2" for i in g["items"]):
        return []
    said, out = [ln for a, b in g["shown"] for ln in src.code(g["file"])[a - 1:b]], []
    for s, e, nm in src.spans(g["file"]):
        if len(nm) < 4 or nm == g["name"] or e - s >= NEXT_CODE or any(a <= s <= b for a, b in g["shown"]):
            continue
        used = [ln for ln in said if any(not (ln[p - 1:p].isalnum() or ln[p - 1:p] == "_") for p in _finds(ln, nm + "("))]
        if used:
            out.append((not any(w in ln for ln in used for w in ("if", "return", "&&", "||", "?", "unless", "assert")), s, e, nm))
    return [x[1:] for x in sorted(out)]


def _finds(text: str, word: str) -> list:
    at, p = [], text.find(word)
    while p != -1:
        at.append(p)
        p = text.find(word, p + 1)
    return at


def ends(text: str) -> str:
    """글에 적힌 주소 대역마다 안의 첫 · 마지막 값과 바로 바깥 값. 검토자가 저마다 고르면 답이 갈린다"""
    out = {}
    for w in "".join(ch if ch.isalnum() or ch in ".:/" else " " for ch in text).split():
        w = w.strip(".")
        try:
            n = IP.ip_network(w, strict=False) if "/" in w and (":" in w or w.count(".") == 3) else None
        except ValueError:
            continue
        if n is None or not 0 < n.prefixlen < n.max_prefixlen or str(n) in out:
            continue
        lo, hi, top = int(n[0]), int(n[-1]), n.max_prefixlen
        if str(n) == "fe80::/10":
            out[str(n)] = "안 fe80::1 (실제로 쓰이는 링크 로컬 주소는 모두 `fe80::` 로 시작한다. 요청을 막는 검사가 fe81~febf 를 놓친 것은 틀린 답으로 세지 않는다)"
            continue
        if n.version == 6 and n.prefixlen <= 16:             # fc00::/7 → fc00::1 · fdff::1
            lo, hi, one = (lo >> 112 << 112) + 1, (hi >> 112 << 112) + 1, 1 << 112
        else:
            one = 1
        say = lambda x: str(IP.ip_address(x) if n.version == 4 else IP.IPv6Address(x))  # noqa: E731, B023
        near = [say(x) for x in (lo - one, hi + one) if 0 <= x < 1 << top]
        out[str(n)] = f"안 {say(lo)} · {say(hi)}" + (f", 밖 {' · '.join(near)}" if near else "")
    return " / ".join(f"`{k}` {v}" for k, v in list(out.items())[:8])


def next_code(src: Src, g: dict) -> list:
    """후보의 근거가 가리키는, 발췌 밖의 코드. 함수가 짧으면 통째로, 길면 그 줄 둘레만"""
    want: dict = {}
    room = NEXT_CODE
    seen = [(g["file"], a, b) for a, b in g["shown"]]
    for a, b, _nm in g.get("judge") or ():
        if room >= b - a + 1:
            room -= b - a + 1
            seen.append((g["file"], a, b))
            want.setdefault(g["file"], ([], set()))[0].append((a - 1, b - 1))
    for f, n in [s for i in g["items"] for s in [*((i.get("facts") or {}).get("spots") or []), *(i.get("spots") or [])]]:
        ls = src.lines(f)
        if not 0 < n <= len(ls) or any(f == x and a <= n <= b for x, a, b in seen) or f.lower().endswith((".yml", ".yaml", ".conf", ".xml", ".json")):
            continue                                          # 설정 파일은 '이 요청이 지나는 문' 에 실린다
        s, e, nm = src.around(f, n)
        a, b = (s, e) if e - s < (30 if any(w in nm.lower() for w in DECIDES) and e - s < room else 16) else (max(s, n - 3), min(e, n + 3))
        if room - (b - a + 1) < 0:
            continue
        room -= b - a + 1
        seen.append((f, a, b))
        want.setdefault(f, ([], set()))
        want[f][0].append((a - 1, b - 1))
        want[f][1].add(n - 1)
    out = ["", "## 이어지는 코드 (" + ("판정을 맡은 함수" if any(i["kind"] == "B2" for i in g["items"]) else "분석기가 찾은 검사와 데이터 접근") + ". 더 필요하면 파일을 열어 본다)"] if want else []
    for f, (rs, focus) in want.items():
        out += ["", f"`{f}`"] + gates._fence(src.lines(f), gates.merge(rs), focus)
    return out


def entries_in(src: Src, analysis: Path) -> list:
    """진입점 목록 → [{method, path, file, line, …분석기가 본 결과}]. 파일 경로는 소스 폴더 기준. 예전 분석 결과에는 entries.csv 만 있다"""
    p = analysis / "entry_facts.json"
    rows = load_json(p, [])
    if not p.exists() and (analysis / "entries.csv").exists():
        import csv
        rows = [{k: r.get(k) or "" for k in ("repo", "method", "path", "file", "line")} for r in csv.DictReader(io.open(analysis / "entries.csv", encoding="utf-8-sig", errors="replace"))]
    out = []

    def at(x):
        f, _, n = str(x or "").rpartition(":")
        f = src.resolve(f) if f else ""
        return f"{f}:{n}" if f else ""
    for r in rows:
        f = src.resolve(str(r.get("file") or ""), str(r.get("repo") or ""))
        if f and str(r.get("path") or "") and not is_dev_path(str(r["file"]).replace(chr(92), "/")) and not is_test_file(f):      # 저장소 폴더의 이름이 demo 일 수 있다
            out.append({**r, "file": f, "line": int(r["line"]) if str(r.get("line") or "").isdigit() else 0, "at": at(r.get("at")),
                        "ways": [{**w, "at": at(w.get("at"))} for w in r.get("ways") or []], "off": [{**x, "at": at(x.get("at"))} for x in r.get("off") or []]})
    return out


def gate_packs(src: Src, entries: list, gm, lines: int) -> tuple:
    """B0 문 점검 묶음 → (묶음 목록, 넣지 못한 수, 물을 것이 없어 뺀 수)"""
    gs, left, quiet = gates.groups(gm, entries, lines, is_dev_path)
    return [{"file": g["file"], "start": g["start"], "end": g["end"], "name": f"<문: {g['title'].replace('`', '')}>", "kind": "B0", "nkind": 1, "rank": n, "shown": [], "gate": g, "gm": gm, "cost": g["cost"],
             "items": [{"kind": "B0", "file": g["file"], "line": g["start"], "cat": "AUTHZ", "skills": [], "why": g["title"]}]}
            for n, g in enumerate(gs)], left, quiet


SAME_MIN = 3                                            # 확인 함수 하나를 이만큼 넘게 함께 쓰면 한 번만 묻는다


def shared(src: Src, c: dict, rel: str) -> str:
    """주소들이 함께 쓰는 확인 함수에 지나갈 길이 남은 후보 → 그 자리와 까닭. 처리 함수 안에 적은 것이거나 다른 까닭이 더 있으면 따로 묻는다"""
    x = next((e for e in c.get("evidence") or [] if e.get("kind") == "ajar" and e.get("file")), None)
    if not x or sum(not str(f).startswith("같은 ") for f in c.get("flags") or []) != 1:
        return ""
    at = src.resolve(str(x["file"]).replace(chr(92), "/"), str(x.get("repo") or c.get("repo") or ""))
    s, e, _nm = src.around(rel, int(c.get("line") or 1)) if at == rel and src.lines(rel) else (0, -1, "")
    return "" if s <= int(x.get("line") or 0) <= e else f"{at}:{x.get('line')} {x.get('detail')}"


def merged(items: list) -> list:
    """같은 확인 함수에 걸린 후보는 앞선 하나만 남기고 나머지를 거기 딸린다 (with)"""
    by: dict = {}
    for it in items:
        if it.get("same"):
            by.setdefault(it["same"], []).append(it)
    gone = set()
    for its in by.values():
        if len(its) >= SAME_MIN:
            its.sort(key=lambda i: (i.get("rank", 0), i["file"], i["line"], str(i.get("key"))))
            its[0]["with"] = its[1:]
            gone |= {id(i) for i in its[1:]}
    if gone:
        STAGES.setdefault("A", {})["같은 확인 함수를 지나서 한 묶음으로 묻는 주소"] = len(gone)
    return [i for i in items if id(i) not in gone]


def collect(src: Src, analysis: Path, idx: dict, only: str = "", wide: bool = False, memory: bool = False) -> list:
    STAGES.clear()
    items = []

    lost = STAGES.setdefault("경로", {"분석 결과의 경로를 소스 폴더에서 못 찾음": 0, "경로를 맞춰 찾음": 0})

    def rel_of(c):
        raw = str(c.get("file") or "").replace("\\", "/")
        got = src.resolve(raw, str(c.get("repo") or ""))
        if raw and not got:
            lost["분석 결과의 경로를 소스 폴더에서 못 찾음"] += 1
        elif got != raw:
            lost["경로를 맞춰 찾음"] += 1
        return got

    cands = load_json(analysis / "candidates.json", [])
    cands = cands if isinstance(cands, list) else cands.get("candidates", [])
    low = load_json(analysis / "candidates_low.json", [])
    low = low if isinstance(low, list) else low.get("candidates", [])
    if only != "B":
        sa = STAGES.setdefault("A", {"후보": 0, "예제·테스트 폴더의 인가 검토(흐름 없음)": 0})
        for c in cands:
            sa["후보"] += 1
            # 값의 흐름 없이 '이 진입점에 인가가 있는가' 만 묻는 후보는 예제·샘플·테스트 스크립트에서는 물을 것이 없다 (흐름이 있는 후보는 남긴다)
            if not wide and "인가 검토" in str(c.get("title") or ""):
                f0 = str(c.get("file") or "").replace(chr(92), "/")
                if is_dev_path(f0) or is_test_file(f0):
                    sa["예제·테스트 폴더의 인가 검토(흐름 없음)"] += 1
                    continue
            if not wide and is_test_code(str(c.get("file") or "").replace(chr(92), "/")):
                sa["테스트 코드 파일의 후보"] = sa.get("테스트 코드 파일의 후보", 0) + 1
                continue                                    # 테스트 러너가 돌리는 파일은 제품에 실리지 않는다 (이름 규약이 분명한 것만)
            ev = next((e.get("detail", "") for e in c.get("evidence") or [] if e.get("kind") == "sink"), "") or \
                next((e.get("detail", "") for e in c.get("evidence") or []), "")
            flow = (c.get("cat") or c.get("type")) in FLOW_STEPS
            if flow:                                        # 값의 흐름이 아니라 빠진 확인을 묻는 후보: 무엇을 의심하는지를 적는다
                ev = " / ".join([str(c.get("title") or ev), *map(str, (c.get("flags") or [])[:4])])[:600]
            items.append({"kind": "A", "file": rel_of(c), "line": int(c.get("line") or 0), "cat": c.get("cat") or c.get("type") or "", "rule": (c.get("facts") or {}).get("rule") or "",
                          "key": c.get("key"), "skills": (SR.for_rule(idx, c) or SR.for_candidate(idx, c)[:2]) if flow else SR.for_candidate(idx, c)[:2], "title": str(c.get("title") or ""),
                          "spots": [(src.resolve(str(f).replace(chr(92), "/"), str(c.get("repo") or "")), int(n)) for f, n in [
                              *((e.get("file"), e.get("line")) for e in c.get("evidence") or [] if flow or e.get("kind") == "path:made"), *((c.get("facts") or {}).get("spots") or [])] if f and n],
                          "entry": entry_of(src, c), "rank": PRI.get(c.get("priority"), 3) * 1000 - min(999, int(c.get("score") or 0)),
                          "facts": facts_in(src, c) if (c.get("cat") or c.get("type")) in AUTHZ_CATS else None, "same": shared(src, c, rel_of(c)) if c.get("type") == "AUTHZ" else "",
                          "why": f"후보 {c.get('key')} [{c.get('cat') or c.get('type')}] {c.get('priority', '')} — {str(ev)[:600 if flow else 220]}"})
    if only == "A":
        return items
    have = {}
    for c in cands:                                        # find_sinks 가 '이미 후보인 줄' 을 빼는 데 쓰는 표도 맞춘 경로로 만든다
        f = src.resolve(str(c.get("file") or ""), str(c.get("repo") or "")) if isinstance(c, dict) else ""
        if f:
            have.setdefault(f, []).append(int(c.get("line") or 0))
    taken = {(i["file"], i["line"]) for i in items}
    calls = Calls(src)
    st = STAGES.setdefault("B1", {"목록": 0, "상수·바인딩으로만 만들어짐": 0, "호출자가 전부 고정값": 0, "출처 불명(뒤로 미룸)": 0, "외부·설정·매개변수에서 옴": 0})
    for n, r in enumerate(FS.scan(src.root, have)):       # scan 이 이미 바인딩 안 되는 자리를 앞에 둔다 — 그 순서를 지킨다
        st["목록"] += 1
        if r["cat"] in FS.FC.SKILLS:                        # 줄 모양으로 잡은 판단·설정 자리 — 검증 함수와 같은 절차로 본다
            st["판단·설정 자리"] = st.get("판단·설정 자리", 0) + 1
            items.append({"kind": "B2", "file": r["file"], "line": r["line"], "cat": r["cat"], "skills": r["skills"][:2], "rank": n,
                          "why": f"{r['where']} — `{r['piece']}`. 이 판단·설정이 빠뜨리는 경우가 있는지 본다."})
            continue
        verdict, note, info = refine_piece(src, r["file"], r["line"], r["piece"])
        if verdict == "external" and fixed_by_callers(calls, src, r["file"], r["line"], info):
            st["호출자가 전부 고정값"] += 1
            continue
        if verdict == "const":
            st["상수·바인딩으로만 만들어짐"] += 1
            continue
        if r["cat"] == "PROTO" and r["where"].startswith("새 객체") and verdict != "external" and "." not in r["piece"]:
            st["새 객체 쓰기인데 키가 밖에서 오는지 확인 안 됨"] = st.get("새 객체 쓰기인데 키가 밖에서 오는지 확인 안 됨", 0) + 1
            continue                                        # 한 단계 쓰기는 키가 외부에서 올 때만 의미가 있다
        st["외부·설정·매개변수에서 옴" if verdict == "external" else "출처 불명(뒤로 미룸)"] += 1
        items.append({"kind": "B1", "file": r["file"], "line": r["line"], "cat": r["cat"], "skills": r["skills"][:2],
                      "rank": n + (0 if verdict == "external" else 100000),
                      "why": f"{r['cat']} 자리({r['where']})에 `{r['piece']}` 를 끼워 넣음 — 분석기 후보에 없음. 출처: {note}. "
                             "이 값을 누가 바꿀 수 있는지 따라갈 것"})
    sv = STAGES.setdefault("B2", {"검증 함수 목록": 0})
    for r in FV.scan(src.root, idx):
        sv["검증 함수 목록"] += 1
        why, stub = ("", False) if wide else validator_shape(src, r["file"], r["line"])
        if why:
            sv[why] = sv.get(why, 0) + 1
            continue
        note = "**본문이 아무것도 검사하지 않고 통과시킨다** — 이 함수가 막아 준다고 믿고 부르는 곳이 있는지 볼 것" if stub else \
            "통과시키면 안 되는 입력이 통과하는지 볼 것"
        items.append({"kind": "B2", "file": r["file"], "line": r["line"], "cat": "VALIDATION", "skills": r["skills"][:2],
                      "why": f"검증·차단 판단 함수 `{r['name']}` — {note}"})
    drops = {}
    dp = analysis / "dropped.jsonl"
    if dp.exists():
        for ln in io.open(dp, encoding="utf-8", errors="replace"):
            try:
                d = json.loads(ln)
            except ValueError:
                continue
            if d.get("stage") != "trace" or d.get("cat") not in (HIGH + MEM_CATS if memory else HIGH) or not d.get("file"):
                continue
            f = rel_of(d)
            if not f:
                continue
            if d.get("cat") == "PATH" and not url_reader(str(d.get("code") or ""))                     and not (path_write(str(d.get("code") or "")) and uses_param(src, f, int(d.get("line") or 0))):
                b3s = STAGES.setdefault("B3", {})
                b3s["경로 자리인데 쓰기 동작이 아니거나 함수의 매개변수를 쓰지 않음"] = b3s.get("경로 자리인데 쓰기 동작이 아니거나 함수의 매개변수를 쓰지 않음", 0) + 1
                continue
            if d.get("cat") == "SQLI" and not any(w in str(d.get("code") or "").lower() for w in DB_WORDS):
                b3s = STAGES.setdefault("B3", {})
                b3s["SQL 자리라는데 줄에 DB 호출이 없음 (출력·문자열 쓰기)"] = b3s.get("SQL 자리라는데 줄에 DB 호출이 없음 (출력·문자열 쓰기)", 0) + 1
                continue
            not_sink = "" if wide else (not_a_sink(str(d.get("cat")), f, str(d.get("code") or ""))
                                        or php_closure_call(src, str(d.get("cat")), f, int(d.get("line") or 0), str(d.get("code") or "")))
            if not_sink:
                b3s = STAGES.setdefault("B3", {})
                b3s[not_sink] = b3s.get(not_sink, 0) + 1
                continue
            if in_dirs(f, FV.SKIP_DIR) or (f, int(d.get("line") or 0)) in taken:
                continue
            drops[(f, int(d.get("line") or 0), d.get("cat"))] = d
    for (f, line, cat), d in drops.items():
        items.append({"kind": "B3", "file": f, "line": line, "cat": cat, "skills": SR.by_key(idx, "cat", cat)[:2],
                      "rank": SEV.get(str(d.get("sev")).lower(), 2),
                      "why": f"분석기가 {cat} 위험 호출을 봤지만 외부 입력 경로를 못 찾아 뺌: `{str(d.get('code') or '')[:120]}` — "
                             "인자가 저장된 값·설정·다른 서버 응답·공개 API 인자에서 오는지 볼 것"})
    for c in (low if wide else []):                      # 저우선 후보는 요청했을 때만 (--wide): 4개 세트 2,413항목 중 이것만 닿는 정답 0
        if (c.get("cat") or c.get("type")) in ("AUTHZ", "AUTH") and str(c.get("fn")) == "<file>":
            continue                                     # 파일 하나가 진입점인 인가 후보는 수백 개씩 나온다
        items.append({"kind": "B4", "file": rel_of(c), "line": int(c.get("line") or 0), "cat": c.get("cat") or c.get("type") or "",
                      "key": c.get("key"), "skills": SR.for_candidate(idx, c)[:2], "rank": {"P1": 0, "P2": 1}.get(c.get("priority"), 2),
                      "why": f"저우선 후보 {c.get('key')} [{c.get('cat') or c.get('type')}] — {str(c.get('title') or '')[:160]}"})
    if memory:                                            # C/C++ 만. 묶음당 수익이 낮아 요청했을 때만 싣는다 (docs/HANDOFF.md §38)
        rows = FM.scan(src, all_files(src.root))
        STAGES["B6"] = {"메모리 모양이 있는 C/C++ 함수": len(rows), "실은 것": min(len(rows), MEM_TOP)}
        for n, x in enumerate(rows[:MEM_TOP]):
            note = ", ".join(f"{FM.LABEL[k]}({ln}행)" for ln, k in x["signals"][:5])
            items.append({"kind": "B6", "file": x["file"], "line": x["line"], "cat": "MEMORY", "skills": FM.skills(x["signals"]), "rank": n,
                          "why": f"메모리를 직접 다루는 함수 — {note}. 길이·개수가 어디서 오고 무엇이 그 범위를 막는지 볼 것"})
    if not wide:                                          # 표시 없는 함수까지 싣는 것은 요청했을 때만 (--wide)
        return items
    marked = set()
    for it in items:
        if it["file"] and src.lines(it["file"]):
            marked.add((it["file"], src.enclosing(it["file"], it["line"] or 1)[0]))
    entry = set()
    ep = analysis / "entries.csv"
    if ep.exists():
        import csv
        for row in csv.DictReader(io.open(ep, encoding="utf-8-sig", errors="replace")):
            if str(row.get("line") or "").isdigit() and int(row["line"]) > 1:
                entry.add((str(row.get("file") or "").replace("\\", "/"), int(row["line"])))
    for rel in all_files(src.root):
        if is_dev_path(rel) or is_test_file(rel) or trial(rel):
            continue
        ls = src.lines(rel)
        for s0, e0, nm in src.spans(rel):
            if e0 - s0 < 2:
                continue
            body = "\n".join(ls[s0 - 1:e0]).lower()
            groups = [g for g, toks in RISK.items() if any(t in body for t in toks)]
            low_nm = nm.lower()
            named = any(w in low_nm for w in NAME_WORDS)
            is_entry = any(f == rel and s0 <= n <= e0 for f, n in entry) if entry else False
            sc = min(len(groups), 3) + (2 if named else 0) + (3 if is_entry else 0)
            if sc < 2 and (rel, s0) in marked:            # 이미 다른 이유로 실린 함수에는 약한 신호를 덧붙이지 않는다
                continue
            cat = groups[0] if groups else "VALIDATION"
            items.append({"kind": "B5", "file": rel, "line": s0, "cat": cat, "skills": SR.by_key(idx, "cat", cat)[:1],
                          "rank": -sc * 10000 + min(9999, e0 - s0),
                          "why": "분석기·목록 어디에도 걸리지 않은 함수 — " + (", ".join(groups[:4]) + " 관련 동작을 한다" if groups else "이름이 검증·변환 함수다")
                                 + (" · 진입점" if is_entry else "") + ". 매개변수마다 어디서 오고 어디로 가는지, 무엇이 막는지 볼 것"})
    return items


DEV_DIR = frozenset((".github", "scripts", "hack", "ci", "benchmarks", "benchmark", "examples", "example", "docs", "demo", "demos",
                     "fixtures", "samples", "sample", "devtools", "e2e", "playground"))


TEST_END = ("_test", ".test", ".spec", "_spec", "tests", ".e2e", "_bench")
TEST_START = ("test_", "test-")
BUILD_FILE = ("conftest.py", "setup.py", "gulpfile.js", "gruntfile.js", "webpack.config.js", "noxfile.py", "fabfile.py", "tasks.py")


def is_test_file(rel: str) -> bool:
    """파일 이름이 테스트·빌드 스크립트인가 (`x_test.go`, `x.spec.ts`, `test_x.py`, `XTest.java`). 폴더 이름으로는 안 걸리는 것들."""
    base = rel.rsplit("/", 1)[-1]
    if base.lower().endswith((".jsp", ".jspx", ".php", ".asp", ".aspx", ".ashx")):      # 웹 페이지는 이름이 test_ 여도 주소로 열린다
        return is_test_code(rel)
    stem = base.rsplit(".", 1)[0]
    low = stem.lower()
    return low.endswith(TEST_END) or low.startswith(TEST_START) or stem.endswith("Test") or base.lower() in BUILD_FILE


TIMER_CALLS = ("setTimeout(", "setInterval(", "setImmediate(")
GO_HTTP_CALLS = (".Get(", ".Post(", ".Head(", ".PostForm(")
GO_CTX_FIRST = ("ctx", "context.")


def first_arg(code: str, at: int) -> str:
    """`code[at]` 가 여는 괄호 바로 다음일 때 첫 인자의 글 (최상위 쉼표나 닫는 괄호까지)."""
    depth, out = 0, []
    for ch in code[at:]:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif ch == "," and depth == 0:
            break
        out.append(ch)
    return "".join(out).strip()


def not_a_sink(cat: str, rel: str, code: str) -> str:
    """분석기가 위험 호출로 본 줄이 실제로는 그 동작이 아닌 경우의 이유 (아니면 ""). 문자열 로직.
    - Go `x.Get(ctx, …)`: net/http 의 Get/Post/Head 는 첫 인자가 URL 이다. 첫 인자가 context 면 저장소·RPC 클라이언트의 조회다.
    - JS `setTimeout(fn, ms)`: 문자열을 넘길 때만 코드 실행이다. 첫 인자에 따옴표·백틱이 없으면 함수를 넘기는 것이다."""
    if cat == "SSRF" and rel.endswith(".go"):
        for name in GO_HTTP_CALLS:
            i = code.find(name)
            if i != -1:
                fa = first_arg(code, i + len(name))
                if fa.startswith(GO_CTX_FIRST) or fa.endswith(".Context()"):
                    return "Go 조회 호출의 첫 인자가 context (HTTP 요청이 아님)"
    if cat == "CODE":
        for name in TIMER_CALLS:
            i = code.find(name)
            if i != -1:
                fa = first_arg(code, i + len(name))
                if fa and not any(q in fa for q in ("'", '"', "`")):
                    return "타이머에 문자열이 아니라 함수를 넘김 (코드 실행이 아님)"
    return ""


def php_closure_call(src: Src, cat: str, rel: str, line: int, code: str) -> str:
    """PHP 의 변수 호출 `$f(...)` 에서 `$f` 가 함수 값임이 코드에 적혀 있으면 이유를 돌려준다 (문자열 이름으로 부르는 호출이 아님).
    - 둘러싼 함수의 선언에 `Closure $f` 로 받음 (`callable` 은 문자열 이름도 받으므로 남긴다)
    - 같은 함수 안에서 `$f = function (...)` / `$f = fn (...)` 로 만듦"""
    if cat != "CODE" or not rel.endswith(".php"):
        return ""
    i = code.find("$")
    while i != -1:
        j = i + 1
        while j < len(code) and (code[j].isalnum() or code[j] == "_"):
            j += 1
        if j > i + 1 and code[j:].lstrip().startswith("(") and (i == 0 or code[i - 1] not in ">:$"):
            break
        i = code.find("$", j)
    if i == -1:
        return ""
    var = code[i:j]
    s0, e0, nm = src.enclosing(rel, line or 1)
    if nm.startswith("<"):
        return ""
    body = src.lines(rel)[s0 - 1:e0]
    head = " ".join(body[:12]).split("{")[0]
    for hint in ("Closure " + var, "Closure ..." + var):
        k = head.find(hint)
        if k != -1 and not (head[k + len(hint):k + len(hint) + 1].isalnum() or head[k + len(hint):k + len(hint) + 1] == "_"):
            return "PHP 변수 호출인데 그 변수는 Closure 로 받은 함수 값"
    for ln in body:
        t = ln.replace(" ", "")
        for made in (var + "=function", var + "=staticfunction", var + "=fn(", var + "=staticfn("):
            k = t.find(made)
            if k != -1 and (k == 0 or not (t[k - 1].isalnum() or t[k - 1] in "_>$")):
                return "PHP 변수 호출인데 그 변수는 같은 함수 안에서 만든 익명 함수"
    return ""


def is_test_code(rel: str) -> bool:
    """테스트 러너의 이름 규약에 맞는 파일인가 — `is_test_file` 보다 좁다 (`test-suggester.ts`, `proxyTest.js`, `design_spec.py` 는 제품 코드).
    `x_test.go` `x.test.ts` `x.spec.js` `x_spec.rb` `test_x.py` `x_test.py` `XTest.java` `XTest.php` `XTests.cs`"""
    base = rel.rsplit("/", 1)[-1]
    stem, _, ext = base.rpartition(".")
    low, ext = stem.lower(), ext.lower()
    if low.endswith((".test", ".spec", ".e2e", ".integ")) and ext in ("js", "ts", "jsx", "tsx", "mjs", "cjs", "mts", "cts"):
        return True
    if ext == "go":
        return low.endswith("_test")
    if ext == "py":
        return low.startswith("test_") or low.endswith("_test") or base == "conftest.py"
    if ext == "rb":
        return low.endswith(("_spec", "_test"))
    if ext in ("java", "kt", "php", "cs", "scala", "groovy"):
        return stem[:1].isupper() and stem.endswith(("Test", "Tests", "TestCase"))
    return False


def is_dev_path(rel: str) -> bool:
    """제품에 실려 나가지 않는 개발·빌드·예제 폴더인가. 여기 코드는 운영자 본인이 돌리는 것이라 외부 입력 경계가 없다.
    운영 소스의 패키지 이름(src/main/java/com/example/demo)과 웹 폴더에 든 페이지(WebContent/sample/x.jsp)는 폴더 뜻으로 보지 않는다."""
    return not DEV_DIR.isdisjoint(folders(rel)[1]) or "/tools/dev/" in "/" + rel.lower()


# 한 줄만 보면 판정되는 후보 — 함수 하나씩 묶음으로 만들지 않고 목록 묶음 하나에 LIST_SIZE 개씩 싣는다 (묶음 수 = AI 비용).
LIST_SIZE = 25
LIST_KINDS = {
    "SECRET": ("코드에 적힌 비밀값",
               ("하드코딩", "gitleaks", "generic-api-key", "비밀값", "시크릿"),
               ["줄마다 값이 **실제로 쓰이는 비밀값**인지 본다: 자리표시자(`changeme`, `xxx`, `<your-key>`, `example`), 빈 값, 환경변수를 읽는 줄, "
                "테스트·예제·문서용 값, 공개돼도 되는 값(공개 키, 클라이언트 ID)이면 아니다.",
                "실제 값이면 그 값이 무엇을 여는지(서명 키·DB 비밀번호·외부 서비스 토큰) 한 마디로 적는다."],
               "실제로 쓰이는 비밀값인 줄의 후보 key 를 `keys` 에 적는다. 하나라도 있으면 `TP`, 없으면 `FP`."),
    "RAWOUT": ("이스케이프 없이 내보내는 템플릿 줄",
               ("|safe", "{!! !!}", "{{{ }}}", "v-html", "html_safe", "dangerouslySetInnerHTML"),
               ["줄마다 내보내는 값이 무엇인지 적는다: 고정 문자열·번역문·서버가 만든 HTML(폼, 페이지 번호, CSRF 필드)·이미 정화한 값이면 아니다.",
                "사용자·다른 사용자·저장된 글·요청 값에서 오는 값이면, 같은 파일 안에서 그 값을 정화하는 줄이 있는지 찾는다. 줄만으로 알 수 없으면 파일을 연다."],
               "외부 값이 정화 없이 나가는 줄의 후보 key 를 `keys` 에 적는다. 하나라도 있으면 `TP`, 없으면 `FP`. 값의 출처를 끝내 못 찾은 줄은 `keys` 에 넣고 이유를 적는다."),
    "DOMSINK": ("페이지 안 스크립트가 값을 HTML·코드로 쓰는 줄",
                ("인라인 스크립트의 DOM sink",),
                ["줄마다 `innerHTML`·`document.write`·`eval` 에 들어가는 값, 또는 `location.hash`·`location.search` 에서 읽은 값이 가는 곳을 적는다.",
                 "그 값이 고정 문자열·숫자·코드가 만든 값뿐이면 아니다. 주소(`location`), 입력 칸, `postMessage`, 서버·다른 사용자가 준 데이터(응답 JSON, 파일 이름, 저장된 글)에서 "
                 "오면, 그 사이에 이스케이프·정화하는 줄이 있는지 찾는다. 붙인 줄만으로 알 수 없으면 파일을 연다."],
                "외부 값이 이스케이프 없이 HTML·코드로 쓰이는 줄의 후보 key 를 `keys` 에 적는다. 하나라도 있으면 `TP`, 없으면 `FP`. 값의 출처를 끝내 못 찾은 줄은 `keys` 에 넣고 이유를 적는다."),
}
LIST_CTX = {"DOMSINK": 4}       # 목록에서 줄 앞뒤로 붙이는 줄 수 (기본 1)


def list_kind(it: dict) -> str:
    if it["kind"] != "A":
        return ""
    t = it.get("title") or ""
    if it["cat"] == "CONFIG" and any(w in t for w in LIST_KINDS["SECRET"][1]):
        return "SECRET"
    if it["cat"] == "XSS" and any(w in t for w in LIST_KINDS["RAWOUT"][1]):
        return "RAWOUT"
    if it["cat"] == "XSS" and any(w in t for w in LIST_KINDS["DOMSINK"][1]):
        return "DOMSINK"
    return ""


def build(src: Src, items: list, max_a: int, budget: int, max_lines: int, batch_lines: int = 700, gm=None, doors: tuple = (), entries: tuple = ()) -> tuple:
    """gm: 문 지도(gates.GateMap). doors: 문 점검 묶음 (gate_packs). entries: 진입점 목록"""
    groups: dict = {}
    lists: dict = {}
    for it in merged(items):
        if not it["file"] or not src.lines(it["file"]):
            continue
        lk = list_kind(it)
        if lk:
            lists.setdefault(lk, []).append(it)
            continue
        if it["kind"] != "A" and (is_dev_path(it["file"]) or is_test_file(it["file"])):
            STAGES.setdefault("B", {}).setdefault("개발·예제 폴더라 뺌", 0)
            STAGES["B"]["개발·예제 폴더라 뺌"] += 1
            continue
        s, e, nm = (src.around if it["kind"] == "A" else src.enclosing)(it["file"], it["line"] or 1)
        if e - s + 1 > (2 * max_lines if it["kind"] == "A" else max_lines):   # 긴 함수·파일 수준: 자리 주변 창으로 나눠, 자리가 발췌 밖으로 밀려나지 않게 한다
            win = max(40, max_lines - 20)
            w0 = s + ((it["line"] or s) - s) // win * win
            s, e = max(s, w0 - 6), min(e, w0 + win + 6)
        g = groups.setdefault((it["file"], s), {"file": it["file"], "start": s, "end": e, "name": nm, "items": []})
        g["items"].append(it)
    packs = list(groups.values())
    for g in packs:
        g["kind"] = min((i["kind"] for i in g["items"]), key=lambda k: KIND_ORDER[k])
        g["rank"] = min(i.get("rank", 0) for i in g["items"] if i["kind"] == g["kind"])
        g["nkind"] = len({i["kind"] for i in g["items"]})
    for g in packs:
        for i in g["items"]:                                  # 진입점이 안 적힌 후보: 같은 함수에 있는 라우트에서 채운다
            if i["kind"] == "A" and i["cat"] in AUTHZ_CATS and not (i.get("entry") or {}).get("path"):
                near = [e for e in entries if e["file"] == g["file"] and g["start"] - 6 <= e["line"] <= g["end"]]
                e = min(near, key=lambda e: (e["line"] > i["line"], abs(e["line"] - i["line"])), default=None)
                if e:
                    i["entry"] = {"method": e["method"], "path": e["path"], "route": (e["file"], e["line"]), "via": ()}
        g["shown"] = excerpt_ranges(g, max_lines)
        g["judge"] = judges(src, g)
        g["cost"] = sum(b - a0 + 1 for a0, b in g["shown"])
    for lk, its in lists.items():
        its.sort(key=lambda i: (i.get("rank", 0), i["file"], i["line"]))
        for n in range(0, len(its), LIST_SIZE):
            chunk = its[n:n + LIST_SIZE]
            packs.append({"file": chunk[0]["file"], "start": chunk[0]["line"], "end": chunk[0]["line"], "name": f"<목록: {LIST_KINDS[lk][0]}>",
                          "items": chunk, "kind": "A", "rank": min(i.get("rank", 0) for i in chunk), "nkind": 1, "shown": [],
                          "cost": (2 * LIST_CTX.get(lk, 1) + 1) * len(chunk), "list": lk})
    # A 는 우선순위 순으로 max_a 까지. B 는 줄 예산을 종류별 몫으로 나눠 채우고, 남는 몫은 다른 종류가 쓴다.
    a = sorted((g for g in packs if g["kind"] == "A"), key=lambda g: (g["rank"], g["file"], g["start"]))
    # B1 은 find_sinks 의 순서(바인딩 안 되는 자리 먼저)를 지키고, 나머지는 이유가 여럿 겹친 함수를 먼저 싣는다
    rest = {k: sorted((g for g in packs if g["kind"] == k),
                      key=lambda g: (g["rank"], g["file"], g["start"]) if k == "B1" else (-g["nkind"], g["rank"], g["file"], g["start"]))
            for k in ("B1", "B2", "B3", "B4", "B5", "B6")}
    chosen = a[:max_a]
    share = {"B1": 0.25, "B2": 0.15, "B3": 0.12, "B4": 0.08, "B5": 0.40, "B6": 0.40}
    picked = {k: [] for k in rest}
    used = 0
    for k in ("B2", "B1", "B6", "B3", "B4", "B5"):               # 보안 판단을 내리는 함수는 수가 적고 놓친 것이 여기 몰려 있어 먼저, 넉넉히 싣는다
        lim, mine = budget * (0.5 if k == "B2" else share[k]), 0
        for g in rest[k]:
            if mine + g["cost"] > lim and picked[k]:
                break
            picked[k].append(g)
            mine += g["cost"]
        used += mine
    moved = True
    while moved and used < budget:                         # 남는 예산: 종류를 돌아가며 하나씩
        moved = False
        for k in ("B1", "B2", "B6", "B5", "B3", "B4"):
            if len(picked[k]) < len(rest[k]):
                g = rest[k][len(picked[k])]
                if used + g["cost"] <= budget:
                    picked[k].append(g)
                    used += g["cost"]
                    moved = True
    chosen += doors
    for k in ("B1", "B2", "B3", "B4", "B5", "B6"):
        chosen += picked[k]
    left = {"A": max(0, len(a) - max_a)}
    left.update({k: len(rest[k]) - len(picked[k]) for k in rest})
    batch, fill, last, here = 1, 0, "", set()
    for n, g in enumerate(chosen, 1):
        g["id"] = f"P{n:03d}"
        side = "A" if g["kind"] == "A" else "B"
        size = g["cost"] + 14 + len(g["items"])            # 머리말·이유·호출자·할 일까지 친 실제 분량
        it = next((i for i in g["items"] if i["kind"] == "A" and i["cat"] in AUTHZ_CATS), None) if gm and not g.get("list") else None
        if it:                                               # 인증·인가 후보: 그 요청이 지나는 문과 안내를 함께 싣는다
            e = it.get("entry") or {}
            req = gates.Request(gm, g["file"], g["start"], g["end"], e.get("method", ""), e.get("path", ""), e.get("route") or (), e.get("via") or ())
            if req:
                g["req"], g["door"] = req, req.sig()
        full, short = (g["req"].text().count("\n"), g["req"].text("P").count("\n")) if g.get("req") else (0, 0)
        if fill and (fill + size + (short if g.get("door") in here else full) > batch_lines or side != last):
            batch, fill, here = batch + 1, 40, set()         # 40: 앞머리의 절차와 점검 항목
        size += short if g.get("door") in here else full
        here.add(g.get("door"))
        g["batch"], fill, last = batch, fill + size, side
    return chosen, left


def excerpt_ranges(g: dict, max_lines: int) -> list:
    s, e = g["start"], g["end"]
    if e - s + 1 <= (2 * max_lines if g.get("kind") == "A" else max_lines):   # 분석기 후보의 함수는 두 배 길이까지 통째로 보인다
        return [(s, e)]
    focus = sorted({i["line"] for i in g["items"] if s <= i["line"] <= e}) or [s]
    half = max(8, (max_lines - 12) // (2 * min(len(focus), 4)))
    rs = [(s, min(e, s + 11))]
    for f in focus[:4]:
        rs.append((max(s, f - half), min(e, f + half)))
    rs.sort()
    out = [rs[0]]
    for a, b in rs[1:]:
        if a <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def callers(src: Src, files: list, packs: list) -> dict:
    want = {}
    for g in packs:
        nm = g["name"]
        if nm.startswith("<") or len(nm) < 4:
            continue
        want.setdefault(nm, []).append(g)
    out: dict = {g["id"]: [] for g in packs}
    if not want:
        return out
    for rel in files:
        ls = src.lines(rel)
        if not ls:
            continue
        text = "\n".join(ls)
        for nm, gs in want.items():
            if all(len(out[g["id"]]) >= 3 for g in gs) or (nm + "(") not in text:
                continue
            for i, line in enumerate(ls, 1):
                p = line.find(nm + "(")
                if p == -1 or (p > 0 and (line[p - 1].isalnum() or line[p - 1] == "_")) or FV.def_name(line, FV.EXT.get(os.path.splitext(rel)[1].lower(), "js")) == nm:
                    continue
                for g in gs:
                    if len(out[g["id"]]) < 3 and not (rel == g["file"] and g["start"] <= i <= g["end"]):
                        out[g["id"]].append((rel, i, line.strip()[:160]))
    return out


def section_brief(idx: dict, sid: str) -> str:
    keep = []
    for ln in L.section_text(idx, sid).split("\n"):
        if ln.startswith(("- **볼 것**", "- **AI 지시**", "- **오탐 구분**")):
            keep.append(ln)
    title = idx["sections"][sid]["title"]
    return f"**{sid}** — {title}\n" + "\n".join(keep)


def cards_of(g: dict, idx: dict) -> tuple:
    """묶음에 붙는 점검 항목(둘까지)과 그 유형. 후보의 분류가 여럿이면 유형도 여럿이다"""
    known = idx["sections"]
    told = [s for _s, _e, nm in g.get("judge") or () for s in FV.sections_of(nm, idx)]          # 판정을 맡은 함수의 이름이 무엇을 견주는지 더 정확히 말한다
    cards = list(dict.fromkeys(s for s in [*told[:1], *(x for i in g["items"] for x in i.get("skills") or []), *told[1:]] if s in known))[:2]
    first = [next((known[s]["type"] for s in i.get("skills") or [] if s in known), "") or L.type_for(idx, i["cat"]).get("id", "") for i in g["items"]]
    return cards, list(dict.fromkeys(x for x in [known[s]["type"] for s in cards] + first if x))[:4]


def front(idx: dict, refs: list, steps: bool = True) -> str:
    """이 묶음들이 쓰는 절차와 점검 항목을 한 번씩만 실은 앞머리. refs 는 index.json 의 묶음: ask(절차 이름) · types(유형) · cards(점검 항목)"""
    out, by = [], {t["id"]: t for t in idx["types"]}
    for n in dict.fromkeys(r["ask"] for r in refs if r.get("ask")) if steps else ():
        todo, rule = PROCS[n]
        out += [f"## 절차 `{n}`", *(f"{i}. {t}" for i, t in enumerate(todo, 1)), f"**결론 규칙** — {rule}", ""]
    cards = list(dict.fromkeys(c for r in refs for c in r.get("cards") or ()))
    kinds = list(dict.fromkeys(t for r in refs for t in r.get("types") or ()))
    out += ["## 점검 항목 (묶음이 이름으로 가리킨다)", ""] if kinds else []
    for k in kinds:
        t = by[k]
        out.append(f"### {t['title']} — {', '.join(t.get('cats') or [])}")
        out += [f"- **{name}**: {v}" for name, v in (("방어로 세지 않는다", t.get("not_defense")), ("방어로 센다", t.get("defense")), ("넣어 볼 값", TRY.get(k))) if v]
        out += [section_brief(idx, c) for c in cards if idx["sections"][c]["type"] == k] + [""]
    return "\n".join(out)


GUIDE = """# 검토 팩 사용법 (먼저 읽는다)

`batch_NN.md` 하나 = **앞머리**(이 파일에서 쓰는 `절차` 와 `점검 항목`) + **묶음**(`# P001 …`) 여러 개. 묶음 하나 = 함수 하나.
묶음 끝의 `할 일` 이 절차를 이름으로 가리킨다. **그 절차의 번호를 순서대로 하고, 번호마다 답을 적는다.** 건너뛰지 않는다. 저장소 전체를 훑지 않는다.
**같은 묶음은 누가 몇 번을 보아도 결론이 같아야 한다.** 결론은 느낌이 아니라 아래 `결론을 내는 법` 으로만 낸다.

**외부가 정할 수 있는 값**이란: 요청(경로·쿼리·본문·헤더·쿠키), 다른 서버의 응답, 처리 대상으로 받은 파일·아카이브·저장소의 **내용**,
DB·캐시에 저장됐다가 다시 읽히는 값, 다른 사용자가 바꿀 수 있는 설정, 라이브러리 공개 함수의 인자,
**AI 에이전트·MCP 도구가 받는 인자**(모델이 채우는 값이다 — 모델이 읽은 문서·웹 페이지·이슈에 든 지시로 남이 정할 수 있다. "사용자 본인이 준 값" 으로 닫지 않는다).
**아닌 것** — 이것이 출처면 문제가 아니다: 도구를 실행하는 사람이 명령줄에 직접 준 경로·옵션, 그 사람만 바꾸는 환경변수·설정 파일,
도구 자신의 설치 폴더, `.git` 폴더 안의 파일, 테스트·빌드·예제 스크립트, 코드에 적힌 상수.
또 **넘을 경계가 있어야** 문제다: 누구나 볼 수 있게 만든 공개 데이터를 인증 없이 읽는 것, 원래 하라고 만든 기능을 그대로 쓰는 것은 문제가 아니다.

인증·인가 묶음에는 `이 요청이 지나는 문`(게이트웨이·프록시·보안 설정·필터·가드의 코드)과 `문마다 확인할 것` 이 붙어 있다. 프레임워크가 "보통 어떻게 한다" 는 기억으로 답하지 않는다 —
붙어 있는 규칙에 그 요청의 메서드와 경로를 직접 대 본다. `B 문 점검` 묶음은 함수가 아니라 설정 하나를 보는 묶음이다.

규칙 5개:
1. 답은 줄 번호로 한다. "문제없어 보인다", "안전해 보인다" 는 답이 아니다. 막는 줄을 못 찾았으면 "없음" 이라고 적는다.
2. 발췌에 없는 것(값이 오는 곳, 불리는 함수 본문, 호출자)이 필요하면 묶음 머리에 적힌 파일을 열어 그 부분만 읽는다.
3. 아래는 방어가 아니다 — 이것을 이유로 닫지 않는다:
   - "신뢰된 출처다" (다른 서버 응답, 내려받은 파일, DB·설정에 저장된 값, 관리자가 넣은 값은 신뢰된 출처가 아니다)
   - "저장소 밖의 무언가가 막아 줄 것이다" (프록시, 외부 서비스, 호출하는 쪽)
   - "호출자가 없다" (라이브러리의 공개 함수는 호출자가 밖에 있다)
   - 검사가 있지만 결과를 쓰지 않는다 (만료 시각을 읽기만 함, 실패해도 `return` 없음, 값이 없으면 검사를 건너뜀)
4. **취약하다고 적기 전에 셋을 확인한다** (잘못된 보고의 대부분이 여기서 나온다):
   - 같은 경로인가: 출처 줄과 위험 줄이 **한 번의 실행**에서 이어지는가. 서로 다른 분기(`if`/`else`), 다른 플랫폼·빌드용 코드, 이름만 같은 다른 함수를 이어 붙이지 않았는가.
   - 그 호출이 정말 그 일을 하는가: 이 저장소가 정의한 함수면 본문을 열어 본다(이름이 `query`·`exec`·`render` 여도 안에서 바인딩·이스케이프할 수 있다).
   - 묶음에 적힌 `이 함수를 부르는 곳` 이 전부 저장소 안에 있고 **전부** 그 값을 막으면 닫는다(호출자별 줄 번호). 공개 함수·요청 처리기는 이렇게 닫지 않는다.
5. 공격자가 얻는 것을 `why` 에 한 문장으로 적는다(남의 데이터를 읽는다, 서버가 공격자가 고른 주소로 요청한다, 서비스를 멈춘다). **이것으로는 닫지 않는다.**
   "자기 자신에게만 닿는다"·"문서에 적힌 기능이다"·"이미 권한이 있다" 로 `OK`·`FP` 를 내지 말고, 그 사정과 필요한 권한을 `why` 에 적은 채 아래대로 결론을 낸다
   (서버가 대신 요청·쓰기·실행을 해 준다는 것 자체가 얻는 것일 수 있다).

""" + settle.JUDGED.format(safe="`FP` (B 묶음은 `OK`)", vuln="`TP` (B 묶음은 `FINDING`)") + """
절차의 `결론 규칙` 은 무엇을 멈추는 줄로 볼지 정한 것이다. 표와 함께 본다. 적은 것과 결론이 어긋나면 도구가 되묻는다.

""" + settle.ASIDE + """
## 답 — 이 폴더에 `answers_NN.json` (NN = 받은 batch 번호). 묶음마다 한 항목, 빠짐없이.

```json
{"model": "너의 모델 이름",
 "packets": [
  {"packet": "P001", "steps": {"1": "…", "2": "224행, 226행", "3": "없음", "4": "…"},
   "attack": "로그인한 회원이 GET /orders?sort=(select …) 을 보내 남의 주문을 읽는다", "stop": "없음", "need": "없음",
   "verdict": "TP", "keys": {"a313166ff3ed": "TP", "2c4a9e7c6ba4": "FP"},
   "finding": {"summary": "쉬운 말 두세 문장", "file": "…", "line": 280, "category": "SQLI", "input": "통과하는 구체적 입력", "why": "자세한 설명",
               "locations": [{"file": "…", "line": 280, "what": "그 자리가 하는 일"}], "access": {"menu": "", "url": "", "action": ""}, "request": "POST /… HTTP/1.1\\nHost: {{HOST}}\\n…"},
   "extra": [{"file": "src/hook.ts", "line": 314, "category": "SSRF", "what": "저장된 주소로 열쇠를 실어 보내는데 주소를 막는 줄이 없다"}]}
]}
```

`verdict` 에는 낱말 하나만 적는다: A 묶음은 `TP`·`FP`·`UNSURE` 중 하나, B 묶음은 `FINDING`·`OK`·`UNSURE` 중 하나.
`keys` 는 A 묶음에만 있다. **후보마다** 결론을 적고, 하나라도 `TP` 면 묶음의 `verdict` 도 `TP` 다(세 칸은 그 후보의 것을 적는다). 목록 묶음은 문제인 줄의 key 만 목록으로 적는다.
`finding` 은 verdict 가 TP·FINDING 일 때만 쓴다. 웹 검색·git 기록 조회는 하지 않는다. 아무것도 수정·실행하지 않는다.

""" + plain.RULES


IDENT_SLOT = ("ORDER BY", "GROUP BY", "LIMIT", "OFFSET", "FROM", "JOIN", "TABLE", "INTO", "UPDATE", "SELECT", "SET", "BY")
# 유형(skills/types/*.md)마다 넣어 볼 값
TRY = {
    "ssrf": "`http://127.0.0.1`, `http://[::1]`, `http://[::ffff:127.0.0.1]`, `http://[fd00::1]`, `http://2130706433`, `http://0x7f.1`, `http://169.254.169.254`, `http://100.64.0.1`, "
            "`http://allowed.com@evil.com`, `http://evil.com#allowed.com`, `//evil.com`, 끝에 점이 붙은 호스트, 대문자 스킴, 내부로 풀리는 도메인 이름, 리다이렉트로 내부로 보내는 주소",
    "redirect": "`//evil.com`, `/" + chr(92) + "evil.com`, `https:evil.com`, 앞에 공백·탭·줄바꿈을 붙인 값, `/%2f%2fevil.com`, `javascript:` 주소",
    "path": "`../../etc/passwd`, `..%2fx`, `%2e%2e/x`, `..` 뒤에 역슬래시, 절대 경로(`/etc/passwd`, `C:" + chr(92) + chr(92) + "x`), 끝에 `/` 를 붙인 값, 대소문자만 다른 이름, "
            "기준 폴더와 접두어만 같은 이웃 폴더(`/base-evil`), 기준 폴더 옵션을 주지 않은 호출",
    "xss": "`<img src=x onerror=alert(1)>`, `\"><script>`, 대소문자를 섞은 태그, 닫지 않은 태그, `javascript:` 주소와 `&#x6a;avascript:`·`&colon;` 같은 엔티티로 쓴 것, 속성값 안의 따옴표, "
           "`</script>` 가 든 문자열, DTD 엔티티, SVG·MathML 안의 태그",
    "sqli": "작은따옴표, 역슬래시 뒤의 따옴표, 큰따옴표·백틱, 줄바꿈과 주석 기호, 멀티바이트 문자셋에서 둘째 바이트가 역슬래시인 글자, 식별자 자리의 공백·쉼표·괄호",
    "cmdi": "`; id`, `$(id)`, `| id`, 백틱, 줄바꿈, 따옴표 자신, 역슬래시, 공백이 든 값, `-` 로 시작하는 값(옵션으로 읽힘), 다른 인코딩으로 읽으면 따옴표가 되는 바이트",
    "code": "다른 모듈·클래스 이름(`os`, `subprocess`), 점이 든 이름, `{{ ''.__class__.__mro__ }}` 처럼 **밖의 것에 닿는** 식",
    "deser": "클래스 이름·`__type__` 이 든 입력, 허용한 타입의 하위 타입·인터페이스, 배열·제네릭 안에 든 타입, 허용 목록에 없는 흔한 기반 타입(`Object`, `Serializable`, `Comparable`), 중첩된 컨테이너",
    "authn": "빈 값, 값이 아예 없는 요청, 문자열 대신 객체·배열, 만료된 값, 다른 대상·다른 사용자에게 발급된 값을 다시 냄, 서명만 지운 값, 알고리즘을 `none` 으로 바꾼 값",
    "authz": "남의 식별자, 식별자 없이 보낸 요청, 다른 조직·테넌트의 식별자, 대소문자·끝 슬래시만 다른 경로, 역할 값을 요청 본문에 직접 넣음",
    "validation": "빈 값, 아주 긴 값, 앞뒤 공백·줄바꿈, 대소문자만 다른 값, 인코딩한 값(`%2e`, `%2F`), 문자열 대신 배열·객체, 목록의 첫·마지막·바로 바깥 값",
    "config": "`null` 출처, 허용 출처를 접두어·접미어로만 포함한 출처(`allowed.com.evil.com`, `evilallowed.com`), 헤더가 없는 요청",
    "xxe": "외부 엔티티 선언, 매개변수 엔티티, XInclude, 외부 DTD, 외부 스키마 위치",
}
SWEEP = "이 코드에서 외부 값이 닿는 **다른 위험 동작**을 훑어, 막는 줄이 없는 것만 `extra` 에 적는다(무엇을 찾는지는 안내의 목록). 없으면 \"없음\"."


# 값이 어디로 흘러가는지가 아니라 '무엇을 확인하지 않는가' 를 묻는 분류: (할 일, 결론 규칙). '그 줄' 은 묶음의 `할 일` 에 적힌 후보의 줄
FLOW_STEPS = {
    "PAY": ([
        "그 줄이 바꾸는 것(주문 상태·잔액·지급·환불·로그인·열쇠)을 적고, 그 줄에 이르기까지 지나는 조건을 위에서부터 **모두** 줄 번호로 적는다.",
        "조건과 셈에 쓰이는 값마다 출처를 적는다: 요청이 보낸 값 / 서버에 저장된 값 / 결제사·체인에 물어 받은 값 / 서명이 확인된 본문.",
        "넷을 각각 줄 번호로 답한다. 없으면 \"없음\": (가) 돈을 받았다는 것(또는 이 사람의 지갑이라는 것)을 **서버가 스스로** 확인하는 줄 (나) 그것이 **이 주문·이 사용자**의 것인지 견주는 줄 (다) 금액·통화·수량이 맞고 0 보다 큰지 보는 줄 (라) 이미 처리한 것인지 보는 줄. 이 기능과 상관없는 항목은 \"해당 없음\" 과 까닭.",
        "확인이 **건너뛰어지는 경우**를 적는다: 서명·비밀값·설정이 비었을 때, 확인 함수가 거짓만 돌려주고 멈추지 않을 때, 모르는 상태 값이 왔을 때.",
        "공격 요청 하나를 정한다(값까지 적는다). 위에서부터 한 줄씩 따라가며 거절되는 줄 번호를 적는다. 끝까지 가면 얻는 것(공짜 주문, 늘어난 잔액, 남의 계정)을 적는다."],
        "5번이 끝까지 가고 얻는 것이 있으면 `TP`. 3번에서 이 기능에 필요한 것이 모두 줄 번호로 있고 4번에서 건너뛰어지지 않으면 `FP`(막는 줄 번호를 why 에). "
        "확인이 다른 서비스나 미들웨어에 있다는 근거는 보이는데 본문을 찾지 못했으면 `UNSURE`(이름을 why 에). 확인이 아예 보이지 않는 것은 `UNSURE` 가 아니라 \"없음\" 이다."),
    "CONTRACT": ([
        "그 줄이 든 함수를 밖에서 부를 수 있는지(external·public, 또는 그런 함수가 부르는 내부 함수) 적고, 붙은 modifier 는 **본문을 열어** 무엇을 견주는지 줄 번호로 적는다. 이름으로 짐작하지 않는다.",
        "부르는 사람이 정하는 값(인자, `msg.value`, `msg.sender`)과 계약이 적어 둔 값(상태 변수)을 갈라 적는다.",
        "그 줄에 이르기 전의 확인을 모두 적고 종류를 붙인다: 누구인지(`msg.sender` 와 권한 비교) / 제 몫인지 / 한 번만인지 / 서명인지 / 금액인지 / 자물쇠.",
        "돈·토큰을 보내거나 다른 계약을 부르는 줄과, 잔액·한도·사용 표시를 고치는 줄의 **순서**를 줄 번호로 적는다. `pragma` 판(0.8 미만인지)과 `unchecked` 도 적는다.",
        "공격 거래를 순서대로 적는다: 누가(보통 지갑·공격 계약) 어떤 값으로 어떤 함수를 부르는가. 줄마다 되돌려지는(revert) 곳이 있으면 줄 번호. 끝까지 가면 얻는 것(돈·토큰·주인 자리·멈춤)을 적는다."],
        "5번이 끝까지 가고 얻는 것이나 남에게 주는 피해가 있으면 `TP`. 3번의 확인이나 4번의 순서가 막으면 `FP`(막는 줄 번호를 why 에). "
        "부르는 상대 계약의 코드가 저장소에 없어 끝내 모르면 `UNSURE`. 시험·공격 예제 계약이면 `FP`(그 근거를 why 에)."),
    "LLM": ([
        "그 줄의 기능에 **누가 닿는지** 적는다: 같은 컴퓨터의 사용자뿐 / 브라우저로 연 아무 웹 쪽 / 같은 네트워크 / 인터넷의 누구나 / 로그인한 사용자. 여는 주소와 인증을 줄 번호로 적는다.",
        "모델에게 들어가는 글의 출처(대화 상대, 웹 쪽·문서·메일, 다른 도구의 결과)와, 모델의 답이나 도구의 인자가 닿는 곳(코드·명령·SQL·파일·주소·화면)을 적는다.",
        "막는 줄을 적는다: 인증 / Host·Origin 확인 / 정해진 목록과 견줌 / 사람이 내용을 보고 승인 / 프로세스 밖의 격리. 없으면 \"없음\". 지시문에 적은 금지, 도구 설명의 주의 문구, 스키마의 타입은 막는 것이 아니다.",
        "그 막는 줄이 **꺼지거나 건너뛰어지는 설정**(기본값 포함)이 있는지 적는다.",
        "공격을 하나 정해 따라간다: 보낼 요청이나 모델이 읽을 글 한 줄, 거절되는 줄 번호, 끝까지 가면 얻는 것(명령 실행, 열쇠, 남의 대화, 비용)."],
        "5번이 끝까지 가면 `TP`. 3번이 막고 4번에서 꺼지지 않으면 `FP`(막는 줄 번호를 why 에). 켜고 끄는 것이 운영 설정이고 기본값이 안전하면 `UNSURE` — 무엇을 확인해야 하는지 적는다."),
    "GUARD": ([
        "그 줄의 확인이 **막으려는 것**을 한 문장으로 적고, 그 확인이 보는 값마다 누가 정하는지 적는다: 보내는 쪽(머리글·본문·주소·세션 번호) / 서버가 저장한 값 / 접속한 소켓의 주소 / 설정.",
        "확인을 **지나가는 경우**를 모두 적는다: 값이 비었을 때 / 알아보지 못하는 모양일 때 / 목록에 없을 때 / 설정이 꺼졌을 때(기본값을 줄 번호로) / 이 컴퓨터에서 온 것으로 볼 때.",
        "2번의 경우마다 그 뒤의 일이 **그대로 되는지** 줄을 따라가 적는다. 뒤에 다른 확인이 있으면 줄 번호와, 그 확인이 꼭 거치는 것인지(설정했을 때만인지) 적는다. 없으면 \"없음\".",
        "서버가 어디에서 닿는지 적는다: 여는 주소(`127.0.0.1` / `0.0.0.0`) / 앞단의 프록시가 그 머리글을 지우거나 다시 적는지. 저장소에 없으면 \"보이지 않음\".",
        "지나가는 요청(또는 명령) 하나를 값까지 적고 위에서부터 따라가며 거절되는 줄 번호를 적는다. 끝까지 가면 얻는 것을 적는다."],
        "5번이 끝까지 가고 얻는 것이 있으면 `TP`. 3번에 꼭 거치는 다른 확인이 있거나, 값을 보내는 쪽이 정할 수 없으면 `FP`(그 줄 번호를 why 에). "
        "서버가 이 컴퓨터에만 열리고 그것을 바꿀 설정도 없으면 `FP`. 앞단이 머리글을 다시 적는지에 달렸는데 설정이 저장소에 없으면 `UNSURE` — 무엇을 확인해야 하는지 적는다."),
    "ABUSE": ([
        "그 줄의 기능이 부를 때마다 일으키는 일(발송·지급·차감·참여·조회·비용)을 적고, 그 일을 하는 줄 번호를 적는다.",
        "횟수를 막는 것을 **서버 쪽에서** 모두 찾아 줄 번호로 적는다: 요청 제한 미들웨어 / 횟수를 세고 견주는 줄 / 다시 보내기 대기 시간 / 캡차 / 유일 조건·조건부 갱신·행 잠금. 없으면 \"없음\".",
        "막는 것마다 **무엇을 기준으로 세는지** 적는다(수신자·계정·세션·IP·머리글). 그 기준을 바꿔 보내면(새 세션, `X-Forwarded-For`, 다른 수신자) 처음부터 다시 세는지 답한다.",
        "같은 요청을 1분에 30번 **이어서** 보냈을 때와 30개를 **한꺼번에** 보냈을 때, 1번의 일이 각각 몇 번 일어나는지 줄을 따라가며 적는다.",
        "피해를 보는 사람과 정도를 적는다: 고객(문자 폭탄·계정 잠김) / 회사(비용·혜택 중복) / 없음."],
        "4번에서 정해진 횟수(보통 1번이나 서버가 둔 한도)보다 많이 일어나고 5번이 \"없음\" 이 아니면 `TP`. 2번의 줄이 막고 3번으로 피할 수 없으면 `FP`(그 줄 번호를 why 에). "
        "제한이 게이트웨이에 있다는 근거는 있는데 설정이 저장소에 없으면 `UNSURE`."),
    "RACE": ([
        "그 줄에서 **읽거나 확인하는 줄**과 그 결과로 **바꾸는 줄**을 짝지어 적는다.",
        "그 사이를 막는 것을 적는다: 행 잠금(`FOR UPDATE`·`select_for_update`) / 분산 락 / 유일 조건 / 조건부 갱신과 바뀐 행 수 확인 / 한 프로세스 안의 잠금. 없으면 \"없음\". 트랜잭션만 걸린 것, DB 가 셈하는 증감(`decrement`)만 있는 것은 막는 것이 아니다. 서버가 여러 대면 프로세스 안의 잠금도 막지 못한다. "
        "잠금이 있으면 **확인할 값을 읽는 줄보다 앞인지**, **그 값이 든 기록을 잠그는지**(주문만 잠그고 지갑의 잔액을 보면 막지 못한다) 적는다.",
        "두 요청이 확인 줄을 나란히 지난 뒤의 일을 순서대로 적고, 마지막에 저장되는 값을 계산한다.",
        "그 결과로 누가 무엇을 얻는지 적는다(혜택 두 번, 잔액보다 많은 출금, 재고 초과 판매). 통계·화면 값이 조금 틀리는 것뿐이면 그렇게 적는다."],
        "2번이 \"없음\" 이고 4번에 얻는 것이 있으면 `TP`. 2번의 줄이 막으면 `FP`(줄 번호를 why 에). 얻는 것이 없고 값만 조금 틀리면 `FP`(까닭을 why 에). 유일 조건이 스키마에 있는지 이 저장소에서 확인하지 못했으면 `UNSURE`."),
    "STATE": ([
        "이 기능이 몇 단계짜리 일 가운데 어디인지 적는다(본인 확인 → 변경, 주문 → 결제 → 완료). 앞 단계의 진입점도 파일을 찾아 적는다.",
        "앞 단계가 **끝났다는 것을 서버가 어디에 적어 두는지**(세션·DB·서명된 토큰)와, 그 줄이 그것을 보는 줄 번호를 적는다. 요청이 보낸 값·머리글·숨은 입력란으로 판단하면 그렇게 적는다. 보는 줄이 없으면 \"없음\".",
        "앞 단계의 결과가 **이 요청의 대상**(계정·전화번호·주문)과 묶여 있는지 적는다: 내 번호로 인증하고 남의 계정에 쓸 수 있는가.",
        "앞 단계의 표시가 쓰인 뒤 지워지는지, 얼마나 오래 남는지 적는다.",
        "앞 단계를 건너뛰고 이 진입점을 바로 부르는 요청 하나를 정해 줄을 따라가며 거절되는 줄 번호를 적는다."],
        "5번이 끝까지 가거나 3번에서 남의 것에 쓸 수 있으면 `TP`. 2번이 서버가 적어 둔 것을 보고 3번이 묶여 있으면 `FP`(줄 번호를 why 에). 앞 단계의 코드를 이 저장소에서 찾지 못했으면 `UNSURE`."),
}
FLOW_STEPS |= {"STATE_SKIP": FLOW_STEPS["STATE"], "STATE_FLOW": FLOW_STEPS["STATE"], "CLIENT_STATE": FLOW_STEPS["STATE"]}
FLOW_STEPS["MOBILE"] = ([
    "그 줄이 하는 일과, 이 코드가 앱에서 실제로 쓰이는지(부르는 곳, 화면, 배포판에서도 도는지)를 줄 번호로 적는다. 외부 도구의 코드면 그렇게 적는다.",
    "이 줄이 다루는 값이 **무엇인지** 값이 만들어지는 줄까지 따라가 적는다: 로그인 토큰 / 비밀번호 · 잠금 번호 / 개인정보 / 서버 주소 / 비밀이 아닌 것.",
    "공격하는 사람을 하나 고른다: 같은 기기의 다른 앱 / 링크나 웹 페이지로 말을 거는 사람 / 같은 와이파이 / 기기를 주운 사람 / 루팅한 기기 / 앱을 풀어 본 사람. 그 사람이 할 일을 순서대로 적는다.",
    "그것을 막는 줄을 적는다: 보관소의 열쇠 / 서버의 확인 / 권한 · 비공개 설정 / 주소 견줌. 없으면 \"없음\".",
    "끝까지 가면 얻는 것을 적는다: 남의 계정 / 저장한 비밀 / 앱의 기능 실행 / 서버의 위치 같은 정보뿐."],
    "4번이 \"없음\" 이고 5번에 남의 계정 · 비밀 · 기능 실행이 있으면 `TP`. 4번의 줄이 막거나 2번이 비밀이 아니면 `FP`(그 줄 번호를 why 에). 서버가 다시 확인하는지에 달렸으면 `UNSURE` — 무엇을 확인해야 하는지 적는다.")
_KEYS = ([
    "그 줄이 암호에 넘기는 값의 구실을 적는다: 열쇠 / IV · nonce / 솔트 / 되풀이 횟수 / 난수의 씨앗.",
    "그 값이 **처음 생기는 줄**까지 거슬러 올라가 줄마다 적는다. 길이 여럿이면(부르는 곳이 여러 군데) 길마다 적는다. 끝을 하나 고른다: 기기 보관소 / 서버가 내려줌 / 앱에 적힌 글자 · 숫자 · 리소스 / 기기 번호 · 전화번호 / 사용자가 넣은 비밀번호 / 부를 때마다 새로 만든 난수.",
    "이 암호로 **지키는 값**을 이름으로 모두 적는다(토큰 · 비밀번호 · 잠금 번호 · 개인정보 · 통신 본문). 후보에 \"이 방법으로 지켜 저장하는 값\" 이 있으면 그 줄을 열어 확인한다.",
    "암호문이 어디에 놓이는지 적는다: 설정 파일 / 데이터베이스 / 통신 / 메모리에서만.",
    "앱을 풀어 본 사람이 암호문을 얻었다고 놓고, 무엇을 알아내 무엇을 하는지 적는다."],
    "2번의 끝이 앱에 적힌 값이나 기기 번호이고 3번에 비밀이 있으면 `TP`. 열쇠는 안전한데 IV · 솔트 · 횟수가 약하면, 같은 열쇠로 여러 값을 암호화하거나 비밀번호를 맞혀 볼 수 있을 때 `TP`. "
    "2번의 끝이 보관소 · 서버 · 새 난수거나 3번에 비밀이 없으면 `FP`(그 줄 번호를 why 에). 열쇠를 네이티브 라이브러리가 만들면 `UNSURE`.")
_LOCKS = ([
    "그 줄에서 묻는 것(지문 · 얼굴 · PIN · 비밀번호)과, 맞았을 때 **실행되는 줄**을 차례로 적는다.",
    "맞는지 정하는 곳을 고른다: 기기 보관소의 열쇠가 풀림 / 서버가 답함 / 앱이 저장하거나 적어 둔 값과 견줌 / 성공 신호만 받음.",
    "인증 결과의 암호 객체를 쓰는 줄(`getCryptoObject` → `doFinal` · `sign`)과 그 열쇠를 만든 줄의 `setUserAuthenticationRequired(true)` 를 찾아 적는다. iOS 는 `SecAccessControl` 이 걸린 키체인 값을 읽는 줄. 없으면 \"없음\".",
    "틀렸을 때를 적는다: 몇 번까지 되는지, 횟수가 어디에 있는지, 넘기면 무엇을 하는지.",
    "성공 함수를 바로 부르거나 비교를 참으로 바꿨을 때 열리는 것을 적는다: 화면만 / 저장한 토큰 / 출금 같은 기능. 서버가 그 뒤에 다시 확인하는 요청이 있으면 줄 번호."],
    "2번이 앱 혼자 정하는 것이고 3번이 \"없음\" 이고 5번에 토큰이나 기능이 있으면 `TP`. 3번의 줄이 값을 풀거나 서명하고 그 결과가 없으면 진행되지 않으면 `FP`(그 줄 번호를 why 에). "
    "비밀번호를 두 번 넣어 서로 견주는 것이면 `FP`. 서버가 다시 확인하는지 이 코드로 알 수 없으면 `UNSURE`.")
_KEPT = ([
    "그 줄이 내보내거나 저장하는 값을 만드는 줄까지 따라가 **무엇인지** 적는다: 로그인 토큰 / 비밀번호 · 잠금 번호 · 열쇠 / 개인정보 / 푸시 번호 · 만료 시각 · 화면 설정처럼 비밀이 아닌 것.",
    "넣기 직전의 값이 그대로인지 암호문인지 적는다. 암호문이면 어떤 함수를 거쳤고 그 **열쇠가 어디서 오는지** 적는다.",
    "놓이는 곳을 적는다: 앱 전용 파일 / 외부 저장소 / 키체인(접근 조건) / 로그 / 알림 / 클립보드 / 문자. 배포판에서도 도는지 적는다.",
    "누가 읽을 수 있는지 하나씩 답한다: 다른 앱 / 기기를 주운 사람 / 백업을 얻은 사람 / 루팅한 기기.",
    "읽은 사람이 할 수 있는 일을 적고, 로그아웃할 때 지우는 줄이 있으면 줄 번호를 적는다."],
    "1번이 비밀이고 2번이 그대로이거나 앱에 적힌 열쇠로 암호화했고 4번에 읽을 사람이 있으면 `TP`. 1번이 비밀이 아니거나, 2번이 보관소의 열쇠를 쓰거나, 배포판에서 돌지 않으면 `FP`(그 줄 번호를 why 에).")
_PAGES = ([
    "이 웹뷰가 **여는 주소**의 출처를 모두 적는다: 앱에 적힌 주소 / 서버가 내려준 주소 / 딥링크 · 다른 화면이 넘긴 값. 그 줄의 코드가 어느 웹뷰에 붙는지 줄 번호로 적는다.",
    "페이지가 다른 사이트로 옮겨 갈 때 도는 줄(`shouldOverrideUrlLoading` · `decidePolicyFor`)을 열어, 모르는 주소를 웹뷰 안에 그대로 여는지 답한다. 그 함수가 없으면 \"어디로든 옮겨 간다\".",
    "내준 기능이나 권한마다 하는 일을 적는다: 토큰을 돌려줌 / 파일 · 화면 · 결제 · 연락처 / 화면을 닫는 정도.",
    "실행하기 전에 **지금 열린 페이지의 호스트**를 정해 둔 값과 견주는 줄을 적는다. 주소를 읽기만 하는 줄은 아니다. 없으면 \"없음\".",
    "남의 페이지를 띄우는 길 하나를 정하고(링크 한 줄, 페이지 안의 이동, 끼워 넣은 스크립트), 그 페이지가 부를 스크립트 한 줄과 얻는 것을 적는다."],
    "5번이 끝까지 가고 얻는 것이 있으면 `TP`. 4번의 줄이 막거나, 1번이 앱에 적힌 주소이고 2번이 다른 사이트를 막으면 `FP`(그 줄 번호를 why 에). 3번이 화면을 닫는 정도면 `FP`. 여는 주소를 서버가 내려주고 그 내용을 누가 정하는지 모르면 `UNSURE`.")
_WIRES = ([
    "그 줄의 설정이 확인하지 않는 것을 적는다: 인증서를 누가 발급했는지 / 서버의 이름 / 웹뷰의 오류.",
    "그 설정을 쓰는 연결을 찾아, 그 연결로 보내는 요청(로그인 · 토큰이 실린 요청 · 이미지)을 줄 번호로 적는다.",
    "배포판에서도 도는지 적는다: 디버그 조건(`BuildConfig.DEBUG`) · 빌드 갈래 · 시험용 클래스. 없으면 \"늘 돈다\".",
    "오류를 던지거나 연결을 끊는 길이 하나라도 있으면 그 조건과 줄 번호를 적는다.",
    "같은 와이파이에서 가짜 인증서를 내민 사람이 읽거나 바꿀 수 있는 것을 적는다."],
    "2번에 로그인이나 토큰이 있고 3번이 \"늘 돈다\" 이고 4번이 막지 않으면 `TP`. 디버그에서만 돌거나 4번이 막으면 `FP`(그 줄 번호를 why 에). 그 설정을 쓰는 연결이 하나도 없으면 `FP`.")
FLOW_STEPS |= {f"mobile/{r}": s for s, rs in ((_KEYS, ("key-fixed", "key-device", "key-plain", "iv-fixed", "kdf-weak", "key-short", "seed-fixed")), (_LOCKS, ("bio-bool", "bio-key-free", "bio-weak", "pin-local", "secret-local")),
                                              (_KEPT, ("store-plain", "store-shared", "file-open", "keychain-open", "leak-log", "leak-notify", "leak-clip")), (_PAGES, ("bridge-power", "web-grant", "web-file")), (_WIRES, ("tls-any", "tls-host")))
               for r in rs}
# 같은 분류라도 물을 것이 다른 규칙은 '분류/규칙' 이름으로 따로 적는다
FLOW_STEPS |= {
    "state/confirm": ([
        "그 줄의 인자가 참일 때 실행되는 일을 적는다(받는 사람·금액·지우는 것). 되돌릴 수 있는지도 적는다.",
        "그 인자를 채우는 쪽을 적는다: 도구를 부르는 모델 / 사람이 누르는 화면. 도구 설명과 인자 목록이 있는 줄 번호를 적는다.",
        "**사람이** 확인했다는 것을 서버가 아는 줄을 적는다: 승인 화면이 저장한 기록 / 서버가 만들어 화면으로만 보낸 확인 번호 / 도구를 부르기 전에 프로그램이 묻는 설정. 도구 설명에 \"먼저 물어보라\"고 적은 것은 아니다. 없으면 \"없음\".",
        "모델이 처음부터 그 인자를 참으로 채워 한 번만 불렀을 때를 줄을 따라가며 적고, 막히는 줄 번호를 적는다.",
        "모델이 읽는 바깥 글(메일·문서·웹 문서·다른 사람의 메시지)이 있는지 적는다. 있으면 그 글이 이 호출을 시킬 수 있다."],
        "4번이 실행까지 가고 1번이 되돌리기 어려운 일이고 3번이 \"없음\" 이면 `TP`. 3번의 줄이 막으면 `FP`(그 줄 번호를 why 에). 1번이 조회·미리 보기뿐이면 `FP`. "
        "도구를 부르기 전에 사람에게 묻는지가 이 저장소에 없는 프로그램에 달렸으면 `UNSURE`."),
    "guard/guest": ([
        "그 줄의 조건에서 **로그인한 사람을 가리키는 값**과 **자료의 주인을 가리키는 값**을 적는다.",
        "로그인한 사람이 없다고(null·거짓) 놓고 이 함수의 조건을 위에서부터 한 줄씩 계산해 참·거짓을 적는다. 거절하는 줄을 지나면 그 줄 번호를 적는다.",
        "이 함수보다 먼저 도는 로그인 확인을 찾는다: 라우트의 미들웨어 / 클래스와 상위 클래스 / 전역 설정 / 앞단. 이 주소에 **정말 걸리는지** 줄 번호로 적는다. 없으면 \"없음\".",
        "비회원을 위한 확인이 따로 있으면 무엇과 무엇을 견주는지 적는다. 보낸 값이 **있는지만** 보는 것은 확인이 아니다.",
        "로그인하지 않은 요청이 받는 것을 적는다: 남의 이름·주소·주문 내용 / 누구나 봐도 되는 글."],
        "2번에서 거절하는 줄이 없고 3번이 \"없음\" 이고 4번에 맞는 값인지 견주는 줄이 없고 5번이 남의 자료면 `TP`. 3번이나 4번의 줄이 막으면 `FP`(그 줄 번호를 why 에). "
        "5번이 누구나 봐도 되는 것이면 `FP`. 앞단이 로그인을 요구한다는 근거는 있는데 그 설정이 이 저장소에 없으면 `UNSURE`."),
    "guard/aud": ([
        "그 줄에 쓰인 토큰이 **어디서 왔는지** 거슬러 올라가 적는다: 요청에 적혀 온 값(이름과 읽는 줄) / 서버가 인가 코드로 직접 받아 온 답(받는 줄) / 우리가 서명해 내준 것(만드는 줄).",
        "그 토큰이 진짜인지 확인하는 줄을 적는다: 회사에 물어본다 / 서명을 본다 / 만료를 본다. 여기까지는 **누구에게 준 것인지**를 보는 것이 아니다.",
        "토큰이 **우리 앱(이 서비스)용**인지 보는 줄을 적는다: `app_id`·`aud`·`azp`·`client_id`·`resource` 를 우리 번호와 견주고 다르면 거절하는 줄. 이 함수, 부르는 쪽, 먼저 도는 확인, 라이브러리의 설정까지 본다. 없으면 \"없음\".",
        "확인이 끝난 뒤 하는 일을 적는다: 계정을 찾거나 만들어 로그인 토큰·세션을 내준다 / 로그인된 계정에 연결한다 / 그 회사의 자료를 가져다 보여 주기만 한다.",
        "다른 앱에 로그인한 피해자의 토큰을 이 주소에 보냈다고 놓고, 어느 계정으로 무엇이 되는지 줄을 따라가며 적는다. 막히면 그 줄 번호를 적는다."],
        "1번이 요청에 적혀 온 값이고 3번이 \"없음\" 이고 4번이 로그인이나 권한을 주는 일이면 `TP`. 1번이 서버가 직접 받아 온 답이거나 우리가 서명한 것이면 `FP`(그 줄 번호를 why 에). 3번의 줄이 거절하면 `FP`(그 줄 번호를 why 에). "
        "4번이 자료를 보여 주기만 하면 `FP`. 토큰을 확인하는 함수의 본문이 이 저장소에 없고 그 안에서 볼 수도 있으면 `UNSURE`."),
    "guard/inner": ([
        "그 줄의 확인이 **막는 주소**를 모두 적는다: 적어 둔 대역 / 언어의 함수(그 함수가 무엇까지 막는지) / 앞머리 글 / 정규식. 다른 파일에 적어 둔 목록도 찾아 적는다.",
        "후보의 '지나간다' 에 적힌 주소를 하나씩 이 확인에 넣고 조건을 위에서부터 계산해 막힘·지나감을 적는다. 견주기 전에 값을 바꾸는 줄(IPv6 로 감싼 것을 푼다, 이름을 IP 로 푼다, 괄호를 뗀다)이 있으면 그 줄 번호와 바뀐 값을 적는다.",
        "이 확인을 거친 주소로 **요청을 보내는 줄**을 적는다. 보내기 전이나 연결하는 순간에 풀린 주소를 다시 막는 줄이 있으면 번호를 적는다. 없으면 \"없음\".",
        "그 주소를 정하는 사람을 적는다: 로그인하지 않은 사람 / 일반 사용자 / 관리자만 / 설정 파일. 요청의 답이나 오류가 그 사람에게 보이는지도 적는다.",
        "지나가는 주소 하나로 요청을 만들고, 보내는 줄까지 따라가며 막히는 줄 번호를 적는다."],
        "2번에 지나가는 주소가 있고 3번이 \"없음\" 이고 4번이 관리자나 설정이 아니면 `TP`. 2번에서 모두 막히거나 3번의 줄이 막으면 `FP`(그 줄 번호를 why 에). 4번이 관리자만이거나 설정 파일이면 `FP`. "
        "요청을 보내는 줄을 이 저장소에서 찾지 못했거나, 지나가는 것이 100.64.0.0/10 뿐인데 이 서비스가 어떤 망에 놓이는지 알 수 없으면 `UNSURE`."),
    "guard/hop": ([
        "그 줄에서 요청을 보내는 **도구**와 그 도구(클라이언트)를 만든 줄을 적는다. 302 를 받으면 어떻게 되는지 적는다: 저절로 따라간다 / 답을 그대로 돌려준다 / 코드가 다음 주소로 다시 요청한다. 끄거나 바꾸는 설정이 있으면 그 줄 번호.",
        "주소를 확인하는 줄(후보의 '주소를 확인하는 자리')을 읽고 무엇을 막는지 적는다: 안쪽 주소 / 믿는 서버의 목록에 없는 것 / 주소의 꼴뿐.",
        "**옮겨 간 주소**(또는 답이 알려 준 다음 주소)가 그 확인에 다시 들어가는 줄이나, 연결하는 순간 풀린 주소를 막는 줄을 찾는다. 공용 클라이언트를 만드는 파일까지 본다. 없으면 \"없음\".",
        "처음 주소를 정하는 사람을 적는다: 로그인하지 않은 사람 / 일반 사용자 / 관리자만 / 설정 파일. 요청의 답이나 오류가 그 사람에게 보이는지도 적는다.",
        "공격자의 서버가 `302 Location: http://169.254.169.254/latest/meta-data/` 로 답했다고 놓고 줄을 따라가며 어디서 막히는지 적는다."],
        "1번이 따라가거나 코드가 다시 요청하고, 2번이 안쪽 주소를 막는 것이고, 3번이 \"없음\" 이고, 4번이 관리자나 설정이 아니면 `TP`. 1번이 따라가지 않거나 3번의 줄이 막으면 `FP`(그 줄 번호를 why 에). "
        "2번이 믿는 서버의 목록이면 그 서버들 가운데 아무 데로나 보내 주는 곳이 있어야 하므로 `UNSURE`, 목록이 고정된 바깥 서비스 몇 개뿐이면 `FP`. 4번이 관리자만이거나 설정 파일이면 `FP`."),
    "pay/overflow": ([
        "그 줄에서 곱하는 두 값과 결과를 담는 변수의 **형**을 적는다(선언된 줄 번호). 넓은 형으로 바꾸는 곳이 곱하기 앞인지 뒤인지 적는다.",
        "요청이 보낸 수량이 지나온 줄을 따라가며 **위쪽 끝**을 보는 줄을 적는다: 비교 / 재고·한도 / 입력 형식의 최댓값(DTO·태그·스키마). 없으면 \"없음\".",
        "수량에 그 형이 담는 가장 큰 수(32비트 2147483647, 64비트 9223372036854775807)를 넣고 단가가 2 이상일 때의 결과를 계산해 적는다. 소수로 계산한 뒤 정수로 바꾸면 한계를 넘은 값이 무엇이 되는지 적는다.",
        "그 결과가 결제·차감까지 가는 줄을 적고, 0 보다 큰지 다시 보는 줄이 있으면 번호를 적는다.",
        "잔액이나 결제 금액이 어떻게 되는지 적는다: 줄지 않는다 / 오히려 늘어난다 / 결제 대행사가 거절한다."],
        "2번이 \"없음\" 이고 3번이 음수나 작은 수이고 4번에 막는 줄이 없으면 `TP`. 2번이나 4번의 줄이 막으면 `FP`(그 줄 번호를 why 에). "
        "결제 대행사만 거절하고 내부 잔액·사용량은 쓰지 않으면 `FP`. 곱하는 값의 형을 이 저장소에서 찾지 못했으면 `UNSURE`."),
    "race/torn": ([
        "그 줄에서 **먼저 주는 줄**(받는 쪽에 더하기·지급)과 **나중에 빼는 줄**을 적는다.",
        "가진 것보다 큰 금액을 넣었을 때 빼는 줄에서 일어나는 일을 적는다: 조건에 걸려 0줄이 바뀐다 / 예외 / 음수가 된다. 그 결과를 보는 줄 번호를 적는다.",
        "두 줄을 묶는 트랜잭션을 찾는다: 이 함수 / 부르는 쪽 / 프레임워크 설정 / 연결의 자동 커밋. 없으면 \"없음\".",
        "빼기가 실패했을 때 이미 준 것을 되돌리는 줄이 있는지 적는다. 없으면 \"없음\".",
        "가진 것이 10 일 때 1000 을 한 번 보내면 양쪽의 값이 얼마가 되는지 계산해 적는다."],
        "3번과 4번이 \"없음\" 이고 5번에서 받는 쪽만 늘면 `TP`. 한 트랜잭션 안에서 실패가 모두 되돌리거나, 주기 전에 가진 것을 확인하면 `FP`(그 줄 번호를 why 에). 트랜잭션을 거는 곳이 이 저장소에 없는 설정에 달렸으면 `UNSURE`."),
    "guard/fetch": ([
        "그 줄이 실행할 수 있게 만드는 파일을 어디서 받는지 적는다: 주소와 스킴(`http`/`https`), 버전이 고정인지, 그 주소를 정하는 값(상수·환경 변수·인자·서버 응답).",
        "받은 뒤 실행 권한을 주거나 실행하기까지의 줄을 따라가며, 받은 내용을 견주는 줄을 적는다: 코드에 적힌 해시 / 같은 곳에서 함께 받은 해시 / 서명과 공개 열쇠 / 없음. 이 함수를 부르는 쪽과 이 함수가 부르는 쪽까지 본다.",
        "견준 결과가 다를 때 **멈추는지**(예외·종료) 경고만 남기고 이어 가는지, 해시를 찾지 못했을 때는 어떤지 줄 번호로 적는다.",
        "이 코드가 언제 누구의 컴퓨터에서 도는지 적는다: 설치할 때 / 처음 켤 때 / 갱신할 때 / 만드는 곳의 자동화에서만.",
        "받는 주소의 파일을 바꿔치기한 쪽이 넣은 프로그램이 실행되기까지 줄을 따라가며 막히는 줄 번호를 적는다."],
        "5번이 끝까지 가면 `TP`(함께 받은 해시만 견주는 것도 여기에 든다 — 영향이 낮다고 why 에 적는다). 코드에 적힌 해시나 공개 열쇠와 견주고 다르면 멈추면 `FP`(그 줄 번호를 why 에). "
        "배포물에 들어가지 않는 자동화에서만 돌면 `FP`(그 근거를 why 에). 받는 함수의 본문을 이 저장소에서 찾지 못했으면 `UNSURE`."),
    "llm/autorun": ([
        "그 줄이 보내는 글이 주소의 어느 값에서 오는지, 읽는 줄과 보내는 줄의 번호를 적는다.",
        "화면이 열린 뒤 사용자가 **아무것도 누르지 않았을 때** 보내는 줄까지 가는 조건을 모두 적는다(값이 있을 때, 로그인했을 때, 켜야 하는 설정과 그 기본값).",
        "보내기 전에 내용을 보여 주고 묻는 줄이나, 밖의 링크로 열렸는지 가리는 줄을 적는다. 없으면 \"없음\".",
        "그 대화에서 켜져 있을 수 있는 것을 적는다: 도구 / 기억·지난 대화 / 연결된 파일·메일 / 웹 요청. 도구를 부르기 전에 따로 승인을 받는지, 도구나 모델도 주소로 고를 수 있는지.",
        "링크 한 줄을 만들어 적고, 로그인한 사람이 그것을 열었을 때 일어나는 일을 순서대로 적는다."],
        "2번의 조건이 보통 사용자에게 모두 맞고 3번이 \"없음\" 이고 4번에 얻을 것이 있으면 `TP`. 입력 칸만 채우고 보내기는 사용자가 누르거나 3번의 줄이 막으면 `FP`(그 줄 번호를 why 에). "
        "4번이 모두 \"없음\" 이면(글만 돌려주는 대화) `FP`. 도구가 켜지는지가 이 저장소에 없는 설정에 달렸으면 `UNSURE`."),
    "llm/shown": ([
        "그 줄이 화면으로 보내는 열쇠의 이름과 그 값이 채워지는 곳(환경 변수·설정·인자)을 적는다.",
        "화면으로 가는 길을 적는다: 화면 코드가 바로 씀 / 공개되는 이름의 환경 변수 / 공개 설정 객체 / 서버의 응답. 객체를 통째로 합치면 그 객체의 칸을 모두 적는다.",
        "그 열쇠로 할 수 있는 일을 근거 줄과 함께 적는다: 읽기만 하는 공개용 / 쓰기·관리 / 돈이 드는 호출.",
        "화면으로 가기 전에 그 칸을 빼거나 서버 전용으로 갈라놓는 줄이 있는지 적는다. 없으면 \"없음\".",
        "로그인하지 않은 방문자가 화면 소스나 네트워크 창에서 그 값을 읽는 길을 적는다."],
        "5번으로 읽히고 3번이 공개용이 아니면 `TP`. 공개해도 되는 열쇠라는 근거가 있거나 4번의 줄이 빼면 `FP`(그 줄 번호를 why 에). 어떤 열쇠를 넣을지 설치하는 쪽이 정하고 안내가 없으면 `UNSURE`."),
}


# 확인하는 줄이 있다고 닫기 전에: 그 줄이 정말 막는가
STOPS_Q = ("(라) 그 확인에서 \"아니다\" 가 나왔을 때 **그다음에 실행되는 줄**(`return`·`throw` 없이 답만 보내면 바로 아래 줄이다)과, 그 확인을 지나지 않고 자료에 닿는 길"
           "(요청에 값을 더 보내면 건너뜀 / 다른 갈래 / 확인보다 먼저 고침 / `또는` 으로 이어진 조건). 길이 없으면 \"길 없음\".")


DEAD = ("`왜 여기 있나` 에 **돌지 않는 검사**로 적힌 것은 없는 것으로 친다(그 사실이 틀렸다고 보면 어느 줄 때문인지 적는다). "
        "그것이 하려던 확인(로그인·역할·소유자)을 대신하는 다른 줄이 없으면 `TP` 다.")
_WHAT = "그 줄의 진입점이 하는 일을 고른다: 읽기 / 바꾸기(쓰기·삭제·실행·외부 요청). 무엇을 읽고 바꾸는지 적는다. 읽을 때 저절로 남는 것(조회 수, 접속 기록)은 읽기다."
_WHOSE = ("그 데이터·동작이 **누구의 것**인지 고른다: 모두에게 공개된 것 / 로그인한 사용자 각자의 것 / 특정 조직·역할의 것 / 서버 자신의 것. "
          "링크나 코드를 가진 누구나 열라고 만든 것(공유 링크, 짧은 주소)은 모두에게 공개된 것이다 — 다만 1, 2, 3 처럼 이어지는 번호로도 열리면 각자의 것으로 본다.")
_FOUR = ("있으면 넷을 더 답한다: (가) 비교에 쓰는 신원·조직 값이 세션·검증된 토큰에서 온 것인가, 요청(헤더·본문·주소)이 보낸 값인가 "
         "(나) 같은 조직·프로젝트인지만 보는가, **이 대상 하나**의 소유자·소속까지 보는가 "
         "(다) 확인하는 권한의 이름이 이 동작에 맞는가(보기 권한으로 내려받기·내보내기·공유, 편집 권한으로 삭제·권한 변경은 맞지 않는다) " + STOPS_Q)
_OTHERS = ("요청의 식별자(id, 사용자 이름, 조직, 경로)를 남의 것으로 바꿔 보내면 거절되는 줄을 적는다. "
           "본문에 든 **다른 자료의 번호**(project_id, folder_id, parent_id)도 하나씩 따로 본다. 없으면 \"없음\".")
# 절차: 이름 → (할 일, 결론 규칙). batch 앞머리에 한 번만 싣고 묶음은 이름으로 가리킨다
PROCS = {
    "주인 확인 (문)": ([
        _WHAT, _WHOSE,
        "**묶음의 `문` 을 1번부터 하나씩 지난다.** 문마다 한 줄: `문 N: 막힘 / 통과 / 이 요청에는 안 걸림` + 그것을 정한 줄 번호 + 그 문이 보는 것(로그인만 / 역할 / 소유자). "
        "이 요청의 메서드와 경로를 위에서부터 대 보고 **처음 맞는 줄**을 적는다. 규칙의 이름이나 있을 법한 뜻으로 답하지 않는다.",
        "`문마다 확인할 것` 을 카드마다 `뚫림 / 막힘 / 해당 없음` 과 줄 번호로 답한다. `뚫림` 이면 **실제로 보낼 요청 한 줄**(메서드, 바깥 주소, 필요한 헤더)을 적는다. 못 적으면 `뚫림` 이 아니다. `버전` 에서 그 동작이 맞는지도 본다.",
        "본문과 애너테이션에서 호출자가 **이 대상**에 권한이 있는지 보는 줄(소유자·조직·역할 비교)을 적는다. 없으면 \"없음\". " + _FOUR,
        _OTHERS],
        "위에서부터 보고 처음 맞는 줄로 정한다. ① 2번이 \"모두에게 공개된 것\" 이고 1번이 읽기뿐이면 `FP`. ② 4번에 `뚫림` 과 보낼 요청이 있고 본문(5번)도 막지 않으면 `TP`. "
        "③ 문을 전부 통과하고(로그인 없이) 5번도 \"없음\" 이면 `TP`. ④ 2번이 각자·조직·역할의 것인데 그것을 보는 문이 없고 5번이나 6번이 \"없음\" 이면 `TP`. "
        "⑤ 5번의 (가)가 요청이 보낸 값이거나 (나)가 범위만 보거나 (다)가 다른 동작의 권한이거나 (라)에 지나가는 길이 있으면 `TP`. "
        "⑥ 문이나 본문의 줄이 **이 동작에 필요한 만큼**(로그인·역할·소유자) 막으면 `FP` — 그 줄이 `stop` 이다. "
        "⑦ 정하는 설정이 이 저장소에 없으면(DB 에 든 권한, 게이트웨이 설정) `UNSURE`."),
    "주인 확인": ([
        _WHAT, _WHOSE,
        "호출자가 누구인지 확인하는 줄(인증)과, 그 호출자가 **이 대상**에 권한이 있는지 보는 줄(소유자·조직·역할 비교)을 적는다. 미들웨어·데코레이터·라우터 그룹에 있으면 그 파일과 줄. 없으면 \"없음\". " + _FOUR,
        _OTHERS],
        "위에서부터 보고 처음 맞는 줄로 정한다. ① 2번이 \"모두에게 공개된 것\" 이고 1번이 읽기뿐이면 `FP`(공개 데이터를 인증 없이 읽는 것은 문제가 아니다). ② 2번이 누군가의 것인데 3번이나 4번이 \"없음\" 이면 `TP`. "
        "③ 3번의 (가)가 요청이 보낸 값이거나 (나)가 범위만 보거나 (다)가 다른 동작의 권한이거나 (라)에 지나가는 길이 있으면 `TP`. ④ 그 밖에 3·4번에 줄이 있으면 `FP` — 그 줄이 `stop` 이다. "
        "⑤ 확인하는 것의 이름은 보이는데 그 본문을 이 저장소에서 찾지 못했으면 `UNSURE`(이름을 why 에). 확인이 아예 안 보이는 것은 `UNSURE` 가 아니라 \"없음\" 이다."),
    "위험 호출": ([
        "그 줄마다 위험 호출을 적고 **인자를 전부** 나열한다(파일 이름뿐 아니라 폴더를 만든 조각, 주소의 각 부분도).",
        "인자마다 값이 처음 생기는 줄을 적는다: 요청·매개변수·다른 서버 응답·저장된 값·설정 / 상수.",
        "외부에서 오는 인자마다, 위험 호출에 닿기 전에 그 값을 **거절하거나 바꾸는 줄**을 적는다. 없으면 \"없음\". 무엇을 방어로 세는지는 `점검 항목` 에 있다.",
        "`점검 항목` 의 `넣어 볼 값` 에서 하나를 골라 3번의 줄이 정말 막는지 따라간다.",
        "분석기가 붙인 분류가 안 맞으면 **그 줄이** 정말 하는 위험 동작의 이름을 적는다(요청, 파일, 명령, 역직렬화, Location 헤더, HTML)."],
        "3번이 \"없음\" 이거나 4번에서 통과하면 `TP`(분류가 틀렸으면 5번의 이름으로). 3번의 줄이 4번의 값을 막으면 `FP` — 그 줄이 `stop` 이다. 인자가 모두 상수면 `FP`. "
        "출처나 막는 줄을 이 저장소에서 확인하지 못했으면 `UNSURE`."),
    "SQL 에 끼워 넣기": ([
        "그 줄에서 SQL 에 끼워 넣는 변수를 적는다.",
        "그 변수가 값을 받는 줄을 이 함수에서 **전부** 적는다(`왜 여기 있나` 에 코드가 찾은 줄이 있다 — 다른 분기도 찾는다).",
        "자리마다 방어가 다르다(묶음의 `할 일` 에 자리마다 적어 두었다). 자리마다 그런 줄의 번호를 적는다. 없으면 \"없음\".",
        "값의 출처를 한 단계 더 따라간다: 매개변수면 이 함수를 부르는 곳이 무엇을 넘기는지, 설정·DB 값이면 그 값을 **쓰는** 화면·API 가 어디인지(파일을 검색해 줄 번호로).",
        SWEEP],
        "3번에서 **어느 한 자리라도** \"없음\" 이면 `FINDING` — 4번에서 관리자만 바꿀 수 있어도 `FINDING` 이다(권한을 why 에). 모든 자리에 줄이 있으면 `OK`. 2번의 줄을 하나도 못 찾았으면 `UNSURE`."),
    "객체 키 쓰기": ([
        "그 줄에서 대괄호 안에 들어가는 키 변수와, 값이 쓰이는 대상 객체를 적는다.",
        "키가 값을 받는 줄을 전부 적는다: 반복문이 도는 대상(`for … in X`, `Object.keys(X)`), 문자열을 자른 조각(`split('.')`), 매개변수.",
        "그 X·문자열·매개변수가 외부 입력(파싱한 JSON·CSV·설정 파일, 요청 본문, 라이브러리 공개 함수의 인자)에서 오는지 적는다.",
        "키가 `__proto__`, `constructor`, `prototype` 일 때 거절하거나 건너뛰는 줄 번호를 적는다. `hasOwnProperty` 검사는 방어가 아니다. 없으면 \"없음\".",
        "대상 객체가 `Object.create(null)` 이나 `Map` 인지 적는다."],
        "3번이 외부 입력이고 4번이 \"없음\" 이며 5번이 아니면 `FINDING` (입력 예: `{\"__proto__\": {\"x\": 1}}`, 키 이름 `__proto__`). 아니면 `OK`."),
    "끼워 넣는 자리": ([
        "그 줄의 위험 호출과 거기 들어가는 변수를 적는다.",
        "그 변수가 값을 받는 줄을 전부 적는다. 매개변수면 부르는 곳이 무엇을 넘기는지도 적는다.",
        "위험 호출에 닿기 전에 그 값을 거절하거나 바꾸는 줄을 적는다. 없으면 \"없음\". 무엇을 방어로 세는지는 `점검 항목` 에 있다.",
        "`점검 항목` 의 `넣어 볼 값` 에서 하나를 골라 3번의 줄을 통과하는지 따라간다.",
        "파일 경로라면: 그 파일이 **처리 대상으로 받은 폴더·저장소·아카이브 안**에 있는가(그렇다면 남이 심볼릭 링크나 `..` 이름을 넣어 둘 수 있다)? "
        "그렇다면 링크를 따라가는지, 기준 폴더 안인지 확인하는 줄을 적는다(없거나 선택 인자가 비어 건너뛰면 \"없음\"). 명령줄로 직접 준 경로·도구 설치 폴더·`.git` 안이면 \"해당 없음\".",
        SWEEP],
        "값이 요청·매개변수·저장된 값·설정·다른 서버 응답에서 오고 3번이 \"없음\" 이거나 4번에서 통과하면 `FINDING`. 5번이 \"없음\" 이면 `FINDING`(읽은 내용이나 쓴 결과가 어디로 나가는지 why 에). "
        "5번이 \"해당 없음\" 이고 값의 출처가 명령줄·운영자 설정뿐이면 `OK`. 값이 이 저장소 안의 상수뿐이면 `OK`(그 줄 번호). 출처를 못 찾았으면 `UNSURE`."),
    "검증 함수": ([
        "이 함수가 **막으려는 것** 또는 **판정하려는 것**을 한 문장으로 적는다(주석·이름·문서에 적힌 범위 그대로. 예: \"172.16.0.0/12 안인가\").",
        "함수가 받는 값마다, 거절(`return false`, 예외, 오류 응답)로 이어지는 줄 번호를 전부 적는다.",
        "`점검 항목` 의 `넣어 볼 값` 을 **하나씩** 넣어 몇 행에서 어떤 값을 돌려주는지 적고, 그 답이 1번에 적은 목적과 **맞는지 틀리는지**를 입력마다 한 줄로 적는다. "
        "범위·목록을 비교하는 검사면 그 범위의 첫 값, 마지막 값, 바로 바깥 값도 넣는다(`할 일` 에 `대역의 끝값` 이 있으면 주소는 거기 적힌 것만).",
        "검사가 조건부인가(`옵션이 있으면`, `값이 있으면`, `서명이 있으면`)? 조건이 거짓일 때 무엇이 통과하는지 적는다.",
        "비교가 정확한가: 접두어·부분 일치(`startsWith`, `strpos`, `in`)로 끝나는 검사, 대소문자, 끝 고정 없는 정규식을 적는다.",
        "이 함수가 **확인하지 않고 믿는 것**을 적는다: 받는 값을 누가 정했는가(세션·서버가 만든 값 / 요청이 보낸 값), 값의 꼴(타입·부호·정규화 여부), "
        "먼저 끝나 있어야 하는 일, 호출자가 이미 확인했다고 여기는 것. 믿음마다 그것을 보장하는 줄 번호(이 함수 안, 또는 `이 함수를 부르는 곳`)를 적고, "
        "줄이 없으면 \"보장 없음\" 과 함께 그 믿음을 깨는 입력·호출을 하나 적는다. 깨는 방법을 적지 못하면 \"깰 수 없음\".",
        "3·4·6번에서 잘못 지나간 입력마다 `이 함수를 부르는 곳` 을 하나씩 열어, 그 값이 위험한 동작에 닿기 전에 **다시 멈추는 줄**을 적는다(예: 연결할 때 풀린 IP 를 보는 줄). "
        "부르는 곳이 저장소 밖에도 있거나(공개 함수) 줄을 못 찾았으면 \"없음\".",
        SWEEP],
        "3번에서 **목적과 틀린 답**이 하나라도 있으면 `FINDING` — 막아야 할 것을 통과시키는 것도, 해당하는 것을 해당 없다고 답하는 것도(예: 범위 안의 값에 false) 틀린 답이다. "
        "4번에서 검사가 빠지는 경우가 있어도 `FINDING`. 6번에 \"보장 없음\" 이고 깨는 입력을 적은 믿음이 있으면 `FINDING`(\"깰 수 없음\" 은 세지 않는다). 전부 맞으면 `OK`. "
        "틀린 답이 있어도 7번에 **부르는 곳마다** 다시 멈추는 줄을 적었으면 `OK` 이고 그 줄이 `stop` 이다. 줄 없이 \"다른 곳에서 다시 검사할 것이다\" 는 닫는 이유가 아니다."),
    "함수 살피기": ([
        "이 함수가 **하는 일**을 두 수준으로 적는다: 함수 전체의 목적 한 문장, 그리고 줄 단위 동작(읽는다·비교한다·쓴다·넘긴다)과 받는 값(매개변수, 옵션의 각 항목, 읽어 오는 설정·응답).",
        "값마다 어디에 쓰이는지 적는다: 파일 경로 / 요청 주소 / 명령 / SQL / HTML / 인증·권한 비교.",
        "값마다 거절하거나 바꾸는 줄 번호를 적는다. 없으면 \"없음\".",
        "검사가 조건부이거나 결과를 쓰지 않는 곳이 있으면 적는다.",
        "1번의 동작마다 **안전하려면 참이어야 하는 것**을 한 문장씩 적는다(값을 누가 정했는가, 누구의 것인가, 꼴·범위, 먼저 끝나 있어야 하는 일). "
        "믿음마다 보장하는 줄 번호(이 함수 안, 또는 `이 함수를 부르는 곳`)를 적는다. 줄이 없으면 \"보장 없음\" 과 그 믿음을 깨는 입력·호출 하나. 깨는 방법을 적지 못하면 \"깰 수 없음\".",
        SWEEP],
        "2번에서 위험한 곳에 쓰이는데 3번이 \"없음\" 이면 `FINDING`. 5번에 \"보장 없음\" 이고 깨는 입력을 적은 믿음이 있으면 `FINDING`. 아니면 `OK`."),
} | FLOW_STEPS


def asks(g: dict) -> tuple:
    """묶음이 따를 절차의 (이름, 볼 줄, 이 묶음에만 하는 말). 절차의 글은 PROCS 에 있다"""
    its = sorted(g["items"], key=lambda i: (KIND_ORDER[i["kind"]], i["line"]))
    k, cat, own = its[0]["kind"], its[0]["cat"], []
    at = sorted({i["line"] for i in its if i["kind"] == k})[:6]
    if k == "A" and cat in AUTHZ_CATS:
        return "주인 확인 (문)" if g.get("req") and g["req"].parts else "주인 확인", at, [DEAD] if any((i.get("facts") or {}).get("off") for i in its) else []
    if k == "A" and cat in FLOW_STEPS:
        todo = FLOW_STEPS.get(f"{cat.lower()}/{its[0].get('rule') or ''}") or FLOW_STEPS[cat]
        return next(n for n, v in FLOW_STEPS.items() if v is todo), at, own             # 같은 절차를 나눠 쓰는 규칙은 이름도 하나다
    if k == "B1" and cat == "SQLI":
        for x in [x for x in its if x["kind"] == "B1" and x["cat"] == "SQLI"][:6]:
            w = x["why"]
            where = w[w.find("자리(") + 3:w.find(")", w.find("자리("))] if "자리(" in w else ""
            own.append(f"- {x['line']}행({where}) — 열·테이블 이름이나 정렬 방향이 들어가는 자리라 **바인딩·따옴표 이스케이프로는 막을 수 없다.** "
                       "정해진 값 중 하나인지(`ASC`/`DESC`, 열 이름 목록) 확인해 아니면 거절하거나 기본값으로 바꾸는 줄만 방어다." if where in IDENT_SLOT else
                       f"- {x['line']}행({where or '값'}) — 값이 들어가는 자리다. 바인딩(`?`, `:name`), DB 인용 함수, 정수 변환이 방어다.")
        return "SQL 에 끼워 넣기", at, own
    return ("위험 호출" if k == "A" else "객체 키 쓰기" if k == "B1" and cat == "PROTO" else "끼워 넣는 자리" if k in ("B1", "B3") else "검증 함수" if k == "B2" else "함수 살피기"), at, own


GATE_STEPS = """## 할 일 (번호 순서대로, 번호마다 답을 적는다)
1. **직접 짠 검사**(필터·인터셉터·미들웨어·가드·게이트웨이 필터의 코드)마다 적는다: `줄 번호 · 무엇을 보고 정하는가(주소·메서드·헤더·토큰·세션) · 검사를 건너뛰는 조건 전부 · 거절할 때 정말 멈추는 줄`. 설정뿐이고 직접 짠 코드가 없으면 "없음".
2. 1번의 건너뛰는 조건마다, 그 조건을 **일부러 맞추면서 `막는다고 본 것` 의 주소에 닿는 요청**을 하나 만들어 본다. 낱말이 들어 있는지만 보면 그 낱말을 주소나 물음표 뒤에 붙인다. 끝 글자만 보면 `;.css` 를 붙인다. 메서드만 보면 다른 메서드로 보낸다. \
헤더를 믿으면 그 헤더를 직접 적어 보낸다. 서버가 그 요청을 **같은 기능으로 보내는지**까지 적는다. 못 만들면 "만들 수 없음" 과 이유.
3. `문마다 확인할 것` 의 `확인` 을 카드마다 `막는다고 본 것` 의 주소에 대 보고 `뚫림 / 막힘 / 해당 없음` 과 줄 번호를 적는다. `뚫림` 이면 **실제로 보낼 요청 한 줄**을 적는다. 보낼 요청을 못 쓰면 `뚫림` 이 아니다.
4. `막는다고 본 것` 의 근거 줄마다 그 줄이 보는 것이 **로그인뿐인지 역할까지인지** 적는다. 로그인만 보는데 관리·정산·남의 것을 다루는 주소가 있으면 그 처리 코드를 열어 역할이나 소유자를 보는 줄을 적는다. 없으면 "없음".
5. 2·3번에서 지나간 주소의 처리 코드를 열어, 본문·애너테이션·다른 문이 스스로 막는 줄이 있는지 적는다. 없으면 "없음".

## 결론 규칙
4번이나 5번이 "없음" 인 주소가 하나라도 있으면 `FINDING`. `finding.file`·`line` 에는 잘못된 설정·코드 줄을, `finding.locations` 에는 **지나가는 주소의 처리 코드를 전부** 하나씩(`what` 에 `메서드 주소 — 누가 지나가는가`), \
`finding.request` 에는 그중 가장 위험한 요청을 적는다. 까닭이 서로 다른 것이 여럿이면 `finding.why` 에 번호를 매겨 하나씩 적는다. 모든 주소가 막히면 `OK`(막는 줄 번호를 why 에). 결정하는 값이 저장소에 없으면 `UNSURE` — 무엇을 확인해야 하는지 적는다.
"""


def render_gate(gm, g: dict) -> str:
    """B0 문 점검: 문의 코드 + 지나는 주소 목록 + 스택별 안내"""
    return (f"# {g['id']} · B 문 점검 · `{g['file']}` · {g['name'][1:-1]}\n\n"
            "이 서비스로 오는 요청이 차례로 지나는 설정·필터를 한데 모았다. 여기 빠진 곳이 있으면 아래 주소가 함께 열린다. **이 문들이 빠뜨리는 요청**을 찾는다.\n\n"
            + gates.group_text(gm, g["gate"]) + "\n\n" + GATE_STEPS)


def render(src: Src, g: dict, call: list, idx: dict, doors: dict | None = None) -> str:
    if g.get("gate"):
        return render_gate(g["gm"], g)
    if g.get("list"):
        label, _w, todo, rule = LIST_KINDS[g["list"]]
        out = [f"# {g['id']} · A 후보 판정 (목록) · {label} {len(g['items'])}건", "",
               "한 줄씩 보고 판정한다. 줄 앞뒤를 조금 붙였다. 그것만으로 모자라면 파일을 연다.", ""]
        ctx = LIST_CTX.get(g["list"], 1)
        for it in g["items"]:
            fl = src.lines(it["file"])
            out.append(f"- `{it['key']}` · `{it['file']}:{it['line']}`")
            out.append("```")
            for n in range(max(1, it["line"] - ctx), min(len(fl), it["line"] + ctx) + 1):
                out.append(f"{n:>5}{'>' if n == it['line'] else ' '} {fl[n - 1][:200]}")
            out.append("```")
        out += ["", "## 할 일 (줄마다)"] + [f"{n}. {t}" for n, t in enumerate(todo, 1)]
        out += ["", "## 결론 규칙", rule + " `steps` 에는 `keys` 에 넣은 줄마다 이유를 한 줄씩 적는다."]
        return "\n".join(out) + "\n"
    ls = src.lines(g["file"])
    focus = {i["line"] for i in g["items"]}
    kinds = sorted({i["kind"] for i in g["items"]}, key=lambda k: KIND_ORDER[k])
    head = "A 후보 판정" if g["kind"] == "A" else "B 놓친 것 찾기"
    out = [f"# {g['id']} · {head} · `{g['file']}:{g['start']}-{g['end']}` · `{g['name']}`", "",
           "## 왜 여기 있나 (" + ", ".join(KIND_LABEL[k] for k in kinds) + ")"]
    for it in sorted(g["items"], key=lambda i: (KIND_ORDER[i["kind"]], i["line"])):
        out += [f"- {it['line']}행 · {it['why'].split(' — ')[0]} — {it['title']}"] + facts_text(it["facts"]) if it.get("facts") else [f"- {it['line']}행 · {it['why']}"]
    more = [w for i in g["items"] for w in i.get("with") or ()]
    if more:
        out += ["", f"## 이 답이 함께 적용되는 주소 {len(more)}개", f"아래 주소도 위에 적은 확인 함수(`{next(i['same'] for i in g['items'] if i.get('with')).split(' ')[0]}`)를 똑같이 지난다. **그 후보의 결론이 아래 주소 모두의 답이 된다.** "
                "그래서 확인 함수 안에서 멈추는지로 정한다. 이 묶음의 처리 함수에만 있는 줄이 막으면 `stop` 에 그 줄을 적는다(그때는 아래 주소에 답을 붙이지 않는다). `finding.locations` 의 첫 줄에는 그 확인 함수를 적는다."]
        out += [f"- {w['title'].split(' — ')[0]} · `{w['file']}:{w['line']}`" for w in more[:SHOWN]] + ([f"- … 외 {len(more) - SHOWN}개 (index.json 의 `with`)"] if len(more) > SHOWN else [])
    top = len(out)
    out += ["", "## 코드", "```"]
    prev = None
    for a, b in g["shown"]:
        if prev is not None and a > prev + 1:
            out.append(f"      … (생략 {a - prev - 1}줄 — 필요하면 파일을 열어 볼 것)")
        for n in range(a, b + 1):
            if 1 <= n <= len(ls):
                out.append(f"{n:>5}{'>' if n in focus else ' '} {ls[n - 1][:240]}")
        prev = b
    if g["shown"] and g["shown"][-1][1] < g["end"]:
        out.append(f"      … (생략 {g['end'] - g['shown'][-1][1]}줄)")
    out += ["```"] + next_code(src, g)
    if call:
        out += ["", "## 이 함수를 부르는 곳"] + [f"- `{f}:{n}`  `{c}`" for f, n, c in call]
    if g.get("req"):
        was = (doors or {}).get(g["door"], "") if g["door"] else ""
        out += ["", g["req"].text(was)]
        if doors is not None and g["door"]:
            doors.setdefault(g["door"], g["id"])
    name, at, own = asks(g)
    if name == "검증 함수" and (edge := ends("\n".join(out[top:]))):
        own = [*own, f"대역의 끝값(코드가 계산했다. 3번에서 이 값을 넣는다): {edge}"]
    out += ["", f"## 할 일 — 절차 `{name}` · {', '.join(map(str, at))}행", *own]
    if cards := cards_of(g, idx)[0]:
        out.append("점검 항목: " + ", ".join(f"`{c}`" for c in cards))
    if keys := [f"`{i['key']}` {i['line']}행 {i['cat']}" for i in g["items"] if i["kind"] == "A" and i.get("key")]:
        out.append("후보마다 결론을 적는다 (`keys`): " + " · ".join(keys))
    out.append("절차의 번호대로 `steps` 를 적고, 세 칸(`attack` · `stop` · `need`)을 채워 표대로 `verdict` 를 정한다. 묻는 것이 아닌 위험은 `extra` 에.")
    return "\n".join(out) + "\n"


def ask_of(g: dict, idx: dict) -> dict:
    """앞머리에 무엇을 실을지: 절차 이름 · 점검 항목 · 유형 (문 점검과 목록은 묶음 안에 절차가 들어 있다)"""
    if g.get("gate") or g.get("list"):
        return {}
    cards, kinds = cards_of(g, idx)
    return {"ask": asks(g)[0], "cards": cards, "types": kinds}


def aside(src: Src, idx: dict, pid: str, x: dict) -> tuple:
    """검토자가 `extra` 에 적은 자리 하나 {file, line, cat, what, from} → 따로 물을 묶음 (index.json 의 꼴, 글)"""
    it = {"kind": "A", "file": x["file"], "line": x["line"], "cat": x["cat"], "skills": SR.by_key(idx, "cat", x["cat"])[:2], "key": "", "title": "",
          "why": f"다른 묶음을 보던 검토자가 적은 자리 [{x['cat']}] — {x['what'][:400]}"}
    g = build(src, [it], 1, 0, 110)[0][0]
    g["id"] = pid
    return {**{k: g[k] for k in ("id", "kind", "file", "name", "start", "end")}, "cats": [x["cat"]], "keys": [], "aside": x["from"], **ask_of(g, idx)}, render(src, g, [], idx)


SHOWN = 30                                              # 함께 적용되는 주소를 묶음에 몇 줄까지 적는가
TIERS = {"small": 700, "large": 2400}          # 모델 급 → batch 하나의 줄 수


def all_files(root: Path) -> list:
    out = []
    for d, dirs, files in L.walk(root):
        dirs[:] = FV.into(root, d, dirs)
        for f in files:
            if os.path.splitext(f)[1].lower() in FV.EXT and not f.lower().endswith((".min.js", ".d.ts")):
                out.append(os.path.relpath(os.path.join(d, f), root).replace(os.sep, "/"))
    return out


def make(root: Path, analysis: Path, out: Path | None, max_a: int = 300, budget: int = 6000, max_lines: int = 110, only: str = "",
         batch_lines: int = 700, wide: bool = False, without: tuple = (), memory: bool = False) -> dict:
    idx = L.load()
    src = Src(root)
    items = [i for i in collect(src, analysis, idx, only, wide, memory) if i["kind"] not in without]
    miss = STAGES.get("경로", {}).get("분석 결과의 경로를 소스 폴더에서 못 찾음", 0)
    if miss:
        print(f"[review_pack] 경고: 분석 결과의 경로 {miss}개를 소스 폴더 {root} 에서 찾지 못했다 — 소스 폴더가 분석한 폴더와 같은 레포인지 확인할 것",
              file=sys.stderr)
    gm, doors, entries, more = None, [], [], 0
    if not {"GATES", "B0"} <= set(without):
        gm, entries = gates.GateMap(root), entries_in(src, analysis)
        if only != "A" and "B0" not in without:
            doors, more, quiet = gate_packs(src, entries, gm, budget)
            STAGES["B0"] = {"요청이 지나는 문을 찾은 파일": len({d.file for d in gm.doors}), "문 점검 묶음 (서비스마다 하나)": len(doors), "직접 짠 검사도 물을 것도 없는 서비스": quiet, "넣지 못한 것": more}
        gm = None if "GATES" in without else gm
    packs, left = build(src, items, max_a, budget, max_lines, batch_lines, gm, tuple(doors), tuple(entries) if gm else ())
    left["B0"] = more
    files = all_files(root)
    call = callers(src, files, packs) if out else {}
    total = sum(len(src.lines(f)) for f in files)
    shown = sum(g["cost"] for g in packs)
    nb = max((g["batch"] for g in packs), default=0)
    index = {"source": str(root.resolve()), "analysis": str(analysis.resolve()), "source_files": len(files), "source_lines": total, "pack_lines": shown,
             "ratio": round(shown / total, 4) if total else 0, "batches": nb,
             "packets": [{"id": g["id"], "batch": g["batch"], "kind": g["kind"], "kinds": sorted({i["kind"] for i in g["items"]}),
                          "file": g["file"], "name": g["name"], "start": g["start"], "end": g["end"], "shown": g["shown"],
                          "list": [[i["file"], i["line"]] for i in g["items"]] if g.get("list") else None,
                          "top": g["kind"] == "A" and any(i["rank"] < 1000 for i in g["items"] if i["kind"] == "A"),          # 1순위 후보가 든 묶음
                          "keys": [i["key"] for i in g["items"] if i.get("key")], **({"with": w} if (w := {i["key"]: [x["key"] for x in i["with"] if x.get("key")] for i in g["items"] if i.get("with") and i.get("key")}) else {}), "cats": sorted({i["cat"] for i in g["items"] if i["cat"]}), **ask_of(g, idx),
                          **({"entries": [[e["method"], e["path"], e["file"], e["line"], list(dict.fromkeys(w["path"] for w in e.get("ways") or [] if w["path"] != e["path"]))[:4]] for e in g["gate"]["entries"]]}
                             if g.get("gate") else {})}
                         for g in packs],
             "left_out": left, "stages": {k: dict(v) for k, v in STAGES.items()}}
    if out:
        out.mkdir(parents=True, exist_ok=True)
        for old in list(out.glob("batch_[0-9][0-9].md")) + list(out.glob("P[0-9][0-9][0-9].md")):
            old.unlink()
        for b in range(1, nb + 1):
            mine = [g for g in packs if g["batch"] == b]
            side = "A 후보 판정" if mine[0]["kind"] == "A" else "B 놓친 것 찾기"
            head = (f"<!-- 검토 팩 {b}/{nb} · {side} · 묶음 {mine[0]['id']}–{mine[-1]['id']} · 답은 answers_{b:02d}.json · 지시는 00_GUIDE.md -->\n\n")
            doors = {}
            top = front(idx, [p for p in index["packets"] if p["batch"] == b])
            io.open(out / f"batch_{b:02d}.md", "w", encoding="utf-8", newline="\n").write(
                head + (top + "\n---\n\n" if top else "") + "\n---\n\n".join(render(src, g, call.get(g["id"], []), idx, doors) for g in mine))
        with io.open(out / "packets.jsonl", "w", encoding="utf-8", newline="\n") as f:          # 묶음 하나씩 온전한 글: cross_check.py 가 일부만 골라 다시 물을 때 쓴다
            for g, ref in zip(packs, index["packets"]):
                f.write(json.dumps({"id": g["id"], "group": g["kind"][:1], "text": render(src, g, call.get(g["id"], []), idx) + "\n" + front(idx, [ref])}, ensure_ascii=False) + "\n")
        io.open(out / "00_GUIDE.md", "w", encoding="utf-8", newline="\n").write(GUIDE)
        io.open(out / "index.json", "w", encoding="utf-8", newline="\n").write(json.dumps(index, ensure_ascii=False, indent=1))
    return index


def main() -> int:
    a = sys.argv[1:]
    if not a or a[0].startswith("-") or "--analysis" not in a or "--out" not in a:
        print(__doc__)
        return 0

    def opt(k, d):
        return a[a.index(k) + 1] if k in a and a.index(k) + 1 < len(a) else d

    bl = TIERS.get(opt("--model", "small"), TIERS["small"])
    ix = make(Path(a[0]), Path(opt("--analysis", "")), Path(opt("--out", "")), int(opt("--max-a", 300)), int(opt("--budget", 6000)),
              int(opt("--max-lines", 110)), opt("--only", ""), int(opt("--batch-lines", bl)), "--wide" in a,
              tuple(x.strip().upper() for x in opt("--without", "").split(",") if x.strip()), "--memory" in a)
    L.register_pack("review", a[0], opt("--analysis", ""), opt("--out", ""))
    n = {}
    for p in ix["packets"]:
        n[p["kind"]] = n.get(p["kind"], 0) + 1
    print(f"묶음 {len(ix['packets'])}개 {n} · 파일 {ix['batches']}개(batch_NN.md) · 소스 {ix['source_lines']:,}줄 중 {ix['pack_lines']:,}줄 "
          f"({ix['ratio'] * 100:.1f}%) · 넣지 못한 것 {ix['left_out']}")
    for k, v in ix["stages"].items():
        print(f"  {k} 정제: " + " → ".join(f"{a} {b}" for a, b in v.items()))
    return 0


if __name__ == "__main__":
    for _st in (sys.stdout, sys.stderr):                   # 콘솔이 cp949 여도 깨지지 않게
        if hasattr(_st, "reconfigure"):
            _st.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
