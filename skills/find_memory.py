"""C/C++ 에서 메모리 결함을 볼 함수 고르기 (정규식 없음, 판정이 아니라 읽을 순서).

  python skills/find_memory.py <소스 폴더> [--min 4] [--json]

함수마다 아래 모양을 세어 점수를 준다. 막는 검사가 있는지는 여기서 판단하지 않는다 — 그것이 AI 가 볼 일이다.
  ALLOC   할당 크기를 변수로 계산 (곱셈·덧셈 넘침)
  COPY    복사 길이가 변수 (memcpy·memmove·read·recv 의 길이 인자)
  WRITE   반복문 안에서 포인터·첨자를 늘려 가며 쓰기
  WIRE    길이·개수를 입력 바이트에서 꺼냄 (ntohl, get_u16, 시프트 조립)
  FREE    구조체 필드를 해제하고 비우지 않음
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

C_EXT = (".c", ".h", ".cc", ".cpp", ".hpp", ".cxx", ".hh", ".hxx")
COPY = {"memcpy": 2, "memmove": 2, "bcopy": 2, "wmemcpy": 2, "strncpy": 2, "strncat": 2, "read": 2, "recv": 2, "recvfrom": 2, "fread": 2, "memset": 2}
WIRE = ("ntohs", "ntohl", "be16", "be32", "be64", "le16", "le32", "le64", "getu8", "getu16", "getu32", "readu8", "readu16", "readu32", "readint",
        "readuint", "readword", "readdword", "readlong", "readshort", "getint", "getuint", "getbe", "getle", "streamread", "strtoul", "strtol", "atoi")
READER = ("parse", "decode", "read", "load", "recv", "receive", "process", "handle", "import", "unpack", "deserial", "extract", "input", "packet",
          "inflate", "decompress", "scan", "convert")
WEIGHT = {"ALLOC": 3, "COPY": 2, "WRITE": 2, "WIRE": 2, "FREE": 1}
LABEL = {"ALLOC": "할당 크기를 변수로 계산", "COPY": "복사 길이가 변수", "WRITE": "반복문에서 포인터·첨자를 늘려 가며 쓰기",
         "WIRE": "길이·개수를 입력에서 꺼냄", "FREE": "필드를 해제하고 비우지 않음"}


def _ident(c: str) -> bool:
    return c.isalnum() or c == "_"


def _args(code: str, at: int) -> list:
    """여는 괄호 다음 위치부터 짝이 맞는 닫는 괄호까지의 인자들."""
    depth, cur, out = 0, "", []
    for ch in code[at:at + 600]:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                out.append(cur.strip())
                return out
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    return []


def variable(expr: str) -> bool:
    """식에 상수가 아닌 이름이 있는가. sizeof(...) 와 모두 대문자인 이름(매크로 상수), 숫자는 상수로 본다."""
    e = expr
    while "sizeof" in e:
        p = e.find("sizeof")
        q, depth, seen = p + 6, 0, False
        while q < len(e):
            if e[q] == "(":
                depth += 1
                seen = True
            elif e[q] == ")":
                depth -= 1
            if seen and depth <= 0:
                break
            if not seen and not e[q].isspace():
                break
            q += 1
        e = e[:p] + " 1 " + e[q + 1:]
    cur = ""
    for ch in e + " ":
        if _ident(ch):
            cur += ch
            continue
        if cur and not cur[0].isdigit() and cur.upper() != cur and not cur.endswith("_t") and \
                cur not in ("int", "long", "unsigned", "char", "short", "const", "void", "struct", "static_cast", "std", "size"):
            return True
        cur = ""
    return False


CONTAINER = ("namespace", "class", "struct", "union", "extern", "enum")
NOT_FN = ("if", "for", "while", "switch", "return", "else", "do", "catch", "sizeof", "defined")


def _header_name(head: str) -> str:
    """'{' 앞의 글이 함수 머리면 그 이름. 첫 여는 괄호 바로 앞 이름이고, 그 앞에 대입이 없어야 한다."""
    p = head.find("(")
    if p <= 0 or "=" in head[:p].replace("operator=", ""):
        return ""
    e = len(head[:p].rstrip())
    b = e
    while b > 0 and (_ident(head[b - 1]) or head[b - 1] in ":~"):
        b -= 1
    nm = head[b:e].strip(":")
    return "" if not nm or nm[0].isdigit() or nm in NOT_FN else nm


def c_spans(code: list) -> list:
    """리터럴·주석을 지운 C/C++ 줄들 → 함수 범위 [(시작, 끝, 이름)]. 반환형이 윗줄에 있거나 인자가 여러 줄인 꼴도 잡는다."""
    out, head, first, stack, fn, cont = [], "", 0, [], None, False
    for n, line in enumerate(code, 1):
        st = line.strip()
        if cont or st.startswith("#"):                       # 전처리 줄 (이어지는 줄 포함)
            cont = st.endswith(chr(92))
            continue
        if fn and line[:1] == "}" and all(x == "c" for x in stack[:fn[2]]):   # #if/#else 로 괄호 짝이 어긋나도 첫 칸의 } 에서 함수가 끝난다
            out.append((fn[0], n, fn[1]))
            del stack[fn[2]:]
            fn, head, first = None, "", 0
            continue
        for ch in line:
            if ch == "{":
                if fn is None:
                    words = head.replace("(", " ( ").split()
                    nm = _header_name(head)
                    if nm and not (words and words[0] in ("namespace", "extern", "enum")):
                        fn = (first or n, nm, len(stack))
                        stack.append("f")
                    else:
                        stack.append("c" if any(w in CONTAINER for w in words) else "x")
                    head, first = "", 0
                else:
                    stack.append("b")
            elif ch == "}":
                if stack:
                    stack.pop()
                if fn and len(stack) <= fn[2]:
                    out.append((fn[0], n, fn[1]))
                    fn = None
                head, first = "", 0
            elif fn is None:
                if ch == ";":
                    head, first = "", 0
                elif not ch.isspace() or head:
                    first = first or n
                    head += ch
        if fn is None and head:
            head += " "
    return out


def signals(code: list, start: int) -> list:
    """함수 본문(리터럴·주석을 지운 줄들)에서 [(줄, 종류)]. start = 첫 줄 번호."""
    out, loop_until, depth, loops = [], 0, 0, []
    for k, line in enumerate(code):
        n, st = start + k, line.strip()
        if not st or len(line) > 400:
            continue
        if st.startswith(("for", "while", "do ", "do{", "} while")) or st == "do":
            loops.append(depth)
            loop_until = n + 1
        in_loop = bool(loops) or n <= loop_until
        text = " ".join(code[k:k + 4])
        p = 0
        while True:
            p = line.find("(", p)
            if p == -1:
                break
            q = p
            while q > 0 and line[q - 1] == " ":
                q -= 1
            s = q
            while s > 0 and _ident(line[s - 1]):
                s -= 1
            nm = line[s:q]
            low = nm.lower()
            if nm and k > 0:
                if low.endswith(("alloc", "alloca", "alloc_n", "allocarray")) or low in ("xmalloc", "palloc", "kmalloc", "xzalloc"):
                    if any(any(o in a.replace("->", "") for o in ("*", "+", "<<")) and variable(a) and not a.lstrip().startswith(("*", "&"))
                           for a in _args(text, p + 1)):
                        out.append((n, "ALLOC"))
                elif low.lstrip("_") in COPY:
                    a = _args(text, p + 1)
                    i = COPY[low.lstrip("_")]
                    if len(a) > i and low != "memset" and variable(a[i]):
                        out.append((n, "COPY"))
                elif any(w in low.replace("_", "") for w in WIRE):
                    out.append((n, "WIRE"))
                elif low.endswith("free") and "->" in (_args(text, p + 1) or [""])[-1]:
                    v = _args(text, p + 1)[-1].replace(" ", "")
                    after = " ".join(code[k:k + 6]).replace(" ", "")
                    if (v + "=") not in after:
                        out.append((n, "FREE"))
            p += 1
        ns = line.replace(" ", "")
        if "new" in line and "[" in line and ("new " in line):
            b = line[line.find("new "):]
            dim = b[b.find("[") + 1:b.rfind("]")] if "[" in b and "]" in b else ""
            if any(o in dim for o in ("*", "+", "<<")) and variable(dim):
                out.append((n, "ALLOC"))
        if in_loop and ("++]=" in ns or ("++=" in ns and "*" in ns.split("++=")[0])) and "==" not in ns.split("++")[-1][:4]:
            out.append((n, "WRITE"))
        if "<<8" in ns and "|" in ns and "[" in ns:
            out.append((n, "WIRE"))
        for ch in line:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
        while loops and depth <= loops[-1] and n > loop_until:
            loops.pop()
    return out


def skills(sig: list) -> list:
    """모양에 맞는 점검 지시서 섹션 (두 개까지)."""
    kinds = {k for _, k in sig}
    out = (["memory.integer"] if kinds & {"ALLOC", "WIRE"} else []) + (["memory.bounds"] if kinds & {"COPY", "WRITE"} else [])
    return (out + (["memory.lifetime"] if "FREE" in kinds else []))[:2]


def score(sig: list, name: str) -> int:
    kinds = {k for _, k in sig}
    return sum(WEIGHT[k] for k in kinds) + (1 if kinds and any(w in name.lower() for w in READER) else 0)


def scan(src, files: list, least: int = 4) -> list:
    """src 는 review_pack.Src. [{file, line, name, score, signals}] 점수 높은 순."""
    out = []
    for rel in files:
        if os.path.splitext(rel)[1].lower() not in C_EXT:
            continue
        code = src.code(rel)
        for s0, e0, nm in src.spans(rel):
            sig = signals(code[s0 - 1:e0], s0)
            sc = score(sig, nm)
            if sc >= least:
                out.append({"file": rel, "line": s0, "end": e0, "name": nm, "score": sc, "signals": sig})
    out.sort(key=lambda r: (-r["score"], r["file"], r["line"]))
    return out


def main() -> int:
    a = sys.argv[1:]
    if not a or a[0].startswith("-"):
        print(__doc__)
        return 0
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import review_pack as RP
    root = Path(a[0])
    rows = scan(RP.Src(root), RP.all_files(root), int(a[a.index("--min") + 1]) if "--min" in a else 4)
    if "--json" in a:
        print(json.dumps(rows, ensure_ascii=False, indent=1))
        return 0
    for r in rows:
        print(f"{r['score']}  {r['file']}:{r['line']}  {r['name']}  " + ", ".join(f"{LABEL[k]}({n}행)" for n, k in r["signals"][:4]))
    print(f"{len(rows)}개")
    return 0


if __name__ == "__main__":
    for _st in (sys.stdout, sys.stderr):
        if hasattr(_st, "reconfigure"):
            _st.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
