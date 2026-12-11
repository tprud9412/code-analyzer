"""셸/스크립트 파일 점검: POSIX 셸(.sh .bash .zsh, #! 셸), PowerShell(.ps1 .psm1), 배치(.bat .cmd).

줄 단위 규칙만으로는 '그 변수가 외부 입력인가' 를 알 수 없으므로 파일을 위에서 아래로 한 번 훑으며 외부 입력 변수 집합을 만든다.
정밀도 우선 — 근거가 있는 것만 보고한다:

  sh-eval-input      eval 에 위치 인자($1, $@) / read 로 받은 값 / 요청 환경변수(QUERY_STRING, HTTP_*)가 들어감
  sh-shell-c-input   sh -c / bash -c 의 명령문에 위 값이 들어감
  sh-remote-exec     내려받은 스크립트를 바로 실행 (bash <(curl …), sh -c "$(curl …)", eval "$(wget …)")
  sh-rm-unquoted     rm -rf 의 경로가 인용 없는 변수로 시작 (외부 입력 변수일 때만 — 대입 없는 환경변수는 빌드 스크립트에 흔해 보고하지 않는다)
  ps-iex-input       Invoke-Expression / iex / [scriptblock]::Create 에 스크립트 인자·Read-Host 값이 들어감
  ps-remote-exec     내려받은 내용을 바로 실행 (DownloadString | iex, irm … | iex)
  ps-plaintext-securestring   ConvertTo-SecureString "리터럴" -AsPlainText (하드코딩 비밀번호)
  bat-cmd-input      cmd /c · powershell -Command 에 배치 인자(%1) / set /p 값이 들어감

함수 안의 $1 은 함수 인자이므로 (스크립트 입력이 아니다) 외부 입력으로 보지 않는다.
"""
from __future__ import annotations

import re

SH_EXT = {".sh", ".bash", ".zsh"}
PS_EXT = {".ps1", ".psm1"}
BAT_EXT = {".bat", ".cmd"}
SHELL_EXT = SH_EXT | PS_EXT | BAT_EXT

_SH_VAR = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)")
_SH_POS = re.compile(r"\$\{?[1-9@*]")
_SH_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_PS_VAR = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")
_PS_IEX = re.compile(r"(?i)(?<![\w-])(?:iex|invoke-expression)(?![\w-])")
_PS_SECURE = re.compile(r"(?i)ConvertTo-SecureString\s+(?:-String\s+)?[\"'][^\"'$\s]{6,}[\"']\s+-AsPlainText")
_BAT_POS = re.compile(r"%~?[a-zA-Z]{0,4}[1-9*]")
_BAT_VAR = re.compile(r"[%!]([A-Za-z_][A-Za-z0-9_]*)[%!]")
_TOKEN = re.compile(r"\S+")
_SHEBANG_SH = re.compile(r"^#![ \t]*\S*?(?:/|[ \t])(?:ba|da|z|k|a)?sh(?:[ \t]|$)")

_REQ_ENV = frozenset(("QUERY_STRING", "REQUEST_URI", "PATH_INFO", "PATH_TRANSLATED", "REQUEST_METHOD", "CONTENT_TYPE",
                      "REMOTE_USER", "REMOTE_HOST", "SSH_ORIGINAL_COMMAND", "OPTARG"))
_ALWAYS_SET = frozenset(("HOME", "PWD", "OLDPWD", "RANDOM", "UID", "EUID", "USER", "LOGNAME", "HOSTNAME", "SHELL", "IFS",
                         "BASH_SOURCE", "LINENO", "SECONDS", "PPID", "FUNCNAME", "PIPESTATUS", "OPTIND", "REPLY"))
_SHELLS = frozenset(("sh", "bash", "zsh", "dash", "ksh", "ash"))
_CMD_PREV = frozenset(("then", "do", "else", "exec", "sudo", "time", "command", "builtin", "!", "{", "(", "&&", "||", ";", "|"))


def is_shell_shebang(head: str) -> bool:
    """첫 줄이 셸 인터프리터를 가리키는 #! 인가 (#!/bin/sh, #!/usr/bin/env bash)"""
    first = head.split("\n", 1)[0][:200]
    return bool(_SHEBANG_SH.match(first))


def _blank_quotes(line: str, single_only: bool = False) -> str:
    """따옴표 안을 공백으로 바꾼다 (single_only: 작은따옴표만 — 셸에서 펼쳐지지 않는 부분). 길이는 유지."""
    out, i, n = [], 0, len(line)
    while i < n:
        ch = line[i]
        if ch == "\\" and i + 1 < n:
            out.append(line[i:i + 2])
            i += 2
            continue
        if ch == "'" or (ch == '"' and not single_only):
            j = i + 1
            while j < n and line[j] != ch:
                j += 2 if (line[j] == "\\" and ch == '"') else 1
            if j >= n:
                out.append(line[i:])
                break
            out.append(ch + " " * (j - i - 1) + ch)
            i = j + 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_comment(line: str) -> str:
    """# 주석 제거 (따옴표 밖, 줄 처음이거나 앞이 공백일 때만)"""
    b = _blank_quotes(line)
    for i, ch in enumerate(b):
        if ch == "#" and (i == 0 or b[i - 1] in " \t;") and not (i > 0 and b[i - 1] == "$"):
            return line[:i]
    return line


def _hit(out, repo, rel, no, cat, rid, desc, line, prio=""):
    d = {"repo": repo, "file": rel, "line": no, "cat": cat, "rule": rid, "desc": desc, "code": line.strip()[:300]}
    if prio:
        d["prio"] = prio
    out.append(d)


# ----------------------------------------------------------------------------- POSIX 셸
def _sh_cmd_at(toks: list, i: int) -> bool:
    """toks[i] 가 명령 자리에 있는가 (줄 처음, ; && || | 뒤, then/do/else/sudo/exec 뒤)"""
    if i == 0:
        return True
    p = toks[i - 1]
    return p in _CMD_PREV or p.endswith((";", "&&", "||", "|", "(", "{")) or p.endswith("=$(") or p == "$("


def _sh_refs(text: str, tainted: set, in_func: bool) -> list:
    """text 에서 펼쳐지는 외부 입력 참조 (작은따옴표 안은 제외)"""
    t = _blank_quotes(text, single_only=True)
    refs = [m.group(1) for m in _SH_VAR.finditer(t) if m.group(1) in tainted or m.group(1) in _REQ_ENV or
            m.group(1).startswith("HTTP_")]
    if not in_func:
        refs += [m.group(0) for m in _SH_POS.finditer(t)]
    return refs


def _first_word(rest: str) -> str:
    """셸 단어 하나 (따옴표로 묶인 부분 포함)"""
    s = rest.lstrip()
    i, n = 0, len(s)
    while i < n and not s[i].isspace():
        if s[i] in "'\"":
            j = s.find(s[i], i + 1)
            if j < 0:
                return s
            i = j + 1
        elif s[i] == "$" and s[i + 1:i + 2] == "(":
            depth, j = 0, i + 1
            while j < n:
                if s[j] == "(":
                    depth += 1
                elif s[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            i = j + 1
        else:
            i += 1
    return s[:i]


def _sh_fn_head(bq: str) -> bool:
    """name() {  /  function name {  /  function name() {"""
    head = bq.split("{", 1)[0].strip()
    if head.startswith("function "):
        name = head[9:].strip()
        name = name[:-2].strip() if name.endswith("()") else name
    elif head.endswith("()"):
        name = head[:-2].strip()
    else:
        return False
    return bool(name) and all(c.isalnum() or c in "_-:." for c in name)


def scan_sh(repo: str, rel: str, text: str) -> list[dict]:
    out: list[dict] = []
    lines = text.split("\n")
    if len(lines) > 20000:
        return out
    tainted: set = set()
    assigned: set = set()
    nounset = False
    # 1차: 파일 전체에서 대입된 이름 (rm -rf 의 '한 번도 대입되지 않은 변수' 판단용)
    for raw in lines:
        ln = _strip_comment(raw).strip()
        if not ln:
            continue
        if ln.startswith("set ") and ("-u" in ln.split() or "nounset" in ln or
                                      any(t.startswith("-") and not t.startswith("--") and "u" in t for t in ln.split()[1:])):
            nounset = True
        for seg in ln.replace("&&", ";").replace("||", ";").split(";"):
            s = seg.strip()
            for kw in ("export ", "local ", "readonly ", "declare ", "typeset "):
                if s.startswith(kw):
                    s = s[len(kw):].strip()
                    while s.startswith("-"):
                        s = s.split(None, 1)[1] if " " in s else ""
            eq = s.find("=")
            if eq > 0 and _SH_NAME.fullmatch(s[:eq].rstrip("+")):
                assigned.add(s[:eq].rstrip("+"))
            toks = _blank_quotes(s).split()
            if toks and toks[0] in ("read", "for", "getopts", "select"):
                assigned.update(t for t in toks[1:] if _SH_NAME.fullmatch(t))
            elif len(toks) > 2 and toks[0] in ("while", "until") and toks[1] == "read":
                assigned.update(t for t in toks[2:] if _SH_NAME.fullmatch(t))
    depth, in_func = 0, False
    for no, raw in enumerate(lines, 1):
        if len(raw) > 4000:
            continue
        ln = _strip_comment(raw).strip()
        if not ln:
            continue
        bq = _blank_quotes(ln)
        # 함수 범위: 함수 안의 $1 은 함수 인자
        if not in_func and _sh_fn_head(bq):
            in_func, depth = True, 0
        in_func_line = in_func
        if in_func:
            depth += bq.count("{") - bq.count("}")
            if depth <= 0 and "}" in bq:
                in_func = False
        spans = [(m.start(), m.group(0)) for m in _TOKEN.finditer(bq)]
        toks = bq.split()
        # ---- 외부 입력 변수 수집
        for i, t in enumerate(toks):
            if t == "read" and _sh_cmd_at(toks, i) or (t == "read" and i > 0 and toks[i - 1] in ("while", "until")):
                skip = False
                for u in toks[i + 1:]:
                    if skip:
                        skip = False
                        continue
                    if u.startswith("-"):
                        skip = u in ("-p", "-t", "-n", "-N", "-d", "-u", "-i", "-a")
                        continue
                    if u in ("<", "<<<", ";", "do", "&&", "||", "|") or u.startswith(("<", ";")):
                        break
                    if _SH_NAME.fullmatch(u.rstrip(";")):
                        tainted.add(u.rstrip(";"))
            if t == "getopts" and _sh_cmd_at(toks, i) or (t == "getopts" and i > 0 and toks[i - 1] == "while"):
                tainted.add("OPTARG")
        if len(toks) >= 4 and toks[0] == "for" and toks[2] == "in" and not in_func_line and \
                any(x in ln for x in ('"$@"', "$@", "$*")) and _SH_NAME.fullmatch(toks[1]):
            tainted.add(toks[1])
        s = ln
        for kw in ("export ", "local ", "readonly ", "declare ", "typeset "):
            if s.startswith(kw):
                s = s[len(kw):].strip()
                while s.startswith("-"):
                    s = s.split(None, 1)[1] if " " in s else ""
        eq = s.find("=")
        if eq > 0 and _SH_NAME.fullmatch(s[:eq].rstrip("+")):
            name, rhs = s[:eq].rstrip("+"), s[eq + 1:]
            if "getopt " in rhs and "$(" in rhs:
                pass                                  # getopt 이 인용해서 돌려준 값 (eval set -- "$x" 관용구)
            elif _sh_refs(rhs, tainted, in_func_line):
                tainted.add(name)
            elif not s[:eq].endswith("+"):
                tainted.discard(name)                 # 고정값으로 다시 대입
        # ---- eval
        for i, t in enumerate(toks):
            if t == "eval" and _sh_cmd_at(toks, i):
                rest = ln[spans[i][0] + 4:]
                if toks[i + 1:i + 3] == ["set", "--"]:
                    break
                if "$(curl" in rest.replace(" ", "") or "$(wget" in rest.replace(" ", "") or "`curl" in rest or "`wget" in rest:
                    _hit(out, repo, rel, no, "CONFIG", "sh-remote-exec", "내려받은 내용을 eval 로 바로 실행 (공급망 위험)", raw)
                    break
                refs = _sh_refs(rest, tainted, in_func_line)
                if refs:
                    _hit(out, repo, rel, no, "CMDI", "sh-eval-input",
                         f"eval 에 외부 입력({', '.join(sorted(set(refs)))[:60]})이 들어감 (명령 주입)", raw)
                break
        # ---- sh -c / bash -c
        for i, t in enumerate(toks):
            base = t.rsplit("/", 1)[-1]
            if base in _SHELLS and _sh_cmd_at(toks, i):
                j = i + 1
                while j < len(toks) and j <= i + 3 and toks[j].startswith("-") and not toks[j].endswith("c"):
                    j += 1
                if j < len(toks) and toks[j].startswith("-") and not toks[j].startswith("--") and toks[j].endswith("c"):
                    rest = _first_word(ln[spans[j][0] + len(toks[j]):])     # 명령문은 -c 바로 뒤 한 단어 (그 뒤는 인자)
                    flat = rest.replace(" ", "")
                    if "$(curl" in flat or "$(wget" in flat or "`curl" in rest or "`wget" in rest:
                        _hit(out, repo, rel, no, "CONFIG", "sh-remote-exec", "내려받은 스크립트를 셸로 바로 실행 (공급망 위험)", raw)
                    else:
                        refs = _sh_refs(rest, tainted, in_func_line)
                        if refs:
                            _hit(out, repo, rel, no, "CMDI", "sh-shell-c-input",
                                 f"{base} -c 명령문에 외부 입력({', '.join(sorted(set(refs)))[:60]})이 들어감 (명령 주입)", raw)
                elif j < len(toks) and toks[j].startswith("<(") and ("curl" in ln or "wget" in ln):
                    _hit(out, repo, rel, no, "CONFIG", "sh-remote-exec", "내려받은 스크립트를 셸로 바로 실행 (공급망 위험)", raw)
                break
        # ---- rm -rf $VAR
        for i, t in enumerate(toks):
            if t.rsplit("/", 1)[-1] != "rm" or not _sh_cmd_at(toks, i):
                continue
            flags, paths = "", []
            for u in toks[i + 1:]:
                if u in (";", "&&", "||", "|", "&") or u.startswith((";", "&&", "||")):
                    break
                if u == "--recursive":
                    flags += "r"
                elif u == "--force":
                    flags += "f"
                elif u.startswith("-") and not u.startswith("--"):
                    flags += u[1:]
                elif not u.startswith("--"):
                    paths.append(u)
            if not (("r" in flags or "R" in flags) and "f" in flags):
                break
            for pth in paths:
                if not pth.startswith("$") or ":?" in pth or ":-" in pth or ":=" in pth or ":+" in pth:
                    continue                          # 인용했거나 ${X:?} 로 빈 값을 막음
                m = _SH_VAR.match(pth)
                pos = _SH_POS.match(pth)
                if m:
                    v = m.group(1)
                    if v in tainted or v in _REQ_ENV:
                        _hit(out, repo, rel, no, "PATH", "sh-rm-unquoted",
                             f"rm -rf 경로가 인용 없는 외부 입력 변수 ${v} (공백·빈 값·경로 조작으로 다른 위치 삭제)", raw)
                        break
                elif pos and not in_func_line:
                    _hit(out, repo, rel, no, "PATH", "sh-rm-unquoted",
                         f"rm -rf 경로가 인용 없는 위치 인자 {pos.group(0)} (공백·빈 값·경로 조작으로 다른 위치 삭제)", raw)
                    break
            break
    return out


# ----------------------------------------------------------------------------- PowerShell
def _ps_strip_comment(line: str) -> str:
    b = _blank_quotes(line)
    i = b.find("#")
    while i >= 0:
        if i == 0 or b[i - 1] in " \t;":
            return line[:i]
        i = b.find("#", i + 1)
    return line


_PS_NOT_VAR = frozenset(("true", "false", "null", "_", "psitem", "env", "this", "error", "host", "pscmdlet", "psscriptroot",
                         "myinvocation", "lastexitcode", "matches", "input", "pwd", "home", "pshome", "psversiontable"))


def scan_ps(repo: str, rel: str, text: str) -> list[dict]:
    out: list[dict] = []
    lines = text.split("\n")
    if len(lines) > 20000:
        return out
    tainted: set = set()
    depth, in_func, in_param, pdepth, seen_func = 0, False, False, 0, False
    for no, raw in enumerate(lines, 1):
        if len(raw) > 4000:
            continue
        ln = _ps_strip_comment(raw).strip()
        if not ln:
            continue
        low = ln.lower()
        bq = _blank_quotes(ln)
        if low.startswith(("function ", "filter ")) and not in_func:
            in_func, depth, seen_func = True, 0, True
        was_func = in_func
        if in_func:
            depth += bq.count("{") - bq.count("}")
            if depth <= 0 and "}" in bq:
                in_func = False
        # 스크립트 수준 param( … ) 블록의 변수 = 스크립트 인자
        if not was_func and not seen_func and not in_param and low.replace(" ", "").startswith(("param(", "[cmdletbinding(")):
            if "param" in low:
                in_param, pdepth = True, 0
        elif not was_func and not seen_func and not in_param and low.replace(" ", "") == "param":
            in_param, pdepth = True, 0
        if in_param:
            for m in _PS_VAR.finditer(bq):
                v = m.group(1).lower()
                if v not in _PS_NOT_VAR:
                    tainted.add(v)
            pdepth += bq.count("(") - bq.count(")")
            if pdepth <= 0 and ")" in bq:
                in_param = False
            continue
        t1 = _blank_quotes(ln, single_only=True)

        def refs(text_):
            r = [m.group(1) for m in _PS_VAR.finditer(text_) if m.group(1).lower() in tainted]
            if not was_func and "$args" in text_.lower():
                r.append("args")
            return r
        # 대입 전파: $x = Read-Host … / $y = "… $x …"
        if ln.startswith("$"):
            m = _PS_VAR.match(ln)
            rest = ln[m.end():].lstrip() if m else ""
            if m and rest.startswith("=") and not rest.startswith("=="):
                rhs = rest[1:]
                v = m.group(1).lower()
                if "read-host" in rhs.lower() or refs(_blank_quotes(rhs, single_only=True)):
                    tainted.add(v)
                elif v not in _PS_NOT_VAR:
                    tainted.discard(v)
        if _PS_SECURE.search(ln):
            _hit(out, repo, rel, no, "CONFIG", "ps-plaintext-securestring",
                 "ConvertTo-SecureString 에 평문 리터럴 (하드코딩된 비밀번호)", raw)
            continue
        m = _PS_IEX.search(bq)
        sb = low.find("[scriptblock]::create(")
        if m or sb >= 0:
            if m and ("downloadstring(" in low or "invoke-webrequest" in low or "invoke-restmethod" in low or
                      " irm " in " " + low or " iwr " in " " + low or "downloadfile(" in low or "curl " in low or "wget " in low):
                _hit(out, repo, rel, no, "CONFIG", "ps-remote-exec", "내려받은 내용을 Invoke-Expression 으로 바로 실행 (공급망 위험)", raw)
                continue
            rest = t1[m.end():] if m else t1[sb:]
            r = refs(rest)
            if not r and m and "|" in bq[:m.start()]:
                r = refs(t1[:m.start()])              # $cmd | iex
            if r:
                _hit(out, repo, rel, no, "CMDI", "ps-iex-input",
                     f"Invoke-Expression 에 외부 입력(${', $'.join(sorted(set(r)))[:60]})이 들어감 (명령 주입)", raw)
    return out


# ----------------------------------------------------------------------------- 배치
def scan_bat(repo: str, rel: str, text: str) -> list[dict]:
    out: list[dict] = []
    lines = text.split("\n")
    if len(lines) > 20000:
        return out
    called = set()
    for raw in lines:
        low = raw.strip().lower()
        i = low.find("call :")
        if i >= 0:
            lab = low[i + 6:].split()[0] if low[i + 6:].split() else ""
            if lab:
                called.add(lab)
    tainted: set = set()
    in_sub = False
    for no, raw in enumerate(lines, 1):
        if len(raw) > 4000:
            continue
        ln = raw.strip()
        if ln.startswith("@"):
            ln = ln[1:].strip()
        low = ln.lower()
        if not ln or low.startswith(("rem ", "::")) or low == "rem":
            continue
        if ln.startswith(":"):
            lab = ln[1:].split()
            if lab and lab[0].lower() in called:
                in_sub = True                         # call :label 로 불리는 서브루틴: %1 은 호출 인자
            continue

        def refs(text_):
            r = [m.group(1) for m in _BAT_VAR.finditer(text_) if m.group(1).upper() in tainted]
            if not in_sub:
                r += [m.group(0) for m in _BAT_POS.finditer(text_)]
            return r
        if low.startswith("set "):
            body = ln[4:].strip()
            if body.lower().startswith("/p"):
                nm = body[2:].strip().strip('"').split("=", 1)[0].strip()
                if _SH_NAME.fullmatch(nm):
                    tainted.add(nm.upper())
                continue
            if not body.lower().startswith("/a"):
                body = body.strip('"')
                if "=" in body:
                    nm, rhs = body.split("=", 1)
                    nm = nm.strip()
                    if _SH_NAME.fullmatch(nm):
                        if refs(rhs):
                            tainted.add(nm.upper())
                        else:
                            tainted.discard(nm.upper())
                continue
        toks = low.replace('"', " ").split()
        hit = False
        for i, t in enumerate(toks):
            b = t.rsplit("\\", 1)[-1]
            if b in ("cmd", "cmd.exe") and any(x in ("/c", "/k") for x in toks[i + 1:i + 4]):
                k = low.find("/c", low.find(b))
                k = k if k >= 0 else low.find("/k", low.find(b))
                r = refs(ln[k + 2:]) if k >= 0 else []
                if r:
                    _hit(out, repo, rel, no, "CMDI", "bat-cmd-input",
                         f"cmd /c 명령문에 외부 입력({', '.join(sorted(set(r)))[:60]})이 들어감 (명령 주입)", raw)
                    hit = True
                break
            if b in ("powershell", "powershell.exe", "pwsh", "pwsh.exe"):
                k = -1
                for opt in ("-command", "-encodedcommand", "-c ", "-enc "):
                    k = low.find(opt, low.find(b))
                    if k >= 0:
                        k += len(opt)
                        break
                if k >= 0 and _PS_IEX.search(ln) and ("downloadstring(" in low or "invoke-webrequest" in low or
                                                     "invoke-restmethod" in low or " irm " in low or " iwr " in low):
                    _hit(out, repo, rel, no, "CONFIG", "ps-remote-exec", "내려받은 내용을 Invoke-Expression 으로 바로 실행 (공급망 위험)", raw)
                    hit = True
                elif k >= 0:
                    r = refs(ln[k:])
                    if r:
                        _hit(out, repo, rel, no, "CMDI", "bat-cmd-input",
                             f"powershell -Command 에 외부 입력({', '.join(sorted(set(r)))[:60]})이 들어감 (명령 주입)", raw)
                        hit = True
                break
        if hit:
            continue
    return out


def scan_shell(repo: str, rel: str, text: str, ext: str) -> list[dict]:
    """ext: 확장자 (#! 로 판별한 확장자 없는 셸 스크립트는 '.sh')"""
    try:
        if ext in SH_EXT:
            return scan_sh(repo, rel, text)
        if ext in PS_EXT:
            return scan_ps(repo, rel, text)
        if ext in BAT_EXT:
            return scan_bat(repo, rel, text)
    except Exception:  # noqa: BLE001 - 스크립트 하나의 이상한 구문이 레포 분석을 막지 않게
        return []
    return []
