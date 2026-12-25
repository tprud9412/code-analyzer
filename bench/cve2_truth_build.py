"""정답(ground truth) 생성: 수정 커밋 diff 의 변경 hunk → pre 버전 줄 범위 + 감싸는 함수/메서드/라우트 핸들러 이름.

입력 : ghsa/meta.json (GitHub API 커밋 패치), ghsa/fetch_plan.json, authz_annot.py (수동 주석)
       authz/pre/grp/<CVE>, authz/post/grp/<CVE> (얕게 받은 소스)
출력 : authz_truth.json
"""
import json
import os
import re
import sys
from pathlib import Path

S = Path(__file__).resolve().parent
# 세트 폴더: 기본은 bench/cve2. 다른 세트(cve3 등)는 CVE_SET_DIR 로 지정 (meta/fetch_plan/annot/pre/post 가 그 안에 있어야 한다)
D = Path(os.environ.get("CVE_SET_DIR") or S / "cve2")
sys.path.insert(0, str(S))
A = json.load(open(D / "annot.json", encoding="utf-8"))

SRC = re.compile(r"\.(java|kt|kts|groovy|js|jsx|ts|tsx|mjs|cjs|vue|svelte|py|php|rb|go|cs|sol|ya?ml|xml)$")
NOISE = re.compile(r"(?i)(^|/)(tests?|spec|specs|__tests__|testing|e2e|cypress|docs?|fixtures?|changelog|translations?|locales?|"
                   r"lang|i18n|public/build|dist|\.github|migrations?)(/|$)|(Test|Tests|IT|Spec)\.(java|kt)$|\.(test|spec)\.[jt]sx?$|"
                   r"(^|/)test_[^/]*\.py$|_test\.py$|Test\.php$|(package-lock|yarn\.lock|pnpm-lock|composer\.lock|poetry\.lock)|"
                   r"\.md$|\.min\.js$|_test\.go$|\.t\.sol$|(^|/)mocks?/")
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")
LANG_OF = {".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".groovy": "java", ".js": "js", ".jsx": "js", ".mjs": "js",
           ".cjs": "js", ".ts": "ts", ".tsx": "ts", ".vue": "js", ".svelte": "js", ".py": "python", ".php": "php", ".rb": "ruby", ".go": "go", ".cs": "csharp", ".sol": "solidity"}


def hunks(patch: str):
    """각 hunk 의 (pre 변경 줄 목록, post 변경 줄 목록, 헤더 문맥). 순수 추가는 삽입 위치 앞 줄을 pre 쪽 기준점으로 쓴다."""
    out, cur = [], None
    o = n = 0
    for ln in patch.splitlines():
        m = HUNK.match(ln)
        if m:
            cur = {"pre": [], "post": [], "dele": [], "ins": [], "ctx": m.group(5).strip()}
            out.append(cur)
            o, n = int(m.group(1)), int(m.group(3))
            continue
        if cur is None:
            continue
        if ln.startswith("-"):
            cur["pre"].append(o)
            cur["dele"].append(o)
            o += 1
        elif ln.startswith("+"):
            cur["post"].append(n)
            cur["pre"].append(max(o - 1, 1))   # 삽입 지점(앞 줄)
            cur["pre"].append(o)               # 삽입 지점(뒤 줄)
            cur["ins"].append((max(o - 1, 1), o, n))
            n += 1
        elif ln.startswith("\\"):
            continue
        else:
            o += 1
            n += 1
    return out


def ranges(nums):
    nums = sorted(set(nums))
    rs = []
    for x in nums:
        if rs and x <= rs[-1][1] + 1:
            rs[-1][1] = x
        else:
            rs.append([x, x])
    return rs


# ----------------------------------------------------------------------------- 함수 경계 찾기
KW = {"if", "for", "while", "switch", "catch", "return", "new", "else", "do", "try", "synchronized", "when", "foreach", "elseif",
      "function", "throw", "super", "this", "await", "typeof", "with", "sizeof", "case", "match"}
DECL = {
    "java": [re.compile(r"^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:(?:public|private|protected|static|final|synchronized|abstract|default|native|"
                        r"override|open|suspend|internal|inline|operator)\s+)*(?:<[^>]+>\s+)?[\w<>\[\],.?\s]+?\s+(\w+)\s*\([^;{]*\)?[^;]*$"),
             re.compile(r"^\s*(?:def)\s+(\w+)\s*\(")],
    "kotlin": [re.compile(r"^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:(?:public|private|protected|internal|override|open|suspend|inline|operator|abstract)\s+)*fun\s+(?:<[^>]+>\s*)?(?:[\w.]+\.)?(\w+)\s*\(")],
    "php": [re.compile(r"^\s*(?:(?:public|private|protected|static|final|abstract)\s+)*function\s+&?\s*(\w+)\s*\(")],
    "js": [re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*(\w+)\s*\("),
           re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*(?::\s*[\w<>\[\]|, ]+)?\s*=>|\w+\s*=>)"),
           re.compile(r"^\s*(?:public\s+|private\s+|protected\s+|static\s+|async\s+|readonly\s+|override\s+)*(\w+)\s*(?:<[^>]*>)?\s*\([^;]*\)\s*(?::\s*[^={;]+)?\s*\{\s*$"),
           re.compile(r"^\s*(\w+)\s*[:=]\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*=>)"),
           re.compile(r"^\s*(?:[\w$]+\.)+([\w$]+)\s*=\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*=>|\w+\s*=>)")],
}
DECL["ts"] = DECL["js"]
DECL["go"] = [re.compile(r"^func\s+(?:\([^)]*\)\s*)?(\w+)\s*[\[(]")]
DECL["solidity"] = [re.compile(r"^\s*(?:function|modifier)\s+(\w+)"), re.compile(r"^\s*(constructor|receive|fallback)\s*\(")]
RB_DEF = re.compile(r"^(\s*)def\s+(?:self\.)?(\w+[?!]?)")
ROUTE_JS = re.compile(r"""\b(?:router|app|api|route|server|fastify)\.(get|post|put|patch|delete|all|use)\(\s*(\[?\s*['"`][^'"`]+['"`])""")
PY_DEF = re.compile(r"^(\s*)(?:async\s+)?def\s+(\w+)\s*\(")
PY_CLS = re.compile(r"^(\s*)class\s+(\w+)")
CLS_C = re.compile(r"^\s*(?:export\s+)?(?:(?:public|private|protected|abstract|final|open|data|internal|sealed|default)\s+)*(?:class|interface|object|trait|enum|contract|library)\s+(\w+)")


def _brace_end(lines, start):
    """start 줄(0-base)부터 첫 '{' 이후 균형이 0 이 되는 줄(0-base). 문자열/주석은 대략 제거."""
    depth, seen = 0, False
    for i in range(start, min(len(lines), start + 4000)):
        s = re.sub(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|`[^`]*`|//.*$|#.*$", "", lines[i]) if not lines[i].lstrip().startswith("*") else ""
        for ch in s:
            if ch == "{":
                depth += 1
                seen = True
            elif ch == "}":
                depth -= 1
                if seen and depth <= 0:
                    return i
        if not seen and i - start > 6:      # 선언 뒤 6줄 안에 '{' 가 없으면 함수 본문이 아님 (인터페이스 선언 등)
            return start + (1 if s.rstrip().endswith(";") else 0)
    return len(lines) - 1


def enclosing_c(lines, ln, lang):
    """C 계열: ln(1-base)을 감싸는 가장 가까운 함수 선언 (이름, 시작, 끝) 과 클래스 이름."""
    pats = DECL.get(lang if lang in DECL else "java", DECL["java"])
    best = None
    for i in range(min(ln - 1, len(lines) - 1), max(-1, ln - 1 - 3000), -1):
        t = lines[i]
        name = None
        if lang in ("js", "ts"):
            m = ROUTE_JS.search(t)
            if m:
                name = f"{m.group(1).upper()} {m.group(2).strip('[ ').strip(chr(39)).strip(chr(34)).strip('`')}"
        if name is None:
            for p in pats:
                m = p.match(t)
                if m and m.group(1) not in KW:
                    name = m.group(1)
                    break
        if not name:
            continue
        end = _brace_end(lines, i)
        if end + 1 >= ln:
            best = (name, i + 1, end + 1)
            break
    if not best:
        return None
    cls = None
    for j in range(best[1] - 2, -1, -1):
        m = CLS_C.match(lines[j])
        if m and _brace_end(lines, j) + 1 >= best[2]:
            cls = m.group(1)
            break
    return (f"{cls}.{best[0]}" if cls else best[0]), best[1], best[2]


def enclosing_py(lines, ln):
    ln = min(ln, len(lines))
    tgt = lines[ln - 1] if ln >= 1 else ""
    # 대상 줄이 빈 줄이면 위쪽 첫 비어 있지 않은 줄의 들여쓰기 사용
    k = ln - 1
    while k > 0 and not lines[k].strip():
        k -= 1
    ind = len(lines[k]) - len(lines[k].lstrip()) if lines else 0
    fn = None
    for i in range(k, -1, -1):
        m = PY_DEF.match(lines[i])
        if m and (len(m.group(1)) < ind or i == k):
            fn = (m.group(2), i + 1, len(m.group(1)))
            break
    if not fn:
        return None
    # 함수 끝: 같은/더 얕은 들여쓰기의 다음 비어 있지 않은 코드 줄 직전
    end = len(lines)
    for j in range(fn[1], len(lines)):
        s = lines[j]
        if s.strip() and not s.lstrip().startswith(("#", ")", "]")) and len(s) - len(s.lstrip()) <= fn[2] and not s.lstrip().startswith("@"):
            end = j
            break
    if end < ln:
        return None
    cls = None
    for i in range(fn[1] - 2, -1, -1):
        m = PY_CLS.match(lines[i])
        if m and len(m.group(1)) < fn[2]:
            cls = m.group(2)
            break
        if PY_DEF.match(lines[i]) and len(PY_DEF.match(lines[i]).group(1)) < fn[2]:
            break
    return (f"{cls}.{fn[0]}" if cls else fn[0]), fn[1], end


IGN = re.compile(r"^\s*($|import\b|from\s+[\w.]+\s+import\b|use\s+[\w\\]|package\s|namespace\s|#(?!\[)|//|/\*|\*|"
                 r"(const|let|var)\s+[\w{}\s,]+=\s*require\()")


def enclosing(lines, ln, lang):
    if not lines or ln < 1:
        return None
    ln = min(ln, len(lines))
    if lines[ln - 1].lstrip().startswith("@"):        # 데코레이터/어노테이션 줄 → 바로 아래 선언
        for j in range(ln, min(len(lines), ln + 8)):
            if not lines[j].lstrip().startswith("@") and lines[j].strip():
                ln = j + 1
                break
    if lang == "python":
        return enclosing_py(lines, ln)
    if lang == "ruby":                                 # def 와 같은 들여쓰기의 end 까지
        for i in range(ln - 1, -1, -1):
            m = RB_DEF.match(lines[i])
            if m:
                end = next((j for j in range(i + 1, len(lines)) if lines[j].rstrip() == m.group(1) + "end"), i)
                return (m.group(2), i + 1, end + 1) if end + 1 >= ln else None
        return None
    return enclosing_c(lines, ln, lang)


def ignorable(lines, ln):
    return not lines or ln < 1 or ln > len(lines) or bool(IGN.match(lines[ln - 1]))


def _tail(name):
    return re.split(r"[.]", name)[-1]


def enclosing_class(lines, ln, lang):
    """함수 밖(클래스 본문)의 줄이면 감싸는 클래스 (이름, 시작, 끝)."""
    if not lines:
        return None
    ln = min(ln, len(lines))
    if lang == "python":
        k = ln - 1
        while k > 0 and not lines[k].strip():
            k -= 1
        ind = len(lines[k]) - len(lines[k].lstrip())
        for i in range(k, -1, -1):
            m = PY_CLS.match(lines[i])
            if m and (len(m.group(1)) < ind or i == k):
                ci = len(m.group(1))
                end = len(lines)
                for j in range(i + 1, len(lines)):
                    s = lines[j]
                    if s.strip() and not s.lstrip().startswith(("#", ")", "]", "@")) and len(s) - len(s.lstrip()) <= ci:
                        end = j
                        break
                return (m.group(2), i + 1, end) if end >= ln else None
        return None
    for i in range(ln - 1, max(-1, ln - 1 - 5000), -1):
        m = CLS_C.match(lines[i])
        if m:
            end = _brace_end(lines, i)
            if end + 1 >= ln:
                return m.group(1), i + 1, end + 1
    return None


def read_lines(p: Path):
    try:
        return p.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def main():
    meta = {m["cve"]: m for m in json.load(open(D / "meta.json", encoding="utf-8"))}
    plan = {p["cve"]: p for p in json.load(open(D / "fetch_plan.json"))}
    out = []
    for cve, an in A.items():
        m, p = meta[cve], plan[cve]
        c = next(c for c in m["commits"] if c["sha"] == p["post"])
        pre_root = D / "pre" / "grp" / cve
        post_root = D / "post" / "grp" / cve
        files = []
        for f in c["files"]:
            fn = f["filename"]
            if not SRC.search(fn) or NOISE.search(fn):
                continue
            if an.get("excl") and re.search(an["excl"], fn):
                continue
            primary = bool(re.search(an["prim"], fn))
            if not primary and len(c["files"]) > 12:     # 큰 커밋에서는 핵심 파일만 남긴다 (리팩터링 잡음 제거)
                continue
            lang = LANG_OF.get(Path(fn).suffix.lower(), "config")
            pre_ls = read_lines(pre_root / fn) if f["status"] != "added" else []
            post_ls = read_lines(post_root / fn) if f["status"] != "removed" else []
            hs = hunks(f.get("patch", ""))
            pre_nums = [x for h in hs for x in h["pre"]] if f["status"] != "added" else []
            post_nums = [x for h in hs for x in h["post"]]
            pre_r, post_r = ranges(pre_nums), ranges(post_nums)
            funcs, post_funcs, ctxs = [], [], []
            for h in hs:
                if h["ctx"]:
                    ctxs.append(h["ctx"][:120])
            def add(lst, e, kind="function"):
                if e and not any(x["name"] == e[0] and x["start"] == e[1] for x in lst):
                    lst.append({"name": e[0], "start": e[1], "end": e[2], "kind": kind})

            if lang != "config":
                # post 쪽: 추가/변경 줄을 감싸는 함수, 함수 밖이면 클래스, 그것도 없으면 파일 최상위
                post_name_of = {}
                for a, b in post_r:
                    for ln in range(a, b + 1):
                        if ignorable(post_ls, ln):
                            continue
                        e = enclosing(post_ls, ln, lang) if post_ls else None
                        if e:
                            add(post_funcs, e)
                        else:
                            k = enclosing_class(post_ls, ln, lang) if post_ls else None
                            add(post_funcs, k, "class") if k else add(post_funcs, ("<top-level>", 1, len(post_ls)), "file")
                        post_name_of[ln] = e[0] if e else None
                # pre 쪽: 삭제 줄을 감싸는 함수 + 추가 줄의 삽입 지점 중 post 에서 같은 이름 함수 안인 것
                dels = [x for h in hs for x in h["dele"]] if pre_ls else []
                for ln in dels:
                    if ignorable(pre_ls, ln):
                        continue
                    e = enclosing(pre_ls, ln, lang)
                    if e:
                        add(funcs, e)
                    else:
                        k = enclosing_class(pre_ls, ln, lang)
                        add(funcs, k, "class") if k else add(funcs, ("<top-level>", 1, len(pre_ls)), "file")
                for h in hs:
                    if not pre_ls:
                        break
                    for before, after, pn in h["ins"]:
                        if pn not in post_name_of:      # 무시한 줄(import/주석/빈 줄)
                            continue
                        want = post_name_of.get(pn)
                        cands = [enclosing(pre_ls, before, lang), enclosing(pre_ls, after, lang)]
                        if want:
                            for e in cands:
                                if e and _tail(e[0]) == _tail(want):
                                    add(funcs, e)
                                    break
                        else:
                            k = enclosing_class(pre_ls, after, lang) or enclosing_class(pre_ls, before, lang)
                            if k:
                                add(funcs, k, "class")
                            elif not any(cands):
                                add(funcs, ("<top-level>", 1, len(pre_ls)), "file")
            # 파일 전체를 감싸는 너무 큰 '함수'(모듈 IIFE 등)는 제외
            keep = lambda x: (x["kind"] == "function" and x["end"] - x["start"] < 1500) or                 (x["kind"] == "class" and x["end"] - x["start"] < 400) or (x["kind"] == "file" and lang == "php" and not any(CLS_C.match(t) for t in (pre_ls or post_ls)))
            funcs = [x for x in funcs if keep(x)]
            post_funcs = [x for x in post_funcs if keep(x)]
            files.append({"path": fn, "status": f["status"], "primary": primary, "lang": lang,
                          "pre_ranges": pre_r, "post_ranges": post_r,
                          "functions": [x["name"] if x["kind"] == "function" else f"{x['kind']}:{x['name']}" for x in funcs], "function_spans": funcs,
                          "post_function_spans": post_funcs, "hunk_context": ctxs[:10],
                          "pre_exists": bool(pre_ls), "post_exists": bool(post_ls)})
        if not any(f["primary"] for f in files):
            print("  [경고] 핵심 파일 없음", cve)
        lang = an["lang"]
        out.append({"cve": cve, "ghsa": m["ghsa"], "cwe": m["cwe"], "ecosystem": m["ecosystem"], "lang": lang,
                    "lang_group": {"kotlin": "java", "ts": "js"}.get(lang, lang), "package": m["package"],
                    "repo_url": f"https://github.com/{p['repo']}", "pre_sha": p["pre"], "post_sha": p["post"],
                    "fix_commit_url": f"https://github.com/{p['repo']}/commit/{p['post']}",
                    "advisory_url": f"https://github.com/advisories/{m['ghsa']}",
                    "files": files, "fix_pattern": an["pat"][0], "cat": an.get("cat"), "fix_patterns": an["pat"], "summary": an["s"],
                    "advisory_summary": m["summary"]})
        nf = sum(len(f["functions"]) for f in files)
        print(f"{cve:16} {lang:7} files={len(files):2} prim={sum(f['primary'] for f in files)} funcs={nf:2} "
              f"{'; '.join(n for f in files if f['primary'] for n in f['functions'])[:110]}")
    (D / "truth.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print("saved", len(out))


if __name__ == "__main__":
    main()
