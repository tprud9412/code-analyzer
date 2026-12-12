"""취약 함수 복제본 서명(analyzer/code/data/clone_signatures.json) 만들기.

  python bench/build_clone_sigs.py --set <truth.json> <pre/grp> <post/grp> [--set ...] --out <서명 파일>

진실 파일의 각 CVE 에 대해 패치 전 함수(function_spans)와 같은 이름의 패치 후 함수(post_function_spans)를 짝지어
analyzer.code.clones.make_signature 로 서명을 만든다. 아래는 만들지 않는다.
  - 패치 전 함수 범위가 없는 파일, 함수가 아닌 범위(class/file), 다른 함수 범위를 품은 바깥 함수
  - 패치 후에 같은 이름의 함수가 없는 경우 (지워졌거나 이름이 바뀜 — 패치가 넣은 줄을 알 수 없다)
  - 테스트·생성물·압축 파일, 300줄 넘는 함수, 정규화 후 5줄 미만 함수
  - 패치가 그 함수에서 줄을 지우거나 바꾸지 않은 경우 (추가만 한 패치), 지운 줄이 너무 흔한 경우

주의: 벤치마크가 채점하는 CVE 로 만든 서명은 그 CVE 의 pre 체크아웃에서 당연히 맞는다 (순환). 측정에는 쓰지 말 것.
"""
from __future__ import annotations

import argparse
import io
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from analyzer.code import clones  # noqa: E402

CWE_CAT = {
    "CWE-78": "CMDI", "CWE-77": "CMDI", "CWE-88": "CMDI", "CWE-89": "SQLI", "CWE-79": "XSS", "CWE-80": "XSS",
    "CWE-22": "PATH", "CWE-23": "PATH", "CWE-73": "PATH", "CWE-918": "SSRF", "CWE-502": "DESER",
    "CWE-94": "CODE", "CWE-95": "CODE", "CWE-611": "XXE", "CWE-601": "REDIRECT", "CWE-1321": "PROTO",
    "CWE-284": "AUTH", "CWE-285": "AUTH", "CWE-287": "AUTH", "CWE-306": "AUTH", "CWE-639": "AUTH",
    "CWE-862": "AUTH", "CWE-863": "AUTH",
}
PATTERN_CAT = {
    "AUTH_BYPASS": "AUTH", "PROTO_POLLUTION": "PROTO", "PATH_TRAVERSAL": "PATH", "SSRF": "SSRF", "XSS": "XSS",
    "DESERIALIZATION": "DESER", "CODE_EXEC": "CODE", "SQL_INJECTION": "SQLI", "SECOND_ORDER_INJECTION": "SQLI",
}
_TEST_PARTS = ("test", "tests", "__tests__", "spec", "specs", "e2e", "testdata", "test_data", "fixtures", "fixture",
               "__mocks__", "mocks", "examples", "example", "samples", "demo", "demos", "docs", "benchmarks")
_GEN_PARTS = ("node_modules", "dist", "build", "vendor", "third_party", "generated", "gen", "out", "target", ".next")


def skip_path(path: str) -> str:
    """서명을 만들지 않을 파일이면 그 이유 (정규식 없이 문자열로만 본다)."""
    p = path.replace("\\", "/").lower()
    parts = p.split("/")
    base = parts[-1]
    if "src/main/" not in p and any(x in _TEST_PARTS for x in parts[:-1]):
        return "test-path"
    stem = base.rsplit(".", 1)[0]
    if stem.startswith("test_") or stem.endswith(("_test", ".test", ".spec", "_spec", "tests", "test")) or base == "conftest.py":
        return "test-file"
    if any(x in _GEN_PARTS for x in parts[:-1]):
        return "generated-path"
    if ".min." in base or base.endswith((".bundle.js", ".pb.go", "_pb2.py", ".generated.ts", ".d.ts")):
        return "generated-file"
    return ""


def category(entry: dict) -> str:
    for c in entry.get("cwe") or []:
        if c in CWE_CAT:
            return CWE_CAT[c]
    return PATTERN_CAT.get(entry.get("fix_pattern") or "", "CUSTOM")


def read_lines(p: Path) -> list[str] | None:
    try:
        with io.open(p, encoding="utf-8", errors="replace", newline="") as fh:
            return fh.read().replace("\r\n", "\n").split("\n")
    except OSError:
        return None


def pair_spans(pre: list[dict], post: list[dict]) -> list[tuple[dict, dict | None]]:
    """같은 이름끼리 순서대로 짝짓는다. 이름이 같은 함수의 개수가 다르면 짝을 믿을 수 없으므로 None."""
    by_pre, by_post = {}, {}
    for s in pre:
        by_pre.setdefault(s.get("name"), []).append(s)
    for s in post:
        by_post.setdefault(s.get("name"), []).append(s)
    out = []
    for s in pre:
        a, b = by_pre[s.get("name")], by_post.get(s.get("name"), [])
        out.append((s, b[a.index(s)] if len(a) == len(b) else None))
    return out


def build(sets: list[tuple[str, str, str]]) -> tuple[list[dict], Counter]:
    sigs, why, seen = [], Counter(), set()
    for truth_p, pre_root, post_root in sets:
        truth = json.loads(Path(truth_p).read_text(encoding="utf-8"))
        for e in truth:
            cve = e.get("cve") or e.get("ghsa") or ""
            for f in e.get("files") or []:
                path = f.get("path") or ""
                spans = [s for s in (f.get("function_spans") or [])]
                if not spans:
                    why["no-pre-span"] += 1
                    continue
                fam = clones.family(f.get("lang") or e.get("lang"), path)
                if fam not in clones.SUPPORTED:
                    why["unsupported-lang"] += len(spans)
                    continue
                r = skip_path(path)
                if r:
                    why[r] += len(spans)
                    continue
                pre_l = read_lines(Path(pre_root) / cve / path)
                post_l = read_lines(Path(post_root) / cve / path)
                if pre_l is None or post_l is None:
                    why["file-missing"] += len(spans)
                    continue
                if max((len(l) for l in pre_l), default=0) > 2000:
                    why["minified"] += len(spans)
                    continue
                fn_spans = [s for s in spans if s.get("kind") == "function"]
                why["not-function"] += len(spans) - len(fn_spans)
                post_spans = [s for s in (f.get("post_function_spans") or []) if s.get("kind") == "function"]
                for s, ps in pair_spans(fn_spans, post_spans):
                    if any(o is not s and s["start"] <= o["start"] and o["end"] <= s["end"] and
                           (o["start"], o["end"]) != (s["start"], s["end"]) for o in fn_spans):
                        why["outer-of-nested"] += 1
                        continue
                    if ps is None:
                        why["no-post-pair"] += 1
                        continue
                    if s["end"] - s["start"] + 1 > clones.MAX_LINES:
                        why["too-long"] += 1
                        continue
                    pre_src = "\n".join(pre_l[s["start"] - 1:s["end"]])
                    post_src = "\n".join(post_l[ps["start"] - 1:ps["end"]])
                    sig, reason = clones.make_signature(
                        pre_src, post_src, fam, id=cve, name=(s.get("name") or "").rsplit(".", 1)[-1],
                        cat=category(e), url=e.get("advisory_url") or e.get("fix_commit_url") or "",
                        repo=e.get("repo_url") or "", path=path)
                    if not sig:
                        why[reason] += 1
                        continue
                    k = (sig["lang"], tuple(sig["lines"]), tuple(sig["del"]))
                    if k in seen:
                        why["duplicate"] += 1
                        continue
                    seen.add(k)
                    if e.get("ghsa"):
                        sig["ghsa"] = e["ghsa"]
                    sigs.append(sig)
    return sigs, why


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--set", nargs=3, action="append", metavar=("TRUTH", "PRE_GRP", "POST_GRP"), required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    sigs, why = build([tuple(x) for x in a.set])
    db = clones.CloneDB(sigs)                       # 읽을 때 한 번 더 거르는 조건을 통과한 것만 남긴다
    kept = [{k: v for k, v in g.items() if not k.startswith("_")} for g in db.sigs]
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with io.open(out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"version": 1, "signatures": kept}, fh, ensure_ascii=False, indent=0)
    print(f"서명 {len(kept)}개 → {out}")
    print("언어별:", dict(Counter(s["lang"] for s in kept)))
    print("버린 이유:", dict(why))
    return 0


if __name__ == "__main__":
    sys.exit(main())
