"""재채점 도구 (bench/whatif.py) — 규칙 적용 부분만 (저장된 벤치 결과 없이 확인)."""
import sys
from collections import Counter
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bench"))
import whatif as W


class R:
    @staticmethod
    def drop(v):
        return v["rule"] == "r-noise"

    @staticmethod
    def rescue(v):
        return "SSRF" if v["rule"] == "r-back" else False


def main():
    d = {"cands": [{"type": "INJECTION", "cat": "XSS", "repo": "grp/CVE-2026-1", "file": "a.js", "line": 3, "facts": {"rule": "r-noise", "code": "x"}},
                   {"type": "INJECTION", "cat": "XSS", "repo": "grp/CVE-2026-1", "file": "a.js", "line": 9, "facts": {"rule": "r-keep"}}],
         "finds": [{"sink": {"repo": "grp/CVE-2026-1", "file": "a.js", "line": 3, "cat": "XSS", "rule": "r-noise"}, "verdict": "NO_CALLER"}],
         "dropped": [{"stage": "trace", "reason": "x", "repo": "grp/CVE-2026-2", "file": "b.py", "line": 7, "rule": "r-back", "cat": "PATH"},
                     {"stage": "trace", "reason": "x", "repo": "grp/CVE-2026-2", "file": "b.py", "line": 7, "rule": "r-back", "cat": "PATH"},
                     {"stage": "trace", "reason": "x", "repo": "grp/CVE-2026-2", "file": "b.py", "line": 8, "rule": "r-other", "cat": "PATH"}]}
    log, touched = Counter(), set()
    c, f = W.apply(d, R, log, touched)
    assert [x["line"] for x in c] == [9, 7], c                    # 잡음 후보는 빠지고, 되살린 것은 한 번만 붙는다
    assert c[1]["cat"] == "SSRF" and c[1]["type"] == "INJECTION"   # 규칙이 돌려준 유형으로 센다
    assert f == [], f
    assert log == {"뺌(후보)": 1, "뺌(결과)": 1, "되살림": 1}, log
    assert touched == {"grp/CVE-2026-1", "grp/CVE-2026-2"}, touched
    assert len(d["cands"]) == 2 and len(d["finds"]) == 1             # 원본은 바꾸지 않는다
    v = W.view(d["cands"][0], "candidate")
    assert (v["kind"], v["rule"], v["code"]) == ("candidate", "r-noise", "x")
    print("whatif_test OK")


if __name__ == "__main__":
    main()
