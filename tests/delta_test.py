"""회차 비교(analyzer/delta.py) 테스트: 줄이 밀려도 같은 취약점은 동일, 코드가 바뀌면 변경, 새로 생기면 신규"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analyzer.delta import compare, wanted  # noqa: E402


def cand(key, line, code, fn="f", file="a.py", typ="INJECTION", cat="SQLI", route=("GET", "/x")):
    return {"key": key, "type": typ, "cat": cat, "repo": "grp/r", "file": file, "line": line, "fn": fn,
            "entry": {"method": route[0], "path": route[1]}, "facts": {"rule": "py-sql"},
            "evidence": [{"kind": "sink", "code": code}], "title": f"{cat} — {fn}", "flags": ["문구는 비교에 쓰지 않음"]}


ok = True


def check(name, cond):
    global ok
    print(("OK   " if cond else "FAIL ") + name)
    ok = ok and cond


base = [cand("b1", 10, "db.execute('SELECT ' + q)"), cand("b2", 20, "os.system(cmd)", fn="g", cat="CMDI"),
        cand("b3", 30, "eval(x)", fn="h", cat="CODE"), cand("b4", 40, "", typ="AUTHZ", cat="AUTHZ", fn="k", route=("POST", "/y"))]
cur = [cand("c1", 15, "db.execute('SELECT '  +  q)"),                       # 줄 밀림 + 공백 차이 → 동일
       cand("c2", 25, "os.system(cmd)", fn="g", cat="CMDI", file="b.py"),   # 파일 이동 → 동일
       cand("c3", 30, "eval(user_input)", fn="h", cat="CODE"),              # 같은 함수, 코드 바뀜 → 변경
       cand("c4", 99, "", typ="AUTHZ", cat="AUTHZ", fn="k", route=("POST", "/y")),
       cand("c5", 50, "db.execute('DELETE ' + q)", fn="new_fn")]            # 신규
cur[3]["flags"] = ["분석기 고도화로 바뀐 문구"]
r = compare(base, cur)
s = r["status"]
check("줄 밀림·공백 차이는 동일", s["c1"] == "same")
check("파일 이동은 동일", s["c2"] == "same")
check("같은 함수에서 코드가 바뀌면 변경", s["c3"] == "changed")
check("인가 후보는 진입점이 같으면 문구가 바뀌어도 동일", s["c4"] == "same")
check("새 함수의 취약점은 신규", s["c5"] == "new")
check("통계", r["stats"] == {"new": 1, "changed": 1, "same": 3, "gone": 0, "base_total": 4, "total": 5, "boundary": 0})


# 코드는 그대로인데 경계가 바뀜: 라우트가 새로 달려 외부에서 닿게 됐거나 인증이 빠짐 → 변경으로 올린다 (이유 포함)
def with_facts(c, verdict="", auth=""):
    c = {**c, "facts": {**c["facts"], "verdict": verdict}, "entry": {**c["entry"], "auth": auth}}
    return c


rb = compare([with_facts(cand("b1", 10, "run(q)"), "NO_CALLER")], [with_facts(cand("c1", 10, "run(q)"), "EXTERNAL")])
check("도달 불가 → 외부 도달은 변경", rb["status"]["c1"] == "changed" and "도달" in rb["reason"]["c1"] and rb["stats"]["boundary"] == 1)
rb = compare([with_facts(cand("b1", 10, "run(q)"), "EXTERNAL", "REQUIRED")], [with_facts(cand("c1", 10, "run(q)"), "EXTERNAL", "PUBLIC")])
check("인증 필요 → 공개는 변경", rb["status"]["c1"] == "changed" and "인증" in rb["reason"]["c1"])
rb = compare([with_facts(cand("b1", 10, "run(q)"), "EXTERNAL", "PUBLIC")], [with_facts(cand("c1", 10, "run(q)"), "EXTERNAL", "REQUIRED")])
check("인증이 생긴 쪽은 동일", rb["status"]["c1"] == "same" and not rb["reason"])
rb = compare([with_facts(cand("b1", 10, "run(q)"), "EXTERNAL")], [with_facts(cand("c1", 10, "run(q)"), "NO_CALLER")])
check("도달이 줄어든 쪽은 동일", rb["status"]["c1"] == "same")
# 같은 함수에 같은 코드의 취약점이 하나 더 생기면 하나만 동일, 나머지는 신규 (한 번씩만 짝지음)
r2 = compare([cand("b1", 10, "x(q)")], [cand("c1", 10, "x(q)"), cand("c2", 12, "x(q)")])
check("중복은 한 번만 짝지음", sorted(r2["status"].values()) == ["new", "same"])
r3 = compare(base, cur[:1])
check("이전에만 있으면 해소", r3["stats"]["gone"] == 3)
check("보기 모드", wanted("changed", "new") and not wanted("changed", "new_only") and wanted("same", "all"))
print("\n통과" if ok else "\n실패")
sys.exit(0 if ok else 1)
