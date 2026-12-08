"""authz_truth_build.py → cve2_truth_build.py (입출력 경로만 cve2/ 로, 주석은 cve2/annot.json)"""
t = open("authz_truth_build.py", encoding="utf-8").read()
subs = [
    ('from authz_annot import A  # noqa: E402', 'A = json.load(open(S / "cve2" / "annot.json", encoding="utf-8"))'),
    ('S / "ghsa" / "meta.json"', 'S / "cve2" / "meta.json"'),
    ('S / "ghsa" / "fetch_plan.json"', 'S / "cve2" / "fetch_plan.json"'),
    ('S / "authz" / "pre" / "grp" / cve', 'S / "cve2" / "pre" / "grp" / cve'),
    ('S / "authz" / "post" / "grp" / cve', 'S / "cve2" / "post" / "grp" / cve'),
    ('(S / "authz_truth.json")', '(S / "cve2" / "truth.json")'),
]
for a, b in subs:
    assert t.count(a) == 1, a
    t = t.replace(a, b)
t = t.replace('"fix_pattern": an["pat"][0],', '"fix_pattern": an["pat"][0], "cat": an.get("cat"),')
open("cve2_truth_build.py", "w", encoding="utf-8").write(t)
print("ok")
