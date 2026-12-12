"""알려진 취약 함수의 복제본 탐지 (패치 서명) — analyzer/code/clones.py 와 graph 의 clone-known-vuln 규칙.

  python tests/clone_test.py

잡아야 하는 것: 다른 파일에 그대로 복사한 취약 함수, 이름을 바꾸고 줄바꿈·주석을 고친 복사본.
잡으면 안 되는 것: 패치된 함수, 흔한 줄 하나만 같은 무관한 함수, 5줄 미만 함수.
서명은 이 파일 안에서 손으로 만든 작은 것만 쓴다 (배포되는 서명 파일에 기대지 않는다).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from analyzer.code import clones, redos  # noqa: E402

PRE_PY = '''def load_user_report(request, report_dir):
    name = request.args.get("name", "")
    path = os.path.join(report_dir, name)
    if not os.path.exists(path):
        return None
    with open(path, "rb") as fh:
        data = fh.read()
    audit("report", name)
    return data
'''
POST_PY = '''def load_user_report(request, report_dir):
    name = request.args.get("name", "")
    path = safe_join(report_dir, name)
    if path is None or not os.path.exists(path):
        return None
    with open(path, "rb") as fh:
        data = fh.read()
    audit("report", name)
    return data
'''
# 이름을 바꾸고, 주석·빈 줄을 넣고, 호출을 여러 줄로 쪼갠 복사본
RENAMED_PY = '''def fetch_report(request, report_dir):
    """Return the raw report."""
    # which report?
    name = request.args.get(
        "name",
        "",
    )

    path   =   os.path.join( report_dir,  name )   # build the path
    if not os.path.exists(path):
        return None
    with open(path, "rb") as fh:
        data = fh.read()
    audit("report", name)
    return data
'''
UNRELATED_PY = '''def rotate_logs(log_dir, keep):
    path = log_dir + "/current.log"
    if not os.path.exists(path):
        return None
    size = os.stat(path).st_size
    if size > keep:
        os.rename(path, path + ".1")
    return size
'''
SHORT_PY = '''def tiny(report_dir, name):
    path = os.path.join(report_dir, name)
    if not os.path.exists(path):
        return None
'''

PRE_JS = '''function mergeOptions(target, source) {
  for (const key in source) {
    const value = source[key];
    if (typeof value === "object" && value !== null) {
      target[key] = mergeOptions(target[key] || {}, value);
    } else {
      target[key] = value;
    }
  }
  return target;
}
'''
POST_JS = '''function mergeOptions(target, source) {
  for (const key in source) {
    if (key === "__proto__" || key === "constructor") continue;
    const value = source[key];
    if (typeof value === "object" && value !== null) {
      target[key] = mergeOptions(Object.hasOwn(target, key) ? target[key] : {}, value);
    } else {
      target[key] = value;
    }
  }
  return target;
}
'''
# 세미콜론 없는 스타일 + 여는 중괄호를 다음 줄로 + 이름 변경
RENAMED_JS = '''function deepAssign(target, source)
{
  /* copy everything */
  for (const key in source)
  {
    const value = source[key]
    if (typeof value === "object" &&
        value !== null) {
      target[key] = mergeOptions(target[key] || {}, value)
    }
    else {
      target[key] = value   // plain value
    }
  }
  return target
}
'''


def _sigs() -> list[dict]:
    out = []
    for pre, post, lang, cve, name, cat in ((PRE_PY, POST_PY, "python", "CVE-0000-0001", "load_user_report", "PATH"),
                                            (PRE_JS, POST_JS, "js", "CVE-0000-0002", "mergeOptions", "PROTO")):
        sig, why = clones.make_signature(pre, post, lang, id=cve, name=name, cat=cat, url="https://example.invalid/" + cve,
                                         repo="https://example.invalid/origin", path="origin/file")
        if not sig:
            raise SystemExit(f"FAIL 시험용 서명을 만들지 못함: {cve} ({why})")
        out.append(sig)
    return out


def direct(errs: list[str]) -> None:
    """판정기를 직접 부른다."""
    r = redos.analyze(clones.RE_WORD, "")
    if r != {"kind": "SAFE"}:
        errs.append(f"clones.RE_WORD 가 선형 시간 정규식이어야 한다 → {r}")
    db = clones.CloneDB(_sigs())
    if len(db) != 2:
        errs.append(f"서명 2개가 읽혀야 한다 → {len(db)}")

    def ids(src: str, lang: str) -> list[str]:
        return [m["sig"]["id"] for m in db.match(src, lang)]
    for label, src, lang, want in (
            ("그대로 복사 (Python)", PRE_PY, "python", ["CVE-0000-0001"]),
            ("이름·공백·주석 변경 (Python)", RENAMED_PY, "python", ["CVE-0000-0001"]),
            ("패치된 함수 (Python)", POST_PY, "python", []),
            ("흔한 줄 하나만 같은 무관한 함수", UNRELATED_PY, "python", []),
            ("5줄 미만 함수", SHORT_PY, "python", []),
            ("그대로 복사 (JS)", PRE_JS, "javascript", ["CVE-0000-0002"]),
            ("이름·줄바꿈·세미콜론 변경 (JS)", RENAMED_JS, "typescript", ["CVE-0000-0002"]),
            ("패치된 함수 (JS)", POST_JS, "javascript", []),
            ("언어가 다르면 맞지 않는다", PRE_PY, "php", [])):
        got = ids(src, lang)
        if got != want:
            errs.append(f"{label}: {want} 이어야 한다 → {got}")
    m = db.match(PRE_PY, "python")
    if m and abs(m[0]["sim"] - 1.0) > 1e-9:
        errs.append(f"그대로 복사는 유사도 1.0 이어야 한다 → {m[0]['sim']}")
    # 서명 쪽 조건: 짧은 함수, 추가만 한 패치, 흔한 줄만 지운 패치는 서명이 되지 않는다
    for label, pre, post, want in (
            ("5줄 미만 함수", SHORT_PY, SHORT_PY.replace("os.path.join(report_dir, name)", "safe_join(report_dir, name)"), "short"),
            ("추가만 한 패치", PRE_PY, PRE_PY.replace("    with open", "    check(path)\n    with open"), "add-only"),
            ("로그 줄만 바꾼 패치", PRE_PY.replace('audit("report", name)', 'logger.info("report %s", name)'),
             PRE_PY.replace('audit("report", name)', 'logger.debug("report")'), "trivial-deleted"),
            ("짧고 흔한 줄만 바꾼 패치", PRE_PY, PRE_PY.replace("        return None", "        return b''"), "trivial-deleted"),
            ("특징 없는 한 줄만 바꾼 패치", PRE_PY, PRE_PY.replace("data = fh.read()", "data = fh.read(MAX)"), "generic-essential")):
        sig, why = clones.make_signature(pre, post, "python")
        if sig is not None or why != want:
            errs.append(f"{label}: 서명이 만들어지면 안 된다 ({want}) → {why or '만들어짐'}")
    # 손으로 고친 서명 파일의 흔한 서명도 읽을 때 걸러진다
    bad = dict(_sigs()[0])
    bad["del"] = ["return None"]
    if len(clones.CloneDB([bad])) != 0:
        errs.append("취약 줄이 흔한 줄뿐인 서명은 읽을 때 버려야 한다")


def end_to_end(errs: list[str]) -> None:
    """분석기 전체를 돌려 후보로 나오는지 본다."""
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "src" / "grp" / "app"
        (src / "legacy").mkdir(parents=True)
        (src / "legacy" / "reports.py").write_text("import os\n\n\n" + PRE_PY + "\n\n" + SHORT_PY, encoding="utf-8")
        (src / "renamed.py").write_text("import os\n\n\n" + RENAMED_PY, encoding="utf-8")
        (src / "fixed.py").write_text("import os\n\n\n" + POST_PY + "\n\n" + UNRELATED_PY, encoding="utf-8")
        (src / "merge.js").write_text(RENAMED_JS + "\nmodule.exports = { deepAssign };\n", encoding="utf-8")
        sigf = Path(td) / "sigs.json"
        sigf.write_text(json.dumps({"version": 1, "signatures": _sigs()}), encoding="utf-8")
        out = Path(td) / "out"
        env = dict(os.environ, **{clones.ENV_DB: str(sigf)})
        r = subprocess.run([sys.executable, "-W", "ignore", str(ROOT / "cli.py"), "analyze", str(Path(td) / "src"), "--out", str(out),
                            "--workers", "1"], cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace", env=env)
        if not (out / "candidates.json").exists():
            errs.append("분석 실패: " + r.stdout[-400:] + r.stderr[-400:])
            return
        cands = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
    hits = [c for c in cands if (c.get("facts") or {}).get("rule") == "clone-known-vuln"]
    got = sorted((c["file"], c["fn"].rsplit(".", 1)[-1], c["cat"]) for c in hits)
    want = [("app/legacy/reports.py", "load_user_report", "PATH"), ("app/merge.js", "deepAssign", "PROTO"),
            ("app/renamed.py", "fetch_report", "PATH")]
    if got != want:
        errs.append(f"복제본 후보: {want} 이어야 한다 → {got}")
    for c in hits:
        ev = " ".join(e.get("note", "") or e.get("detail", "") or "" for e in c.get("evidence") or []) + json.dumps(c, ensure_ascii=False)
        if "CVE-0000-000" not in ev or "유사도" not in ev:
            errs.append(f"후보 설명에 CVE 와 유사도가 있어야 한다 → {c['file']}")
        if c["facts"].get("sev") != "high" or not c["facts"].get("structural"):
            errs.append(f"sev high · structural 이어야 한다 → {c['facts']}")


def main() -> int:
    errs: list[str] = []
    direct(errs)
    end_to_end(errs)
    if errs:
        print("FAIL 취약 함수 복제본:", *errs, sep=chr(10) + "  ")
        return 1
    print("OK 취약 함수 복제본 (잡을 것: 그대로 복사·이름/형식 변경, 안 잡을 것: 패치본·무관한 함수·5줄 미만·흔한 서명)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
