"""응답을 내보내는 방식마다 화면(HTML)으로 나가는 자리를 찾고, JSON · 글 · 거른 값은 두는가 (analyzer/code/outputs.py, respbody.py, sinks.py).

서버와 틀마다 응답을 쓰는 방법이 다르다: 부르기(res.send) · 칸에 넣기(resp.text = …) · 돌려주기(return "<h1>…") · 끝내기(die(…)).
  BAD 가 붙은 줄: XSS 후보이고 값이 밖에서 왔다고 확인돼야 한다
  SAFE 가 붙은 줄: 브라우저가 태그로 읽지 않으므로 후보가 아니어야 한다

  python tests/out_forms_test.py
"""
from __future__ import annotations

import json
import re
import subprocess
import sys

import tmpdir
from out_samples import SRC

ROOT = tmpdir.Path(__file__).resolve().parent.parent
sys.stdout.reconfigure(encoding="utf-8")


def main() -> int:
    bad, marks = [], {}
    with tmpdir.folder("ca_out_") as td:
        td = tmpdir.Path(td)
        for repo, files in SRC.items():
            for rel, text in files.items():
                p = td / "src" / repo / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text, encoding="utf-8", newline="\n")
                for no, ln in enumerate(text.split("\n"), 1):
                    if m := re.search(r"(?://|#) (BAD|SAFE) (\w+)", ln):
                        assert (repo, m[2]) not in {(k[0], n) for k, (_w, n) in marks.items() if k[0] == repo and k[1] == rel}
                        marks[(repo, rel, no)] = m[1], m[2]
        r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "o"), "--workers", "2"], capture_output=True, text=True, encoding="utf-8", errors="replace")
        said = r.stdout + r.stderr
        if r.returncode or "Traceback" in said or "판정을 돕는 함수가" in said or "건너뜀" in said or "일부만 읽은" in said:
            print(r.stdout[-3000:], r.stderr[-1500:])
            return 1
        rows = json.loads((td / "o" / "findings.json").read_text(encoding="utf-8"))
        rows = rows if isinstance(rows, list) else rows["findings"]
    got = {}
    for x in rows:
        if x["sink"]["cat"] == "XSS" and x["verdict"] != "SANITIZED":
            got.setdefault((x["sink"]["repo"], x["sink"]["file"], x["sink"]["line"]), []).append((x["source_confirmed"], x["verdict"]))
    for k, (kind, name) in marks.items():
        sure = any(s and v != "NO_CALLER" for s, v in got.get(k, ()))
        if kind == "BAD" and not sure:
            bad.append(f"놓침 {k[0]} {name} ({k[1]}:{k[2]}) {got.get(k, '')}")
        elif kind == "SAFE" and k in got:
            bad.append(f"헛것 {k[0]} {name} ({k[1]}:{k[2]})")
    print("\n".join(bad))
    n = sum(k == "BAD" for k, _n in marks.values())
    print(f"화면으로 나가는 자리 {n}곳 · 그렇지 않은 자리 {len(marks) - n}곳 ({len(SRC)}개 틀), 틀린 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
