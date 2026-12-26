"""보낸 값이 흔한 코드 모양을 지나도 끊기지 않고, 닮은 안전한 코드로는 번지지 않는가 (analyzer/code/each.py, extract.py, trace.py).

고리와 콜백, 묶음에 담았다 꺼내기, 여러 이름으로 나눠 담기, 나중에 부르는 함수, 바깥 변수에 쓰기를 여덟 언어로 둔다.
  RUN 이 붙은 줄: 명령 실행 후보이고 값이 밖에서 왔다고 확인돼야 한다
  NOT 이 붙은 줄: 다른 칸(d["b"]) · 다른 자리([x, "ls"] 의 뒤) · 새로 만든 묶음이라 밖에서 왔다고 하면 안 된다

  python tests/flow_forms_test.py
"""
from __future__ import annotations

import json
import re
import subprocess
import sys

import tmpdir
from flow_samples import SRC

ROOT = tmpdir.Path(__file__).resolve().parent.parent
sys.stdout.reconfigure(encoding="utf-8")

# 아직 못 잇는 것 → 이유. 고쳐지면 여기서 지운다
KNOWN = {
    ("f_php", "f"): "extract(...) 로 생긴 변수: 이름을 알 수 없어 일부러 보지 않는다",
    ("f_py", "partial"): "partial(run, 1)(x): 만들어 둔 함수를 그 자리에서 부른다",
}


def check(src: dict, known: dict) -> int:
    bad, marks = [], {}
    with tmpdir.folder("ca_flow_") as td:
        td = tmpdir.Path(td)
        for repo, files in src.items():
            for rel, text in files.items():
                p = td / "src" / repo / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text, encoding="utf-8", newline="\n")
                for no, ln in enumerate(text.split("\n"), 1):
                    if m := re.search(r"(?://|#) (RUN|NOT) (\w+)", ln):
                        assert (repo, rel, no) not in marks
                        marks[(repo, rel, no)] = m[1], m[2]
        r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "o"), "--workers", "2"], capture_output=True, text=True, encoding="utf-8", errors="replace")
        said = r.stdout + r.stderr
        if r.returncode or "Traceback" in said or "판정을 돕는 함수가" in said or "건너뜀" in said or "일부만 읽은" in said:
            print(r.stdout[-3000:], r.stderr[-1500:])
            return 1
        rows = json.loads((td / "o" / "findings.json").read_text(encoding="utf-8"))
        rows = rows if isinstance(rows, list) else rows["findings"]
    sure = {(x["sink"]["repo"], x["sink"]["file"], x["sink"]["line"]) for x in rows if x["source_confirmed"]}
    for k, (kind, name) in marks.items():
        wrong = (k in sure) != (kind == "RUN")
        if (k[0], name) in known:
            if not wrong:
                bad.append(f"이제 맞는다. KNOWN 에서 지울 것: {k[0]} {name}")
        elif wrong:
            bad.append(f"{'끊김' if kind == 'RUN' else '번짐'} {k[0]} {name} ({k[1]}:{k[2]})")
    print("\n".join(bad))
    run = sum(k == "RUN" for k, _n in marks.values())
    print(f"값이 닿는 줄 {run}곳 · 닿지 않는 줄 {len(marks) - run}곳 (알면서 둔 것 {len(known)}), 틀린 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(check(SRC, KNOWN))
