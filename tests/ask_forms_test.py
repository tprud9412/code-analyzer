"""보낸 쪽이 고른 값을 알아보는가. 프레임워크마다 요청 값을 읽는 모양이 다르다.

`c.GetHeader("x")`, `$request->get_param('x')`, `Tools::getValue('x')`, `json.Unmarshal(body, &req)`, gRPC 의 `request.x`, Gradio 처리 함수의 인자처럼
언어 11개 · 프레임워크 80여 가지의 모양을 표본으로 둔다. 하나를 빠뜨리면 그 프레임워크로 만든 서비스 전체가 조용히 안전해 보인다.

RUN 이 붙은 줄마다 셋을 본다.
1. 명령 실행 후보로 나오고, 값이 밖에서 왔다고 확인됐는가 (값의 흐름을 따라가는 쪽)
2. 그 줄의 인자를 '보낸 쪽이 고른 값'으로 읽는가 (결제 · 지갑 · 권한 규칙이 쓰는 쪽)
3. 그 함수가 주소를 가졌는가
NOT 이 붙은 줄은 이름만 비슷한 것이다: 다른 서버의 응답, 설정값, 미들웨어가 넣은 값, 화면에 보여 주는 칸.

  python tests/ask_forms_test.py
"""
from __future__ import annotations

import json
import re
import subprocess
import sys

import tmpdir

ROOT = tmpdir.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from ask_samples import SRC  # noqa: E402
from analyzer.code import gsnap  # noqa: E402
from analyzer.code.conds import Picks, Reader  # noqa: E402
from analyzer.code.logic import LogicAnalyzer  # noqa: E402
sys.stdout.reconfigure(encoding="utf-8")

# 아직 못 읽는 것 → 이유
KNOWN = {
    ("bphp", "c"): "extract($_POST) 로 생긴 변수: 이름을 알 수 없어 일부러 보지 않는다",
}


def main() -> int:
    bad, marks = [], {}
    with tmpdir.folder("ca_ask_") as td:
        td = tmpdir.Path(td)
        for repo, files in SRC.items():
            for rel, text in files.items():
                p = td / "src" / repo / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text, encoding="utf-8", newline="\n")
                for no, ln in enumerate(text.split("\n"), 1):
                    if m := re.search(r"(?://|#) (RUN|NOT) (\w+)", ln):
                        marks[(repo, m[2], m[1])] = (rel, no)
        r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "o")], capture_output=True, text=True, encoding="utf-8", errors="replace")
        if r.returncode or "Traceback" in r.stdout + r.stderr or "판정을 돕는 함수가" in r.stdout or "건너뜀" in r.stdout or "일부만 읽은" in r.stdout:
            print(r.stdout[-3000:], r.stderr[-1500:])
            return 1
        rows = {(c["repo"], c["file"], c["line"]): c for f in ("candidates.json", "candidates_low.json") for c in json.loads((td / "o" / f).read_text(encoding="utf-8")) if c.get("cat") == "CMDI"}
        g = gsnap.load(td / "o", None)
        la = LogicAnalyzer(g, learn=False)
        reader = Reader(g)
        picks = Picks(la, reader)
        ran = {}
        for fid, fn in g.funcs.items():
            ran.setdefault((fn["repo"], fn["file"]), []).append((fn["end_line"] - fn["line"], fn["kind"] == "file", fid))
        for (repo, name, kind), (rel, no) in sorted(marks.items()):
            row = rows.get((repo, rel, no))
            seen = bool(row) and row["facts"].get("source_confirmed")
            over = [f for _n, _k, f in sorted(ran.get((repo, rel), []), key=lambda x: (x[1], x[0])) if g.funcs[f]["line"] <= no <= g.funcs[f]["end_line"]]
            chosen = False
            for fid in over[:2]:                             # 안쪽 함수부터. 콜백 안의 줄은 바깥 함수의 이름을 쓰기도 한다
                body = reader.of(g.funcs[fid])
                got = picks.of(fid) if body else None
                chosen = chosen or bool(body) and any(picks.key(body, n, got) or picks.whole(body, n, got) for c in body.calls if c.line == no for n in c.nodes)
            entry = any(f in g.entries for f in over)
            what = [t for ok, t in ((seen, "값의 흐름"), (chosen, "규칙"), (entry, "주소")) if ok != (kind == "RUN")]
            if kind == "NOT":
                what = [t for t in what if t != "주소"]
            if what and (repo, name) not in KNOWN:
                bad.append(f"{repo} {name} {rel}:{no} {'못 알아봄' if kind == 'RUN' else '요청 값으로 잘못 봄'}: {', '.join(what)}")
            if not what and (repo, name) in KNOWN:
                bad.append(f"{repo} {name}: 이제 알아본다. KNOWN 에서 뺀다")
    print("\n".join(bad))
    n = sum(k[2] == "RUN" for k in marks)
    print(f"요청 값을 읽는 모양 {n}곳 · 아닌 것 {len(marks) - n}곳, 틀린 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
