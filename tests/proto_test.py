"""프로토타입 오염 후보: 키로 꺼낸 객체에 다시 쓰는 자리는 보이고, 표 하나에 담기만 하는 자리(out[k] = v)는 참고 목록에 두거나 버리는가"""
import contextlib
import io
import json
import re
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
import tmpdir  # noqa: E402
from analyzer.code import run  # noqa: E402
from proto_samples import SRC  # noqa: E402


def main() -> int:
    td, want = tmpdir.make("ca_proto_"), {}
    for repo, files in SRC.items():
        for file, text in files.items():
            p = td / "src" / repo / file
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="\n")
            for no, line in enumerate(text.split("\n"), 1):
                if m := re.search(r"(?://|#) (RUN|NOT) (\w+)", line):
                    want[(repo, file, no)] = m.group(1), m.group(2)
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        run.analyze(td / "src", td / "out", workers=2)
    bad = [x for x in said.getvalue().splitlines() if any(w in x for w in ("실패", "건너뜀", "일부만"))]
    rows = json.loads((td / "out" / "candidates.json").read_text(encoding="utf-8"))
    rows = rows if isinstance(rows, list) else rows["candidates"]
    got = {(c["repo"], c["file"], at["line"]) for c in rows if "PROTO" in (c.get("cat"), c.get("type")) for at in (c, *(c.get("also") or []))}
    bad += [f"{'놓침' if w == 'RUN' else '헛후보'} {k[0]}/{k[1]}:{k[2]} {name}" for k, (w, name) in want.items() if (k in got) != (w == "RUN")]
    for x in bad:
        print("틀림", x)
    print(f"번지는 자리 {sum(w == 'RUN' for w, _ in want.values())}곳 · 그 객체에만 남는 자리 {sum(w == 'NOT' for w, _ in want.values())}곳, 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
