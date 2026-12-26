"""이미 정해진 서버에 조회 값만 더한 요청(url.searchParams.append · queryParam · RawQuery)을 SSRF 로 보지 않고, 호스트를 바꾸는 것은 놓치지 않는가"""
import contextlib
import io
import json
import re
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
import tmpdir  # noqa: E402
from analyzer.code import run  # noqa: E402
from fixed_host_samples import SRC  # noqa: E402


def main() -> int:
    td, want = tmpdir.make("ca_host_"), {}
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
    rows = json.loads((td / "out" / "findings.json").read_text(encoding="utf-8"))
    got = {(x["sink"]["repo"], x["sink"]["file"], x["sink"]["line"]) for x in rows if x["sink"]["cat"] == "SSRF" and x["source_confirmed"] and x["verdict"] != "SANITIZED"}
    bad += [f"{'놓침' if w == 'RUN' else '헛후보'} {k[0]}/{k[1]}:{k[2]} {name}" for k, (w, name) in want.items() if (k in got) != (w == "RUN")]
    for x in bad:
        print("틀림", x)
    print(f"호스트가 정해진 요청 {sum(w == 'NOT' for w, _ in want.values())}곳 · 보낸 쪽이 정하는 요청 {sum(w == 'RUN' for w, _ in want.values())}곳, 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
