"""요청 객체에 실려 다니지만 서버가 채운 값을 '보낸 값' 으로 보지 않는가 (analyzer/code/carried.py).

  exec("ls " + req.user.home)                       로그인 확인을 마친 서버가 채운 값이다. 가입 · 프로필 화면에서 정할 수 있는 글일 수는 있어 P2 로 남긴다
  exec("ls " + req.query.dir)                       보낸 값이다
  req.session.dir = req.query.dir                   저장소가 보낸 값을 그 칸에 그대로 넣으면 그 칸은 보낸 값이다
  function run({ opts }) { exec(opts.cmd) }         받은 객체에서 꺼낸 칸을 부르는 쪽의 같은 칸까지 잇는다

  python tests/carried_test.py
"""
import json
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
import tmpdir  # noqa: E402
from carried_samples import KNOWN, SRC  # noqa: E402
from marked import check  # noqa: E402

from analyzer.code import carried  # noqa: E402


def lowered() -> list:
    """서버가 채운 값은 P2 이고 까닭이 함께 적히는가. 보낸 값은 그대로 P1 이다"""
    from contextlib import redirect_stdout
    from io import StringIO

    from analyzer.code import run
    td = tmpdir.make("ca_carried_p_")
    root = Path(td) / "src" / "app"
    root.mkdir(parents=True)
    (root / "package.json").write_text('{"name":"app","dependencies":{"express":"4"}}\n', encoding="utf-8")
    (root / "app.js").write_text("""const express = require("express");
const { exec } = require("child_process");
const app = express();
app.get("/mine", login, (req, res) => { exec("ls " + req.user.home, (e, out) => res.json({ out })); });
app.get("/any", (req, res) => { exec("ls " + req.query.dir, (e, out) => res.json({ out })); });
app.get("/hello", login, (req, res) => { res.send("<p>Hello " + req.user.name + "</p>"); });
app.get("/link", login, (req, res) => { res.send("<a href='/u?id=" + req.user.id + "'>Name and email</a>"); });
app.get("/echo", (req, res) => { res.send("<p>" + req.query.name + "</p>"); });
app.listen(80);
""", encoding="utf-8")
    with redirect_stdout(StringIO()):
        run.analyze(Path(td) / "src", Path(td) / "o", workers=1)
    every = json.loads((Path(td) / "o/candidates.json").read_text(encoding="utf-8"))
    rows = {c["line"]: c for c in every if c["cat"] == "CMDI"}
    bad = []
    shown = {c["line"]: c["priority"] for c in every if c["cat"] == "XSS"}          # 가입할 때 적은 이름은 낮은 급으로 남고, 번호는 나오지 않는다
    if shown != {6: "P3", 8: "P1"}:
        bad.append(("화면에 내보내는 것", shown))
    if (c := rows.get(4)) is None or c["priority"] != "P2" or not any("서버가 채운" in x for x in c["flags"]) or not c["facts"].get("ours"):
        bad.append(("서버가 채운 값", c and (c["priority"], c["flags"])))
    if (c := rows.get(5)) is None or c["priority"] != "P1" or c["facts"].get("ours"):
        bad.append(("보낸 값", c and (c["priority"], c["flags"])))
    return bad


def main() -> int:
    bad, want, left = check(SRC, "ca_carried_", KNOWN)
    bad += lowered()
    for flow, name in (("외부입력 req.query", ""), ("출처 미확인 session", "session"), ("출처 미확인 session, dir", ""), ("파라미터 req(#0) / 출처 미확인 session", "")):
        if bool(carried.only_ours(flow)) != bool(name):
            bad.append(("only_ours", flow, carried.only_ours(flow)))
    for x in bad:
        print("틀림", x)
    n = sum(w == "RUN" for w, _ in want.values())
    print(f"보낸 값이 닿는 줄 {n}곳 · 서버가 채운 값만 닿는 줄 {len(want) - n}곳, 틀린 것 {len(bad)}, 알면서 둔 것 {left}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
