"""웹소켓: 연결을 맺을 때 확인한 로그인을, 그 뒤에 오는 메시지를 받는 함수에서도 알아보는가"""
import contextlib
import csv
import io
import json
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
import tmpdir  # noqa: E402
from analyzer.code import run  # noqa: E402
from socket_samples import DOOR, OWN  # noqa: E402


def marks(src: dict, words: tuple):
    """(저장소, 파일, 줄, 표시, 이름)"""
    for repo, files in src.items():
        for file, text in files.items():
            for no, line in enumerate(text.splitlines(), 1):
                for w in words:
                    for m in ("// ", "# "):
                        if f"{m}{w} " in line:
                            yield repo, file, no, w, line.split(f"{m}{w} ")[1].strip()


def main() -> int:
    td = tmpdir.make("ca_socket_")
    for src in (OWN, DOOR):
        for repo, files in src.items():
            for file, text in files.items():
                p = td / "src" / repo / file
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text, encoding="utf-8", newline="\n")
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        run.analyze(td / "src", td / "out", workers=2)
    bad = [x for x in said.getvalue().splitlines() if any(w in x for w in ("실패", "건너뜀", "일부만"))]
    got = json.loads((td / "out" / "candidates.json").read_text(encoding="utf-8"))
    got = got if isinstance(got, list) else got["candidates"]
    rows = list(csv.reader((td / "out" / "entries.csv").read_text(encoding="utf-8-sig").splitlines()))[1:]
    n = 0
    for repo, file, no, w, name in marks(OWN, ("SAFE", "IDOR")):
        n += 1
        flags = [x for c in got if c["type"] == "AUTHZ" and c["repo"].endswith(repo) and c["file"] == file and c["line"] == no for x in c.get("flags") or []]
        if any("식별자 입력" in x for x in flags) != (w == "IDOR"):
            bad.append(f"{repo}/{file}:{no} {name} 기대 {w}: {flags}")
    for repo, file, no, w, name in marks(DOOR, ("IN", "OUT")):
        n += 1
        at = [r for r in rows if r[0].endswith(repo) and r[8].endswith(file) and no - 3 <= int(r[9]) <= no and r[1] != "EVENT"]
        if not at or (at[-1][5] == "REQUIRED") != (w == "IN"):
            bad.append(f"{repo}/{file}:{no} {name} 기대 {w}: {at[-1][5:7] if at else '주소로 보지 않음'}")
    for x in bad:
        print("틀림", x)
    print(f"웹소켓 {n}곳, 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
