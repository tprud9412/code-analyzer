"""주소와 로그인 여부를 코드가 아니라 틀이 정하는 서비스 (analyzer/code/places.py, auth.py).

PrestaShop 의 controllers/front/, Drupal 의 *.routing.yml, Nextcloud 의 #[PublicPage], gRPC 서비스, Gradio·Streamlit, 웹소켓 …
주소를 하나도 못 찾으면 그 서비스는 통째로 '밖에서 닿지 않는 코드' 가 되어 후보가 모두 뒤로 밀린다.
  · 적어 둔 주소가 모두 나오는가 · 로그인 판정이 맞는가
  · 적지 않은 주소가 더 나오지는 않는가

표본은 door_samples.py 와 more_door_samples.py 에 있다. 한쪽만 돌리려면 파일 이름을 적는다.

  python tests/places_test.py [door_samples | more_door_samples]
"""
from __future__ import annotations

import importlib
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import tmpdir

ROOT = tmpdir.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from analyzer.code import gsnap  # noqa: E402
sys.stdout.reconfigure(encoding="utf-8")


def check(name: str) -> int:
    kit = importlib.import_module(name)
    SRC, WANT = kit.SRC, kit.WANT
    bad, n = [], 0
    with tmpdir.folder("ca_door_") as td:
        td = tmpdir.Path(td)
        for repo, files in SRC.items():
            for rel, text in files.items():
                p = td / "src" / repo / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text, encoding="utf-8", newline="\n")
        r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "o"), "--workers", "2"], capture_output=True, text=True, encoding="utf-8", errors="replace")
        said = r.stdout + r.stderr
        if r.returncode or "Traceback" in said or "판정을 돕는 함수가" in said or "건너뜀" in said or "일부만 읽은" in said:
            print(r.stdout[-3000:], r.stderr[-1500:])
            return 1
        g = gsnap.load(td / "o", None)
    have: dict = {}
    for fid, e in g.entries.items():
        for x in (e, *(e.get("alts") or ())):
            have.setdefault(g.funcs[fid]["repo"], {}).setdefault((x["method"], x["path"]), fid)
    for repo, rows in WANT.items():
        mine = have.get(repo, {})
        for m, p, want in rows:
            n += 1
            fid = mine.get((m, p))
            a = g.auth.get(fid) or {}
            got = a.get("status") if fid else "주소 없음"
            got = "OPEN" if want == "OPEN" and a.get("sub") == "UNPROTECTED" else got
            if got != want:
                bad.append(f"{repo} {m} {p}: {want} 인데 {got} {((g.auth.get(fid) or {}).get('decisive') or {}).get('detail') or '' if fid else ''}")
        bad += [f"{repo} 에 적지 않은 주소가 더 나옴: {k}" for k in sorted(set(mine) - {(m, p) for m, p, _w in rows}) if k[0] != "EVENT" and (g.auth.get(mine[k]) or {}).get("sub") != "N/A"]          # 프로그램 안에서 주고받는 사건은 주소가 아니다
    print("\n".join([*bad, f"{name}: 틀이 정하는 주소 {n}곳 (저장소 {len(SRC)}개), 틀린 것 {len(bad)}"]))
    return bool(bad)


def main() -> int:
    kits = [x for x in sys.argv[1:] if x in ("door_samples", "more_door_samples")] or ["door_samples", "more_door_samples"]
    with ThreadPoolExecutor(2) as pool:
        return int(any(list(pool.map(check, kits))))


if __name__ == "__main__":
    sys.exit(main())
