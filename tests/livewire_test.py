"""Livewire 컴포넌트 (analyzer/code/livewire.py): 브라우저가 public 메서드를 부르고 public 속성을 고쳐 보낸다.

요청이 모두 한 주소로 들어가 라우트에 나타나지 않으므로, 모르고 보면 컴포넌트가 통째로 '밖에서 닿지 않는 코드' 가 된다.
  · 부를 수 있는 메서드만 주소가 되는가 · 로그인 여부를 그것을 보여 주는 화면에서 물려받는가
  · 고쳐 보낼 수 있는 속성과 인자에서 흐름이 시작되는가. #[Locked] · protected · 숫자 속성은 아니다
  · 남의 번호를 넣을 수 있는 것만 IDOR 후보가 되는가

  python tests/livewire_test.py
"""
from __future__ import annotations

import json
import re
import sys

import tmpdir

sys.path.insert(0, str(tmpdir.Path(__file__).resolve().parent.parent))
from analyzer.code import gsnap  # noqa: E402
from livewire_samples import SRC, WANT  # noqa: E402
from marked import check  # noqa: E402
sys.stdout.reconfigure(encoding="utf-8")


def addresses(out) -> list:
    """주소와 로그인 판정"""
    g, have, bad = gsnap.load(out, None), {}, []
    for fid, e in g.entries.items():
        for x in (e, *(e.get("alts") or ())):
            have.setdefault((x["method"], x["path"]), (fid, x.get("judged") or g.auth[fid]))
    for m, p, want in WANT:
        fid, r = have.pop((m, p), ("", {}))
        got = "주소 없음" if not fid else "?" if r["status"] == "UNKNOWN" and p.startswith("/livewire/") and (r.get("decisive") or {}).get("kind") != "livewire-page" else r["status"]
        if got != want:
            bad.append(f"{m} {p}: {want} 인데 {got} {(r.get('decisive') or {}).get('detail') or ''}")
    return bad + [f"적지 않은 주소가 더 나옴: {k}" for k in sorted(have)]


def owners(out) -> list:
    """남의 번호를 넣을 수 있는 함수에만 후보가 나오는가"""
    want = {(repo_file, no): (m[1], m[2]) for repo_file, text in SRC.items() for no, line in enumerate(text.split("\n"), 1) if (m := re.search(r"// (MINE|SAFE): (\w+)", line))}
    g, got = gsnap.load(out, None), {}
    for c in json.loads((out / "candidates.json").read_text(encoding="utf-8")):
        if c.get("cat") == "AUTHZ" or c.get("type") == "AUTHZ":
            f = g.funcs.get(c.get("fid")) or {}
            got[(f.get("repo", "") + "/" + f.get("file", ""), f.get("line"))] = c
    bad = []
    for (at, no), (mark, name) in want.items():
        c = got.get((at, no)) or got.get((at.removeprefix("lw/"), no))
        if (c is not None) != (mark == "MINE"):
            bad.append(f"{'놓침' if mark == 'MINE' else '헛후보'} 남의 번호: {at} {name} {'; '.join(map(str, c['flags']))[:200] if c else ''}")
    return bad


def requests(out) -> list:
    """Burp 에 붙일 요청: 무엇을 고치고(updates) 무엇을 부르는가(calls)"""
    want = {"search.byName": ({}, ["byName"]), "search.byTerm": ({"term"}, ["byTerm"]), "search.byFilter": ({"filter."}, ["byFilter"]), "search.$term": ({"term"}, []),
            "search.$refresh": ({"term"}, ["$refresh"]), "profile.save": ({"form."}, ["save"]), "orders.show.cancel": ({"orderId"}, ["cancel"]), "orders.show.removeItem": ({}, ["removeItem"])}
    got, bad = {}, []
    for c in json.loads((out / "candidates.json").read_text(encoding="utf-8")):
        p = str((c.get("entry") or {}).get("path"))
        if p.startswith("/livewire/update#"):
            got.setdefault(p.partition("#")[2], c)
    for name, (ups, calls) in want.items():
        raw = (got.get(name) or {}).get("request_template") or ""
        head, _, text = raw.partition("\n\n")
        try:
            body = json.loads(text)
            part = body["components"][0]
            ok = head.startswith("POST /livewire/update HTTP/1.1") and "X-Livewire" in head and "laravel_session={{SESSION}}" in head and body["_token"] == "{{CSRF}}" and part["snapshot"] == "{{SNAPSHOT}}"
            ok = ok and [x["method"] for x in part["calls"]] == calls and all(any(k.startswith(u) for k in part["updates"]) for u in ups) and bool(ups) == bool(part["updates"])
        except (ValueError, KeyError, IndexError) as e:
            ok, part = False, repr(e)
        if not ok:
            bad.append(f"요청 {name}: {head.partition(chr(10))[0]} {part}")
    return bad


def main() -> int:
    src: dict = {}
    for at, text in SRC.items():
        repo, _, file = at.partition("/")
        src.setdefault(repo, {})[file] = text
    bad, want, _left = check(src, "ca_live_", also=lambda out: addresses(out) + owners(out) + requests(out))
    print("\n".join(bad))
    run = sum(w == "RUN" for w, _n in want.values())
    print(f"Livewire: 주소 {len(WANT)}곳, 닿는 줄 {run}곳, 닿지 않는 줄 {len(want) - run}곳, 틀린 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
