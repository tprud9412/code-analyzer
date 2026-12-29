"""아주 큰 저장소를 적은 메모리로: 캐시를 읽을 때 같은 값은 한 벌만 두고, 호출 번호와 소스 줄은 묻는 파일의 것만 들고, 그래프를 적을 자리가 없으면 건너뛴다"""
import contextlib
import io
import json
import pickle
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
sys.stdout.reconfigure(encoding="utf-8")
import tmpdir  # noqa: E402
from analyzer import appunpack  # noqa: E402
from analyzer.code import callnos, gsnap  # noqa: E402
from analyzer.code import graph as G  # noqa: E402


def rec(i: int, **more) -> dict:
    return {"text": "order.getId() + suffix", "idents": ["order", "suffix"], "sources": [], "free": [], "line": 1000 + i, "at": {"order": "param"}, "ctl": [300, 301], "on": [1], "here": True,
            "calls": [{"name": "getId", "recv": "order", "idents": ["order"], "text": "order.getId()", "cid": f"{i}:9"}], **more}


def numbers():
    """호출 번호: 다 들고 있을 때와 하나씩만 들고 있을 때의 답이 같다"""
    funcs = {f"f{i}": {"repo": "r", "file": f"{i % 7}.java"} for i in range(40)}
    calls = [{"caller": f"f{i * 3 % 41}", "cid": f"{i}:9" if i % 5 else ""} for i in range(600)]          # f40 은 없는 함수다
    g, most = types.SimpleNamespace(funcs=funcs, calls=calls), callnos.MOST
    want = {(funcs[c["caller"]]["repo"], funcs[c["caller"]]["file"], c["cid"]): i for i, c in enumerate(calls) if c["cid"] and c["caller"] in funcs}
    try:
        for callnos.MOST in (most, 1):
            nos = callnos.CallNos(g)
            for _ in range(2):
                assert [nos.of(c) for c in calls] == [i if c["caller"] in funcs else None for i, c in enumerate(calls)]
                assert {k: nos.get(k) for k in want} == want and nos.get(("r", "0.java", "없음")) is None and nos.get(("r", "없음", "1:9")) is None
            assert len(nos.near) == (7 if callnos.MOST > 1 else 1) or ("r", "없음") in nos.near, nos.near.keys()
            assert sorted(i for f in range(7) for i, _c in nos.calls("r", f"{f}.java")) == [i for i, c in enumerate(calls) if c["caller"] in funcs]
        back = pickle.loads(pickle.dumps(nos))
        assert [back.of(c) for c in back.g.calls] == [nos.of(c) for c in calls]                     # 다시 읽으면 객체 번호가 달라진다
    finally:
        callnos.MOST = most


def lines(td: Path):
    """소스 줄: 많이 읽어도 정해 둔 만큼만 들고 있고, 버린 것은 다시 읽는다"""
    (td / "r").mkdir()
    for i in range(30):
        (td / "r" / f"{i}.txt").write_text(f"{i}\n" * 100_000, encoding="utf-8", newline="\n")
    g = G.Graph(td)
    for _ in range(2):
        for i in range(30):
            assert g._file_lines("r", f"{i}.txt")[7] == str(i) and g._file_lines("r", f"{i}.txt") is g._file_lines("r", f"{i}.txt")
            assert g._src_lines == sum(map(len, g._src_cache.values())) <= 1_100_100
    assert g._file_lines("r", "없음") == [] and "_src_cache" not in pickle.loads(pickle.dumps(g)).__dict__


def snapshot(td: Path):
    """남은 메모리가 적으면 그래프를 적지 않는다. 전에 적은 것은 이 분석의 것이 아니므로 치운다"""
    big, small, ram = types.SimpleNamespace(funcs=range(370_000), calls=range(1_900_000)), types.SimpleNamespace(funcs=range(900), calls=range(9000)), appunpack.ram_mb
    try:
        appunpack.ram_mb = lambda free=False: 2000
        assert 1200 < gsnap._tight(big) < 2000 and gsnap._tight(small) == 0
        for n in (gsnap.SNAP, gsnap.SIG):
            (td / n).write_text("전의 것", encoding="utf-8")
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            gsnap.save(td, "sig", big)
        assert "건너뜀" in said.getvalue() and not (td / gsnap.SNAP).exists() and not (td / gsnap.SIG).exists()
        assert "4.7GB" in G.room_for(800 << 20) and "2.0GB" in G.room_for(800 << 20) and G.room_for(300 << 20) == ""      # 읽기 전에 미리 말한다
        appunpack.ram_mb = lambda free=False: 9000
        assert gsnap._tight(big) == 0 and G.room_for(800 << 20) == ""
    finally:
        appunpack.ram_mb = ram


def main():
    td = tmpdir.make("ca_once_")
    numbers()
    lines(td)
    snapshot(td)
    fns = [{"id": f"r::a.java::A.f{i}", "file": "a.java", "repo": "r", "lang": "java", "kind": "method", "cls": "A", "name": f"f{i}", "params": ["order"], "local_types": {"order": "com.shop.Order", "n": None},
            "assigns": {"idents": [rec(i)], "x": [rec(i, key="k"), rec(i, on=[2], idents=[])], "none": []},
            "guards": [{"var": "order", "text": "order.getId() + suffix", "at": 700 + i, "scope": [300, 301], "want": None}]} for i in range(3)]
    calls = [{"caller": f["id"], "name": "save", "recv": "repo", "args": [rec(i), {"text": "TAG", "literal": True, "idents": [], "calls": []}, "raw"], "line": 7, "code": "repo.save(order.getId() + suffix, TAG)",
              "kind": "call", "cid": f"{i}:20", "ctl": [300, 301]} for i, f in enumerate(fns)]
    facts = {"meta": {"repo": "r"}, "functions": fns, "calls": calls, "classes": [{"name": "A", "repo": "r", "file": "a.java", "bases": []},
                                                                      {"name": "B", "repo": "r", "file": "a.java", "bases": ["A"], "fields": {"o": "com.shop.Order", "n": None}, "methods": [fns[0]["id"]]}]}
    p = td / "r.jsonl"
    G._write_jsonl(p, facts)
    got = G._read_jsonl(p)
    assert got.pop("_slimmed") and json.dumps(got) == json.dumps(facts)                     # 값은 적은 그대로다
    a, b, c = (got["functions"][i]["assigns"]["x"][0] for i in range(3))
    d = got["calls"][2]["args"][0]
    for k in ("text", "idents", "at", "ctl", "on"):
        assert a[k] is b[k] is c[k] is d[k], k
    assert a["calls"][0]["text"] is d["calls"][0]["text"] and a["calls"][0]["idents"] is d["calls"][0]["idents"] and a["calls"] is not b["calls"]
    assert got["functions"][0]["guards"][0]["scope"] is got["calls"][1]["ctl"] and got["functions"][1]["assigns"]["none"] is not got["functions"][2]["assigns"]["none"]      # 대입 목록 자체는 저마다 따로다
    assert a["sources"] is d["free"] is G._EMPTY_LIST
    assert got["classes"][1]["fields"]["o"] is got["functions"][0]["local_types"]["order"] and got["classes"][1]["methods"][0] is got["functions"][0]["id"] is got["calls"][0]["caller"]
    tag, again = [x["args"][1] for x in got["calls"]], [x["args"] for x in got["calls"]]
    assert tag[0] is tag[1] is tag[2] and again[0] is not again[1]                             # 안에 호출이 든 인자가 있으면 목록은 저마다 따로다
    print("OK read_once (값은 그대로 한 벌, 호출 번호 · 소스 줄은 묻는 파일의 것만, 메모리가 적으면 그래프를 적지 않음)")


if __name__ == "__main__":
    main()
