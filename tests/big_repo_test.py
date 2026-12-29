"""파일이 많은 저장소를 빨리 읽는 길이 천천히 읽는 길과 같은 답을 내는가. 표본은 이 시험을 위해 지어낸 것이다.

  parts   여럿이 나눠 읽은 캐시가 하나가 차례로 읽은 캐시와 한 바이트도 다르지 않은가 (자바 · 자바스크립트 · 템플릿 · 셸 · 읽지 못하는 확장자를 섞는다)
  flags   깃발 변수가 앞의 깃발에 달려 있는 자동 생성 코드(안드로이드 화면 묶기): 변수가 하나 늘 때마다 읽는 시간이 몇 배로 늘었다 (checks.tells)
  packed  한 줄로 압축한 자바스크립트에 함수 수백 개: 함수마다 같은 긴 줄을 처음부터 다시 훑었다 (graph._proto_lookup_target_sinks). 취약한 자리는 그대로 찾아야 한다
  held    분석하는 동안 같은 파일은 한 번만 열고, 분석이 끝나면 버린다 (바뀐 파일을 옛것으로 보면 안 된다)

  python tests/big_repo_test.py
"""
from __future__ import annotations

import contextlib
import io
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import tmpdir
from analyzer import common
from analyzer.code import graph

sys.stdout.reconfigure(encoding="utf-8")
FEW = 20                                                     # 느린 컴퓨터에서도 넉넉한 시간(초). 고치기 전에는 몇 시간이 걸린다


def put(base: Path, files: dict) -> Path:
    for rel, text in files.items():
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")
    return base


def parts(td: Path) -> list:
    files = {"shop/package.json": '{"name": "shop", "dependencies": {"express": "4.19.2"}}', "shop/tools/run": "#!/bin/sh\neval \"$1\"\n", "shop/legacy/a.pas": "begin end.\n", "shop/web/odd.js": "const x = `${`"}
    for i in range(340):
        files[f"shop/src/p{i % 7}/Order{i}.java"] = f"package p{i % 7};\nimport java.io.*;\npublic class Order{i} {{\n    private final Store store = new Store();\n    public void run{i}(String name) throws IOException {{\n        if (name == null) return;\n        Runtime.getRuntime().exec(\"ls \" + name);\n        store.save{i % 11}(name);\n    }}\n}}\n"
    for i in range(60):
        files[f"shop/web/r{i}.js"] = f"const app = require('express')();\napp.get('/r{i}', (req, res) => {{ require('child_process').exec(req.query.q{i}); res.send('ok'); }});\nmodule.exports = {{ go{i}: (a) => a.b.c }};\n"
        files[f"shop/views/v{i}.html"] = f"<div th:utext=\"${{name{i}}}\"></div>\n<script>document.write(location.hash)</script>\n"
    root, repo, bad, was = put(td / "src", files), td / "src" / "shop", [], graph._PART
    graph._PART = 60_000                                     # 작은 표본도 여러 묶음이 되게
    todo = graph.extract_repo(str(repo), str(root), str(td / "many"), True)
    graph._PART = was
    if not isinstance(todo, list) or len(todo) < 8:
        return ["parts: 나눠 읽을 묶음을 만들지 않았다"]
    with contextlib.redirect_stdout(io.StringIO()), common.pool(4) as pool:
        many = graph._extract_big(pool, repo, root, td / "many", todo)
        one = pool.submit(graph.extract_repo, str(repo), str(root), str(td / "one")).result()
    a, b = Path(one).read_bytes(), Path(many).read_bytes()
    if a != b:
        x, y = a.split(b"\n"), b.split(b"\n")
        i = next((i for i, (p, q) in enumerate(zip(x, y)) if p != q), min(len(x), len(y)))
        bad.append(f"parts: {i + 1}째 줄부터 다르다 ({len(x)}줄 / {len(y)}줄)\n  {x[i][:200]}\n  {y[i][:200]}")
    if a.count(b'["functions"') < 400 or a.count(b'["templates"') < 60:
        bad.append(f"parts: 시험이 비었다 (함수 {a.count(chr(91).encode() + b'\"functions\"')})")
    if left := [p.name for p in (td / "many").iterdir() if p.name.endswith((".parts", ".tmp"))]:
        bad.append(f"parts: 묶음마다 적은 파일이 남았다 {left}")
    return bad


def flags(td: Path) -> list:
    n = 300
    body = "        boolean on0 = model != null;\n" + "".join(f"        boolean on{i} = false;\n        if (on{i - 1}) {{\n            on{i} = true;\n        }} else if (on{i - 1} || model.size() > {i}) {{\n            on{i} = true;\n        }}\n"
                                                              f"        if (on{i}) {{\n            model.show({i});\n        }}\n" for i in range(1, n))
    put(td / "bind", {"ScreenBindingImpl.java": "public class ScreenBindingImpl {\n    protected void executeBindings(Model model) {\n" + body + "    }\n}\n"})
    t = time.time()
    got = graph.extract_file("bind", td / "bind", td / "bind" / "ScreenBindingImpl.java", {})
    took = time.time() - t
    calls = sum(c["name"] == "show" for c in got["calls"])
    return [f"flags: 깃발 {n}개짜리 함수를 읽는 데 {took:.0f}초"] * (took > FEW) + [f"flags: 부르기 {calls}개만 읽었다"] * (calls != n - 1)


def packed(td: Path) -> list:
    many = "!function(e){" + "".join(f"function f{i}(a,b){{var c=a[b],d=g{i % 9}(c,{i});for(var s of a.q){{w{i % 40}(c,d)}}return w{i % 40}(a[b],d)}}" for i in range(400)) + \
        "".join(f"function w{i}(t,v){{t.x{i}=v;return t}}" for i in range(40)) + "}(window);"
    root = put(td / "js", {"web/package.json": '{"name": "web", "dependencies": {"express": "4.19.2"}}', "web/src/packed.js": many + "\n",
                           "web/src/set.js": "function put(target, value) {\n  target.last = value;\n}\nfunction save(store, group, value) {\n  put(store[group], value);\n}\nmodule.exports = { save };\n"})
    with contextlib.redirect_stdout(io.StringIO()):
        g = graph.Graph(root, {}, [])
        g.load(graph.extract_all(root, [root / "web"], td / "jsc", 1))
        t = time.time()
        g.build()
    took, hit = time.time() - t, {(s["file"], s["line"]) for s in g.sinks if s["rule"] == "js-proto-lookup-target"}
    read = sum(f["file"].endswith("packed.js") for f in g.funcs.values())          # 50KB 를 넘는 압축 파일은 읽지 않으니 표본이 그보다 작아야 한다
    return [f"packed: 표본의 함수를 {read}개만 읽었다"] * (read < 440) + [f"packed: 그래프를 만드는 데 {took:.0f}초"] * (took > FEW) + [f"packed: 조회한 값에 쓰는 자리를 놓쳤다 {sorted(hit)}"] * (("src/set.js", 5) not in hit)


def held(td: Path) -> list:
    p, bad = put(td / "h", {"a.txt": "처음"}) / "a.txt", []
    with common.holding():
        first = common.read_source(p)
        p.write_text("바뀜", encoding="utf-8")
        with common.holding():                               # 분석 안에서 또 열어도 같은 것을 쓴다
            if common.read_source(p) != first:
                bad.append("held: 분석하는 동안 파일을 다시 열었다")
        if common.read_source(p) != first:
            bad.append("held: 안쪽이 끝나자 바깥 것까지 버렸다")
    if common.read_source(p) != "바뀜":
        bad.append("held: 분석이 끝났는데 옛 글을 준다")
    return bad


def main() -> int:
    td = tmpdir.make("ca_big_repo_")
    bad = [x for f in (parts, flags, packed, held) for x in f(td)]
    print("\n".join(bad) or "통과: 나눠 읽은 캐시가 같고 · 이어진 깃발과 압축한 파일을 제시간에 읽고 · 같은 파일은 한 번만 연다")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
