"""이름만 같은 다른 타입으로 호출을 잇지 않는가 (analyzer/code/resolve.py).

디컴파일된 소스는 가져오기 없이 타입을 전체 경로로 적는다. 앞부분을 버리고 이름만 보면 라이브러리의 Function0 이 앱에 있는
같은 이름의 클래스가 되고, 부르는 자리마다 람다 수천 개로 이어진다. 표본은 이 시험을 위해 지어낸 것이다.

  python tests/full_type_test.py
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import tmpdir

ROOT = Path(__file__).resolve().parent.parent
sys.stdout.reconfigure(encoding="utf-8")
SRC = {
    # 디컴파일된 앱
    "app/com/shop/callback/Function0.java": "package com.shop.callback;\n\npublic final class Function0 implements p5kotlin.jvm.functions.Function0 {\n    public java.lang.Object invoke() { return null; }\n}\n",
    "app/com/shop/Caller.java": "package com.shop;\n\npublic class Caller {\n    private final p5kotlin.jvm.functions.Function0<p5kotlin.Unit> f;\n    private final com.shop.Outer.a x;\n    private com.shop.Job job;\n\n"
                                "    public void go() { this.f.invoke(); }\n\n    public void inner() { this.x.load(); }\n\n    public void run() { this.job.work(); }\n}\n",
    "app/com/shop/Both.java": "package com.shop;\n\npublic class Both {\n    private final p5kotlin.jvm.functions.Function0<p5kotlin.Unit> f;\n\n    public void two(com.shop.callback.Function0 g) { g.invoke(); }\n}\n",
    "app/com/shop/Outer.java": "package com.shop;\n\npublic class Outer {\n    public static class a {\n        public void load() { }\n    }\n}\n",
    "app/com/shop/Other.java": "package com.shop;\n\npublic class Other {\n    public static class a {\n        public void load() { }\n    }\n}\n",
    "app/com/shop/Job.java": "package com.shop;\n\npublic interface Job {\n    void work();\n}\n",
    "app/com/shop/JobA.java": "package com.shop;\n\npublic final class JobA implements com.shop.Job {\n    public void work() { }\n}\n",
    # 가져오기를 적는 보통 코드
    "web/org/site/Handler.java": "package org.site;\n\npublic interface Handler {\n    void handle(String s);\n}\n",
    "web/org/site/Mine.java": "package org.site;\n\npublic class Mine implements Handler {\n    public void handle(String s) { }\n}\n",
    "web/org/site/Theirs.java": "package org.site;\n\nimport org.lib.Handler;\n\npublic class Theirs implements Handler {\n    public void handle(String s) { }\n}\n",
    "web/org/site/Use.java": "package org.site;\n\npublic class Use {\n    private Handler h;\n\n    public void send(String s) { h.handle(s); }\n}\n",
}
for i in range(6):
    SRC[f"app/com/shop/L{i}.java"] = f"package com.shop;\n\nfinal class L{i} extends p5kotlin.jvm.internal.Lambda implements p5kotlin.jvm.functions.Function0<p5kotlin.Unit> {{\n    public java.lang.Object invoke() {{ return null; }}\n}}\n"


def main() -> None:
    with tmpdir.folder("ca_full_") as td:
        d = Path(td)
        for rel, text in SRC.items():
            p = d / "src/grp" / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        r = subprocess.run([sys.executable, "-W", "ignore", str(ROOT / "cli.py"), "analyze", str(d / "src"), "--out", str(d / "out"), "--workers", "1"], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
        assert (d / "out/ai/edges.jsonl").exists(), r.stdout[-800:] + r.stderr[-800:]
        es = [json.loads(x) for x in (d / "out/ai/edges.jsonl").read_text(encoding="utf-8").splitlines()]
    short = lambda s: s.split("::")[-1].split("@")[0]
    got = {}
    for e in es:
        if e["type"] == "call":
            got.setdefault(short(e["src"]), set()).add(e["dst"].split("::")[1].rsplit("/", 1)[-1] + ":" + short(e["dst"]))
    assert not got.get("Caller.go"), got.get("Caller.go")                          # 라이브러리의 Function0: 앱의 같은 이름 클래스도, 람다들도 아니다
    assert got.get("Both.two") == {"Function0.java:Function0.invoke"}, got.get("Both.two")          # 한 파일이 둘 다 쓰면 앱의 것까지만 잇는다
    assert got.get("Caller.inner") == {"Outer.java:a.load"}, got.get("Caller.inner")          # Other.a 는 이름만 같다
    assert got.get("Caller.run") == {"Job.java:Job.work", "JobA.java:JobA.work"} or got.get("Caller.run") == {"JobA.java:JobA.work"}, got.get("Caller.run")
    assert "Mine.java:Mine.handle" in got.get("Use.send", ()) and "Theirs.java:Theirs.handle" not in got["Use.send"], got.get("Use.send")
    print("full_type_test OK")


if __name__ == "__main__":
    main()
