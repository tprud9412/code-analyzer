"""레포 찾기: 고른 폴더에 있는 소스가 조용히 빠지지 않는지.

같은 소스면 git 으로 받았든 zip 으로 받아 풀었든 결과가 같아야 한다. 예전에는 .git 이 없는 레포 하나를 고르면 하위 폴더가 저마다
레포로 쪼개지고, 맨 위에 있는 app.js · login.php 같은 파일은 아무 말 없이 분석에서 빠졌다."""
import json, os, subprocess, sys, types
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import tmpdir
from analyzer import common, repos as R

HERE = Path(__file__).resolve().parent.parent
TD = tmpdir.make("ca_repos_")
no = 0


def tree(*files: str) -> Path:
    global no
    no += 1
    root = (TD / f"t{no:02d}" / "root").resolve()
    for f in files:
        p = root / f
        if f.endswith("/"):
            p.mkdir(parents=True, exist_ok=True)
        else:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("x\n", encoding="utf-8")
    return root


def found(root: Path) -> list[str]:
    return [p.relative_to(root).as_posix() for p in R.find_repos(root)]


def t_one() -> None:
    """고른 폴더 자신이 레포 하나"""
    for why, files in {
        "git": [".git/HEAD", "package.json", "api/package.json", "web/package.json"],
        "zip 으로 푼 것 (빌드 파일이 맨 위에)": ["package.json", "app.js", "lib/db.js", "routes/orders.js"],
        "zip 으로 푼 모노레포": ["pom.xml", "api/pom.xml", "api/src/main/java/a/A.java", "core/pom.xml"],
        "닷넷": ["Shop.sln", "Web/Web.csproj", "Web/A.cs", "Core/Core.csproj"],
        "빌드 파일이 없는 PHP": ["login.php", "inc/db.php", "board/list.php"],
        "하위 폴더에만 index.php 가 있는 PHP": ["login.php", "board/index.php", "admin/index.php", "inc/db.php"],
        "JSP": ["main.jsp", "WEB-INF/web.xml", "board/list.jsp"],
        "이클립스 배치 (빌드 파일 없음)": ["src/com/a/A.java", "WebContent/a.jsp"],
        "파이썬 (빌드 파일 없음)": ["main.py", "util/db.py"],
        "정적 페이지": ["index.html", "js/a.js"],
        "빌드 파일이 안쪽에만 있는 것": ["LICENSE", ".gitignore", "App/App/Main.swift", "server/myapp/package.json", "server/myapp/a.js"],
        "하위 폴더가 없는 것": ["a.py", "b.py"],
    }.items():
        root = tree(*files)
        assert found(root) == ["."], (why, found(root))
        assert R.single(root) == (root.parent, "^root$"), why
        assert R.select(*R.single(root)) == [root], why
        assert not R.outside(root, R.find_repos(root)), why


def t_many() -> None:
    """레포들을 담은 폴더"""
    for files, want, loose in (
        (["a/.git/HEAD", "b/.git/HEAD"], ["a", "b"], []),
        (["package.json", "a/.git/HEAD", "b/.git/HEAD"], ["a", "b"], []),                     # 상위 폴더에서 잘못 돌린 npm install
        (["clone_all.py", "a/pom.xml", "b/package.json"], ["a", "b"], ["clone_all.py"]),       # 받는 스크립트는 레포가 아니다. 빠진다는 것은 알린다
        (["받기.bat", "a/x.php", "b/y.php"], ["a", "b"], ["받기.bat"]),
        (["a/pom.xml", "sql/schema.sql"], ["a", "sql"], []),
        (["grp/a/pom.xml", "grp/conf/nginx.conf", "legacy/main.jsp", "legacy/inc/a.jsp"], ["grp/a", "grp/conf", "legacy"], []),       # 한 단계 위의 형제도 빠지지 않는다
        (["grp/a/pom.xml", "문서/설명.docx"], ["grp/a"], []),                                   # 소스가 없는 폴더는 레포가 아니다
        (["grp/site/login.php", "grp/site/board/index.php", "grp/site/admin/index.php", "grp/b/pom.xml"], ["grp/b", "grp/site"], []),
        (["grp/a/pom.xml", "grp/ios/LICENSE", "grp/ios/App/Main.swift", "grp/ios/server/api/package.json"], ["grp/a", "grp/ios"], []),
        (["back/order/pom.xml", "back/user/pom.xml", "front/web/package.json"], ["back/order", "back/user", "front/web"], []),       # 묶음 폴더는 레포가 아니다
        ([".gitignore", "a/.git/HEAD", "b/.git/HEAD"], ["a", "b"], []),
        (["a/src/main/java/com/x/A.java", "b/src/main/java/com/x/B.java"], ["a", "b"], []),
        (["a/x.php", "b/y.php"], ["a", "b"], []),
        (["grp/a/.git/HEAD", "grp/old.php"], ["grp/a"], ["grp/old.php"]),
        (["__MACOSX/a/._pom.xml", "a/pom.xml", "a/._A.java", "._a"], ["a"], []),               # 맥에서 만든 zip 의 찌꺼기
        (["a/pom.xml", "result/analyzer.db", "result/app_src/x/APP_UNPACK.json"], ["a"], []),   # 우리가 만든 결과 폴더
        (["a/.git/HEAD", "node_modules/x/package.json"], ["a"], []),
    ):
        root = tree(*files)
        assert found(root) == want, (files, found(root), want)
        assert R.single(root) == (root, None), files
        assert R.outside(root, R.find_repos(root)) == loose, (files, R.outside(root, R.find_repos(root)))


def t_filter() -> None:
    """레포 하나를 고르면 상위 폴더 + 이름 필터로 바뀐다. 상위 폴더에 무엇이 있든 그 레포만 본다"""
    for name in ("shop", "shop-main", "큰 묶음", "a.b+c (1)", "[x]"):
        base = tree(f"{name}/package.json", f"{name}/lib/a.js", "옆/pom.xml", ".git/HEAD")          # 상위 폴더가 다른 git 레포여도
        root, only = R.single(base / name)
        assert root == base and R.one(only) == name, (name, only)
        assert R.select(root, only) == [base / name], name
    root = tree("order/pom.xml", "order-api/pom.xml", "user/pom.xml")
    assert [p.name for p in R.select(root, "order")] == ["order", "order-api"] and [p.name for p in R.select(root, "^order$")] == ["order"]
    assert R.select(root, "^없음$") == [] and R.select(root, None) == R.find_repos(root)
    assert not any(R.one(x) for x in (None, "", "order", "^a|b$", "^a.*$", "^grp/", "^(?:a|b)$", r"^\d+$x"))
    grp = tree("grp/a/pom.xml", "grp/b/pom.xml")
    assert R.select(grp, "^grp$") == [], "여러 레포를 담은 폴더는 이름을 대도 레포 하나가 아니다"
    drive = Path(root.anchor)
    assert R.single(drive, "^x$") == (drive, "^x$")


def t_names() -> None:
    """맥은 한글 파일 이름을 풀어쓴 꼴로 돌려줄 때가 있다"""
    import unicodedata
    nfd = unicodedata.normalize("NFD", "주문")
    assert nfd != "주문"
    root = tree(f"{nfd}/pom.xml", f"{nfd}.java", "._x.java")
    old = common.MAC
    try:
        common.MAC = True
        _, dirs, files = next(common.walk(root))
        assert dirs == ["주문"] and files == ["주문.java"], (dirs, files)
        if sys.platform == "darwin":            # 맥의 파일 시스템은 두 꼴을 같은 이름으로 연다
            assert found(root) == ["주문"], found(root)
        common.MAC = False
        assert next(common.walk(root))[1] == [nfd], "다른 운영체제에서는 서로 다른 파일이라 건드리지 않는다"
    finally:
        common.MAC = old


def t_langs() -> None:
    """분석하는 언어를 늘렸는데 여기 목록에 없으면 맨 위 파일이 다시 빠진다"""
    from analyzer.code import extract, graph  # noqa: F401
    miss = set(extract.EXT_TO_LANG) - R.SOURCE - R.SCRIPT - {".h", ".hh", ".hpp", ".hxx", ".kts", ".inc"}
    assert not miss, miss


APP = """const express = require('express');
const db = require('./lib/db');
const app = express();
app.get('/items', (req, res) => {
  db.query(`SELECT * FROM items WHERE name = '${req.query.name}'`, (e, rows) => res.json(rows));
});
app.use('/orders', require('./routes/orders'));
app.listen(3000);
"""
ORDERS = """const router = require('express').Router();
const db = require('../lib/db');
router.get('/find', (req, res) => {
  db.query("SELECT * FROM orders WHERE id = " + req.query.id, (e, rows) => res.json(rows));
});
module.exports = router;
"""


def t_run() -> None:
    """명령줄: zip 으로 받아 푼 레포 하나를 그대로 준다. git 으로 받은 것과 결과가 같아야 한다"""
    got = {}
    for kind in ("zip", "git"):
        shop = tree("옆/비밀.txt") / "shop-main"
        for f, t in (("package.json", '{"name":"shop","dependencies":{"express":"4"}}'), ("app.js", APP), ("routes/orders.js", ORDERS),
                     ("lib/db.js", "const mysql = require('mysql2');\nmodule.exports = mysql.createConnection({host: 'db'});\n")):
            (shop / f).parent.mkdir(parents=True, exist_ok=True)
            (shop / f).write_text(t, encoding="utf-8")
        if kind == "git":
            (shop / ".git").mkdir()
        out = shop.parent.parent / "out"
        r = subprocess.run([sys.executable, "cli.py", "analyze", str(shop), "--out", str(out), "--workers", "1"], cwd=HERE, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", env={**os.environ, "PYTHONIOENCODING": "utf-8", "CA_NO_HISTORY": "1"}, timeout=170)
        assert r.returncode == 0, r.stdout[-1500:] + r.stderr[-1500:]
        cands = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
        cands = cands if isinstance(cands, list) else cands["candidates"]
        got[kind] = sorted((c["cat"], c["repo"], c["file"], c["line"]) for c in cands)
        assert ("SQLI", "shop-main", "app.js", 5) in got[kind], (kind, got[kind])
        assert ("SQLI", "shop-main", "routes/orders.js", 4) in got[kind], (kind, got[kind])
        rows = (out / "entries.csv").read_text(encoding="utf-8-sig")
        assert "/orders/find" in rows and "/items" in rows, rows[:600]
        assert "옆" not in (out / "inventory.json").read_text(encoding="utf-8"), "옆 폴더까지 분석했다"
    assert got["zip"] == got["git"], got
    # 대시보드의 '소스'와 AI 의 파일 읽기도 고른 레포 안으로 한정된다 (기준 폴더는 상위 폴더라서)
    from analyzer.review.agent import Workspace
    from analyzer.srcview import SourceView
    base = shop.parent
    g = types.SimpleNamespace(funcs={}, sinks=[], aliases={"shop-main": {"shop-main"}})
    ws = Workspace(types.SimpleNamespace(root=base, g=g, files=[]))
    assert "code" in ws.read_file("shop-main", "app.js")
    for repo, f in (("옆", "비밀.txt"), ("shop-main", "../옆/비밀.txt"), ("", "옆/비밀.txt"), (".", "옆/비밀.txt")):
        try:
            r = ws.read_file(repo, f)
        except ValueError:
            continue
        raise AssertionError(f"고르지 않은 폴더의 파일을 읽었다: {repo}/{f} {r}")
    v = SourceView(base, g, (), "shop-main")
    assert [d["name"] for d in v.tree("")["dirs"]] == ["shop-main"] and not v.tree("")["files"]
    assert v.files() and all(f.startswith("shop-main/") for f in v.files())
    for bad in ("옆", "옆/비밀.txt", "shop-main/../옆"):
        try:
            v.path(bad)
        except ValueError:
            continue
        raise AssertionError(f"고르지 않은 폴더가 열린다: {bad}")
    assert {d["name"] for d in SourceView(base, g, ()).tree("")["dirs"]} == {"shop-main", "옆"}, "폴더 전체를 분석했으면 전부 보인다"


if __name__ == "__main__":
    bad = 0
    tests = [(k, f) for k, f in list(globals().items()) if k.startswith("t_") and callable(f)]
    for k, f in tests:
        try:
            f()
        except Exception as e:  # noqa: BLE001
            bad += 1
            print(f"실패 {k}: {type(e).__name__}: {str(e)[:900]}")
    print("repos_test " + (f"실패 {bad}" if bad else "OK") + f" ({len(tests)}가지)")
    sys.exit(1 if bad else 0)
