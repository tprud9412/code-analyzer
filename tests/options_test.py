"""명령줄의 옵션이 화면에도 모두 있는가. 명령에 옵션을 더하고 화면에 넣지 않으면 여기서 걸린다.

화면이 보내는 값을 모두 채워 명령을 만들고(webtools.build), 그 명령을 cli.py 가 다시 읽었을 때 옵션마다 채운 값이 들어 있는지 본다."""
import argparse
import json
import os
import re
import sys
from pathlib import Path

HOME = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(HOME), str(HOME / "tests")]
import tmpdir  # noqa: E402
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

PAGE = (HOME / "analyzer" / "viewer" / "dashboard.html").read_text(encoding="utf-8")
# 화면이 알아서 정하는 것: 결과를 표로 보이려고 쓰는 출력 형식, 고른 분석 회차에서 정해지는 것
AUTO = {"--json", "--help", "--pack", "--rules", "--analysis", "--candidates"}


def commands() -> dict:
    import cli
    ap = cli.parser()
    return ap, next(a for a in ap._actions if isinstance(a, argparse._SubParsersAction)).choices


def tool_fields() -> dict:
    """화면의 도구 목록 → {도구: 보내는 이름들}"""
    js = PAGE[PAGE.index("const RUNF = "):PAGE.index("let curTool = null")]
    shared = {k: v for k, v in re.findall(r'(\w+F) = \{k:"(\w+)"', js)}
    out = {}
    for part in re.split(r'\n  \{(?=(?:g:"[^"]*", )?id:")', js)[1:]:
        fields = part[part.index("f:["):]
        out[re.search(r'id:"(\w+)"', part)[1]] = set(re.findall(r'\{k:"(\w+)"', fields)) | {v for k, v in shared.items() if re.search(rf"\b{k}\b", fields)}
    return out


def sent(url: str, tool: str = "") -> set:
    """시작 화면이 그 주소로 보내는 이름들"""
    line = next(x for x in PAGE.splitlines() if f'"{url}"' in x and tool in x and "runJob(" in x and "$(\"#aname\")" in x)
    names = set(re.findall(r"[{,]\s*(\w+)(?=[:,}])", line[line.index("{", line.index("runJob(")):]))
    if "...gitForm()" in line:
        names |= set(re.findall(r"[{ ](\w+):\$", next(x for x in PAGE.splitlines() if x.startswith("const gitForm"))))
    return names


def main():
    td = tmpdir.make("ca_options_")
    os.environ["CA_HISTORY_DIR"], os.environ["CPA_SETTINGS"] = str(td / "hist"), str(td / "home" / "settings.env")
    for k in ("GITLAB_URL", "GITLAB_GROUP", "GITLAB_TOKEN", "GITLAB_CA_FILE"):
        os.environ.pop(k, None)
    from analyzer import server, startup, webtools as WT
    ap, cmds = commands()
    src, out = td / "src" / "shop", td / "out"
    (src / ".git").mkdir(parents=True)
    (src / "a.js").write_text("x\n", encoding="utf-8")
    for r in ("one", "two"):
        d = out / "runs" / r
        (d / "ai").mkdir(parents=True)
        (d / "run.json").write_text(json.dumps({"run_id": r, "root": str(src.parent)}), encoding="utf-8")
        (d / "inventory.json").write_text('[{"repo": "shop"}]', encoding="utf-8")
        (d / "candidates.json").write_text("[]", encoding="utf-8")
        (d / "ai" / "features.json").write_text("{}", encoding="utf-8")
        (d / "app_checklist.json").write_text("[]", encoding="utf-8")
    al, app, names, pem, rows = (td / x for x in ("aliases.yml", "a.ipa", "mapping.txt", "ca.pem", "rows.json"))
    import certifi
    for f in (al, app, names, rows):
        f.write_text("[]", encoding="utf-8")
    pem.write_bytes(Path(certifi.where()).read_bytes())
    st = server.State(out, 1)
    full = {"workers": 3, "aliases": str(al), "out": str(td / "own"), "name": "이름", "run": "one", "repo": "shop"}
    git = {"gitlab": "http://h", "group": "g", "token": "t", "dest": str(td / "받은것"), "ca_file": str(pem), "no_verify": True, "archived": True, "report": str(td / "받은것.csv")}
    forms = {
        "fetch": {**full, **git}, "all": {**full, **git}, "inventory": {**full, "root": str(src.parent)}, "gateway": {**full, "root": str(src.parent)},
        "diff": {**full, "base": "one", "current": "two", "mode": "changed"}, "trace": {**full, "root": str(src.parent), "loc": "shop/a.js:1\nshop/a.js:2"},
        "app": {**full, "files": [str(app)], "src": str(td / "푼것"), "names": str(names), "get_tools": True, "unpack_only": True},
    }
    # ---- cli.py 의 명령: 옵션마다 화면에서 정한 값이 들어간다
    fields, kinds = tool_fields(), set(cmds) - {"analyze", "serve"}
    assert set(forms) == kinds, f"화면에 없는 명령: {kinds ^ set(forms)}"
    for kind, form in forms.items():
        plan = WT.build(st, kind, form)
        got = vars(ap.parse_args(plan["argv"][2:]))
        for a in cmds[kind]._actions:
            if a.dest == "help":
                continue
            assert got[a.dest] not in (a.default, None, [], ""), f"{kind} {a.option_strings or a.dest}: 화면에서 정할 수 없다"
        assert got["workers"] == 3 if "workers" in got else True, kind
        assert not (set(form) - fields[kind] - set(full)) if kind in fields else True, (kind, set(form) - fields[kind])
        assert plan["out"] == td / "own" or kind == "fetch", (kind, plan["out"])
        if kind in ("fetch", "all"):
            assert plan["copy"][1] == td / "받은것.csv"
    assert {"files", "name", "unpack_only", "get_tools", "names", "src", "out", "workers"} <= sent("/api/tools/run", 'tool:"app"')
    assert {*git, "name", "aliases", "out", "workers"} <= sent("/api/tools/run", "gitForm"), {*git, "name", "aliases", "out", "workers"} - sent("/api/tools/run", "gitForm")
    want = {a.dest for a in cmds["analyze"]._actions} - {"help", "folder"}
    assert want <= sent("/api/analyze"), want - sent("/api/analyze")
    for kind in ("inventory", "gateway", "diff", "trace"):          # 화면의 칸이 보내는 이름이 서버가 읽는 이름과 같다
        assert set(forms[kind]) - {"name", "run", "repo"} - ({"workers", "aliases"} if kind == "diff" else set()) <= fields[kind], (kind, fields[kind])
    # 옵션 이름은 화면의 칸에 마우스를 올리면 보인다
    shown = set(re.findall(r'title="명령줄의 (--[\w-]+)', PAGE)) | set(re.findall(r'c:"(--[\w-]+)"', PAGE)) | set(re.findall(r" · (--no-[\w-]+)\"", PAGE))
    every = {o for p in cmds.values() for a in p._actions for o in a.option_strings if o.startswith("--")} - {"--help", "--gitlab", "--group", "--dest", "--root"}
    assert every <= shown, every - shown

    # ---- 대시보드 켜기: 저장해 둔 값은 명령줄에 적지 않은 것만 채운다
    serve = {a.dest for a in cmds["serve"]._actions} - {"help"}
    assert serve == set(startup.DEFAULTS) and serve == set(re.findall(r'"(\w+)"', re.search(r"const BOOT = \[(.*?)\]", PAGE)[1])), serve ^ set(startup.DEFAULTS)
    args = ap.parse_args(["serve"])
    startup.fill(args)
    assert (args.port, args.browser, args.token, args.folder, args.load, args.aliases) == (8800, True, False, None, None, None) and str(args.out) == "output"
    startup.save({"port": "8901", "workers": 5, "out": str(td / "결과"), "aliases": str(al), "browser": False, "token": True, "folder": "", "load": "one"})
    args, said = ap.parse_args(["serve", "--port", "9000", "--no-token"]), []
    startup.fill(args, said.append)
    assert (args.port, args.workers, args.out, args.aliases, args.browser, args.token, args.load) == (9000, 5, td / "결과", al, False, False, "one") and not said, vars(args)
    args = ap.parse_args(["serve", str(src)])
    startup.fill(args)
    assert args.load is None and args.folder == src, "명령줄에 폴더를 적으면 저장해 둔 회차를 열지 않는다"
    al.unlink()
    args = ap.parse_args(["serve"])
    startup.fill(args, said.append)
    assert args.aliases is None and len(said) == 1 and str(al) in said[0], "없어진 파일 때문에 대시보드가 켜지지 않으면 안 된다"
    for bad in ({"port": "abc"}, {"port": 80}, {"workers": 0.5}, {"aliases": str(al)}, {"folder": str(td / "없음")}, {"load": "../x"}):
        try:
            startup.save(bad)
        except ValueError:
            continue
        raise AssertionError(bad)

    # ---- 화면에서 부르는 점검 스크립트: 쓰는 법에 적힌 옵션
    al.write_text("[]", encoding="utf-8")
    more = {
        "review_pack": {"model": "large", "only": "A", "max_a": 9, "budget": 900, "max_lines": 50, "batch_lines": 800, "without": ["B0", "GATES"], "memory": True, "wide": True},
        "feature_pack": {"kinds": ["send"], "top": 3, "batch_lines": 900}, "app_pack": {"kinds": ["key"], "top": 3, "batch_lines": 900}, "find_sinks": {"cats": ["SQLI", "PATH"], "skip_known": True}, "find_validators": {}, "find_memory": {"min": 2},
        "cross_check": {"pack": str(src), "again": "all", "batch_lines": 900, "skip_missing": True},
        "save_review": {"file": str(rows), "folder": str(src), "model": "m", "name": "제목", "summary": "한 문장", "session": "s1"},
    }
    for kind, form in more.items():
        argv = WT.build(st, kind, {**full, **form})["argv"]
        doc = (HOME / "skills" / ("feature_pack.py" if kind == "app_pack" else f"{kind}.py")).read_text(encoding="utf-8").split('"""')[1]
        usage = doc[doc.index("python skills/"):].split("\n\n")[0]
        opts = set(re.findall(r"--[a-z][a-z-]*", usage)) - AUTO
        assert opts <= set(argv), (kind, opts - set(argv))
        assert set(form) <= fields[kind], (kind, set(form) - fields[kind])
        assert not kind.startswith("find_") or "out" in fields[kind]
    assert WT.build(st, "review_pack", {**full, "without": ["B0", "rm -rf"]})["argv"].count("B0") == 1, "정해진 것만 넘긴다"
    for bad in ({"loc": "--out=x:1"}, {"loc": ""}, {"loc": "a.js"}):
        try:
            WT.build(st, "trace", {"root": str(src), **bad})
        except ValueError:
            continue
        raise AssertionError(bad)
    print(f"options_test OK (명령 {len(cmds)}개 · 스크립트 {len(more)}개의 옵션이 화면에 모두 있음)")


if __name__ == "__main__":
    main()
