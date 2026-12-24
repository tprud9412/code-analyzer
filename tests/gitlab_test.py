"""GitLab 받기 (analyzer/fetch.py): 가짜 GitLab 과 진짜 git 으로 실제 현장에서 생기는 상황을 재현한다. 외부 접속 없음"""
import base64
import contextlib
import io
import os
import subprocess
import sys
import threading
import time
import tmpdir
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from mock_gitlab import GitLab, git, make_cert  # noqa: E402

from analyzer import fetch, net  # noqa: E402

TOK = "glpat-made-up-0000"
TD = tmpdir.make("ca_gl_")
HELPER = TD / "helper.log"
CMDS: list = []


def setup():
    """이 PC 의 git 설정·자격 증명을 쓰지 않는다. 로그인 창을 띄우는 도우미가 불리면 기록만 남긴다"""
    h = TD / "helper.sh"
    h.write_text(f'#!/bin/sh\necho "$@" >> "{HELPER.as_posix()}"\n', encoding="utf-8")
    gc = TD / "gitconfig"
    gc.write_text(f"[credential]\n\thelper = \"!sh '{h.as_posix()}'\"\n", encoding="utf-8")
    os.environ.update({"GIT_CONFIG_GLOBAL": str(gc), "GIT_CONFIG_NOSYSTEM": "1", "NO_PROXY": "127.0.0.1", "GITLAB_TOKEN": TOK})
    real = subprocess.run

    def spy(cmd, *a, **k):
        CMDS.append(cmd)
        return real(cmd, *a, **k)
    fetch.subprocess.run = spy


def server(name, projects=(), **opt):
    gl = GitLab(TD / name, TOK)
    for k, v in opt.items():
        setattr(gl, k, v)
    for p in projects:
        gl.project(p, {"a.txt": "v1\n"})
    gl.start()
    return gl


def get(gl, dest, group="team", **kw) -> dict:
    """→ {프로젝트: 결과}. 멈추는 오류면 {'stop': 문구}"""
    try:
        return {r["project"]: r for r in fetch.fetch_all(gl if isinstance(gl, str) else gl.url, group, TD / dest, 2, **kw)}
    except SystemExit as e:
        return {"stop": str(e)}


def text(dest, f="team/a/a.txt"):
    return (TD / dest / f).read_text(encoding="utf-8")


# ----------------------------------------------------------------------------- 상황들 (서로 독립: 동시에 돌린다)
def t_target():
    g = "https://gl.example.com"
    for url, grp, want in [
            (g, "team", (g, "team")), (g + "/", " /team/sub/ ", (g, "team/sub")), (g + "/groups/team/sub/-/settings", "", (g, "team/sub")),
            (g + "/team/sub", "", (g, "team/sub")), (g + "/team/sub", "team/sub", (g, "team/sub")), (g + "/gitlab", "team", (g + "/gitlab", "team")),
            (g + "/gitlab/groups/team", "", (g + "/gitlab", "team")), (g, g + "/groups/team", (g, "team")), ("", g + "/team/shop.git", (g, "team/shop")),
            (g + "/api/v4", "team", (g, "team")), (g + "/dashboard/groups", "team", (g, "team")), (g + ":8443", "groups/team", (g + ":8443", "team"))]:
        assert fetch.target(url, grp) == want, (url, grp, fetch.target(url, grp))
    for url, grp in [("gl.example.com", "team"), (g, ""), ("https://u:p@gl.example.com", "team"), (g, "../x"), ("https://a.example.com", "https://b.example.com/x"),
                     ("--config=x", "g"), ("https://gl.example.com:port", "team")]:
        try:
            fetch.target(url, grp)
        except fetch.FetchError:
            continue
        raise AssertionError((url, grp))


def t_paging():
    gl = server("pg", [f"team/p{i}" for i in range(4)] + ["team/sub/deep"], page_size=2)
    gl.project("team/old", {"a.txt": "x"}, archived=True)
    for nx, ln in ((True, True), (False, True), (False, False)):        # 헤더를 지우는 프록시
        gl.next_header, gl.link_header = nx, ln
        assert len(fetch.list_projects(gl.url, "team", TOK)) == 5, (nx, ln)
    assert len(fetch.list_projects(gl.url, "team", TOK, include_archived=True)) == 6


def t_other_host():
    """목록의 받기 주소가 접속할 수 없는 이름이어도, 하위 경로에 설치된 GitLab 이어도 받는다. 토큰은 명령줄에 나오지 않는다"""
    gl = GitLab(TD / "oh", TOK)
    gl.prefix, gl.clone_host = "/gitlab", "http://a1b2c3d4e5f6"
    gl.project("team/a", {"a.txt": "v1\n"})
    gl.start()
    r = get(gl, "oh_d")
    assert r["team/a"]["ok"] and r["team/a"]["branch"] == "main" and len(r["team/a"]["commit"]) == 40, r
    assert TOK not in (TD / "oh_d/team/a/.git/config").read_text() and "Basic" not in (TD / "oh_d/team/a/.git/config").read_text()


def t_no_code_right():
    gl = server("nr", ["team/a", "team/b"], scopes=("read_api",))
    r = get(gl, "nr_d")
    assert "read_repository" in r["stop"], r
    gl.scopes = ("read_api", "read_repository")
    gl.no_repo["team/b"] = 403
    r = get(gl, "nr_d")
    assert r["team/a"]["ok"] and "권한" in r["team/b"]["error"], r
    assert not HELPER.exists(), "로그인 창을 띄우는 도우미를 부르지 않는다"


def t_history():
    """강제 푸시 · 브랜치 이름 변경 · 사용자가 손댄 폴더"""
    gl = server("hs", ["team/a", "team/edit", "team/own", "team/new", "team/pin", "team/crlf"])
    gl.commit("team/crlf", {"w.txt": "one\r\ntwo\r\n", ".gitattributes": "*.txt text=auto\n"})
    assert all(x["ok"] for x in get(gl, "hs_d").values())
    d = TD / "hs_d" / "team"
    (d / "edit/a.txt").write_text("내가 고침\n", encoding="utf-8")
    (d / "own/mine.txt").write_text("m\n")
    git("add", "-A", cwd=d / "own")
    git("commit", "-qm", "mine", cwd=d / "own")
    (d / "new/n.txt").write_text("내 파일\n", encoding="utf-8")
    git("checkout", "-q", "--detach", cwd=d / "pin")
    for p in ("a", "own"):
        gl.commit("team/" + p, {"a.txt": "v2\n"}, force=True)
    gl.commit("team/edit", {"a.txt": "v2\n"})
    gl.commit("team/new", {"n.txt": "올라온 파일\n"})
    gl.commit("team/pin", {"a.txt": "v2\n"})
    gl.commit("team/crlf", {"w.txt": "one\r\ntwo\r\nthree\r\n"})
    r = get(gl, "hs_d")
    assert r["team/a"]["ok"] and text("hs_d") == "v2\n", r["team/a"]
    assert not r["team/edit"]["ok"] and "직접 고치거나" in r["team/edit"]["error"] and text("hs_d", "team/edit/a.txt") == "내가 고침\n", r["team/edit"]
    assert not r["team/own"]["ok"] and "직접 커밋" in r["team/own"]["error"] and (d / "own/mine.txt").exists(), r["team/own"]
    assert not r["team/new"]["ok"] and text("hs_d", "team/new/n.txt") == "내 파일\n", r["team/new"]
    assert r["team/pin"]["ok"] and "그대로" in r["team/pin"]["note"] and text("hs_d", "team/pin/a.txt") == "v1\n", r["team/pin"]
    assert r["team/crlf"]["ok"] and "three" in text("hs_d", "team/crlf/w.txt"), r["team/crlf"]
    # 기본 브랜치 이름이 바뀌고 예전 이름은 없어졌다
    bare = gl.root / "team/a.git"
    git("branch", "-m", "main", "trunk", cwd=bare)
    git("symbolic-ref", "HEAD", "refs/heads/trunk", cwd=bare)
    gl.projects["team/a"]["branch"] = "trunk"
    r = get(gl, "hs_d")
    assert r["team/a"]["ok"] and r["team/a"]["branch"] == "trunk", r["team/a"]


def t_empty_and_broken():
    gl = server("em", ["team/a", "team/cut"])
    gl.project("team/empty")
    cut = TD / "em_d/team/cut"                      # 예전 버전으로 받다가 끊긴 폴더
    cut.mkdir(parents=True)
    git("init", "-q", str(cut))
    git("remote", "add", "origin", gl.url + "/team/cut.git", cwd=cut)
    left = TD / "em_d/team" / ("." + "a" + fetch.PART)      # 받는 중에 중지한 임시 폴더
    left.mkdir()
    (left / "x").write_text("x")
    r = get(gl, "em_d")
    assert r["team/cut"]["ok"] and text("em_d", "team/cut/a.txt") == "v1\n", r["team/cut"]
    assert r["team/empty"]["ok"] and r["team/empty"]["note"] == "빈 저장소" and r["team/a"]["ok"] and not left.exists(), r
    gl.commit("team/empty", {"a.txt": "처음\n"})
    r = get(gl, "em_d")
    assert r["team/empty"]["ok"] and text("em_d", "team/empty/a.txt") == "처음\n", r["team/empty"]


def t_paths():
    """프로젝트 하나의 문제가 전체를 멈추지 않는다. 받을 폴더 밖에는 아무것도 만들지 않는다"""
    gl = server("pt", ["team/a", "team/b"])
    (TD / "pt_d/team").mkdir(parents=True)
    (TD / "pt_d/team/a").write_text("파일", encoding="utf-8")
    r = get(gl, "pt_d")
    assert not r["team/a"]["ok"] and "이미 있습니다" in r["team/a"]["error"] and r["team/b"]["ok"], r
    g = fetch.Git(fetch.Conn(gl.url, TOK))
    for bad in ("../../밖", "/etc/x", "a/../../x", "C:/x", "a//b", "-x/y", ""):
        x = fetch.sync_project({"path_with_namespace": bad}, TD / "pt_d", g)
        assert not x["ok"] and "경로" in x["error"], (bad, x)
    git("init", "-q", str(TD / "pt_repo"))
    assert "그 자체로 git" in get(gl, "pt_repo")["stop"]


def t_dest():
    """받을 폴더: 여럿을 한꺼번에 받을 때 다른 작업이 폴더를 만드는 순간에 걸려도 멀쩡한 프로젝트를 거절하지 않는다 (예전에는 20번에 한 번꼴로 거절했다)"""
    bad, n, end = [], 0, time.time() + 2.5
    while time.time() < end:
        root, n, go = TD / "race" / f"받은 소스{n}", n + 1, threading.Barrier(6)

        def one(i):
            go.wait()
            try:
                d = fetch._dest(root, f"team/p{i}")
                d.mkdir(parents=True, exist_ok=True)
            except fetch.FetchError as e:
                bad.append(str(e))
        ts = [threading.Thread(target=one, args=(i,)) for i in range(6)]
        [t.start() for t in ts]
        [t.join() for t in ts]
    assert not bad, f"{n * 6}번 중 {len(bad)}번 거절: {bad[0]}"

    def link(src, to):
        src.parent.mkdir(parents=True, exist_ok=True)
        to.mkdir(parents=True, exist_ok=True)
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(to), str(src))
        else:
            src.symlink_to(to, target_is_directory=True)
    root = TD / "ln" / "dest"
    link(root / "team", TD / "ln" / "밖")
    link(root / "grp" / "deep", TD / "ln" / "밖2")
    link(root / "in", root / "실제")
    for p in ("team/a", "team", "grp/deep/a", "grp/deep"):
        try:
            fetch._dest(root, p)
            raise AssertionError(f"받을 폴더 밖에 쓴다: {p}")
        except fetch.FetchError as e:
            assert "밖을 가리키는" in str(e), e
    assert fetch._dest(root, "in/a") and fetch._dest(root, "grp/b")
    link(TD / "ln" / "바로가기", root)
    assert fetch._dest(TD / "ln" / "바로가기", "grp/b") == root.resolve() / "grp" / "b", "받을 폴더 자체가 링크인 것은 괜찮다"


def t_server_trouble():
    gl = server("st", ["team/a"])
    other = server("st2")
    for fail, want in [([(200, "<html>login</html>", [])], "웹 화면"), ([(302, "", [("Location", other.url + "/sso")])], "토큰은 보내지 않았습니다"),
                       ([(403, "{}", [])], "403"), ([(500, "{}", [])] * 4, "HTTP 500")]:
        gl.api_fail = list(fail)
        orig, fetch.time.sleep = fetch.time.sleep, lambda s: None
        try:
            r = get(gl, "st_d")
        finally:
            fetch.time.sleep = orig
        assert want in r.get("stop", ""), (want, r)
    assert not other.seen, "다른 서버로 이동시켜도 토큰을 보내지 않는다"
    gl.api_fail = [(429, "{}", [("Retry-After", "0")]), (502, "{}", [])]
    assert get(gl, "st_d")["team/a"]["ok"], "잠깐 붐비는 것은 기다렸다 다시"
    gl.token = "바뀐 토큰"
    assert "토큰이 틀렸거나" in get(gl, "st_d")["stop"]
    gl.token = TOK
    gl.scopes = ()
    assert "read_api" in get(gl, "st_d")["stop"]
    dead = gl.url
    gl.stop()
    assert "연결을 받지 않습니다" in get(dead, "st_d")["stop"], get(dead, "st_d")
    assert "주소를 찾지 못했습니다" in get("http://no-such-host.invalid", "st_d")["stop"]


def t_names():
    """그룹이 아니라 개인 공간·프로젝트 하나를 적었을 때, 없는 그룹"""
    gl = server("nm", ["kim/one", "kim/two", "team/a"], users={"kim"})
    assert set(get(gl, "nm_d", "kim")) == {"kim/one", "kim/two"}
    assert "찾지 못했습니다" in get(gl, "nm_d", "nobody")["stop"] and "찾지 못했습니다" in get(gl, "nm_d", "no/where")["stop"]


def t_tls():
    ca, crt, key = make_cert(TD / "tls")
    gl = GitLab(TD / "tl", TOK)
    gl.project("team/a", {"a.txt": "v1\n"})
    gl.start(tls=(crt, key))
    assert "인증서를 확인하지 못했습니다" in get(gl, "tl_d")["stop"] and "CA" in get(gl, "tl_d")["stop"]
    assert get(gl, "tl_d", ca=ca)["team/a"]["ok"], "사내 CA 파일: 목록과 git 모두"
    assert get(gl, "tl_d2", verify=False)["team/a"]["ok"]
    assert "파일이 없습니다" in get(gl, "tl_d", ca=str(TD / "no.pem"))["stop"] and "PEM" in get(gl, "tl_d", ca=str(HELPER.parent / "gitconfig"))["stop"]
    r = fetch.check(gl.url, "team", TOK, ca=ca)
    assert r["ok"], r
    plain = server("tl3", ["team/a"])
    assert "http://" in get(plain.url.replace("http://", "https://"), "tl_d")["stop"], "http 서버에 https 로 접속"
    plain.api_fail = [(301, "", [("Location", f"{gl.url}/api/v4/groups/team?with_projects=false")])]        # http → https 로 옮겨 주는 서버
    assert get(plain, "tl_d3", ca=ca)["team/a"]["ok"]


def t_check():
    gl = server("ck", ["team/off", "team/a"])
    gl.no_repo["team/off"] = 403
    r = fetch.check(gl.url + "/groups/team", "", TOK)
    assert r["ok"] and r["projects"] == 2 and [s["name"] for s in r["steps"]] == ["서버 연결 · 토큰", "토큰 권한", "그룹", "코드 받기"], r
    assert "17.5.1" in r["steps"][0]["detail"] and "2027-06-30" in r["steps"][1]["detail"]
    r = fetch.check(gl.url, "team", "틀린토큰".encode().hex())
    assert not r["ok"] and "토큰이 틀렸거나" in r["steps"][-1]["detail"], r
    gl.scopes = ("read_api",)
    r = fetch.check(gl.url, "team", TOK)
    assert not r["ok"] and r["steps"][-1]["name"] == "코드 받기" and "read_repository" in r["steps"][-1]["detail"], r


def t_only():
    """받을 폴더에 예전에 받은 다른 그룹이 있어도 이번 것만 분석한다"""
    root = TD / "on"
    for d in ("team/a", "team/sub/b", "other/x", "team/gone"):
        (root / d / ".git").mkdir(parents=True)
    f = lambda *p: fetch.only_regex([{"project": x} for x in p], root)  # noqa: E731
    import re
    rx, rest = f("team/a", "team/sub/b")
    assert rest == ["other/x", "team/gone"] and re.search(rx, "team/sub/b") and not re.search(rx, "team/gone") and not re.search(rx, "other/x"), rx
    rx, rest = f("team/a", "team/sub/b", "team/gone")
    assert rx == "^team/" and rest == ["other/x"]
    assert f("team/a", "team/sub/b", "team/gone", "other/x") == (None, [])


def main():
    setup()
    tests = [v for k, v in globals().items() if k.startswith("t_")]
    buf = io.StringIO()
    bad = 0
    with contextlib.redirect_stdout(buf), ThreadPoolExecutor(6) as ex:
        futs = {t.__name__: ex.submit(t) for t in tests if t is not t_server_trouble}
        for f in futs.values():
            f.exception()
        futs["t_server_trouble"] = ex.submit(t_server_trouble)      # 기다리는 시간을 바꿔 놓고 돌리므로 따로
        futs["t_server_trouble"].exception()
    for n, f in futs.items():
        if f.exception():
            import traceback
            bad += 1
            print(f"[실패] {n}: " + "".join(traceback.format_exception(f.exception()))[-1800:])
    raw = base64.b64encode(f"oauth2:{TOK}".encode()).decode()
    assert CMDS and not [c for c in CMDS if any(TOK in str(x) or raw in str(x) for x in c)], "토큰이 git 명령줄(프로세스 목록)에 보이지 않는다"
    assert TOK not in buf.getvalue() and raw not in buf.getvalue(), "로그에 토큰이 없다"
    assert net.why(OSError("x"), "http://h")
    print(f"gitlab_test {'OK' if not bad else f'실패 {bad}'} ({len(futs)}가지 상황)")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
