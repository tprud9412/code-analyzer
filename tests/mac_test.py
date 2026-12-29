"""맥에서 달라지는 부분. 맥이 아닌 곳에서도 돌도록 맥 명령(security · vm_stat · ps)의 출력을 흉내 낸다 (인증서와 TLS 접속은 진짜)"""
import os, socket, subprocess, sys, time
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import tmpdir
from mock_gitlab import GitLab, make_cert
from analyzer import appunpack, fetch, history, net, server

TD = tmpdir.make("ca_mac_")
TOK = "glpat-made-up-0000"


class On:
    """잠깐만 맥인 척한다"""

    def __init__(self, *sets):
        self.sets = [(sys, "platform", "darwin"), *sets]

    def __enter__(self):
        self.old = [(o, n, getattr(o, n)) for o, n, _ in self.sets]
        self.clear()
        for o, n, v in self.sets:
            setattr(o, n, v)

    def __exit__(self, *a):
        for o, n, v in self.old:
            setattr(o, n, v)
        self.clear()

    @staticmethod
    def clear():
        for f in (net.keychain, net.bundle, net._context, fetch._git_version):
            f.cache_clear()


def done(out="", code=0):
    return subprocess.CompletedProcess([], code, out, "")


def t_keychain():
    """회사가 키체인에 넣어 준 인증 기관은 브라우저처럼 그대로 통하고, 사용자가 믿지 않기로 한 것·서버 인증서는 믿지 않는다"""
    ca, crt, key = make_cert(TD / "good")
    bad = make_cert(TD / "bad")[0]
    pem = {n: Path(f).read_text(encoding="ascii") for n, f in (("ca", ca), ("bad", bad), ("leaf", crt))}
    asked = []

    def security(*a):
        if a[0] == "find-certificate":
            if "login" in a[-1]:
                raise subprocess.TimeoutExpired("security", 10)         # 한쪽을 못 읽어도 다른 쪽은 쓴다
            return done("keychain: 잡음\n" + pem["ca"] + pem["leaf"] + pem["bad"] + pem["ca"] + net.BEGIN + "\n깨진 것\n-----END CERTIFICATE-----\n")
        asked.append(Path(a[a.index("-c") + 1]).read_text(encoding="ascii").split())
        return done(code=0 if asked[-1] == pem["ca"].split() else 1)
    gl = GitLab(TD / "gl", TOK)
    gl.project("team/a", {"a.txt": "v1\n"})
    gl.start(tls=(crt, key))
    home = {k: os.environ.get(k) for k in ("HOME", "USERPROFILE", "NO_PROXY", "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL")}
    os.environ.update({"HOME": str(TD), "USERPROFILE": str(TD), "NO_PROXY": "127.0.0.1", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": str(TD / "none")})
    try:
        for f in (net.keychain, net.bundle, net._context):
            f.cache_clear()
        assert net.keychain() == net.bundle() == "" or sys.platform == "darwin", "다른 운영체제에서는 아무것도 하지 않는다"
        if sys.platform != "darwin":
            try:
                net.session().get(f"{gl.url}/api/v4/version", timeout=10)
                raise AssertionError("모르는 인증 기관을 믿었다")
            except net.requests.exceptions.SSLError:
                pass
        with On((net, "_security", security)):
            assert net.keychain().split() == pem["ca"].split(), net.keychain()[:300]
            assert len(asked) == 2, "서버 인증서와 같은 것은 물어보지 않는다"
            assert net.session().get(f"{gl.url}/api/v4/version", headers={"PRIVATE-TOKEN": TOK}, timeout=10).status_code == 200
            b = Path(net.bundle())
            assert b.is_file() and TD.resolve() in b.resolve().parents and pem["ca"].strip()[-60:] in b.read_text(encoding="utf-8")
            if os.name != "nt":         # Windows 의 git 은 자기 인증서 저장소로 다시 해 보므로 이 길을 타지 않는다
                os.environ["GITLAB_TOKEN"] = TOK
                r = {x["project"]: x for x in fetch.fetch_all(gl.url, "team", TD / "got", 2)}
                assert r["team/a"]["ok"], r
        with On((net, "_security", lambda *a: (_ for _ in ()).throw(FileNotFoundError("security")))):
            assert net.keychain() == net.bundle() == "" and net.session(), "키체인을 못 읽으면 예전처럼 동작한다"
    finally:
        for k, v in home.items():
            os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
        gl.stop()
        On.clear()


def t_no_roots():
    """python.org 에서 받은 맥용 파이썬은 처음에 믿는 인증 기관이 하나도 없다 → requests 가 certifi 를 더해 주어야 바깥 주소(jadx 를 받는 github.com)에 이어진다"""
    import certifi
    conn, url = type("Conn", (), {})(), "https://github.com"
    net.session().get_adapter(url).cert_verify(conn, url, True, None)
    assert conn.ca_certs == certifi.where() and conn.cert_reqs == "CERT_REQUIRED"


def t_git():
    """openssl 이라는 이름의 백엔드는 Windows 용 git 에만 있다. 다른 운영체제에서 지정하면 git 이 바로 멈춘다"""
    ca = make_cert(TD / "g")[0]
    keys = dict(fetch.Git(fetch.Conn("https://gitlab.example.com", TOK, ca=ca)).conf)
    assert ("http.sslBackend" in keys) == (os.name == "nt") and keys["http.sslCAInfo"].endswith("ca.pem"), keys
    with On((fetch.shutil, "which", lambda n: "/usr/bin/git"), (fetch.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 1, "", "xcode-select: note: no developer tools were found"))):
        try:
            fetch._git_version()
            raise AssertionError("개발 도구가 없는 맥")
        except fetch.FetchError as e:
            assert "xcode-select --install" in str(e), e


VM = """Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                               65536.
Pages active:                            300000.
Pages inactive:                          131072.
Pages speculative:                         4096.
Pages throttled:                              0.
Pages wired down:                        100000.
"Translation faults":                1234567890.
"""


def t_memory():
    assert appunpack.vm_stat_free(VM) == 16384 * (65536 + 131072 + 4096)
    with On((appunpack.subprocess, "run", lambda *a, **k: done(VM)), (appunpack.os, "name", "posix")):
        assert appunpack.ram_mb(free=True) == 16384 * (65536 + 131072 + 4096) // (1024 * 1024)
    with On((appunpack.subprocess, "run", lambda *a, **k: done("")), (appunpack.os, "name", "posix")):
        assert appunpack.ram_mb(free=True) == 8192, "읽지 못하면 기본값"


def t_java():
    """맥에는 자바가 없어도 /usr/bin/java 가 있다. Homebrew 로 깐 자바는 그 껍데기에 이어지지 않는다"""
    stub, none = (appunpack.shutil, "which", lambda n: "/usr/bin/java"), (appunpack, "BREW", (str(TD / "no"),))
    fail = (appunpack.subprocess, "run", lambda *a, **k: done("", 1))
    old = os.environ.pop("JAVA_HOME", None)
    try:
        with On(stub, none, fail):
            assert appunpack.java_env() is None, "껍데기만 있다"
        for d in ("brew/openjdk@17", "brew/openjdk@21", "jdk"):
            (TD / d / "bin").mkdir(parents=True)
            (TD / d / "bin" / "java").write_text("")
        with On(stub, fail, (appunpack, "BREW", (str(TD / "no"), str(TD / "brew")))):
            assert Path(appunpack.java_env()["JAVA_HOME"]).name == "openjdk@21"
        with On(stub, none, (appunpack.subprocess, "run", lambda *a, **k: done(f"{TD / 'jdk'}\n"))):
            assert appunpack.java_env() == {"JAVA_HOME": str(TD / "jdk")}
        with On((appunpack.shutil, "which", lambda n: "/opt/sdkman/java"), none, fail):
            assert appunpack.java_env() == {}, "PATH 에 진짜 자바가 있다"
        os.environ["JAVA_HOME"] = "/somewhere"
        with On(stub, none, fail):
            assert appunpack.java_env() == {}, "사용자가 정한 것을 따른다"
    finally:
        os.environ.pop("JAVA_HOME", None)
        if old is not None:
            os.environ["JAVA_HOME"] = old


def t_alive():
    """프로세스 번호가 다른 프로그램에 다시 쓰였으면 도는 중이 아니다"""
    for text, sec in (("05:12", 312), ("   02:03:04\n", 7384), ("3-01:00:00", 262800), ("", None), ("ps: 오류", None)):
        with On((history.subprocess, "run", lambda *a, t=text, **k: done(t))):
            assert history._age(1) == sec, (text, history._age(1))
    now = time.time()
    if os.name == "nt":
        return
    assert history._alive(os.getpid(), now), "지금 이 프로세스"
    assert not history._alive(os.getpid(), now - 9999), "그 회차를 만든 뒤에 뜬 프로세스는 다른 프로그램이다"
    p = subprocess.Popen(["true"])
    p.wait()
    assert not history._alive(p.pid, now)


def t_folder():
    """맥은 데스크탑·문서·다운로드 폴더를 허락 없이는 보여 주지 않는다. 하나를 못 봐도 나머지 목록은 나온다"""
    d = TD / "ls"
    for n in ("가", "나/.git", "다"):
        (d / n).mkdir(parents=True)
    real = Path.exists

    def exists(p, *a, **k):
        if p.parent.name == "가":
            raise PermissionError(1, "Operation not permitted")
        return real(p, *a, **k)
    with On((Path, "exists", exists)):
        got = [(x["name"], x["repo"]) for x in server._ls(str(d))["dirs"]]
    assert got == [("가", ""), ("나", "git"), ("다", "")], got

    def iterdir(p):
        raise PermissionError(1, "Operation not permitted")
    with On((Path, "iterdir", iterdir)):
        try:
            server._ls(str(d))
            raise AssertionError("빈 폴더처럼 보인다")
        except ValueError as e:
            assert "파일 및 폴더" in str(e)


def t_start():
    """대시보드를 켤 때 이 PC 의 이름을 DNS 에 묻지 않는다 (맥에서는 그것만으로 몇십 초를 멈추는 일이 있다)"""
    def slow(*a):
        raise AssertionError("DNS 를 물었다")
    old, socket.getfqdn = socket.getfqdn, slow
    try:
        s = server.LocalServer(("127.0.0.1", 0), server.Handler)
        assert s.server_port == s.server_address[1] and s.server_name == "127.0.0.1"
        s.server_close()
    finally:
        socket.getfqdn = old


def t_route():
    with On():
        w = net.why(OSError("[Errno 65] No route to host"), "https://gitlab.example.com")
    assert "로컬 네트워크" in w, w
    if sys.platform != "darwin":
        assert "로컬 네트워크" not in net.why(OSError("[Errno 113] No route to host"), "https://gitlab.example.com")


if __name__ == "__main__":
    bad, tests = 0, [(k, f) for k, f in list(globals().items()) if k.startswith("t_") and callable(f)]
    for k, f in tests:
        try:
            f()
        except Exception as e:  # noqa: BLE001
            import traceback
            bad += 1
            print(f"실패 {k}: {type(e).__name__}: {str(e)[:500]}\n" + "".join(traceback.format_tb(e.__traceback__)[-3:]))
    print("mac_test " + (f"실패 {bad}" if bad else "OK") + f" ({len(tests)}가지, {'진짜 맥' if sys.platform == 'darwin' else '맥 흉내'})")
    sys.exit(1 if bad else 0)
