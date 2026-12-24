"""GitLab 그룹(또는 개인 공간·프로젝트 하나)의 저장소를 모두 받고, 이미 받은 것은 최신으로 맞춘다.

토큰
- GITLAB_TOKEN 환경변수에서만 읽는다. git 에는 환경변수로 넘긴다: .git/config · 프로세스 목록 · 로그에 남지 않는다.
- 사용자가 입력한 GitLab 주소에만 보낸다. 목록에 다른 받기 주소가 적혀 있거나 다른 서버로 이동시켜도 그쪽으로는 보내지 않는다.
받은 폴더
- 새로 받을 때는 옆의 임시 폴더에 다 받은 뒤 옮긴다: 중간에 끊겨도 반쯤 받은 폴더가 남지 않는다.
- 최신으로 맞출 때 강제 푸시·기본 브랜치 변경도 따라간다. 사용자가 고치거나 커밋한 것이 있으면 건드리지 않고 알려 준다.
- 하나가 실패해도 나머지는 계속 받고, 실패한 이유를 프로젝트마다 적는다.
"""
from __future__ import annotations

import base64
import csv
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote, unquote, urljoin, urlsplit

import requests

from . import net

CA_HINT = "회사 인증서(CA) 파일을 지정하세요 (화면: 자세한 옵션 · 명령줄: --ca-file)"
PART = ".ca-part"           # 받는 중인 임시 폴더 이름 끝


class FetchError(net.NetError):
    pass


class NotFound(FetchError):
    pass


@dataclass(frozen=True)
class Conn:
    """접속 정보: 주소 · 토큰 · 인증서"""
    base: str
    token: str = field(repr=False)
    ca: str = ""
    verify: bool = True


# ----------------------------------------------------------------------------- 주소 · 그룹
def target(url: str, group: str = "") -> tuple[str, str]:
    """입력한 주소와 그룹을 정리한다 → (GitLab 주소, 그룹 경로). 브라우저에서 복사한 그룹 페이지 주소를 그대로 넣어도 된다"""
    url, group = str(url or "").strip(), str(group or "").strip()
    if re.match(r"https?://", group):               # 그룹 칸에 주소를 통째로 넣었다
        if url and urlsplit(url).netloc.lower() != urlsplit(group).netloc.lower():
            raise FetchError("GitLab 주소와 그룹 칸에 적은 주소가 서로 다른 서버입니다")
        url, group = group, ""
    if not re.match(r"https?://[^\s/]", url):
        raise FetchError("GitLab 주소는 http:// 또는 https:// 로 시작해야 합니다")
    try:
        u = urlsplit(url)
        host, _ = u.hostname, u.port
    except ValueError as e:
        raise FetchError(f"GitLab 주소가 잘못됐습니다: {url}") from e
    if u.username or u.password:
        raise FetchError("주소에 아이디나 비밀번호를 넣지 마세요. 토큰은 토큰 칸에 넣습니다")
    if not host:
        raise FetchError(f"GitLab 주소가 잘못됐습니다: {url}")
    parts = [p for p in unquote(u.path).split("/") if p]
    if "-" in parts:                                # …/-/settings 같은 화면 주소: 앞부분만
        parts = parts[:parts.index("-")]
    if parts[-2:] == ["api", "v4"]:
        parts = parts[:-2]
    group = re.sub(r"^/?groups/", "", group).strip("/")
    if group.endswith(".git"):
        group = group[:-4]
    if parts[:1] in (["dashboard"], ["explore"]):   # 목록 화면 주소
        parts = []
    if "groups" in parts:                           # 그룹 페이지 주소: …/groups/팀/하위
        i = parts.index("groups")
        group, parts = group or "/".join(parts[i + 1:]), parts[:i]
    elif not group:                                 # 그룹 칸이 비었으면 주소의 경로가 그룹
        group, parts = re.sub(r"\.git$", "", "/".join(parts)), []
    elif parts and group.split("/")[:len(parts)] == parts:      # 주소에도 같은 그룹을 적었다
        parts = []
    if not group:
        raise FetchError("그룹 경로를 입력하세요")
    if any(p in ("", ".", "..") for p in group.split("/")):
        raise FetchError(f"그룹 경로가 잘못됐습니다: {group}")
    return "/".join([f"{u.scheme}://{u.netloc}", *parts]), group


# ----------------------------------------------------------------------------- GitLab API
class Api:
    def __init__(self, c: Conn):
        self.c = c
        self.s = net.session(c.ca, c.verify)
        self.s.headers.update({"PRIVATE-TOKEN": c.token, "User-Agent": "code-analyzer"})

    def get(self, path: str, params: dict | None = None, tries: int = 4) -> requests.Response:
        hops = 0
        n = 0
        while True:
            url = f"{self.c.base}/api/v4/{path}"
            n += 1
            try:
                r = self.s.get(url, params=params, timeout=(15, 90), allow_redirects=False)
            except requests.exceptions.RequestException as e:
                if n < 3 and net.broken(e):         # 중간에 끊긴 것만 다시. 꺼진 서버·틀린 주소는 바로 알린다
                    time.sleep(n)
                    continue
                raise FetchError(net.why(e, url, CA_HINT)) from e
            if r.is_redirect or r.status_code in (301, 302, 303, 307, 308):
                self._follow(url, r)
                hops += 1
                if hops > 3:
                    raise FetchError("GitLab 주소가 계속 다른 곳으로 이동시킵니다. 주소를 확인하세요")
                n = 0
                continue
            if r.status_code in (429, 500, 502, 503, 504) and n < tries:      # 잠깐 붐비는 것: 조금 기다렸다 다시
                time.sleep(min(60.0, _wait(r, n)))
                continue
            return self._check(r)

    def _follow(self, url: str, r: requests.Response) -> None:
        """이동 응답: 같은 서버 안(주로 http→https)이면 주소를 바꿔 다시 묻는다. 다른 서버로는 토큰을 보내지 않는다"""
        a, b = urlsplit(url), urlsplit(urljoin(url, r.headers.get("Location") or ""))
        if a.hostname != b.hostname or a.path != b.path or (a.scheme, b.scheme) == ("https", "http"):
            raise FetchError(f"GitLab 이 아니라 다른 곳({b.scheme}://{b.hostname})으로 이동시킵니다. 로그인(SSO)이나 프록시 화면일 수 있습니다. "
                             f"토큰은 보내지 않았습니다. 주소를 확인하세요")
        self.c = Conn(f"{b.scheme}://{b.netloc}" + urlsplit(self.c.base).path, self.c.token, self.c.ca, self.c.verify)

    @staticmethod
    def _check(r: requests.Response) -> requests.Response:
        code = r.status_code
        if code < 400:
            if "html" in r.headers.get("Content-Type", "").lower():
                raise FetchError("GitLab 의 응답이 아닙니다(웹 화면이 왔습니다). 주소가 맞는지, 앞에 로그인(SSO)·프록시 화면이 있는지 확인하세요")
            return r
        if code == 401:
            raise FetchError("토큰이 틀렸거나 기간이 끝났습니다. GitLab 의 [설정 → Access tokens]에서 확인하세요")
        if code == 403:
            raise FetchError("토큰에 read_api 권한이 없습니다. read_api 와 read_repository 를 넣어 토큰을 다시 만드세요" if "insufficient_scope" in r.text
                             else "GitLab 이 접근을 막았습니다(403). 이 PC 의 주소나 계정이 차단됐는지 관리자에게 확인하세요")
        if code == 404:
            raise NotFound("GitLab 에서 찾지 못했습니다(404)" if "json" in r.headers.get("Content-Type", "").lower()
                           else "GitLab API 가 없는 주소입니다(404). GitLab 주소를 확인하세요")
        if code == 429:
            raise FetchError("GitLab 이 요청이 너무 많다고 합니다(429). 잠시 뒤에 다시 하세요")
        raise FetchError(f"GitLab 이 오류를 돌려줬습니다 (HTTP {code})")

    def json(self, path: str, params: dict | None = None):
        r = self.get(path, params)
        try:
            return r.json()
        except ValueError as e:
            raise FetchError("GitLab 의 응답을 읽지 못했습니다. 주소를 확인하세요") from e

    def pages(self, path: str, params: dict) -> list[dict]:
        """끝까지 넘기며 모두. 쪽 번호 헤더(X-Next-Page)를 지우는 프록시가 있어도 빠뜨리지 않는다"""
        out, seen, page = [], set(), 1
        while True:
            r = self.get(path, {**params, "per_page": 100, "page": page})
            try:
                rows = r.json()
            except ValueError as e:
                raise FetchError("GitLab 의 응답을 읽지 못했습니다. 주소를 확인하세요") from e
            if not isinstance(rows, list):
                raise FetchError("GitLab 의 응답이 프로젝트 목록이 아닙니다. 주소를 확인하세요")
            new = [p for p in rows if isinstance(p, dict) and p.get("path_with_namespace") and p["path_with_namespace"] not in seen]
            seen.update(p["path_with_namespace"] for p in new)
            out += new
            nxt = r.headers.get("X-Next-Page")
            if nxt is not None:
                if not nxt.strip().isdigit():
                    return out
                page = int(nxt)
            elif not new or (r.links and "next" not in r.links):
                return out
            else:
                page += 1


def _wait(r: requests.Response | None, n: int) -> float:
    v = (r.headers.get("Retry-After") or "").strip() if r is not None else ""
    return float(v) + 0.2 if v.isdigit() else float(2 ** (n - 1))


def _projects(api: Api, group: str, include_archived: bool = False) -> tuple[str, str, list[dict]]:
    """→ (종류, 정식 경로, 프로젝트들). 그룹이 아니면 개인 공간 → 프로젝트 하나 순서로 찾아본다"""
    q = {"simple": "true", "order_by": "id", "sort": "asc"}
    if not include_archived:
        q["archived"] = "false"
    gid = quote(group, safe="")
    try:
        g = api.json(f"groups/{gid}", {"with_projects": "false"})
        return "group", str(g.get("full_path") or group), api.pages(f"groups/{gid}/projects", {**q, "include_subgroups": "true"})
    except NotFound as e:
        why = e
    try:
        if "/" in group:
            p = api.json(f"projects/{gid}", {"simple": "true"})
            if isinstance(p, dict) and p.get("path_with_namespace"):
                return "project", p["path_with_namespace"], [p]
        else:
            return "user", group, api.pages(f"users/{gid}/projects", q)
    except NotFound:
        pass
    if "API 가 없는" in str(why):
        raise why
    raise NotFound(f"그룹을 찾지 못했습니다: {group} (경로의 철자와, 이 토큰의 주인이 그룹에 들어가 있는지 확인하세요)")


def list_projects(base_url: str, group: str, token: str, include_archived: bool = False, ca: str = "", verify: bool = True) -> list[dict]:
    base, group = target(base_url, group)
    return _projects(Api(Conn(base, token, net.ca_file(ca), verify)), group, include_archived)[2]


# ----------------------------------------------------------------------------- git
@lru_cache(maxsize=1)
def _git_version() -> tuple[int, ...]:
    if not shutil.which("git"):
        raise FetchError("git 이 설치되어 있지 않습니다. 설치한 뒤 다시 하세요 (https://git-scm.com)")
    r = subprocess.run(["git", "--version"], capture_output=True, text=True, errors="replace")
    if r.returncode and sys.platform == "darwin":           # 맥에 처음부터 있는 /usr/bin/git 은 개발 도구를 깔기 전에는 껍데기다
        raise FetchError("git 을 실행할 수 없습니다. 터미널에서 xcode-select --install 로 개발 도구를 설치한 뒤 다시 하세요")
    out = r.stdout
    n = next((w.split(".") for w in out.split() if w[:1].isdigit() and "." in w), [])          # git version 2.45.1.windows.1
    return (int(n[0]), int(n[1])) if len(n) > 1 and n[0].isdigit() and n[1].isdigit() else (0, 0)


class GitFail(FetchError):
    def __init__(self, err: str):
        self.err = err
        super().__init__(_git_why(err))


class Git:
    """토큰을 입력한 GitLab 주소에만 붙여 git 을 부른다. 로그인 창·암호 물음은 띄우지 않는다"""

    def __init__(self, c: Conn):
        self.c = c
        raw = base64.b64encode(f"oauth2:{c.token}".encode()).decode()
        self.secret = (f"http.{c.base}/.extraHeader", f"Authorization: Basic {raw}")
        conf = [("credential.helper", ""), ("core.longpaths", "true"), ("http.lowSpeedLimit", "1000"), ("http.lowSpeedTime", "180"),
                ("http.followRedirects", "initial"), ("gc.auto", "0")]
        if not c.verify:
            conf.append(("http.sslVerify", "false"))
        elif c.ca:
            if os.name == "nt":         # Windows 의 git 은 인증서 저장소만 볼 때가 있다. 다른 운영체제의 git 은 이 이름을 모르면 바로 멈춘다
                conf.append(("http.sslBackend", "openssl"))
            conf.append(("http.sslCAInfo", Path(c.ca).as_posix()))
        self.conf = conf

    def _call(self, args: tuple, cwd, conf: list, timeout) -> subprocess.CompletedProcess:
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never", "GIT_ASKPASS": "", "SSH_ASKPASS": "",
               "GIT_LFS_SKIP_SMUDGE": "1", "LC_ALL": "C"}           # LFS 큰 파일은 분석에 쓰지 않는다. 받다가 실패하면 전체가 실패한다
        for k in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
            env.pop(k, None)
        cmd = ["git"]
        if _git_version() >= (2, 31):               # 설정을 환경변수로: 프로세스 목록에 토큰이 보이지 않는다
            n = int(env.get("GIT_CONFIG_COUNT") or 0)
            for i, (k, v) in enumerate(conf, n):
                env[f"GIT_CONFIG_KEY_{i}"], env[f"GIT_CONFIG_VALUE_{i}"] = k, v
            env["GIT_CONFIG_COUNT"] = str(n + len(conf))
        else:
            for k, v in conf:
                cmd += ["-c", f"{k}={v}"]
        extra = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}
        try:
            return subprocess.run([*cmd, *args], cwd=cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                  encoding="utf-8", errors="replace", timeout=timeout, **extra)
        except subprocess.TimeoutExpired as e:
            raise FetchError("git 이 제때 끝나지 않았습니다") from e

    def run(self, *args: str, cwd: Path | None = None, check: bool = True, remote: bool = False, timeout: float | None = None) -> subprocess.CompletedProcess:
        """remote: GitLab 에 접속하는 명령. 잠깐 끊긴 것은 다시 하고, 인증서를 못 믿으면 운영체제에 등록된 인증 기관으로 다시 해 본다"""
        conf = self.conf + ([self.secret] if remote else [])
        r = self._call(args, cwd, conf, timeout)
        for n in (1, 2):
            if not r.returncode or not remote:
                break
            low = r.stderr.lower()
            if os.name == "nt" and self.c.verify and not self.c.ca and _CERT.search(low) and ("http.sslBackend", "schannel") not in conf:
                conf = conf + [("http.sslBackend", "schannel"), ("http.schannelCheckRevoke", "false")]
            elif self.c.verify and not self.c.ca and _CERT.search(low) and net.bundle() and not any(k == "http.sslCAInfo" for k, _ in conf):
                conf = conf + [("http.sslCAInfo", net.bundle())]
            elif _BUSY.search(low):
                time.sleep(2 * n)
            else:
                break
            r2 = self._call(args, cwd, conf, timeout)
            if not r2.returncode:
                self.conf = [x for x in conf if x != self.secret]       # 통한 설정을 다음 프로젝트에도 쓴다
            r = r2
        if check and r.returncode:
            raise GitFail(r.stderr or r.stdout)
        return r


_CERT = re.compile(r"ssl certificate problem|certificate verif|self.signed certificate|untrusted_root|cert_e_|unable to get local issuer|schannel: ")
_BUSY = re.compile(r"early eof|rpc failed|connection was reset|connection reset|http 50[234]|error: 50[234]|error: 429|http 429|gnutls recv error|gnutls_handshake|timed out|recv failure|unexpected disconnect")


def _git_why(err: str) -> str:
    """git 오류 문구 → 이유와 할 일"""
    low = err.lower()
    has = lambda *w: any(x in low for x in w)  # noqa: E731
    if has("could not read username", "authentication failed", "access denied", "error: 401", "terminal prompts disabled", "invalid credentials"):
        return "이 토큰으로는 코드를 받을 수 없습니다. 토큰에 read_repository 권한이 있는지 확인하세요"
    if has("error: 403", "not allowed to download", "you are not allowed"):
        return "코드를 볼 권한이 없습니다. 이 프로젝트에서 Reporter 이상의 역할이 필요합니다"
    if has("error: 404", "not found", "could not be found"):
        return "저장소를 볼 수 없습니다. 저장소 기능이 꺼져 있거나 권한이 없습니다"
    if has("could not resolve host", "failed to connect", "couldn't connect", "connection refused"):
        return "git 이 GitLab 에 연결하지 못했습니다. 사내망·VPN 과 프록시 설정(NO_PROXY)을 확인하세요"
    if _CERT.search(low):
        return "git 이 GitLab 의 인증서를 확인하지 못했습니다. " + CA_HINT
    if has("no space left", "not enough space", "disk full"):
        return "디스크 공간이 모자랍니다"
    if has("filename too long", "file name too long"):
        return "파일 경로가 너무 깁니다. 받을 폴더를 짧은 경로(예: D:\\src)로 바꾸세요"
    if has(".lock': file exists", ".lock\": file exists", "index.lock"):
        return "다른 git 작업이 이 폴더를 쓰고 있거나 지난 작업이 중간에 끊겼습니다. 다른 작업이 없으면 이 폴더의 .git 안에 있는 index.lock 을 지우세요"
    if has("dubious ownership"):
        return "폴더의 소유자가 달라 git 이 거부했습니다. 직접 만든 다른 폴더로 받으세요"
    if _BUSY.search(low):
        return "받는 중에 연결이 끊겼습니다. 다시 하면 이어서 맞춥니다"
    lines = [x.strip() for x in err.splitlines() if x.strip() and not x.startswith("hint:")]
    return "git 오류: " + (lines[-1][:300] if lines else "이유를 알 수 없음")


def clone_url(base: str, path: str) -> str:
    """받기 주소는 사용자가 입력한 주소로 만든다. 목록의 http_url_to_repo 는 GitLab 의 external_url 설정이라 접속할 수 없는 이름일 때가 많다"""
    return f"{base}/{quote(path)}.git"


def _dest(root: Path, rel: str) -> Path:
    parts = rel.split("/")
    if not rel or any(p in ("", ".", "..") or p[0] == "-" or p[-1] in " ." or re.search(r'[<>:"\\|?*\x00-\x1f]', p) for p in parts):
        raise FetchError(f"폴더로 만들 수 없는 프로젝트 경로입니다: {rel!r}")
    root = root.resolve()
    d = root
    for x in parts:                 # 이름은 위에서 봤으니 밖으로 나가는 길은 이미 있는 링크뿐이다. 없는 폴더에 resolve() 를 쓰면 다른 작업이 그 폴더를
        d = d / x                   # 막 만드는 순간 앞에 \\?\ 가 붙은 값이 돌아와(윈도우) 멀쩡한 프로젝트를 거절한다
        if _is_link(d) and root not in Path(os.path.realpath(d)).parents:
            raise FetchError(f"받을 폴더 밖을 가리키는 경로입니다: {rel}")
    return d


def _is_link(p: Path) -> bool:
    try:
        st = os.lstat(p)
    except OSError:
        return False
    return stat.S_ISLNK(st.st_mode) or getattr(st, "st_reparse_tag", 0) == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", -1)     # 정션


def _rmtree(d: Path) -> None:
    """우리가 만든 임시 폴더(.이름.ca-part)만 지운다"""
    if not d.name.endswith(PART) or not d.exists():
        return

    def writable(fn, p, _e):            # git 이 만든 읽기 전용 파일
        os.chmod(p, stat.S_IWRITE)
        fn(p)
    shutil.rmtree(d, onerror=writable)


def _clone(git: Git, url: str, dest: Path) -> None:
    if dest.is_file() or (dest.is_dir() and any(dest.iterdir())):
        raise FetchError(f"받을 자리에 git 저장소가 아닌 것이 이미 있습니다: {dest}")
    tmp = dest.with_name("." + dest.name + PART)
    _rmtree(tmp)
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        git.run("clone", "--quiet", "--", url, str(tmp), remote=True)
        if dest.is_dir():
            dest.rmdir()
        for n in range(6):              # 백신이 막 받은 파일을 보고 있으면 잠깐 옮길 수 없다
            try:
                tmp.rename(dest)
                break
            except PermissionError:
                if n == 5:
                    raise
                time.sleep(0.4 * (n + 1))
    finally:
        try:
            _rmtree(tmp)
        except OSError:
            pass


def _update(git: Git, url: str, dest: Path, default: str) -> str:
    """받아 둔 폴더를 최신으로 → 알릴 말(없으면 ''). 사용자의 커밋·고친 파일·새 파일은 덮어쓰지 않는다"""
    def out(*a) -> str:
        return git.run(*a, cwd=dest, check=False).stdout.strip()
    had = out("rev-parse", "-q", "--verify", "HEAD")
    cur = out("symbolic-ref", "-q", "--short", "HEAD")
    own = int(out("rev-list", "--count", "HEAD", "--not", "--remotes=origin") or 0) if had else 0
    git.run("fetch", "--quiet", "--prune", "--", url, "+refs/heads/*:refs/remotes/origin/*", cwd=dest, remote=True)
    heads = [h for h in out("for-each-ref", "--format=%(refname:strip=3)", "refs/remotes/origin").split() if h != "HEAD"]
    if not heads:
        return "빈 저장소"
    if had and not cur:
        return "특정 커밋에 맞춰 둔 폴더라서 그대로 두었습니다"
    br = cur if cur in heads else default if default in heads else "main" if "main" in heads else "master" if "master" in heads else heads[0]
    to = f"refs/remotes/origin/{br}"
    note = f"기본 브랜치({default})가 아니라 {br} 입니다" if default and br != default and default in heads else ""
    new = out("rev-parse", to)
    if had == new and cur == br:
        return note
    if had and own and git.run("merge-base", "--is-ancestor", "HEAD", to, cwd=dest, check=False).returncode:
        raise FetchError("이 폴더에 직접 커밋한 것이 있어 그대로 두었습니다(예전 코드). 필요 없으면 폴더를 지우고 다시 받으세요")
    r = git.run("checkout", "--quiet", "-B", br, to, cwd=dest, check=False)
    if r.returncode and "untracked" not in r.stderr and "would be overwritten" in r.stderr:
        if git.run("diff", "--quiet", "--ignore-cr-at-eol", "HEAD", "--", cwd=dest, check=False).returncode == 0:    # 줄 끝 표시만 다른 것: 고친 게 아니다
            r = git.run("checkout", "--quiet", "--force", "-B", br, to, cwd=dest, check=False)
    if r.returncode:
        if "would be overwritten" in r.stderr:
            raise FetchError("이 폴더에서 직접 고치거나 새로 만든 파일이 있어 그대로 두었습니다(예전 코드). 필요 없으면 폴더를 지우고 다시 받으세요")
        raise GitFail(r.stderr)
    return note


def sync_project(project: dict, dest_root: Path, git: Git) -> dict:
    """프로젝트 하나 → {project, action, ok, error, note, branch, commit}. 예외를 밖으로 내지 않는다"""
    rel = str(project.get("path_with_namespace") or "")
    res = {"project": rel, "action": "clone", "ok": False, "error": "", "note": "", "branch": "", "commit": ""}
    try:
        dest = _dest(Path(dest_root), rel)
        url = clone_url(git.c.base, rel)
        if (dest / ".git").exists():
            res["action"] = "pull"
            res["note"] = _update(git, url, dest, project.get("default_branch") or "")
        else:
            _clone(git, url, dest)
        res["commit"] = git.run("rev-parse", "-q", "--verify", "HEAD", cwd=dest, check=False).stdout.strip()
        res["branch"] = git.run("symbolic-ref", "-q", "--short", "HEAD", cwd=dest, check=False).stdout.strip()
        if not res["commit"]:
            res["note"] = "빈 저장소"
        res["ok"] = True
    except FetchError as e:
        res["error"] = str(e)
    except (OSError, ValueError, KeyError) as e:
        res["error"] = f"파일을 만들지 못했습니다: {e}" if isinstance(e, OSError) else f"{type(e).__name__}: {e}"
    return res


def fetch_all(base_url: str, group: str, dest_root: Path, workers: int = 8, include_archived: bool = False,
              ca: str = "", verify: bool = True, report: Path | None = None) -> list[dict]:
    token = os.environ.get("GITLAB_TOKEN")
    if not token:
        raise SystemExit("GITLAB_TOKEN 환경변수를 설정하세요 (read_api, read_repository 권한).")
    try:
        base, group = target(base_url, group)
        _git_version()
        api = Api(Conn(base, token.strip(), net.ca_file(ca), verify))
        kind, full, projects = _projects(api, group, include_archived)
    except net.NetError as e:
        raise SystemExit(f"[fetch] {e}") from e
    what = {"group": "그룹", "user": "개인 공간", "project": "프로젝트"}[kind]
    print(f"[fetch] {what} {full}: 프로젝트 {len(projects)}개 발견")
    if not projects:
        raise SystemExit("[fetch] 받을 프로젝트가 없습니다. 이 토큰으로 볼 수 있는 프로젝트가 있는지 확인하세요")
    dest_root = Path(dest_root)
    if (dest_root / ".git").exists():
        raise SystemExit(f"[fetch] 받을 폴더가 그 자체로 git 저장소입니다. 다른 폴더를 고르세요: {dest_root}")
    dest_root.mkdir(parents=True, exist_ok=True)
    git, results = Git(api.c), []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = [pool.submit(sync_project, p, dest_root, git) for p in projects]
        for i, fut in enumerate(as_completed(futures), 1):
            res = fut.result()
            results.append(res)
            mark = "OK " if res["ok"] else "ERR"
            tail = res["error"] or res["note"]
            print(f"[fetch] {i}/{len(projects)} {mark} {res['action']:5} {res['project']}" + (f" ({res['branch']})" if res["branch"] else "") + (f" — {tail}" if tail else ""))
    results.sort(key=lambda r: r["project"])
    (dest_root / "_projects.json").write_text(json.dumps({"projects": projects, "sync": results}, ensure_ascii=False, indent=2), encoding="utf-8")
    if report:
        write_report(results, dest_root, Path(report))
    bad = [r for r in results if not r["ok"]]
    old = [r for r in bad if (dest_root / r["project"] / ".git").exists()]
    print(f"[fetch] 새로 받음 {sum(r['ok'] and r['action'] == 'clone' for r in results)}개 · 최신으로 맞춤 {sum(r['ok'] and r['action'] == 'pull' for r in results)}개 · 실패 {len(bad)}개")
    if bad:
        print(f"[주의] 프로젝트 {len(projects)}개 중 {len(bad)}개를 받지 못했습니다" + (f" (그중 {len(old)}개는 예전에 받은 코드가 남아 있습니다)" if old else ""))
        if len(bad) == len(projects) and not old:
            raise SystemExit(f"[fetch] 하나도 받지 못했습니다: {bad[0]['error']}")
    return results


def write_report(results: list[dict], dest_root: Path, report: Path) -> None:
    report.parent.mkdir(parents=True, exist_ok=True)
    with open(report, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["프로젝트", "결과", "브랜치", "커밋", "설명", "폴더"])
        for r in sorted(results, key=lambda r: (r["ok"], r["project"])):
            w.writerow([r["project"], ("새로 받음" if r["action"] == "clone" else "최신으로 맞춤") if r["ok"] else "실패", r["branch"], r["commit"][:10],
                        r["error"] or r["note"], str(dest_root / r["project"])])


def only_regex(results: list[dict], dest_root: Path) -> tuple[str | None, list[str]]:
    """이번에 받은 프로젝트만 분석하는 레포 필터 → (정규식, 빠지는 레포). 받을 폴더에 다른 레포가 없으면 (None, [])"""
    from .repos import find_repos
    root = Path(dest_root).resolve()
    disk = [p.relative_to(root).as_posix() for p in find_repos(root) if p != root]
    mine = {r["project"] for r in results}
    rest = [d for d in disk if d not in mine]
    if not rest:
        return None, []
    top = os.path.commonpath([p.rsplit("/", 1)[0] for p in mine]).replace("\\", "/") if len({p.split("/")[0] for p in mine}) == 1 else ""
    if top and not any(d.startswith(top + "/") for d in rest):      # 보통은 그룹 경로 하나로 끝난다
        return f"^{re.escape(top)}/", rest
    return "^(?:" + "|".join(re.escape(p) for p in sorted(mine)) + ")$", rest


# ----------------------------------------------------------------------------- 연결 확인 (화면의 '연결 확인')
def check(url: str, group: str, token: str, include_archived: bool = False, ca: str = "", verify: bool = True) -> dict:
    """서버 → 토큰 → 그룹 → 코드 받기 순서로 확인. {ok, steps:[{name, ok, detail}], projects, sample}"""
    out = {"ok": False, "steps": []}

    def step(name, ok, detail):
        out["steps"].append({"name": name, "ok": ok, "detail": detail})
    name = "주소"
    try:
        base, group = target(url, group)
        api = Api(Conn(base, token, net.ca_file(ca), verify))
        name = "서버 연결 · 토큰"
        try:
            v = api.json("version")
            ver = f"GitLab {v.get('version', '')}".strip() if isinstance(v, dict) else "GitLab"
        except NotFound:
            ver = "GitLab"
        px = net.proxy_of(api.c.base)
        step(name, True, f"{ver} · {api.c.base}" + (f" (프록시 {px} 를 거침)" if px else ""))
        name = "토큰 권한"
        try:
            t = api.json("personal_access_tokens/self")
            if isinstance(t, dict) and t.get("scopes"):         # 코드를 받을 수 있는지는 아래에서 실제로 받아 보며 확인한다
                step(name, True, ", ".join(sorted(t["scopes"])) + (f" · {t['expires_at']} 까지" if t.get("expires_at") else ""))
        except FetchError:
            pass                    # 예전 GitLab 이나 다른 종류의 토큰: 아래에서 실제로 받아 보며 확인한다
        name = "그룹"
        kind, full, projects = _projects(api, group, include_archived)
        out.update(projects=len(projects), sample=[p["path_with_namespace"] for p in projects[:8]], base=api.c.base, group=full)
        step(name, bool(projects), {"group": "그룹", "user": "개인 공간", "project": "프로젝트"}[kind] + f" {full} · 프로젝트 {len(projects)}개" +
             ("" if projects else ". 받을 것이 없습니다. 이 토큰으로 볼 수 있는 프로젝트가 있는지 확인하세요"))
        if projects:
            name, git, errs = "코드 받기", Git(api.c), []
            for p in projects[:3]:                  # 첫 프로젝트만 저장소가 꺼져 있을 수도 있다
                try:
                    git.run("ls-remote", "--heads", "--", clone_url(api.c.base, p["path_with_namespace"]), remote=True, timeout=60)
                    step(name, True, f"{p['path_with_namespace']} 에 접근됩니다")
                    break
                except FetchError as e:
                    errs.append(str(e))
            else:
                step(name, False, next((x for x in errs if "토큰" in x), errs[0]))     # 토큰 문제면 그것부터 알린다
    except net.NetError as e:
        step(name, False, str(e))
    out["ok"] = all(s["ok"] for s in out["steps"])
    return out
