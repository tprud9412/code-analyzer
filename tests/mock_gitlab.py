"""시험용 가짜 GitLab (127.0.0.1): 프로젝트 목록 API 와 git 내려받기를 진짜와 같은 방식으로 응답한다.

  gl = GitLab(폴더, token="glpat-...")          # 빈 서버
  gl.project("team/shop", {"app.js": "..."})     # 프로젝트 추가 (커밋까지)
  gl.start() → 주소

git 은 `git http-backend` 를 불러 실제 프로토콜(smart HTTP)로 응답하므로, 받는 쪽은 진짜 git clone/fetch 를 그대로 쓴다.
바꿀 수 있는 것: page_size · next_header(X-Next-Page 를 줄지) · link_header · fail(경로별 실패 응답) · clone_host(목록에 적히는 받기 주소) 등
"""
from __future__ import annotations

import base64
import gzip
import json
import os
import ssl
import subprocess
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

GIT_ENV = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com", "GIT_TERMINAL_PROMPT": "0"}


def git(*args, cwd=None, check=True, data=None) -> str:
    r = subprocess.run(["git", *args], cwd=cwd, env=GIT_ENV, capture_output=True, input=data)
    if check and r.returncode:
        raise RuntimeError(f"git {args}: {r.stderr.decode('utf-8', 'replace')}")
    return r.stdout.decode("utf-8", "replace").strip()


class GitLab:
    def __init__(self, root: Path, token: str = "tok", scopes=("read_api", "read_repository")):
        self.root, self.work = Path(root) / "srv", Path(root) / "work"
        self.root.mkdir(parents=True, exist_ok=True)
        self.token, self.scopes = token, tuple(scopes)
        self.projects: dict[str, dict] = {}
        self.users: set[str] = set()
        self.page_size, self.next_header, self.link_header = 100, True, True
        self.clone_host = None                  # 목록의 http_url_to_repo 에 적을 주소 (기본: 이 서버)
        self.no_repo: dict[str, int] = {}       # 프로젝트 → git 요청에 돌려줄 오류 코드
        self.api_fail: list = []                # 다음 API 요청에 차례로 돌려줄 (코드, 본문, 헤더)
        self.seen: list[dict] = []              # 받은 요청 기록: 주소·토큰·인증 헤더
        self.delay_git = 0.0
        self.httpd = None
        self.prefix = ""                        # 하위 경로에 설치된 GitLab (예: /gitlab)

    # ------------------------------------------------------------ 저장소
    def project(self, path: str, files: dict | None = None, archived=False, branch="main") -> Path:
        bare = self.root / (path + ".git")
        bare.parent.mkdir(parents=True, exist_ok=True)
        git("init", "--bare", "-q", "-b", branch, str(bare))
        self.projects[path] = {"id": len(self.projects) + 1, "archived": archived, "branch": branch}
        if files:
            self.commit(path, files)
        return bare

    def commit(self, path: str, files: dict, msg="c", force=False) -> None:
        """프로젝트에 커밋을 올린다. force 면 이력을 새로 써서 덮어쓴다(강제 푸시)"""
        bare, w = self.root / (path + ".git"), self.work / path
        br = self.projects[path]["branch"]
        if force:
            w = self.work / (path + "-force" + str(len(self.seen)))
        if not (w / ".git").exists():
            w.mkdir(parents=True, exist_ok=True)
            git("init", "-q", "-b", br, str(w))
            git("remote", "add", "origin", str(bare), cwd=w)
        for f, text in files.items():
            p = w / f
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        git("add", "-A", cwd=w)
        git("commit", "-q", "-m", msg, cwd=w)
        git("push", "-q", *(["--force"] if force else []), "origin", br, cwd=w)

    # ------------------------------------------------------------ 서버
    def start(self, tls: tuple[str, str] | None = None) -> str:
        gl = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def send(self, code, body=b"", ctype="application/json", headers=()):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                for k, v in headers:
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def js(self, obj, code=200, headers=()):
                self.send(code, json.dumps(obj).encode(), headers=headers)

            def do_GET(self):
                self.handle_any(b"")

            def do_POST(self):
                self.handle_any(self.body())

            def body(self):
                if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                    out = b""
                    while True:
                        n = int(self.rfile.readline().strip() or b"0", 16)
                        chunk = self.rfile.read(n)
                        self.rfile.readline()
                        if not n:
                            return out
                        out += chunk
                return self.rfile.read(int(self.headers.get("Content-Length") or 0))

            def handle_any(self, body):
                u = urllib.parse.urlsplit(self.path)
                gl.seen.append({"path": u.path, "query": u.query, "token": self.headers.get("PRIVATE-TOKEN"),
                                "auth": self.headers.get("Authorization"), "host": self.headers.get("Host")})
                path = u.path
                if gl.prefix:
                    if not path.startswith(gl.prefix + "/"):
                        return self.send(404, b"<html>404</html>", "text/html")
                    path = path[len(gl.prefix):]
                if path.startswith("/api/v4/"):
                    return self.api(path[len("/api/v4/"):], dict(urllib.parse.parse_qsl(u.query)))
                return self.git(path, u.query, body)

            # ---- 목록 API
            def api(self, path, q):
                if gl.api_fail:
                    f = gl.api_fail.pop(0)
                    if f is not None:
                        code, text, headers = f
                        ctype = "text/html" if text.lstrip().startswith("<") else "application/json"
                        return self.send(code, text.encode(), ctype, headers)
                if self.headers.get("PRIVATE-TOKEN") != gl.token:
                    return self.js({"message": "401 Unauthorized"}, 401)
                if not {"read_api", "api"} & set(gl.scopes):
                    return self.js({"error": "insufficient_scope", "error_description": "The request requires higher privileges than provided by the "
                                    "access token.", "scope": "api read_api"}, 403)
                if path == "personal_access_tokens/self":
                    return self.js({"id": 1, "name": "t", "scopes": list(gl.scopes), "active": True, "expires_at": "2027-06-30"})
                if path == "version":
                    return self.js({"version": "17.5.1", "revision": "abc"})
                kind, _, rest = path.partition("/")
                name, _, what = rest.partition("/")
                name = urllib.parse.unquote(name)
                if kind == "users" and what == "projects":
                    if name not in gl.users:
                        return self.js({"message": "404 User Not Found"}, 404)
                elif kind == "groups" and what in ("projects", ""):
                    if name in gl.users or not any(p.startswith(name + "/") for p in gl.projects):
                        return self.js({"message": "404 Group Not Found"}, 404)
                    if not what:
                        return self.js({"id": 9, "full_path": name, "name": name})
                else:
                    return self.js({"error": "404 Not Found"}, 404)
                rows = [(p, v) for p, v in gl.projects.items() if p.startswith(name + "/")
                        and (q.get("include_subgroups") == "true" or kind == "users" or "/" not in p[len(name) + 1:])
                        and (q.get("archived") != "false" or not v["archived"])]
                n = min(int(q.get("per_page") or 20), gl.page_size)
                page = int(q.get("page") or 1)
                part = rows[(page - 1) * n:page * n]
                base = gl.clone_host or gl.url
                more = page * n < len(rows)
                hd = []
                if gl.next_header:
                    hd.append(("X-Next-Page", str(page + 1) if more else ""))
                if gl.link_header and more:
                    nq = urllib.parse.urlencode({**q, "page": page + 1})
                    hd.append(("Link", f'<{gl.url}{urllib.parse.urlsplit(self.path).path}?{nq}>; rel="next"'))
                return self.js([{"id": v["id"], "path_with_namespace": p, "name": p.rsplit("/", 1)[-1], "default_branch": v["branch"],
                                 "http_url_to_repo": f"{base}/{p}.git", "ssh_url_to_repo": f"git@x:{p}.git", "web_url": f"{base}/{p}"} for p, v in part],
                               headers=hd)

            # ---- git
            def git(self, path, query, body):
                name = path.lstrip("/").split(".git/")[0]
                auth = self.headers.get("Authorization") or ""
                try:
                    pw = base64.b64decode(auth.split(" ", 1)[1]).decode().split(":", 1)[1] if auth.lower().startswith("basic ") else ""
                except (IndexError, ValueError):
                    pw = ""
                if gl.no_repo.get(name):
                    return self.send(gl.no_repo[name], b"The project you were looking for could not be found or you don't have permission to view it.", "text/plain")
                if pw != gl.token or "read_repository" not in gl.scopes:
                    return self.send(401, b"HTTP Basic: Access denied.", "text/plain", [("WWW-Authenticate", 'Basic realm="GitLab"')])
                if name not in gl.projects:
                    return self.send(404, b"not found", "text/plain")
                if gl.delay_git:
                    import time
                    time.sleep(gl.delay_git)
                if self.headers.get("Content-Encoding") == "gzip":
                    body = gzip.decompress(body)
                env = {**GIT_ENV, "GIT_PROJECT_ROOT": str(gl.root), "GIT_HTTP_EXPORT_ALL": "1", "PATH_INFO": path, "QUERY_STRING": query,
                       "REQUEST_METHOD": self.command, "CONTENT_TYPE": self.headers.get("Content-Type", ""), "CONTENT_LENGTH": str(len(body)),
                       "REMOTE_ADDR": "127.0.0.1", "REMOTE_USER": "u", "GIT_PROTOCOL": self.headers.get("Git-Protocol", "")}
                r = subprocess.run(["git", "http-backend"], input=body, env=env, capture_output=True)
                head, _, data = r.stdout.partition(b"\r\n\r\n")
                code, hd, ctype = 200, [], "application/octet-stream"
                for ln in head.decode("latin-1").splitlines():
                    k, _, v = ln.partition(":")
                    if k.lower() == "status":
                        code = int(v.split()[0])
                    elif k.lower() == "content-type":
                        ctype = v.strip()
                    elif k.lower() != "content-length":
                        hd.append((k, v.strip()))
                self.send(code, data, ctype, hd)

        class S(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, *a):     # git 은 다 받으면 연결을 그냥 끊는다
                pass
        self.httpd = S(("127.0.0.1", 0), H)
        scheme = "http"
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(*tls)
            self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
            scheme = "https"
        self.origin = f"{scheme}://127.0.0.1:{self.httpd.server_address[1]}"
        self.url = self.origin + self.prefix
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return self.url

    def stop(self):
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None


def make_cert(d: Path) -> tuple[str, str, str]:
    """시험용 사내 인증 기관(CA)과 127.0.0.1 서버 인증서 → (CA 파일, 서버 인증서, 서버 키)"""
    d.mkdir(parents=True, exist_ok=True)
    (d / "san.cnf").write_text("subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=CA:FALSE\n", encoding="ascii")
    (d / "ca.cnf").write_text("[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=Test Corp CA\n[v3]\n"
                              "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n", encoding="ascii")

    def ossl(*a):
        r = subprocess.run(["openssl", *a], cwd=d, capture_output=True)
        if r.returncode:
            raise RuntimeError(r.stderr.decode("utf-8", "replace"))
    ossl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-config", "ca.cnf")
    ossl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr", "-subj", "/CN=127.0.0.1", "-config", "ca.cnf")
    ossl("x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "srv.pem", "-days", "2", "-extfile", "san.cnf")
    return str(d / "ca.pem"), str(d / "srv.pem"), str(d / "srv.key")
