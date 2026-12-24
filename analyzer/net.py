"""사내 서버(GitLab · AI 게이트웨이)에 접속하는 공통 부분.

- 인증서: 운영체제에 등록된 인증 기관까지 믿는다. 회사가 PC 에 배포한 사내 인증서가 브라우저처럼 그대로 통한다.
  따로 CA 파일을 주면 그것도 함께 믿는다. 확인을 끄는 것은 사용자가 고른 때뿐이다.
- 실패 이유를 바로 조치할 수 있는 말로 바꾼다 (영문 예외 문구를 그대로 보여 주지 않는다).
"""
from __future__ import annotations

import ssl
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import requests
from requests.adapters import HTTPAdapter


class NetError(ValueError):
    """사용자에게 그대로 보여 줄 수 있는 실패 이유 (대시보드는 ValueError 의 문구를 화면에 그대로 띄운다)"""


@lru_cache(maxsize=8)
def _context(ca: str, mtime: float) -> ssl.SSLContext:  # noqa: ARG001 — mtime: 파일을 바꾸면 다시 읽는다
    ctx = ssl.create_default_context()              # 운영체제 인증서 저장소 (requests 가 certifi 를 더한다)
    if ca:
        ctx.load_verify_locations(cafile=ca)
        # 파이썬 3.13 부터 켜진 엄격 검사는 브라우저·git 이 받아 주는 사내 CA 도 거절한다. 그러면 확인을 아예 끄게 되므로 예전 수준으로 맞춘다
        ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    return ctx


class _Trust(HTTPAdapter):
    def __init__(self, ctx: ssl.SSLContext):
        self._ctx = ctx
        super().__init__()

    def init_poolmanager(self, *a, **k):
        super().init_poolmanager(*a, ssl_context=self._ctx, **k)

    def proxy_manager_for(self, proxy, **k):
        return super().proxy_manager_for(proxy, ssl_context=self._ctx, **k)


def ca_file(v: str) -> str:
    """CA 파일 경로 확인. 비어 있으면 ''"""
    v = str(v or "").strip().strip('"')
    if not v:
        return ""
    p = Path(v).expanduser()
    if not p.is_file():
        raise NetError(f"CA 인증서 파일이 없습니다: {p}")
    try:
        ssl.create_default_context().load_verify_locations(cafile=str(p))
    except (ssl.SSLError, OSError) as e:
        raise NetError(f"CA 인증서 파일을 읽지 못했습니다. PEM 형식(-----BEGIN CERTIFICATE-----)인지 확인하세요: {p}") from e
    return str(p.resolve())


def session(ca: str = "", verify: bool = True) -> requests.Session:
    s = requests.Session()
    s.auth = lambda r: r            # ~/.netrc 의 다른 계정이 우리 인증 헤더를 덮어쓰지 않게
    if verify:
        ca = ca_file(ca)
        s.mount("https://", _Trust(_context(ca, Path(ca).stat().st_mtime if ca else 0)))
    else:
        s.verify = False
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    return s


def proxy_of(url: str) -> str:
    """이 주소로 갈 때 거치는 프록시 (환경변수·Windows 설정). 없으면 ''"""
    try:
        p = requests.utils.select_proxy(url, requests.utils.get_environ_proxies(url, no_proxy=None)) or ""
    except Exception:  # noqa: BLE001
        return ""
    u = urlsplit(p if "//" in p else "//" + p)
    return f"{u.hostname}:{u.port}" if u.hostname and u.port else u.hostname or ""       # 프록시 아이디·비밀번호는 보이지 않게


def broken(e: BaseException) -> bool:
    """연결이 중간에 끊긴 것인가 (다시 하면 될 만한 것). 꺼진 서버·틀린 주소·인증서 문제는 아니다"""
    low = str(e).lower()
    return any(w in low for w in ("10054", "reset", "aborted", "remotedisconnected", "remote end closed", "incompleteread", "broken pipe")) \
        and not isinstance(e, (requests.exceptions.SSLError, requests.exceptions.ProxyError))


def why(e: BaseException, url: str = "", ca_hint: str = "사내 인증서 파일(CA)을 지정하세요") -> str:
    """접속 예외 → 사용자가 조치할 수 있는 말"""
    ex, t = requests.exceptions, str(e)
    host = urlsplit(url).hostname or "서버"
    low = t.lower()
    if "wrong_version_number" in low or "wrong version number" in low or "record layer failure" in low or "unknown_protocol" in low:
        return f"{host} 는 https 로 답하지 않습니다. 주소를 http:// 로 바꿔 보세요"
    if isinstance(e, ex.SSLError) or "certificate_verify_failed" in low or "certificate verify failed" in low:
        if "hostname mismatch" in low or "doesn't match" in low or "not valid for" in low:
            return f"인증서의 이름이 {host} 와 다릅니다. 인증서에 적힌 주소로 접속하세요"
        if "expired" in low:
            return f"{host} 의 인증서 기간이 끝났습니다"
        return f"{host} 의 인증서를 확인하지 못했습니다. {ca_hint}"
    px = proxy_of(url) if url else ""
    via = f" (프록시 {px} 를 거쳐 나갑니다. 사내 주소라면 환경변수 NO_PROXY 에 {host} 를 넣으세요)" if px else ""
    if isinstance(e, ex.ProxyError):
        return f"프록시를 통과하지 못했습니다{via or ''}"
    if isinstance(e, ex.Timeout) or "timed out" in low:
        return f"{host} 가 제때 답하지 않습니다. 사내망·VPN 연결을 확인하세요{via}"
    if "getaddrinfo" in low or "name or service not known" in low or "nameresolution" in low or "failed to resolve" in low or "nodename nor servname" in low:
        return f"주소를 찾지 못했습니다: {host} (철자, 사내망·VPN 연결을 확인하세요){via}"
    if "10061" in t or "refused" in low:
        return f"{host} 가 연결을 받지 않습니다. 서버가 꺼져 있거나 포트 번호가 다릅니다{via}"
    if "10054" in t or "reset" in low or "aborted" in low or "remotedisconnected" in low or "incompleteread" in low:
        return f"{host} 와의 연결이 중간에 끊겼습니다{via}"
    if isinstance(e, (ex.MissingSchema, ex.InvalidSchema, ex.InvalidURL)):
        return "주소가 잘못됐습니다. http:// 또는 https:// 로 시작하는 주소를 넣으세요"
    return f"{host} 에 연결하지 못했습니다: {t[:200]}{via}"
