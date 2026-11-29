"""dast_targets.json 참조 실행기 — 소스 정보 없이 이 파일과 환경 설정(계정/주소)만으로 동적 검증.
(사내 DAST 가 이 형식을 어떻게 소비하면 되는지 보여주는 최소 구현)

※ 허가받은 시험 환경(로컬/스테이징)에만 사용. 실제 공격 페이로드를 보낸다.
   --unsafe 없이는 서비스에 영향을 줄 수 있는 페이로드(ReDoS·삭제·권한 변경 요청)를 보내지 않는다.
   OOB 수신기는 127.0.0.1 에서만 열린다 (원격 대상이면 interactsh 등 외부 OOB 주소로 바꿔 쓸 것).

usage: python dast_runner.py <dast_targets.json> <env.json> <out.json> [--unsafe]
env.json: {"base_url": "...", "accounts": {"user_a": {"username","password"}, "user_b": {...}, "admin": {...}},
           "owned": {"user_a": {"pid": 1}},           # user_a 소유 리소스 식별자 (IDOR 시험용)
           "verify": {"MASS_ASSIGN": {"method": "GET", "path": "/admin/users", "as": "user_a", "expect_status": 200}}}
"""
import base64
import copy
import difflib
import http.server
import json
import re
import sys
import threading
import time
from urllib.parse import quote

import requests

targets_doc = json.load(open(sys.argv[1], encoding="utf-8"))
env = json.load(open(sys.argv[2], encoding="utf-8"))
OUT = sys.argv[3]
UNSAFE = "--unsafe" in sys.argv
BASE = env["base_url"].rstrip("/")

# ------------------------------------------------------------------ OOB 수신기
OOB_HITS = []


class _OOB(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        OOB_HITS.append((time.time(), self.path))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")
    do_POST = do_GET

    def log_message(self, *a):
        pass


oob = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _OOB)
threading.Thread(target=oob.serve_forever, daemon=True).start()
OOB_HOST = f"127.0.0.1:{oob.server_address[1]}"
OOB_URL = f"http://{OOB_HOST}"
PORT = BASE.rsplit(":", 1)[-1].split("/")[0]


def fill(v):
    if isinstance(v, str):
        return v.replace("{{OOB_URL}}", OOB_URL).replace("{{OOB_HOST}}", OOB_HOST).replace("{{TARGET_PORT}}", PORT)
    if isinstance(v, dict):
        return {k: fill(x) for k, x in v.items()}
    if isinstance(v, list):
        return [fill(x) for x in v]
    return v


# ------------------------------------------------------------------ 로그인 (login 블록 사용)
SESS = {}


def session(who):
    if who in SESS:
        return SESS[who]
    s = requests.Session()
    acc = env["accounts"].get(who)
    if who and acc and targets_doc.get("login"):
        lg = targets_doc["login"][0]
        req = json.loads(json.dumps(lg["request"]).replace("{{account.username}}", acc["username"])
                         .replace("{{account.password}}", acc["password"]))
        r = send(s, req, allow_redirects=False)
        ok = r is not None and r.status_code < 400
        print(f"  [login] {who}: {r.status_code if r is not None else 'ERR'} {'OK' if ok else 'FAIL'}")
    SESS[who] = s
    return s


def send(s, req, allow_redirects=False, timeout=20):
    path = req["path"]
    for k, v in (req.get("path_params") or {}).items():
        path = path.replace("{" + k + "}", quote(str(v), safe=""))
    url = BASE + path
    kw = {"params": req.get("query") or None, "headers": dict(req.get("headers") or {}), "cookies": req.get("cookies") or None,
          "allow_redirects": allow_redirects, "timeout": timeout}
    if req.get("graphql"):
        gq = req["graphql"]
        q = gq["query_template"]
        for a, v in (gq.get("args") or {}).items():
            q = q.replace("{{" + a + "}}", json.dumps(v))
        kw["json"] = {"query": q}
    elif req.get("raw_body") is not None:
        kw["data"] = req["raw_body"].encode() if isinstance(req["raw_body"], str) else req["raw_body"]
        kw["headers"]["Content-Type"] = req.get("content_type") or "application/octet-stream"
    elif req.get("files"):
        kw["files"] = {k: (f.get("filename", "f"), f.get("content", ""), f.get("content_type", "application/octet-stream"))
                       for k, f in req["files"].items()}
        kw["data"] = req.get("form") or None
    elif req.get("json"):
        kw["json"] = req["json"]
    elif req.get("form"):
        kw["data"] = req["form"]
    try:
        t0 = time.time()
        r = s.request(req["method"], url, **kw)
        r.elapsed_ms = (time.time() - t0) * 1000
        return r
    except requests.RequestException as e:
        class _E:
            status_code, text, headers, elapsed_ms = 0, f"ERR {e}", {}, (time.time() - t0) * 1000
        return _E()


def inject(req, pt, pl):
    r = copy.deepcopy(req)
    v = pl["value"]
    where, name = pt["in"], pt.get("name")
    if pl.get("body") or where == "body":
        r["raw_body"] = v if isinstance(v, str) else json.dumps(v)
        r["content_type"] = pl.get("content_type") or ("application/json" if not isinstance(v, str) else "text/plain")
        r["json"], r["form"] = {}, {}
        return r
    if pl.get("file"):
        if where != "file":
            return None
        r["files"][name] = v
        return r
    if pl.get("json_value"):
        if where == "json":
            r["json"][name] = v
            return r
        if where == "graphql":
            r["graphql"]["args"][name] = v
            return r
        return None
    if pl.get("bracket"):
        if where not in ("query", "form"):
            return None
        tgt = r["query"] if where == "query" else r["form"]
        tgt.pop(name, None)
        k, val = v.split("=", 1)
        tgt[name + k] = val
        return r
    if isinstance(v, dict):
        return None
    m = {"query": "query", "form": "form", "json": "json", "cookie": "cookies", "header": "headers", "path": "path_params"}
    if where == "graphql":
        r["graphql"]["args"][name] = v
    elif where in m:
        r[m[where]] = dict(r.get(m[where]) or {})
        r[m[where]][name] = v
    elif where == "file":
        r["files"][name] = {"filename": v, "content": "x"}
    else:
        return None
    return r


def judge(oracles, resp, base, req_pair=None):
    for o in oracles:
        t = o["type"]
        if t == "time_delay" and resp.elapsed_ms - base.elapsed_ms >= o["min_ms"] * 0.9:
            return f"시간 지연 {resp.elapsed_ms - base.elapsed_ms:.0f}ms"
        if t == "body_contains" and o["value"] in resp.text and not (o.get("absent_in_baseline") and o["value"] in base.text):
            return f"응답에 {o['value']!r}"
        if t == "body_regex":
            m = re.search(o["value"], resp.text)
            if m and not (o.get("absent_in_baseline") and re.search(o["value"], base.text)):
                return f"응답 패턴 {m.group(0)[:40]!r}"
        if t == "header_regex":
            hv = resp.headers.get(o["header"], "")
            if hv and re.search(o["value"], hv):
                return f"{o['header']}: {hv[:80]}"
        if t == "oob_interaction":
            if any(MARKER_OOB in p or True for _, p in OOB_HITS[-50:] if _ > resp.sent_at):
                return f"OOB 요청 수신 {OOB_HITS[-1][1][:60]}"
        if t == "boolean_diff" and req_pair is not None:
            rt, rf = resp, req_pair
            if rt.status_code == 200 and (rt.status_code != rf.status_code or abs(len(rt.text) - len(rf.text)) > 20):
                return f"참/거짓 응답 차이 ({rt.status_code}/{len(rt.text)} vs {rf.status_code}/{len(rf.text)})"
    return None


MARKER_OOB = ""


def _b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def forge(spec):
    """{{JWT_NONE:user_b}} / {{JWT_HS256:user_b:secret}} → 위조 토큰"""
    import hashlib
    import hmac
    m = re.match(r"^\{\{JWT_(NONE|HS256):(\w+)(?::([^}]*))?\}\}$", spec)
    if not m:
        return spec
    acc = env["accounts"][m.group(2)]
    claims = {"email": acc["username"], "sub": acc["username"], "username": acc["username"], "user": acc["username"]}
    if m.group(1) == "NONE":
        return _b64u(b'{"alg":"none","typ":"JWT"}') + "." + _b64u(json.dumps(claims).encode()) + "."
    h = _b64u(b'{"alg":"HS256","typ":"JWT"}') + "." + _b64u(json.dumps(claims).encode())
    return h + "." + _b64u(hmac.new(m.group(3).encode(), h.encode(), hashlib.sha256).digest())
DESTRUCTIVE = r"(?i)delete|remove|reset|destroy|role|purge|clear|truncate|wipe|drop"


def run_injection(t):
    req = fill(t["request"])
    if t["auth"].get("login_request"):
        acc = env["accounts"][t["auth"]["as"]]
        req = json.loads(json.dumps(req).replace("{{account.username}}", acc["username"]).replace("{{account.password}}", acc["password"]))
        s = requests.Session()
    else:
        who = t["auth"]["as"] if t["auth"]["required"] else None
        s = session(who)
    if all(all(o["type"] == "stored_check" for o in pl["oracle"]) for pl in t["test"]["payloads"]):
        return {"confirmed": False, "manual": True, "why": "저장형(stored_check): 저장 위치를 다른 요청으로 확인해야 함 — 수동"}
    base = send(s, req)
    res = []
    for pt in t["test"]["injection_points"]:
        for pl in t["test"]["payloads"]:
            if pl.get("unsafe") and not UNSAFE:
                continue
            pl = fill(pl)
            if pl.get("token"):
                pl = dict(pl, value=forge(pl["value"]))
                s = requests.Session()          # 위조 토큰 로그인은 새 세션에서
            r2 = inject(req, pt, pl)
            if r2 is None:
                continue
            sent_at = time.time()
            resp = send(s, r2)
            resp.sent_at = sent_at
            time.sleep(0.2)
            pair = None
            if any(o["type"] == "boolean_diff" for o in pl["oracle"]):
                pl2 = dict(pl, value=next(o["pair"] for o in pl["oracle"] if o["type"] == "boolean_diff"))
                pair = send(s, inject(req, pt, pl2))
            why = judge(pl["oracle"], resp, base, pair)
            for o in pl["oracle"]:
                if o["type"] == "login_as" and resp.status_code < 400:
                    v = env.get("verify", {}).get("LOGIN_AS")
                    if v:
                        rv = send(s, {"method": v["method"], "path": v["path"]})
                        if v["expect_contains"][o["account"]] in rv.text:
                            why = f"위조 토큰으로 {o['account']} 로 로그인됨 ({v['path']} 에 {o['account']} 데이터)"
            if why:
                return {"confirmed": True, "point": pt, "payload": pl["value"] if isinstance(pl["value"], str) else pl["value"],
                        "why": why, "status": resp.status_code}
            res.append(resp.status_code)
    return {"confirmed": False, "statuses": sorted(set(map(str, res)))[:8], "baseline_status": base.status_code}


def similar(a, b):
    return difflib.SequenceMatcher(None, a[:4000], b[:4000]).ratio()


def run_authz(t):
    req = fill(t["request"])
    test = t["test"]
    owned = env.get("owned", {}).get("user_a", {})
    for p in test.get("id_params") or []:
        for k in ("path_params", "query", "form", "json"):
            if p in (req.get(k) or {}) and p in owned:
                req[k][p] = owned[p]
    destructive = req["method"] in ("POST", "PUT", "PATCH", "DELETE") and re.search(DESTRUCTIVE, req["path"])
    if destructive and not UNSAFE:
        return {"confirmed": False, "skipped": "파괴적 요청 (--unsafe 필요)"}
    if test.get("id_params"):
        # 남의 리소스: user_b 가 user_a 소유 id 로 요청 (owner 기준 응답 먼저 — 파괴적이면 owner 요청 생략)
        own = send(session("user_a"), req) if not destructive else None
        other = send(session("user_b"), req)
        if 200 <= other.status_code < 300 and (own is None or similar(own.text, other.text) >= 0.9):
            return {"confirmed": True, "why": f"user_b 가 user_a 리소스에 {other.status_code}", "mode": "cross_user"}
        return {"confirmed": False, "mode": "cross_user", "status_user_b": other.status_code}
    # 권한 상승: 일반 사용자(user_a, 관리자 아님)로 관리 기능 요청
    low = send(session("user_a"), req)
    anon = send(requests.Session(), req)
    if 200 <= anon.status_code < 300 and t["auth"].get("required"):
        # 분석기가 인증 필요로 본 기능인데 비로그인으로 열림 (원래 공개인 기능은 시험하지 않음)
        return {"confirmed": True, "why": f"비로그인 {anon.status_code}", "mode": "unauthenticated"}
    flags = " ".join(test.get("flags") or [])
    if t["auth"].get("role") or re.search(r"(?i)admin|관리|역할", flags):
        if 200 <= low.status_code < 300:
            return {"confirmed": True, "why": f"일반 사용자 {low.status_code}", "mode": "privilege"}
    if 200 <= anon.status_code < 300 and re.search(r"미들웨어|인증 미확인|인증 없음", flags):
        return {"confirmed": False, "observed": True, "why": f"비로그인 {anon.status_code} — 의도된 공개 기능인지 사람이 확인",
                "mode": "unauthenticated"}
    return {"confirmed": False, "mode": "privilege", "status_user": low.status_code, "status_anon": anon.status_code}


def run_mass(t):
    if not UNSAFE:
        return {"confirmed": False, "skipped": "계정 상태를 바꾸는 시험 (--unsafe 필요)"}
    req = fill(t["request"])
    req["json"] = dict(req.get("json") or {}, **t["test"]["extra_fields"])
    req["form"] = {}
    s = session("user_a")
    v = env.get("verify", {}).get("MASS_ASSIGN")
    before = send(s, {"method": v["method"], "path": v["path"]}) if v else None
    if v and before.status_code == v["expect_status"]:
        return {"confirmed": False, "inconclusive": True, "why": "보내기 전부터 이미 확인 조건을 만족 (상태 오염) — 판정 불가"}
    r = send(s, req)
    if v:
        rv = send(s, {"method": v["method"], "path": v["path"]})
        if rv.status_code == v["expect_status"]:
            return {"confirmed": True, "why": f"추가 필드 반영 확인 ({v['method']} {v['path']} → {rv.status_code})", "status": r.status_code}
    return {"confirmed": False, "status": r.status_code, "note": "반영 확인 요청 없음/불일치"}


results = []
# 상태를 바꾸는 시험(대량 할당·경쟁 조건)은 마지막에: 계정 권한이 바뀌면 뒤의 권한 시험이 오염된다
ORDER = {"injection": 0, "authz": 1, "mass_assignment": 2, "race": 3}
for t in sorted(targets_doc["targets"], key=lambda t: (ORDER.get(t["test"]["kind"], 9),
                                                       bool(re.search(DESTRUCTIVE, t["request"]["path"])))):
    k = t["test"]["kind"]
    try:
        r = run_injection(t) if k == "injection" else run_authz(t) if k == "authz" else run_mass(t) if k == "mass_assignment" else \
            {"confirmed": False, "skipped": f"{k} 미구현"}
    except Exception as e:  # noqa: BLE001
        r = {"confirmed": False, "error": str(e)[:200]}
    ev = t["evidence"]
    results.append({"id": t["id"], "category": t["category"], "priority": t["priority"], "method": t["request"]["method"],
                    "path": t["request"]["path"], "file": ev["file"], "line": ev["line"], **r})
    tag = "CONFIRMED" if r.get("confirmed") else ("MANUAL   " if r.get("manual") else "OBSERVED " if r.get("observed") else "---------")
    why = r.get("why") or r.get("skipped") or r.get("error") or ""
    print(f"{tag} {t['priority']} {t['category']:11} {t['request']['method']:6} {t['request']['path']:36} "
          f"{ev['file']}:{ev['line']}  {why}")
json.dump(results, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
n_ok = sum(1 for r in results if r.get("confirmed"))
n_man = sum(1 for r in results if r.get("manual"))
print(f"\n확정 {n_ok}/{len(results)}, 수동 확인 {n_man} (OOB 수신 {len(OOB_HITS)}건)")
