"""대시보드에 누가 들어올 수 있나: 이 PC 의 브라우저로 연 다른 사이트가 127.0.0.1 로 보내는 요청은 토큰을 쓰든 안 쓰든 막혀야 한다"""
import http.client, inspect, json, sys, threading
from pathlib import Path
sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parent.parent)]
import tmpdir
from analyzer import server
from analyzer.review import store as RV

out = tmpdir.make("ca_acc_") / "out"
RV.set_dir(out / "review")
H = server.Handler
H.state = server.State(out, 1)
httpd = server.LocalServer(("127.0.0.1", 0), H)
port = httpd.server_address[1]
H.allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
threading.Thread(target=httpd.serve_forever, daemon=True).start()
bad = []


def ask(method, path, body=None, **headers):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h = {k.replace("_", "-"): v for k, v in headers.items()}
    c.putrequest(method, path, skip_host="Host" in h)
    for k, v in h.items():
        c.putheader(k, v)
    data = json.dumps(body).encode() if body is not None else b""
    if method == "POST":
        c.putheader("Content-Length", str(len(data)))
    c.endheaders(data)
    r = c.getresponse()
    t = r.read().decode("utf-8", "replace")
    return r.status, t, dict(r.getheaders())


def ck(name, got, want):
    if got != want:
        bad.append(f"{name}: {got} (바람: {want})")


OWN, OTHER, NEAR = {"Sec_Fetch_Site": "same-origin"}, {"Sec_Fetch_Site": "cross-site"}, {"Sec_Fetch_Site": "same-site"}
for mode in ("토큰", "토큰 없음"):
    H.token = "t0" if mode == "토큰" else ""
    jar = {"Cookie": f"cpa_token_{port}=t0"} if H.token else {}
    ck(f"{mode}: 주소를 직접 연다", ask("GET", "/?t=t0" if H.token else "/", Sec_Fetch_Site="none", Sec_Fetch_Mode="navigate")[0], 302 if H.token else 200)
    ck(f"{mode}: 우리 화면의 조회", ask("GET", "/api/status", **OWN, **jar)[0], 200)
    ck(f"{mode}: 우리 화면의 요청", ask("POST", "/api/job/stop", {}, X_CPA="1", **OWN, **jar)[0], 200)
    ck(f"{mode}: X-CPA 없는 요청(다른 사이트의 폼)", ask("POST", "/api/job/stop", {}, **OWN, **jar)[0], 403)
    ck(f"{mode}: 다른 이름으로 온 것(DNS rebinding)", ask("GET", "/api/status", Host="evil.example", **OWN, **jar)[0], 403)
    # 브라우저는 SameSite=Strict 쿠키를 다른 사이트의 요청에 붙이지 않는다
    for who, h in (("다른 사이트", OTHER), ("이 PC 의 다른 포트", NEAR)):
        ck(f"{mode}: {who}의 조회", ask("GET", "/api/ls?path=/", **h)[0], 403)
        ck(f"{mode}: {who}의 요청", ask("POST", "/api/job/stop", {}, X_CPA="1", **h)[0], 403)
    ck(f"{mode}: 사전 확인(CORS)을 허락하지 않는다", ask("OPTIONS", "/api/analyze", Origin="https://evil.example", Access_Control_Request_Method="POST")[0], 501)
    r = ask("GET", "/api/status", **OWN, **jar)[2]
    ck(f"{mode}: 다른 사이트가 답을 읽거나 화면을 끼워 넣지 못한다", (r.get("Access-Control-Allow-Origin"), r.get("X-Frame-Options")), (None, "SAMEORIGIN"))
H.token = "t0"
ck("토큰: 쿠키 없이 조회", ask("GET", "/api/status", **OWN)[0], 403)
ck("토큰: 틀린 주소", ask("GET", "/?t=x")[0], 403)
H.token = ""
s, t, _ = ask("GET", "/?t=old", Sec_Fetch_Site="none", Sec_Fetch_Mode="navigate")
ck("토큰 없음: 예전 주소도 열린다", (s, "url=/" in t), (200, True))
s, t, _ = ask("GET", "/", Sec_Fetch_Site="cross-site", Sec_Fetch_Mode="navigate")
ck("토큰 없음: 다른 화면의 링크로 열면 우리 화면으로 다시 연다", (s, "url=/" in t, len(t) < 200), (200, True, True))
ck("기본은 토큰 없이", inspect.signature(server.serve).parameters["token"].default, False)
httpd.shutdown()
print("dash_access_test " + ("OK" if not bad else "실패\n  " + "\n  ".join(bad)))
sys.exit(1 if bad else 0)
