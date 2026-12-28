"""남용·업무 흐름과 모바일 앱 검토 자료 만들기 — 코드 모양만으로 정할 수 없는 것을 볼 코드와 함께 모아 AI 에게 묻는다.

  python skills/feature_pack.py <소스 폴더> --analysis <분석기 결과 폴더> --out <자료 폴더> [--top 15] [--kinds guess,once,send,step,trust] [--batch-lines 700]

종류마다 따로 만든다 (features_<종류>_NN.md): 한데 섞으면 로그인 함수가 수백 개인 저장소에서 다른 종류가 밀려나고, 물을 것도 종류마다 다르다.
  서버  guess 인증값 확인 · once 한 번만/정해진 만큼만 · send 발송 · step 여러 요청으로 이어지는 처리 · trust 헤더·클라이언트 값에 기대는 처리
  앱    link 밖에서 열리는 화면 · web 웹뷰와 내준 기능 · key 암호와 열쇠 · bio 생체 인증과 앱 잠금 · store 저장과 로그아웃 · net 인증서와 토큰 · act 송금 같은 중요한 기능 ·
        guard 변조 대응 · check 점검표(app_checklist.json)에서 코드만으로 정하지 못한 항목
review_pack.py 와 따로 만든다: 그쪽 예산을 쓰면 다른 취약점의 정답을 밀어낸다 (docs/HANDOFF.md §38).
입력은 분석기가 만든 ai/features.json (analyzer/code/features.py). 이것은 취약점 목록이 아니라 **확인할 기능의 목록**이다.
--top: 종류마다 싣는 기능 수 (적지 않으면 서버 15, 앱 6). 넣지 못한 것은 화면과 index.json 에 개수로 남긴다.
--kinds app 은 앱 종류 전부, server 는 서버 종류 전부.
"""
from __future__ import annotations

import io
import json
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parent.parent)]
import review_pack as RP  # noqa: E402
from app_questions import APP, APP_GUIDE, APP_HEAD, APP_LETTER, CHECK_ALSO, CHECK_WHERE  # noqa: E402
from analyzer import appsurface  # noqa: E402
from analyzer.review import plain  # noqa: E402

LIMIT = ("ratelimit", "rate_limit", "rate-limit", "throttl", "limiter", "limit_req", "bucket4j", "slowdown", "toomanyrequests", "too_many_requests",
         "captcha", "turnstile", "lockout", "locked_until", "lockeduntil", "max_attempts", "maxattempts", "login_attempt", "loginattempt", "failed_login",
         "failedlogin", "failed_attempt", "failedattempt", "bruteforce", "brute_force", "brute-force", "axes", "fail2ban", "cooldown", "tarpit")
LOCK = ("for update", "select_for_update", "with_for_update", "lockforupdate", "pessimistic", "optimisticlock", "@version", "redlock", "advisory_lock",
        "setnx", "synchronized", "idempoten", "on conflict", "uniqueconstraint", "unique_together", "->unique(", "unique=true", "unique index")
CONF_EXT = (".yml", ".yaml", ".conf", ".toml", ".xml", ".properties", ".php", ".py", ".go", ".java", ".kt", ".ts", ".js", ".rb", ".cs", ".sql", ".prisma")
SKIP_DIR = ("node_modules", "vendor", "dist", ".git", "__macosx", "locales", "lang", "i18n", "docs", "changelog")
PROXY = ("trustedprox", "trusted_prox", "trusted-prox", "trust proxy", "trustproxy", "trust_proxy", "proxy_set_header", "set_real_ip", "proxyheaders", "remoteaddr",
         "remote_addr", "remoteaddress", "getremoteaddr", "forwardedheaders", "x-forwarded-user", "x-remote-user", "request_header", "requestheader set")
MAX_LIMIT_LINES = 40
SERVER = ("guess", "once", "send", "step", "trust")
KINDS = SERVER + APP
LETTER = {"guess": "G", "once": "O", "send": "S", "step": "P", "trust": "H", **APP_LETTER}

HEAD = """# {title}

여기 있는 함수는 **취약하다는 뜻이 아니다**. {why} 함수마다 아래를 답한다.

1. **밖에서 부를 수 있는가** — 사용자가 보낸 요청으로 이 함수까지 오는가. 테스트·명령줄·관리 스크립트·클라이언트(남의 서버를 부르는 쪽) 코드면 `N/A`.
{ask}

답은 이 폴더의 `answers_{kind}_NN.json` (NN = 받은 파일 번호)에 JSON 배열 하나로 쓴다: `[{{"id": "{letter}01", "verdict": "MISSING|LIMITED|UNSURE|N/A", "line": "막는 줄 또는 없음을 확인한 줄 (파일:줄)", "reason": "한 문장"{extra}}}]`
`MISSING` 이면 `summary`, `locations`, `access`, `request` 도 적는다(맨 아래 "기록하는 법"). `reason` 이 자세한 설명(`why`) 자리다.
- `MISSING`: 밖에서 부를 수 있고, 막는 줄이 함수에도 자료에도 없다. `LIMITED`: 막는 줄을 짚을 수 있다. 막는 일을 하는 함수의 본문이 자료에 없으면 `UNSURE`. **이유에 "그래도 이렇게 하면 뚫린다" 를 적게 되면 `LIMITED` 가 아니라 `MISSING` 이다.**
"""
LIMIT_NOTE = """3. **"이 저장소에서 제한으로 보이는 줄" 을 먼저 읽는다.** 제한이 있다면 **이 기능에 걸려 있는지** 줄 번호로 확인한다. 다른 기능에만 걸려 있으면 없는 것이다. 설정 이름만 있고 켜져 있는지 모르면 `UNSURE`."""
GUIDE = {
    "guess": ("인증값 대입 검토", "비밀번호·인증번호를 확인하는 함수를 모은 것이다.",
              """2. **틀린 값을 계속 보내면 무엇이 막는가** — 실패 횟수 세기, 잠금, 요청 제한, 캡차. 비밀번호 변경의 현재 비밀번호 확인도 해당한다. 일회용 값이면 같은 값을 동시에 두 번 보내도 한 번만 통과하는가.
""" + LIMIT_NOTE),
    "send": ("발송 남용 검토", "문자·메일·푸시를 보내는 함수를 모은 것이다.",
             """2. **같은 수신자에게 연속으로 보내면 무엇이 막는가.** 수신자를 요청이 정하는가. 로그인 없이 부를 수 있으면 더 위험하다.
""" + LIMIT_NOTE),
    "once": ("중복 처리 검토", "잔액·쿠폰·한 번 쓰는 토큰처럼 한 번만, 정해진 만큼만 되어야 하는 처리를 모은 것이다.",
             """2. **같은 요청이 동시에 여러 개 오면** 잔액·재고·한도·토큰 확인을 모두 통과하는가. 막는 것은 행 잠금, `WHERE 잔액 >= ?`·`WHERE used = false` 같은 조건부 갱신(바뀐 행 수를 확인), 유일 조건이다. **트랜잭션만으로는 막지 못한다.** 찾은 뒤 지우는 코드는 지워진 개수를 확인해야 한 번만 통과한다.
3. **끝난 뒤 같은 값을 다시 보내면** 거절되는가. 사용 처리나 삭제가 모든 갈래에 있는가."""),
    "step": ("이어지는 단계 검토", "여러 요청으로 나뉜 일(로그인→2단계 인증, 주문→결제→완료, 재설정 요청→코드→변경)의 뒷 단계나 마지막 단계다.",
             """2. 공격자는 **앞 요청을 보내지 않거나, 순서를 바꾸거나, 남의 거래번호·코드를 넣어** 이 함수를 직접 부른다. 아래에서 **이 함수가 하는 일에 해당하는 것만** 확인한다. 빠진 것이 있고 **그래서 공격자가 얻는 것**(남의 계정·돈·정보, 인증 우회)을 `attack` 에 적을 수 있을 때만 `MISSING` 이다. 얻는 것이 없거나 자기 것만 바꾸면 `LIMITED` 다. `reason` 을 빠진 것의 이름으로 시작한다 (`앞 단계:` · `주인:` · `용도:` · `금액·대상:` · `재사용:`).
   - **앞 단계**: 앞 단계를 마쳤다는 사실을 **서버에 저장된 상태**(세션·DB·캐시·서명된 값)로 확인하는가. 요청이 보낸 `verified=true`·`step=3` 이나 사용자 번호를 그대로 믿으면 없는 것이다. 확인한 결과(오류·false)를 실제로 거절에 쓰는가.
     로그인을 끝내는 함수라면: 비밀번호와 2단계 인증을 **둘 다** 거친 뒤에만 세션·토큰을 내주는가. "로그인을 끝내는 자리" 표에서 다른 경로는 2단계 인증을 보는데 이 경로만 안 보면 `MISSING`(외부 로그인 제공자가 인증을 맡는 경로라면 그쪽에서 2단계 인증을 했는지 알 수 없으니 `UNSURE`). 2단계 인증의 종류(앱 코드·패스키·복구 코드)를 모두 보는가. 정지·만료된 계정을 막는가.
     **앞 단계를 아예 하지 않았을 때**: 저장된 코드가 없으면 비교가 `빈 값 == 빈 값` 이 되어 통과하지 않는가. 비었는지 따로 거절하는 줄이 있어야 한다.
     아직 끝나지 않은 단계의 응답이나 임시 토큰에 2단계 인증 비밀키·사용자 정보 전체를 담아 내주지 않는가(서명은 숨겨 주지 않는다).
   - **주인**: 거래번호·코드로 찾은 것이 **지금 요청한 사람의 것**인지 비교하는가(로그인 사용자 또는 앞 단계의 세션과). 번호만 알면 남의 것이 처리되면 없는 것이다.
   - **용도**: 다른 기능·다른 제공자용으로 발급한 코드가 여기서 통하지 않는가.
   - **금액·대상**: 금액·상품·전화번호·이메일을 앞 단계에 저장한 값으로 쓰는가. 뒷 단계 요청에서 다시 받으면 바꿔치기할 수 있다. 결제라면 결제사가 알려 준 **금액과 주문번호를 이 주문과 비교**하는가. 결제를 시작한 뒤 장바구니·주문을 바꿀 수 있는가.
   - **재사용**: 끝나면 상태를 지우거나 사용 처리해 같은 요청을 다시 보낼 수 없는가.
3. "앞 단계" · "뒷 단계" 로 붙은 함수는 같은 상태를 넣거나 꺼내는 함수다. 앞 단계가 **무엇을 저장했는지**와 이 함수가 **무엇을 확인하는지**를 맞춰 본다."""),
    "trust": ("헤더·클라이언트 값 신뢰 검토", "요청 헤더나 클라이언트가 보낸 상태값으로 사용자·권한·거래·접속 위치를 정하는 함수를 모은 것이다.",
              """2. **공격자가 이 헤더(값)를 직접 적어 보내면 어떻게 되는가.** 헤더는 누구나 적을 수 있다. 아래 중 하나가 있어야 `LIMITED` 다.
   - 믿는 프록시의 주소에서 온 요청일 때만 읽는다(실제 접속 주소로 비교), 또는 같은 저장소의 앞단이 들어온 헤더를 지우고 새로 넣는다("이 헤더를 넣거나 지우는 줄" 을 본다. 인증한 뒤 `set` 으로 덮어쓰면 들어온 값은 남지 않는다).
   - 값에 서명이 있거나, 값이 비밀이라 비밀값과 비교한다(그냥 "있으면 통과" 는 아니다). 단, **여러 사용자가 함께 쓰는 비밀값** 하나를 통과한 뒤 "누구인지" 를 헤더로 정하면, 그 비밀값을 가진 사용자는 누구나 남이 될 수 있으므로 `MISSING` 이다(서버끼리 쓰는 값·관리자용 값은 해당하지 않는다).
   - 접속 주소가 127.0.0.1(이 서버)이면 로그인 없이 통과시키는 코드는, 앞에 프록시가 있으면 바깥 요청도 모두 127.0.0.1 로 보인다. **기본 설정에서 켜져 있으면** `MISSING` 이다.
   - 거래번호·세션번호라면 찾은 것이 지금 로그인한 사용자의 것인지 비교한다.
3. 값을 기록·화면 표시·추적에만 쓰면 `N/A`. 신원·권한·통과 여부·제한 횟수의 기준·찾을 거래를 정하는 데 쓰면 확인 대상이다. "앞에 프록시가 있을 것" 이라는 주석만 있고 확인하는 코드가 없으면 `MISSING`. 그래서 얻는 것(남의 계정·권한·정보, 인증·제한 우회)을 `attack` 에 적을 수 없으면 `MISSING` 이 아니다."""),
}


def limit_lines(src, files: list, tokens: tuple) -> list:
    """저장소에서 제한·잠금으로 보이는 줄. 파일마다 3줄까지"""
    out = []
    for rel in files:
        low_rel = rel.lower()
        if not low_rel.endswith(CONF_EXT) or any(x in SKIP_DIR for x in low_rel.split("/")[:-1]) or RP.is_test_file(rel) or "test" in low_rel:
            continue
        n = 0
        for i, l in enumerate(src.lines(rel), 1):
            low = l.lower()
            if len(l) > 400 or not any(t in low for t in tokens) or low.strip().startswith(("#", "//", "*", "/*", "import ", "from ", "use ")):
                continue
            out.append((rel, i, l.strip()[:140]))
            n += 1
            if n >= 3:
                break
    # 라우트·미들웨어·설정 파일을 앞에
    front = ("route", "middleware", "config", "settings", "server", "app.", "security", "auth", "login")
    out.sort(key=lambda r: (not any(w in r[0].lower() for w in front), r[0], r[1]))
    return out


def excerpt(src, r: dict, max_lines: int = 70) -> str:
    ls = src.lines(r["file"])
    s, e = max(1, r["line"] - 4), min(len(ls), r["end_line"])      # 바로 위의 데코레이터·어노테이션까지
    if e - s > max_lines:                                              # 긴 함수: 머리 + 문제의 줄 둘레
        a, b = max(s + 12, r["at"] - max_lines // 2), min(e, r["at"] + max_lines // 2)
        spans = [(s, b)] if a == s + 12 else [(s, s + 11), (a, b)]
    else:
        spans = [(s, e)]
    return "\n   ...\n".join("\n".join(f"{i:>5}  {ls[i - 1][:200]}" for i in range(a, b + 1)) for a, b in spans)


def partner(src, repo: str, x: dict, title: str, by: bool = True) -> str:
    f = src.resolve(x["file"], repo) or x["file"]
    if not src.lines(f):
        return ""
    if not by:
        return f"\n\n{title}: {x['fn']} `{f}:{x['line']}`\n```\n{excerpt(src, {**x, 'file': f}, 60)}\n```"
    return f"\n{title} (`{x['by']}`) {x['fn']} `{f}:{x['line']}`\n```\n{excerpt(src, {**x, 'file': f, 'at': x['line'] + 12}, 36)}\n```"


def evidence(src, files: list, rows: list) -> None:
    """trust 항목마다 판단에 필요한 다른 파일의 줄을 붙인다: 그 헤더를 넣거나 지우는 줄(앞단이 덮어쓰는가) · 조건에 쓰인 설정의 기본값"""
    want = {}
    for r in rows:
        name = r["what"].rsplit(": ", 1)[-1].strip("'\"` ").lower() if "헤더" in r["what"] else ""
        if len(name) > 3 and " " not in name:
            want.setdefault(name, []).append((r, "h"))
        ls = src.lines(r["file"])
        near = " ".join(ls[max(0, r["at"] - 3):r["at"] + 4]).replace("->", ".")
        for x in "".join(ch if ch.isalnum() or ch in "_." else " " for ch in near).split():
            ps = x.split(".")
            if len(ps) > 1 and len(ps[-1]) > 7 and any(w in ps[-2].lower() for w in ("config", "conf", "cfg", "settings", "options", "opts")):
                want.setdefault(ps[-1].lower(), []).append((r, "c"))
        r["evidence"] = []
    put = ("set", "del", "remove", "unset", "append", "add", "strip", "=")
    for rel in files if want else ():
        low_rel = rel.lower()
        if not low_rel.endswith(CONF_EXT) or RP.is_test_file(rel) or "test" in low_rel or any(x in SKIP_DIR for x in low_rel.split("/")[:-1]):
            continue
        text = "\n".join(src.lines(rel)).lower()
        for name, rs in want.items():
            if name not in text:
                continue
            for i, l in enumerate(src.lines(rel), 1):
                low = l.lower()
                p = low.find(name)
                if p < 0 or len(l) > 300 or low.strip().startswith(("#", "//", "*", "/*", "import ", "from ")):
                    continue
                head, tail = low[:p], low[p + len(name):].lstrip("'\"`")
                # 헤더: set("X", …) · del("X") · headers["X"] = … · proxy_set_header X. 설정: 이름 = 값 · 이름: 형 = 값 (조건·읽기는 뺀다)
                as_h = any(w in head.replace(".get(", "") for w in put[:-1]) and ".get(" not in head[-12:] or tail.startswith("]") and tail[1:].lstrip().startswith("=") and "==" not in tail[:6]
                as_c = tail.lstrip()[:1] in (":", "=") and not tail.lstrip().startswith("==") and not head.strip().startswith(("if", "elif"))
                for r, k in rs:
                    if (as_h if k == "h" else as_c) and len(r["evidence"]) < 6 and (rel, i) not in [(a, b) for a, b, _ in r["evidence"]]:
                        r["evidence"].append((rel, i, l.strip()[:160]))


def app_item(src, r: dict) -> str:
    """앱에서 볼 자리 하나: 볼 함수 · 이름 목록 · 함께 볼 함수"""
    t = (f"### {r['id']} [{r['kind']}] {r['fn']} — {r['what']}\n`{r['file']}:{r['line']}` · 들어가는 길: {' · '.join(x for x in r['entries'] if x) or '정적으로 이어진 길 없음 (부르는 곳을 볼 것)'}" +
         (" · 부르는 곳: " + ", ".join(r["callers"]) if r.get("callers") else "") + (f" · 막는 것으로 보이는 말: `{r['limit']}` (정말 막는지는 직접 본다)" if r["limit"] else " · 막는 것으로 보이는 말: 이 파일에 없음") + f" · 볼 줄: {r['at']}\n```\n{excerpt(src, r)}\n```")
    if r.get("names"):
        title = {"web": "웹 페이지가 부를 수 있는 기능", "store": "저장하는 이름"}.get(r["kind"], "이름")
        t += f"\n{title} {len(r['names'])}개: " + " · ".join(r["names"][:40]) + (f" · 외 {len(r['names']) - 40}개" if len(r["names"]) > 40 else "")
    return t + "".join(partner(src, r["repo"], x, x["by"], False) for x in r.get("with", [])) + "\n"


def check_rows(analysis: Path, rows: list) -> list:
    """점검표에서 코드 모양만으로 정하지 못한 항목 → 자료의 줄. 소스에서 볼 것이 없는 항목(문서 · 동의)과 다른 갈래가 이미 묻는 항목은 뺀다"""
    p, out, asked = analysis / "app_checklist.json", [], {(r["repo"], r["kind"], r["what"].startswith("로그아웃")) for r in rows}
    for a in json.loads(p.read_text(encoding="utf-8")) if p.exists() else ():
        for x in a["rows"]:
            no = x["no"].split(" ")[0].split("–")[0]
            if x["state"] in ("방어 없음", "확인", "직접 확인", "판단 불가") and (no in CHECK_WHERE or x.get("places")) and (a["repo"], *CHECK_ALSO.get(no, ("", False))) not in asked:
                at = (x.get("places") or [{}])[0]
                out.append({"kind": "check", "repo": a["repo"], "app": a.get("package") or a["repo"], "no": x["no"], "fn": x["title"], "what": x["state"], "why": x.get("why") or "", "todo": x.get("todo") or "", "limit": "", "entries": [], "places": x.get("places") or [],
                            "file": at.get("file") or "", "line": at.get("line") or 0, "end_line": at.get("line") or 0, "at": at.get("line") or 0, "score": 0})
    return out


def check_item(src, r: dict) -> str:
    t = f"### {r['id']} [check] {r['no']} {r['fn']}\n앱: {r['app']} · 점검표의 상태: **{r['what']}**" + (f" — {r['why']}" if r["why"] else "") + (f"\n확인할 것: {r['todo']}" if r["todo"] else "")
    where = CHECK_WHERE.get(r["no"].split(" ")[0].split("–")[0], "")
    t += f"\n찾아볼 말: {where}" if where else ""
    for x in r["places"][:3]:
        f = src.resolve(x["file"], r["repo"]) or x["file"]
        ls, n = src.lines(f), int(x.get("line") or 0)
        if ls and n:
            t += f"\n`{f}:{n}` {x.get('title') or ''}\n```\n" + "\n".join(f"{i:>5}  {ls[i - 1][:200]}" for i in range(max(1, n - 4), min(len(ls), n + 5) + 1)) + "\n```"
    return t + "\n"


def app_lines(src, analysis: Path, kind: str, rows: list) -> list:
    """종류마다 앞에 붙이는 앱의 사실: 공개된 화면 · 통신 설정 · 보호 기능"""
    out = []
    for repo in dict.fromkeys(r["repo"] for r in rows):
        s = appsurface.load(src.root / repo) or appsurface.load(src.root) or {}
        if kind == "link" and s.get("components"):
            cs = [c for c in s["components"] if c.get("exported") and c.get("perm_strength") != "strong"]
            out += [f"## 다른 앱이 부를 수 있는 것 {len(cs)}개 (매니페스트)"] + [f"- {c['type']} `{c['name'].rsplit('.', 1)[-1]}` · 권한: {c.get('permission') or '없음'}" + (f" · 딥링크: {', '.join(str(d.get('uri')) for d in c['deeplinks'][:4])}" if c.get("deeplinks") else "") for c in cs[:30]] + [""]
        elif kind == "net" and s.get("application") is not None and s.get("platform") != "ios":
            n = s.get("network") or {}
            out += ["## 통신 설정", f"- 평문 통신 허용: {s['application'].get('cleartext') or '적지 않음'} · targetSdk {s.get('target_sdk')}", "- 네트워크 보안 설정: " + (json.dumps(n, ensure_ascii=False)[:600] if n else "없음"), ""]
        elif kind == "guard" and s.get("protections") is not None:
            out += ["## 이 앱에서 찾은 보호 기능"] + ([f"- {k}: `{v.get('token')}` `{v.get('file')}:{v.get('line')}`" for k, v in s["protections"].items()] or ["- 없음"]) + (["- 글자가 암호화되어 있어 더 있을 수 있다"] if s.get("protections_hidden") else []) + [""]
    return out


def item(src, r: dict) -> str:
    if r["kind"] in APP:
        return check_item(src, r) if r["kind"] == "check" else app_item(src, r)
    ent = " · ".join(x for x in r["entries"] if x) or "정적으로 이어진 진입점 없음 (라우트 설정을 볼 것)"
    t = (f"### {r['id']} [{r['kind']}] {r['fn']} — {r['what']}\n`{r['file']}:{r['line']}` · 진입점: {ent}" +
         (f" · 근처에서 본 제한 낱말: `{r['limit']}`" if r["limit"] else "") +
         (" · 부르는 곳: " + ", ".join(r["callers"]) if r.get("callers") else "") + f" · 볼 줄: {r['at']}\n```\n{excerpt(src, r)}\n```")
    if r["kind"] == "step":
        t += "".join(partner(src, r["repo"], x, "앞 단계") for x in r.get("before", [])[:2]) + "".join(partner(src, r["repo"], x, "뒷 단계") for x in r.get("after", [])[:1])
    if r.get("evidence"):
        t += "\n이 헤더를 넣거나 지우는 줄 · 조건에 쓰인 설정이 정해지는 줄:\n" + "\n".join(f"- `{f}:{i}` {l}" for f, i, l in r["evidence"])
    return t + "\n"


def make(root: Path, analysis: Path, out: Path | None, top: int | None = None, batch_lines: int = 700, kinds: tuple = KINDS) -> dict:
    p = analysis / "ai" / "features.json"
    if not p.exists():
        sys.exit(f"{p} 가 없다 — 이 분석기 버전으로 다시 분석할 것")
    rows = json.loads(p.read_text(encoding="utf-8"))
    src = RP.Src(root)
    for r in rows:
        r["file"] = src.resolve(r["file"], r["repo"]) or r["file"]
    rows = [r for r in rows if src.lines(r["file"]) and r["kind"] in kinds]
    rows += check_rows(analysis, rows) if "check" in kinds else []
    files = []
    for d, _dirs, names in RP.L.walk(root):
        _dirs[:] = [x for x in _dirs if x.lower() not in SKIP_DIR and not x.startswith(".")]
        files += [(Path(d) / n).relative_to(root).as_posix() for n in names]
    files.sort()

    def lines(title, tokens, n):
        got = limit_lines(src, files, tokens)
        return [f"## {title}" + (f" ({len(got)}줄 중 {n}줄)" if len(got) > n else "")] + ([f"- `{f}:{i}` {t}" for f, i, t in got[:n]] or ["- 없음"]) + [""], len(got)
    if out:
        out.mkdir(parents=True, exist_ok=True)
        for old in [*out.glob("features_[0-9][0-9].md"), *(x for k in KINDS for x in out.glob(f"features_{k}_[0-9][0-9].md"))]:
            old.unlink()
    used, made, stat, nlim, texts = [], [], {}, 0, []
    for kind in kinds:
        mine = [r for r in rows if r["kind"] == kind]
        use = mine if kind == "check" else mine[:top or (6 if kind in APP else 15)]
        stat[kind] = {"features": len(mine), "used": len(use)}
        if not use:
            continue
        if kind in ("guess", "send"):
            head, nlim = lines("이 저장소에서 제한으로 보이는 줄", LIMIT, MAX_LIMIT_LINES)
        elif kind == "once":
            head, _n = lines("잠금·유일 조건으로 보이는 줄", LOCK, MAX_LIMIT_LINES // 2)
        elif kind == "trust":
            evidence(src, files, use)
            head, _n = lines("프록시·접속 주소를 다루는 줄", PROXY, MAX_LIMIT_LINES // 2)
        elif kind in APP:
            head = app_lines(src, analysis, kind, use)
        else:
            logins = [r for r in mine if "mfa" in r]
            head = ["## 로그인을 끝내는 자리 (세션·토큰을 내주는 함수 전체)"] + [
                f"- {r['fn']} `{r['file']}:{r['line']}` — 2단계 인증 낱말: {'있음' if r['mfa'] else '**안 보임**'}" for r in logins[:25]] + [""] if logins else []
        title, why, ask = APP_GUIDE[kind] if kind in APP else GUIDE[kind]
        head = (APP_HEAD if kind in APP else HEAD).format(extra=', "attack": "보낼 요청 순서와 그래서 얻는 것 (MISSING 일 때만)"' if kind in ("step", "trust") else ', "attack": "누가 어떻게 해서 무엇을 얻는가 (MISSING 일 때만)"' if kind in APP else "", title=title, why=why, ask=ask, letter=LETTER[kind], kind=kind) + "\n" + "\n".join(head) + "\n"
        batches, cur, size = [], [], 0
        texts.append({"group": kind, "head": head})
        for i, r in enumerate(use, 1):
            r["id"] = f"{LETTER[kind]}{i:02d}"
            t = item(src, r)
            n = t.count("\n")
            texts.append({"id": r["id"], "group": kind, "text": "#" + t.lstrip("#")})
            if cur and size + n > batch_lines:
                batches.append(cur)
                cur, size = [], 0
            cur.append(t)
            size += n
        batches.append(cur)
        for i, b in enumerate(batches, 1):
            made.append(f"features_{kind}_{i:02d}.md")
            if out:
                io.open(out / made[-1], "w", encoding="utf-8", newline="\n").write(head + "\n".join(b) + "\n\n" + plain.RULES + (plain.APP_RULES if kind in APP else ""))
        used += use
    ix = {"source": str(root.resolve()), "analysis": str(analysis.resolve()), "features": len(rows), "used": len(used), "left_out": len(rows) - len(used), "kinds": stat, "batches": len(made), "files": made, "limit_lines": nlim,
          "items": [{k: r[k] for k in ("id", "kind", "fn", "file", "line", "limit", *(("no",) if "no" in r else ()))} for r in used]}
    if out:
        io.open(out / "index.json", "w", encoding="utf-8", newline="\n").write(json.dumps(ix, ensure_ascii=False, indent=1))
        io.open(out / "packets.jsonl", "w", encoding="utf-8", newline="\n").write("".join(json.dumps(t, ensure_ascii=False) + "\n" for t in texts))          # cross_check.py 가 쓴다
    return ix


def main() -> int:
    a = sys.argv[1:]
    if not a or a[0].startswith("-") or "--analysis" not in a or "--out" not in a:
        print(__doc__)
        return 0

    def opt(k, d):
        return a[a.index(k) + 1] if k in a and a.index(k) + 1 < len(a) else d

    want = opt("--kinds", ",".join(KINDS)).replace("server", ",".join(SERVER)).split(",")
    want += APP if "app" in want else ()
    ix = make(Path(a[0]), Path(opt("--analysis", "")), Path(opt("--out", "")), int(opt("--top", 0)) or None, int(opt("--batch-lines", 700)), tuple(k for k in KINDS if k in want))
    RP.L.register_pack("features", a[0], opt("--analysis", ""), opt("--out", ""))
    print(f"기능 {ix['features']}개 중 {ix['used']}개 · 파일 {ix['batches']}개 · 넣지 못한 것 {ix['left_out']} · "
          + " · ".join(f"{k} {v['used']}/{v['features']}" for k, v in ix["kinds"].items()))
    return 0


if __name__ == "__main__":
    for _st in (sys.stdout, sys.stderr):
        if hasattr(_st, "reconfigure"):
            _st.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
