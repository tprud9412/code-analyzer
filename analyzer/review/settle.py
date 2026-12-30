"""따로 본 두 결론을 맞추는 규칙. 대시보드 AI(pipeline.py)와 스킬(skills/cross_check.py)이 같은 것을 쓴다.

  1. 따로 보기   두 검토자가 서로의 답을 모른 채 결론을 낸다
  2. 줄 확인     근거로 든 파일과 줄이 실제로 있는지 도구가 연다 (AI 에게 묻지 않는다)
  3. 맞대 보기   결론이 갈리면 서로의 근거를 보고, 상대가 든 줄이 이 요청에 정말 걸리는지 확인한다
  4. 정하기      그래도 갈리면 앞의 답과 상관없는 세 번째 검토자가 두 주장을 코드로 확인해 정한다

하나가 기각했다고 버리지 않고, 하나가 취약하다고 했다고 올리지도 않는다. 기각은 이 요청을 실제로 멈추는 줄이, 취약은 지나가는 요청이 있어야 한다.
"""
from __future__ import annotations

from . import plain

VULN, SAFE = ("CONFIRMED", "LIKELY"), ("FALSE_POSITIVE",)
HOW = {"independent": "두 번 따로 봐도 같은 결론", "talk": "결론이 갈려 서로의 근거를 확인한 뒤 합의", "judge": "결론이 갈려 세 번째 검토가 근거를 확인해 정함",
       "open": "끝까지 결론이 갈림", "once": "한 번만 봄"}
CONF_EXT = (".conf", ".tf", ".gradle", ".kts", ".ini", ".toml", ".lua", ".tpl", ".vhost", ".cfg", ".config", ".erb", ".cshtml", ".razor")
MARKS = ("}", "{", ")", "(", "]", "[", ";", ",", "*", "/", "#", "-", "<", ">")


def side(verdict: str) -> str:
    return "vuln" if verdict in VULN else "safe" if verdict in SAFE else "open"


# ------------------------------------------------------------------ 근거로 든 줄
def cited(text: str, file: str = "") -> list:
    """글에 적힌 코드 위치 → [(파일, 줄)]. src/a.java:12 · a.java:12-20 · "a.java 22행" · 224행, 226행 · L42. 파일을 안 적은 줄은 file 의 것으로 본다"""
    out = []
    for row in plain.text(text).split("\n"):
        last, near, stop = file, 0, False                     # near: 같은 문장에서 파일 이름 바로 뒤의 '22행' 만 그 파일의 것이다
        for w in "".join(" " if c in "`'\"()[]{},;·|~–=→*" else c for c in row).split():
            near, stop, w = 0 if stop else near - 1, w.endswith("."), w.strip(".:-")
            head, _, tail = w.rpartition(":")
            if head and tail[:1].isdigit() and "." in head and not head.startswith(("http:", "https:")):
                last, near = head.replace("\\", "/"), 2
                out.append((last, plain.num(tail)))
                continue
            low = w.lower()
            if low.endswith(plain._EXT + CONF_EXT) and len(w) > 3 or low.rsplit("/", 1)[-1] in ("dockerfile", ".htaccess"):
                last, near = w.replace("\\", "/"), 2
                continue
            n = w.lstrip("Ll") if w[:1] in "Ll" and w[1:2].isdigit() else w
            d = n[:len(n) - len(n.lstrip("0123456789"))]
            if d and len(d) < 7 and (w[:1] in "Ll" or n[len(d):].lstrip("-0123456789")[:1] in ("행", "줄")):
                out.append((last if near > 0 else file, int(d)))
                near = 2 if near > 0 else 0
    return list(dict.fromkeys(x for x in out if x[0] and x[1] > 0))


def look(ls: list, line: int) -> tuple:
    """그 줄이 있는가 → (있음, 코드). 괄호뿐이거나 빈 줄이면 코드가 ''"""
    if not 0 < line <= len(ls):
        return False, ""
    t = ls[line - 1].strip()
    return True, "" if all(c in MARKS for c in t.replace(" ", "")) else t[:180]


def checked(refs: list, lines_of) -> list:
    """refs [(파일, 줄)] 을 열어 본 결과 → [{file, line, ok, code, note}]. lines_of(파일) 은 줄 목록, 파일이 없으면 빈 목록"""
    out = []
    for f, n in refs[:14]:
        ls = lines_of(f)
        ok, code = look(ls, n)
        out.append({"file": f, "line": n, "ok": ok, "code": code,
                    "note": "" if ok and code else "빈 줄이거나 괄호뿐이다" if ok else f"파일은 {len(ls)}줄까지다" if ls else "그런 파일이 없다"})
    return out


def lines_text(cs: list) -> str:
    return "\n".join(f"  - `{c['file']}:{c['line']}` " + (f"→ `{c['code']}`" if c["code"] else f"→ **{c['note']}**") for c in cs) or "  - (줄 번호를 하나도 적지 않았다)"


def opinion(title: str, verdict: str, why: str, cs: list) -> str:
    """의견 하나를 다음 검토자에게 보여 주는 모양: 결론 · 이유 · 근거로 든 줄을 도구가 열어 본 것"""
    return f"### {title}: {verdict}\n{plain.text(why).strip()[:2600] or '(이유를 적지 않았다)'}\n\n도구가 열어 본 근거 줄:\n{lines_text(cs)}"


# ------------------------------------------------------------------ 문 점검: 주소마다 맞춘다
def _segs(path: str) -> list:
    return [x for x in path.split("?")[0].strip("/").lower().split("/") if x]


def _same_path(known: str, said: str) -> bool:
    """/orders/{id} 와 /orders/:id · /orders/17 은 같은 주소다"""
    a, b = _segs(known), _segs(said)
    return len(a) == len(b) and all(x == y or x[:1] in "{:<*[" for x, y in zip(a, b))


def _asked(text: str) -> list:
    """글에 적힌 요청 → [(메서드, 경로)]. 'DELETE /orders/{id} — 로그인한 아무나'"""
    out, was = [], ""
    for w in plain.text(text).replace("`", " ").replace(",", " ").split():
        if w[:1] == "/" and len(w) > 1 and not w.startswith("//"):
            out.append((was, w.rstrip(".:;")))
        was = w if w in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ANY") else was if w[:1] in "/·|" else ""
    return out


def opened(answer: dict, entries: list) -> dict:
    """문 점검의 답이 '지나간다' 고 적은 주소 → {주소: 그 자리}. entries 는 묶음의 주소 목록 [[메서드, 경로, 파일, 줄, 바깥 주소들]].
    적힌 주소로 찾고, 주소를 안 적었으면 처리 코드의 파일과 줄로 찾는다. 설정 줄처럼 주소가 아닌 자리는 뺀다"""
    f = answer.get("finding") if isinstance(answer.get("finding"), dict) else {}
    rows = [x for x in (f.get("locations") or answer.get("locations") or []) if isinstance(x, dict)]
    out: dict = {}

    def known(m, p):
        hits = [e for e in entries if any(_same_path(x, p) for x in [e[1], *e[4]])]
        exact = [e for e in hits if any(_segs(x) == _segs(p) for x in [e[1], *e[4]])] or hits
        return [e for e in exact if not m or e[0] in ("", "ANY", "*", m)][:1] if m else exact
    for x in rows:
        file, line = str(x.get("file") or "").replace("\\", "/"), plain.num(x.get("line"))
        got = [e for m, p in _asked(x.get("what")) for e in known(m, p)]
        if not got and file and line:
            near = [e for e in entries if (e[2] == file or e[2].endswith("/" + file.lstrip("./"))) and e[3] <= line + 3]
            got = sorted(near, key=lambda e: -e[3])[:1]
        for e in got:
            out.setdefault(f"{e[0]} {e[1]}".strip(), {"file": e[2], "line": e[3], **{k: v for k, v in x.items() if v}})
    if not out:
        for m, p in _asked(f.get("request") or answer.get("request"))[:1]:
            for e in known(m, p):
                out.setdefault(f"{e[0]} {e[1]}".strip(), {"file": e[2], "line": e[3], "what": f"{e[0]} {e[1]}".strip()})
    return out


def doors(a: dict, b: dict, c: dict | None = None) -> tuple:
    """둘 다 뚫린다고 한 문 점검 → (둘 다 적은 주소, 한쪽만 적은 주소, 그 가운데 세 번째 검토도 지나간다고 본 것)"""
    both = [k for k in a if k in b]
    lone = [k for k in [*a, *b] if k not in both]
    return both, list(dict.fromkeys(lone)), [k for k in dict.fromkeys(lone) if c and k in c]


# ------------------------------------------------------------------ 대시보드 AI 에게 주는 말
CROSS = """
[서로의 근거 확인]
너와 다른 담당이 이 후보를 서로 모른 채 검증했고 결론이 갈렸다. 둘 중 하나는 틀렸다. 누가 맞는지 코드로 정한다.
1. 갈린 지점을 한 문장으로 적는다: 어느 줄이 이 요청을 막는가, 안 막는가.
2. **상대가 근거로 든 줄**을 열어 본다. 그 줄이 정말 그 일을 하는가. 이 요청의 메서드·경로·역할에 걸리는가. 순서가 앞서는가. 조건이 거짓이면 지나가지 않는가. 응답만 만들고 계속 실행되지 않는가.
3. 내가 든 줄도 같은 방법으로 다시 본다. 도구가 "없다" 고 한 줄은 근거가 아니다.
4. 실제로 멈추는 줄이 있으면 FALSE_POSITIVE(그 줄을 evidence 에), 지나가는 요청을 적을 수 있으면 CONFIRMED/LIKELY(그 요청을 test_request 에),
   저장소에 없는 값 때문에 정할 수 없으면 NEEDS_DYNAMIC(무엇을 확인해야 하는지 reason 에).
상대가 맞으면 판정을 바꾼다. 다만 **상대의 말만 듣고 바꾸지 않는다** — 바꾸든 지키든 그것을 정한 줄을 evidence 에 적는다. 새 판정을 submit_verdict 로 다시 낸다."""

JUDGE = """너는 '판정 담당'이다. 같은 후보를 두 담당이 따로 검증했고, 서로의 근거를 확인한 뒤에도 결론이 갈렸다.
두 글은 주장일 뿐이다. 목소리가 크거나 자세하다고 맞는 것이 아니다. 주장마다 그 줄을 직접 열어 참인지 확인하고, 네가 확인한 것만으로 결론을 낸다.
1. 두 글이 갈린 지점을 한 문장으로 적는다.
2. 그 지점의 코드를 도구로 연다. 막는다는 줄에 이 요청(메서드·경로·역할·값)을 그대로 넣어 본다: 걸리는가, 순서가 앞서는가, 정말 멈추는가.
3. 결론을 낸다. 막는 줄이 이 요청을 실제로 멈추면 FALSE_POSITIVE. 전부 지나가면 CONFIRMED(지나가는 요청을 test_request 에) 또는 LIKELY.
   저장소에 없는 값이 정하는 것이면 NEEDS_DYNAMIC 과 확인할 것 한 가지. 어느 쪽이 맞는지 모르겠다는 이유로 가운데를 고르지 않는다.
"""

# ------------------------------------------------------------------ 스킬(파일로 주고받는 검토)에게 주는 말
# 첫 검토 · 두 번째 검토 · 합의가 같은 표로 결론을 낸다. {safe} · {vuln} 은 묶음에 맞는 낱말
JUDGED = """## 결론을 내는 법 — 모든 묶음이 같다

결론은 **그 묶음이 묻는 것 하나**에 대한 답이다. 다 본 뒤 세 칸을 채우면 결론은 아래 표로 정해진다.

- `attack` — 묻는 것에 맞는 공격 **하나**: 누가 무엇을 보내(요청이나 값을 그대로) 무엇을 얻는가. 가장 잘 통할 것을 고른다.
  둘은 공격이 아니다: 얻는 것이 **누구에게나 열어 둔 것**뿐이다(누구나 열라고 만든 링크, 로그인을 시작할 값) / 보내는 쪽이 **바꿀 수 있는 값이 없다**(상수). 그러면 `없음 — 까닭과 그것을 말해 주는 줄` 로 적는다.
- `stop` — 그 공격을 위에서부터 따라가다 **멈추는 줄**(`파일:줄`). 없으면 `없음`.
  **설정·옵션이 어떤 값일 때만**(기본값이라도) 멈추는 줄은 `stop` 이 아니다 — 멈추지 않는 값으로 두고 끝까지 따라간다. 여러 곳에서 부르는 함수면 **모든 곳에서** 멈춰야 `stop` 이다.
- `need` — 그 공격이 되려면 **먼저 있어야 하는데 이 저장소의 코드로는 생기지 않는 것**. 없으면 `없음`. 셋뿐이다: 이미 놓여 있는 링크·파일(그것을 놓는 코드가 없을 때) / 라이브러리·샌드박스의 빈틈(빠져나가는 값을 실제로 적지 못할 때) / 먼저 뚫려 있어야 하는 다른 곳(서버 계정, 남의 세션).
  이런 것은 `need` 가 아니다. 있다고 보고 결론을 낸다: 로그인, 권한, 남의 번호를 아는 것, 링크를 누르게 하는 것, 켤 수 있는 설정, 저장됐다가 다시 읽히는 값.

| `attack` | `stop` | `need` | 결론 |
|---|---|---|---|
| 없음 | (보지 않는다) | (보지 않는다) | {safe} |
| 있다 | 줄이 있다 | (보지 않는다) | {safe} |
| 있다 | 없음 | 없음 | {vuln} |
| 있다 | 없음 | 있다 | {safe} — 무엇이 있으면 되는지는 `need` 에 남는다 |

정하는 것(설정 값, 앞단, DB 에 든 권한, 본문을 찾지 못한 함수)이 이 저장소에 없어 `stop` 을 정할 수 없을 때만 `UNSURE` — 무엇을 확인하면 되는지 `why` 에 한 가지 적는다. 모르겠다는 이유로 가운데를 고르지 않는다.
"""
# 묻는 것이 아닌 위험을 결론에 섞으면, 무엇을 더 읽었느냐에 따라 같은 묶음의 결론이 볼 때마다 달라진다
ASIDE = """## 묻는 것이 아닌 다른 위험은 `extra` 에

읽은 코드에서 외부 값이 **묻는 것과 다른 위험 동작**에 닿고 막는 줄이 없으면 `extra` 에 한 줄씩 적는다. **결론은 바꾸지 않는다** — 도구가 모아 그것만 따로 다시 묻는다.
이런 것이다: 이스케이프 없이 HTML·스크립트로 내보냄 / 명령 / 파일 경로 / 서버가 보내는 요청 / SQL / 역직렬화·코드 실행 / 객체 키 쓰기 / 서명·토큰을 확인하지 않고 씀, 같은 토큰을 다른 대상에 다시 내도 통과함 / \
주소를 규칙과 맞춰 보는 쪽(라우터·예외 목록)이 `%2F`·`%2e`·대소문자·끝 `/` 를 실제 처리하는 쪽과 다르게 읽음 / 비밀이 든 파일을 남이 읽는 권한(`0644`·`0666`)으로 씀.
이것 때문에 다른 파일을 찾아다니지는 않는다. 분석기가 **그 줄**의 분류 이름만 잘못 붙였으면 `extra` 가 아니라 그 묶음의 답이다(맞는 분류를 `finding.category` 에 적는다). 없으면 빈 목록.
"""
_SIDES = {"safe": "`FP`(B 묶음은 `OK`)", "vuln": "`TP`(B 묶음은 `FINDING`)"}
SECOND = """# 두 번째 검토 (먼저 읽는다)

다른 검토자가 이미 본 묶음이다. **그 답은 보여 주지 않는다.** 답 파일(`answers_*.json`)을 찾아 열지 않는다 — 보면 같은 실수를 반복한다.
취약하다는 답을 받은 것과 문제없다는 답을 받은 것이 섞여 있다.

묶음에 적힌 `할 일` 대신 **아래 네 가지를 순서대로** 하고 `steps` 의 1~4 에 적는다. 묶음에 붙은 코드·문·안내 카드는 그대로 쓴다.
1. **공격 하나를 정한다.** 누가(로그인 안 한 사람 / 일반 회원 / 다른 조직 사람) 무엇을 보내서 무엇을 얻는가. 실제로 보낼 요청이나 값을 그대로 적는다. 가장 그럴듯한 것 하나면 된다.
2. **그것을 막을 수 있는 줄을 전부 적는다.** 문의 규칙, 필터, 애너테이션, 본문의 비교, 값의 변환·허용 목록. `파일:줄` 로 적는다.
3. **하나씩 넣어 본다.** 2번의 줄마다 1번의 공격을 그대로 넣어 `걸림 / 안 걸림` 을 적는다. 메서드·경로·역할이 맞는가, 순서가 앞서는가, 조건이 거짓이면 지나가지 않는가, 응답만 만들고 계속 실행되지 않는가를 본다.
4. **남은 것으로 결론을 낸다.** 아래 세 칸을 채우고 표대로 정한다.

""" + JUDGED.format(**_SIDES) + "\n"
SETTLE = """# 합의 (먼저 읽는다)

두 검토자가 서로 모른 채 봤고 결론이 갈린 묶음이다. 묶음마다 `의견 1` 과 `의견 2` 가 붙어 있다. 어느 쪽이 맞는지는 아무도 모른다. 순서에는 뜻이 없다.
자세히 적었다고 맞는 것이 아니다. **도구가 열어 본 근거 줄**에 "없다" 고 적힌 줄은 근거로 치지 않는다.

묶음에 적힌 `할 일` 대신 아래를 순서대로 하고 `steps` 의 1~4 에 적는다.
1. **갈린 지점**을 한 문장으로 적는다. (예: "`SecurityConfig.java:21` 의 공개 규칙이 DELETE 에도 걸리는가")
2. 그 지점의 코드를 **직접 읽고** 사실을 적는다(`파일:줄`). 발췌에 없으면 파일을 연다.
3. 막는다고 한 줄마다 이 공격을 그대로 넣어 `걸림 / 안 걸림` 을 적는다. 메서드·경로·역할이 맞는가, 순서가 앞서는가, 정말 멈추는가.
4. 아래 세 칸을 채우고 표대로 결론을 낸다. 두 의견이 다 틀렸으면 네 결론을 적는다.

""" + JUDGED.format(**_SIDES) + "\n"
# 답에 적은 사실과 어긋나는 기각을 찾는 낱말: 이렇게 적어 놓고 문제없다고 하면 다시 본다
LEAKS = ("뚫림", "지나간다", "지나감", "통과한다", "검사 없음", "확인 없음", "막는 줄 없음", "막는 줄: 없음", "막는 것이 없", "건너뛴다", "안 걸림", "누구나 가능")


def clash(verdict: str, a: dict) -> str:
    """세 칸(attack · stop · need)에 적은 것과 결론이 표와 어긋나는 까닭. 맞거나 칸을 안 적었으면 빈 글"""
    aim, stop, need = (plain.text(a.get(k)).strip().strip("`") for k in ("attack", "stop", "need"))
    s = side(verdict)
    if aim.startswith("없음"):
        return "공격할 것이 없다고 적고 취약하다고 함" if s == "vuln" else ""
    if not stop:
        return ""
    passes, clean = stop.startswith("없"), not need or need.startswith("없")
    if s == "vuln" and not (passes and clean):
        return "없는 조건이 있어야 하는데 취약하다고 함" if passes else "멈추는 줄을 적고 취약하다고 함"
    return "멈추는 줄이 없다고 적고 기각함" if s == "safe" and passes and clean else ""


def needs_second(ref: dict, verdict: str, words: str, cs: list, off: str = "") -> str:
    """이 답을 한 번 더 따로 볼 이유. 빈 글이면 한 번으로 끝낸다. ref: 팩 index.json 의 그 묶음, cs: 근거로 든 줄을 열어 본 것, off: 세 칸과 결론이 어긋나는 까닭"""
    s = side(verdict)
    if not verdict:
        return "답이 없음"
    if off:
        return off
    if s == "vuln":
        return "취약하다고 함"
    if s == "open":
        return "모르겠다고 함"
    if ref.get("kind") == "B0" or set(ref.get("cats") or ()) & AUTH_CATS:
        return "인증·인가를 기각함"
    if ref.get("top"):
        return "1순위 후보를 기각함"
    if not any(c["ok"] and c["code"] for c in cs):
        return "근거 줄 없이 기각함"
    if any(w in words for w in LEAKS):
        return "적은 것과 결론이 어긋남"
    return ""


AUTH_CATS = {"AUTHZ", "AUTH", "IDOR", "STATE_SKIP", "MASS_ASSIGN", "BOLA", "BFLA", "ACCESS"}


def final(first: dict | None, second: dict | None, third: dict | None) -> tuple:
    """세 답 → (결론, 어떻게). 답은 {"verdict", "solid"}: solid = 근거로 든 줄이 실제로 있음.
    셋이 다 보면 둘이 같은 쪽이고 그 근거가 실제로 있어야 결론이다. 아니면 판단 보류로 남기고 사람에게 넘긴다"""
    a, b = first, second
    if not a and not b:
        return "UNSURE", "open"
    if not a or not b:
        x = a or b
        return x["verdict"], "once"
    if side(a["verdict"]) == side(b["verdict"]):
        same = a["verdict"] if a["verdict"] == b["verdict"] else "LIKELY" if side(a["verdict"]) == "vuln" else a["verdict"]
        return same, "independent"
    if not third:
        return "UNSURE", "open"
    s = side(third["verdict"])
    if s == "open" or not third["solid"]:
        return "UNSURE", "open"
    return third["verdict"], "judge"
