"""AI 답을 한 번 더 따로 받아 맞춰 보고, 갈린 것은 합의로 정한다. 단계마다 같은 명령을 한 번씩 부른다 — 어디까지 했는지는 폴더의 파일로 안다.

  python skills/cross_check.py <팩 폴더> [--again p1|all|vuln] [--batch-lines 700] [--skip-missing]

  1. 첫 검토       AI 가 batch_NN.md 를 보고 answers_NN.json 을 쓴다 (review_pack.py · feature_pack.py 로 만든 팩)
  2. 이 명령  →    second/batch_NN.md  첫 답을 보여 주지 않고 다시 묻는다. 앞을 보지 않은 새 AI 가 second/answers_NN.json 을 쓴다
                   첫 검토가 `extra` 에 따로 적은 다른 위험(X001 …)도 여기서 하나씩 묻는다. 두 번째 검토도 맞다고 한 것만 남는다
  3. 이 명령  →    settle/batch_NN.md  결론이 갈린 것만, 두 의견과 도구가 열어 본 근거 줄을 붙여 묻는다. 새 AI 가 settle/answers_NN.json 을 쓴다
  4. 이 명령  →    final.json          묶음마다 결론 하나와 그렇게 정한 과정. 대시보드는 이것을 읽는다

끝났으면 0, AI 가 할 일이 남았으면 3 을 돌려주고 무엇을 줘야 하는지 적는다.

무엇을 다시 보나 (--again p1, 기본값): 취약하다고 한 것, 모르겠다고 한 것, 인증·인가와 1순위 후보를 기각한 것, 근거 줄이 없거나 적은 것과 결론이 어긋나는 기각.
  나머지 기각은 한 번으로 끝낸다. all 은 전부, vuln 은 취약·모름만 다시 본다.
기각도 합의가 있어야 한다: 하나가 기각했다고 버리지 않고, 하나가 취약하다고 했다고 올리지도 않는다. 근거로 든 줄이 코드에 없으면 근거로 치지 않는다.
"""
from __future__ import annotations

import io
import json
import os
import re
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parent.parent)]

import review_pack as RP  # noqa: E402
from app_questions import APP  # noqa: E402
from analyzer.review import plain, sessions, settle  # noqa: E402

WORDS = {"A": ("TP", "FP", "UNSURE"), "B": ("FINDING", "OK", "UNSURE")}          # 그 밖(기능 점검)은 MISSING · LIMITED · UNSURE
# 기능 점검 자료는 결론을 적는 낱말이 다르다: 함께 쓰는 안내의 낱말을 그 자료의 것으로 바꾼다
SAYS = (("`FP`(B 묶음은 `OK`)", "`LIMITED`"), ("`TP`(B 묶음은 `FINDING`)", "`MISSING`"), ("| 없음 | (보지 않는다) | (보지 않는다) | `LIMITED` |", "| 없음 | (보지 않는다) | (보지 않는다) | `N/A` |"))
WHO = ("누가(로그인 안 한 사람 / 일반 회원 / 다른 조직 사람)", "누가(같은 기기의 다른 앱 / 링크를 보낸 사람 / 같은 와이파이의 사람 / 기기를 손에 넣은 사람 / 앱을 풀어 본 사람)")
STEPS = {
    "second": """## 할 일 (번호 순서대로, `steps` 의 1~4 에 답을 적는다)
1. 공격 하나: 누가, 무엇을 보내서, 무엇을 얻는가. 보낼 요청이나 값을 그대로 적는다.
2. 그것을 막을 수 있는 줄 전부 (`파일:줄`).
3. 2번의 줄마다 1번의 공격을 넣어 `걸림 / 안 걸림`. 메서드·경로·역할이 맞는가, 순서가 앞서는가, 조건이 거짓이면 지나가는가, 정말 멈추는가.
4. 세 칸(`attack` · `stop` · `need`)을 채우고 맨 위의 표대로 결론: 멈추면 `{safe}`, 지나가면 `{vuln}`, 저장소에 없는 것이 정하면 `UNSURE`.{none}""",
    "settle": """## 할 일 (번호 순서대로, `steps` 의 1~4 에 답을 적는다)
1. 두 의견이 갈린 지점 한 문장.
2. 그 지점의 코드를 직접 읽고 사실을 적는다 (`파일:줄`).
3. 막는다고 한 줄마다 공격을 넣어 `걸림 / 안 걸림`.
4. 세 칸(`attack` · `stop` · `need`)을 채우고 맨 위의 표대로 결론: 멈추면 `{safe}`, 지나가면 `{vuln}`, 저장소에 없는 것이 정하면 `UNSURE`.{none}""",
    "doors": """## 할 일 (번호 순서대로, `steps` 의 1~4 에 답을 적는다)
두 의견 모두 뚫린다고 했지만 **지나가는 주소가 다르다**. 위 `한쪽만 적은 주소` 를 하나씩 정한다.
1. 주소마다 그 요청이 지나는 문의 줄을 바깥부터 대 본다: `메서드 주소 · 처음 맞는 줄(파일:줄) · 지나감/멈춤`.
2. 지나간 주소는 처리 코드를 열어 스스로 막는 줄이 있는지 적는다(`파일:줄`). 없으면 "없음".
3. 누구나 써도 되는 기능(로그인, 가입, 상태 확인, 공개 목록)인지 적는다.
4. `{vuln}` — `finding.locations` 에 **정말 지나가고 막혀야 하는 주소만** 하나씩 적는다(둘 다 적은 주소도 맞으면 넣는다. `what` 에 `메서드 주소 — 누가 지나가는가`). 하나도 없으면 `{safe}` 와 막는 줄.""",
}
ANSWER = """## 답 — 이 폴더에 `answers_NN.json` (NN = 받은 batch 번호). 묶음마다 한 항목, 빠짐없이.

```json
{"model": "너의 모델 이름",
 "packets": [
  {"packet": "P001", "steps": {"1": "…", "2": "SecurityConfig.java:21, OrderController.java:15", "3": "…", "4": "…"},
   "attack": "누가 무엇을 보내 무엇을 얻는가", "stop": "OrderController.java:15", "need": "없음", "verdict": "…", "keys": {"후보 key": "TP"},
   "finding": {"summary": "쉬운 말 두세 문장", "file": "…", "line": 280, "category": "AUTHZ", "why": "자세한 설명",
               "locations": [{"file": "…", "line": 280, "what": "그 자리가 하는 일"}], "access": {"menu": "", "url": "", "action": ""}, "request": "DELETE /… HTTP/1.1\\nHost: {{HOST}}\\n…"}}
]}
```

`verdict` 에는 묶음 끝의 `할 일` 4번에 적힌 낱말 하나만 적는다. `판정할 후보 key` 가 있으면 `keys` 에 후보마다 결론을 적는다(하나라도 취약하면 `verdict` 도 취약이다). `finding` 은 문제가 있을 때만 쓴다. 줄 번호는 `파일:줄` 꼴로 적는다 — 도구가 열어 보고, 없는 줄이면 근거로 치지 않는다.
웹 검색·git 기록 조회는 하지 않는다. 아무것도 수정·실행하지 않는다. 저장소 전체를 훑지 않는다 — 필요한 파일만 연다.

"""


def words_of(ref: dict) -> tuple:
    k = str(ref.get("kind") or "")
    return WORDS["A"] if k == "A" else WORDS["B"] if k[:1] == "B" else ("MISSING", "LIMITED", "UNSURE")


def read_json(p: Path) -> dict:
    try:
        d = sessions.parse(p.read_text(encoding="utf-8", errors="replace"))
        return d if isinstance(d, dict) else {"packets": d}
    except (OSError, ValueError):
        return {}


class Pack:
    def __init__(self, folder: Path, root: Path | None = None):
        self.dir, self.ix = folder, read_json(folder / "index.json")
        self.refs = {x["id"]: x for x in (self.ix.get("packets") or []) + (self.ix.get("items") or [])}
        self.src = RP.Src(root or Path(self.ix.get("source") or "."))
        self.text, self.head, self._files = {}, {}, {}
        p = folder / "packets.jsonl"
        for row in io.open(p, encoding="utf-8") if p.exists() else ():
            d = json.loads(row)
            if d.get("id"):
                self.text[d["id"]] = (d.get("group", ""), d["text"])
            else:
                self.head[d["group"]] = d["head"]
        self.errors: list = []
        self.asides = {x["ref"]["id"]: x for x in read_json(folder / "second" / "asides.json").get("packets") or []}          # 첫 검토가 따로 적은 다른 위험
        for i, x in self.asides.items():
            self.refs[i], self.text[i] = x["ref"], ("A", x["text"])

    def set_asides(self, rows: list) -> None:
        for x in rows:
            self.asides[x["ref"]["id"]], self.refs[x["ref"]["id"]], self.text[x["ref"]["id"]] = x, x["ref"], ("A", x["text"])

    def lines_of(self, f: str, ref: dict | None = None) -> list:
        at = self.path_of(f, ref)
        return self.src.lines(at) if at else []

    def path_of(self, f: str, ref: dict | None = None) -> str:
        """답에 적힌 파일 → 저장소의 파일. 이름이나 경로 뒷부분만 적었으면 묶음에 나온 파일에서, 없으면 저장소에서 가장 가까운 폴더의 것을 찾는다. 어느 것인지 정할 수 없으면 빈 글"""
        f, ref = f.replace("\\", "/").lstrip("./"), ref or {}
        if (self.src.root / f).is_file():
            return f
        home = str(ref.get("file") or "").split("/")
        for pool in (self._shown(str(ref.get("id") or "")), self._names()):
            hits = [x for x in pool if x == f or x.endswith("/" + f)]
            near = [len(os.path.commonprefix([x.split("/"), home])) for x in hits]
            if hits and (len(hits) == 1 or near.count(max(near)) == 1):
                return hits[near.index(max(near))]
        return self.src.resolve(f)

    def _shown(self, pid: str) -> list:
        """이 묶음의 글에 나온 파일"""
        if pid not in self._files:
            toks = self.text.get(pid, ("", ""))[1].split("`")[1::2]
            self._files[pid] = [x for x in dict.fromkeys(t.split(":")[0] for t in toks if "." in t and " " not in t and "\n" not in t) if (self.src.root / x).is_file()]
        return self._files[pid]

    def _names(self) -> list:
        if not hasattr(self, "_all"):
            self._all = RP.all_files(self.src.root)
        return self._all

    def answers(self, sub: str = "") -> dict:
        """폴더에 쓰인 답 → {묶음 id: 정리한 답}"""
        out: dict = {}
        for p in sessions._files(self.dir / sub if sub else self.dir):
            try:
                d = sessions.parse(p.read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError) as e:
                self.errors.append(f"{sub + '/' if sub else ''}{p.name}: 읽지 못함 ({str(e)[:100]}) — 올바른 JSON 으로 고쳐 쓴다")
                continue
            for a in sessions._rows(d):
                pid = str((a or {}).get("packet") or (a or {}).get("id") or "") if isinstance(a, dict) else ""
                if pid in self.refs and a.get("verdict"):
                    out[pid] = self.take(a, self.refs[pid], str(d.get("model") or "") if isinstance(d, dict) else "")
        return out

    def take(self, a: dict, ref: dict, model: str) -> dict:
        f = a.get("finding") if isinstance(a.get("finding"), dict) else {}
        x = sessions.norm(a, ref)
        st = a.get("steps")
        said = "\n".join(f"{k}) {plain.text(v)}" for k, v in st.items()) if isinstance(st, dict) else plain.text(st)
        why = "\n".join(plain.text(y) for y in (f.get("why"), a.get("why"), a.get("reason"), f.get("input"), a.get("attack")) if y)
        refs = settle.cited(said + "\n" + why + "\n" + plain.text(a.get("line")), str(ref.get("file") or ""))
        refs += [(p["file"], p["line"]) for p in x.get("locations") or [] if p.get("line")]
        if f.get("file") and plain.num(f.get("line")):
            refs.insert(0, (str(f["file"]), plain.num(f["line"])))
        cs = settle.checked(list(dict.fromkeys(refs)), lambda f: self.lines_of(f, ref))
        return {"verdict": x["verdict"], "word": x["answer"], "clash": settle.clash(x["verdict"], a), "keys": sorted(x["keys"]) if x["others"] else [], "said": said, "why": why, "lines": cs, "solid": any(c["ok"] and c["code"] for c in cs), "model": model, "raw": a,
                "say": x.get("summary") or why[:400] or said[-400:], "open": settle.opened(a, ref["entries"]) if ref.get("entries") else {}}

    def write(self, sub: str, ids: list, batch_lines: int, extra=lambda i: "", step=lambda i: "") -> int:
        """묶음들을 batch_NN.md 로 나눠 쓴다 → 개수. 기능 점검 자료는 종류마다 앞머리(저장소의 제한 줄, 묻는 것)가 달라 따로 나눈다"""
        d = self.dir / sub
        d.mkdir(exist_ok=True)
        for old in [*d.glob("batch_[0-9][0-9].md"), *d.glob("answers_*.json")]:
            old.unlink()
        guide = (settle.SECOND if sub == "second" else settle.SETTLE) + ANSWER + plain.RULES
        app = any(x.get("kind") in APP for x in self.refs.values())
        idx = RP.L.load() if any(x.get("types") for x in self.refs.values()) else {}
        for a, b in (SAYS if self.ix.get("kinds") else ()) + ((WHO,) if app else ()):
            guide = guide.replace(a, b)
        guide += plain.APP_RULES if app else ""
        out, cur, size, was, mine = [], [], 0, None, []
        for i in ids:
            group, text = self.text[i]
            kind = group if group in self.head else ""
            vuln, safe, _u = words_of(self.refs[i])
            none = " 공격할 것이 아예 없으면(앱에 없는 기능, 쓰이지 않는 코드) `N/A`." if safe == "LIMITED" else ""
            keys = self.refs[i].get("keys") or []
            body = (text.split("\n## 할 일", 1)[0].rstrip() + ("\n\n" + extra(i) if extra(i) else "") + "\n\n" + STEPS[step(i) or sub].format(vuln=vuln, safe=safe, none=none)
                    + ("\n판정할 후보 key: " + ", ".join(f"`{k}`" for k in keys) if keys else "") + "\n")
            n = body.count("\n")
            if cur and (size + n > batch_lines or kind != was):
                out.append((was, cur, mine))
                cur, size, mine = [], 0, []
            cur.append(body)
            mine.append(self.refs[i])
            size, was = size + n, kind
        if cur:
            out.append((was, cur, mine))
        for n, (kind, bodies, refs) in enumerate(out, 1):
            top = re.sub(r"\n답은 이 폴더의 `answers_[^#]*", "\n", self.head.get(kind, ""))          # 첫 검토의 답 쓰는 법은 뺀다 (여기의 것과 다르다)
            io.open(d / f"batch_{n:02d}.md", "w", encoding="utf-8", newline="\n").write(
                guide + (f"\n---\n\n아래는 이 종류의 묶음을 볼 때 쓰는 자료다. 묻는 것은 참고만 하고, 답은 위에 적힌 방법으로 한다.\n\n{top}\n" if top else "")
                + (f"\n---\n\n{cards}" if (cards := RP.front(idx, refs, False) if idx else "") else "") + "\n---\n\n" + "\n---\n\n".join(bodies))
        return len(out)


def again(pack: Pack, first: dict, how: str) -> dict:
    """묶음 id → 다시 볼 이유"""
    out = {}
    for i, ref in pack.refs.items():
        a = first.get(i)
        if ref.get("aside"):
            out[i] = "따로 적은 다른 위험"
            continue
        why = settle.needs_second(ref, a["verdict"] if a else "", (a["said"] + "\n" + a["why"]) if a else "", a["lines"] if a else [], a["clash"] if a else "")
        if ref.get("list") and a:                             # 여러 줄을 한꺼번에 고르는 목록은 줄마다 결론이 달라 맞춰 볼 수 없다
            continue
        if how == "vuln" and a and settle.side(a["verdict"]) == "safe":
            continue
        if why or how == "all":
            out[i] = why or "전부 다시 봄"
    return out


def asides(pack: Pack, one: dict, most: int = 40) -> tuple:
    """첫 검토가 `extra` 에 적은 다른 위험 → (따로 물을 묶음, 묻지 않는 것의 개수). 없는 줄을 적었거나, 같은 자리를 이미 그 분류로 묻는 묶음이 있거나, 여럿이 같은 자리를 적었으면 뺀다"""
    rows, seen, skipped = [], [], 0
    for i, a in one.items():
        for x in a["raw"].get("extra") if isinstance(a["raw"].get("extra"), list) else ():
            if not isinstance(x, dict) or not x.get("file"):
                continue
            f, n, cat = pack.path_of(str(x["file"]), pack.refs[i]), plain.num(x.get("line")), plain.text(x.get("category")).strip().upper()[:20]
            ok, code = settle.look(pack.src.lines(f), n) if f else (False, "")
            asked = any(r.get("file") == f and (r.get("start") or 0) <= n <= (r.get("end") or 0) and cat in (r.get("cats") or ()) for r in pack.refs.values())
            if not (ok and code and cat) or asked or any(f == g and cat == c and abs(n - m) <= 3 for g, m, c in seen):
                skipped += 1
                continue
            seen.append((f, n, cat))
            rows.append({"file": f, "line": n, "cat": cat, "what": plain.text(x.get("what")), "from": i, "model": a["model"]})
    rows.sort(key=lambda x: (x["file"], x["line"], x["cat"]))
    idx, out = RP.L.load() if rows else {}, []
    for n, x in enumerate(rows[:most], 1):
        ref, text = RP.aside(pack.src, idx, f"X{n:03d}", x)
        out.append({"ref": ref, "text": text, "model": x["model"], "first": {"packet": ref["id"], "verdict": "TP", "steps": {"1": x["what"]}, "finding": {"file": x["file"], "line": x["line"], "category": x["cat"], "why": x["what"]}}})
    return out, skipped + max(0, len(rows) - most)


def pending(pack: Pack, sub: str, got: dict) -> list:
    """아직 답이 없는 batch 파일"""
    d = pack.dir / sub if sub else pack.dir
    ix = read_json(d / "index.json") if sub else pack.ix
    if sub:
        by = {}
        for i, b in (ix.get("batch_of") or {}).items():
            by.setdefault(b, []).append(i)
        return [f"{sub}/batch_{b:02d}.md" for b, ids in sorted(by.items()) if not any(i in got for i in ids)]
    if pack.ix.get("files"):                                  # 기능 점검: 파일 이름이 종류마다 다르다
        by = {}
        for i, x in pack.refs.items():
            by.setdefault(x["kind"], []).append(i)
        return [f for f in pack.ix["files"] if not any(i in got for i in by.get(f.split("_")[1], []))]
    by = {}
    for i, x in pack.refs.items():
        if not x.get("aside"):
            by.setdefault(x.get("batch"), []).append(i)
    return [f"batch_{b:02d}.md" for b, ids in sorted(by.items()) if not any(i in got for i in ids)]


def start(pack: Pack, sub: str, why: dict, batch_lines: int, extra=lambda i: "", step=lambda i: "") -> list:
    """다음 단계의 자료를 만든다"""
    ids = [i for i in pack.refs if i in why and i in pack.text]
    n = pack.write(sub, ids, batch_lines, extra, step)
    at, b = {}, 0
    for b in range(1, n + 1):
        t = (pack.dir / sub / f"batch_{b:02d}.md").read_text(encoding="utf-8")
        for i in ids:
            if f"# {i} " in t:
                at[i] = b
    io.open(pack.dir / sub / "index.json", "w", encoding="utf-8", newline="\n").write(json.dumps({"why": why, "batch_of": at, "batches": n}, ensure_ascii=False, indent=1))
    return [f"{sub}/batch_{b:02d}.md" for b in range(1, n + 1)]


def views(pack: Pack, i: str, one: dict, two: dict) -> str:
    """갈린 두 의견. 앞뒤 순서는 묶음 번호로 섞는다 — 늘 첫 답이 앞에 오면 그쪽을 따르는 버릇이 생긴다"""
    x, y = (one, two) if sum(map(ord, i)) % 2 else (two, one)
    out = "## 갈린 두 의견\n\n" + "\n\n".join(settle.opinion(t, v["word"], (v["said"] + "\n" + v["why"]).strip(), v["lines"]) for t, v in (("의견 1", x), ("의견 2", y)))
    if parted(one, two):
        both, lone, _yes = settle.doors(x["open"], y["open"])
        at = {**y["open"], **x["open"]}
        out += ("\n\n**둘 다 적은 주소**: " + (", ".join(f"`{k}`" for k in both) or "없음") + "\n\n**한쪽만 적은 주소** (하나씩 정한다):\n"
                + "\n".join(f"- `{k}` · `{at[k]['file']}:{at[k]['line']}` — 의견 {1 if k in x['open'] else 2} 만" for k in lone))
    return out


def parted(a: dict, b: dict) -> bool:
    """문 점검: 둘 다 뚫린다고 했지만 지나가는 주소가 다르다"""
    return settle.side(a["verdict"]) == settle.side(b["verdict"]) == "vuln" and set(a["open"]) != set(b["open"]) and bool(a["open"] or b["open"])


def crossed(a: dict, b: dict) -> bool:
    """후보가 여럿인 묶음: 둘 다 취약하다고 했지만 가리킨 후보가 하나도 겹치지 않는다"""
    return settle.side(a["verdict"]) == settle.side(b["verdict"]) == "vuln" and bool(a["keys"] and b["keys"]) and not set(a["keys"]) & set(b["keys"])


def by_address(a: dict, b: dict, c: dict | None) -> tuple:
    """주소마다 합의 → (결론, 어떻게, 남은 주소의 자리, 과정 한 줄)"""
    both, lone, yes = settle.doors(a["open"], b["open"], c["open"] if c else None)
    at = {**b["open"], **a["open"], **(c["open"] if c else {})}
    keep = both + yes
    note = f"두 검토가 함께 적은 주소 {len(both)}개. 한쪽만 적은 {len(lone)}개" + (
        f" 가운데 {len(yes)}개가 정말 지나간다" + (": " + ", ".join(yes) if yes else "") if c else "는 아직 확인하지 않았다: " + ", ".join(lone))
    if keep:
        return "CONFIRMED", "judge" if c else "independent", [at[k] for k in keep], note
    if c and settle.side(c["verdict"]) == "safe" and c["solid"]:
        return c["verdict"], "judge", [], note
    return "UNSURE", "open", [], note


def joined(rows: list) -> dict:
    """같은 결론을 낸 답들을 하나로 (맨 앞 = 가장 나중에 확인한 답). 앞의 답이 적지 않은 칸 — 쉬운 요약, 위치, 들어가는 길, 요청 — 만 다른 답에서 채운다"""
    a = dict(rows[0]["raw"])
    nested = any(isinstance(x["raw"].get("finding"), dict) for x in rows)
    f = dict(a["finding"]) if isinstance(a.get("finding"), dict) else {}
    to = f if nested else a
    for x in rows[1:]:
        y = {**x["raw"], **(x["raw"]["finding"] if isinstance(x["raw"].get("finding"), dict) else {})}
        for k in ("summary", "locations", "access", "request", "why", "category", "file", "line", "input", "attack"):
            if y.get(k) and not to.get(k) and not a.get(k):
                to[k] = y[k]
        if y.get("keys") and not a.get("keys"):
            a["keys"] = y["keys"]
    return {**a, "finding": f} if f else a


def finish(pack: Pack, one: dict, two: dict, three: dict) -> dict:
    rows, count, kept = [], {}, 0
    for i, ref in pack.refs.items():
        a, b, c = one.get(i), two.get(i), three.get(i)
        if not a and not b:
            continue
        if ref.get("aside"):                                  # 따로 적은 위험은 첫 답을 모르고 본 사람도 맞다고 할 때만 남는다
            if not b or settle.side(b["verdict"]) != "vuln" or b["clash"]:
                continue
            kept += 1
        v, how = settle.final(a, b, c)
        spots, note = None, ""
        if a and b and parted(a, b):
            v, how, spots, note = by_address(a, b, c)
        s = settle.side(v)
        same = [x for x in (c, b, a) if x and settle.side(x["verdict"]) == s] or [x for x in (c, b, a) if x]
        best = same[0]
        vuln, safe, unsure = words_of(ref)
        talk = [{"step": t, "a": {"verdict": x["verdict"], "say": x["say"][:400], "model": x["model"]}} for t, x in (("첫 번째 검토", a), ("두 번째 검토 (첫 답을 모른 채)", b), ("합의 (두 근거를 코드로 확인)", c)) if x]
        row = joined(same)
        if spots is not None:
            talk.append({"step": "주소마다 맞춤", "a": {"verdict": v, "say": note[:600], "model": ""}})
            row = {**row, "finding": {**(row.get("finding") or {}), "locations": spots}} if spots else row
        row.pop("extra", None)                                # 따로 물었다
        rows.append({**row, "packet": i, "verdict": vuln if s == "vuln" else unsure if s == "open" else best["word"] if settle.side(best["verdict"]) == "safe" else safe, "how": how, "talk": talk})
        count[how] = count.get(how, 0) + 1
    models = list(dict.fromkeys(x["model"] for d in (one, two, three) for x in d.values() if x["model"]))
    res = {"model": " · ".join(models), "how": count, "asides": {"asked": len(pack.asides), "kept": kept}, "packets": rows}
    io.open(pack.dir / "final.json", "w", encoding="utf-8", newline="\n").write(json.dumps(res, ensure_ascii=False, indent=1))
    return res


def run(folder: Path, how: str = "p1", batch_lines: int = 700, skip: bool = False, say=print) -> int:
    pack = Pack(folder)
    if not pack.refs:
        say(f"{folder / 'index.json'} 이 없거나 팩이 아니다")
        return 2
    if not pack.text:
        say("packets.jsonl 이 없다 — 이 버전의 review_pack.py · feature_pack.py 로 팩을 다시 만든다")
        return 2

    def todo(step: str, files: list) -> int:
        for e in pack.errors:
            say("  ! " + e)
        say(f"[{step}] AI 에게 줄 파일 {len(files)}개: " + ", ".join(files))
        say("파일 하나에 AI 하나. 앞 단계를 하지 않은 새 AI 에게 준다. 다 쓰면 이 명령을 다시 부른다.")
        return 3
    one = pack.answers()
    one |= {i: pack.take(x["first"], x["ref"], x["model"]) for i, x in pack.asides.items()}
    left = pending(pack, "", one)
    if (left or pack.errors) and not skip:
        return todo("1/3 첫 검토", left or sorted({e.split(":")[0] for e in pack.errors}))
    if not (pack.dir / "second" / "index.json").exists():
        more, skipped = asides(pack, one)
        pack.set_asides(more)
        why = again(pack, one, how)
        n: dict = {}
        for w in why.values():
            n[w] = n.get(w, 0) + 1
        say(f"묶음 {len(pack.refs) - len(more)}개 중 {len(why) - len(more)}개를 다시 묻는다: " + (" · ".join(f"{k} {v}" for k, v in sorted(n.items(), key=lambda x: -x[1])) or "없음"))
        if skipped:
            say(f"  따로 적은 다른 위험 가운데 {skipped}개는 묻지 않는다 (없는 줄이거나 이미 묻는 자리)")
        if why:
            files = start(pack, "second", why, batch_lines)
            io.open(pack.dir / "second" / "asides.json", "w", encoding="utf-8", newline="\n").write(json.dumps({"packets": more}, ensure_ascii=False, indent=1))
            return todo("2/3 두 번째 검토", files)
    two = pack.answers("second")
    left = pending(pack, "second", two) if (pack.dir / "second" / "index.json").exists() else []
    if (left or pack.errors) and not skip:
        return todo("2/3 두 번째 검토", left or sorted({e.split(":")[0] for e in pack.errors}))
    split = {i: "지나가는 주소가 다름" if parted(one[i], two[i]) else "결론이 갈림" for i in two if i in one and i not in pack.asides and (settle.side(one[i]["verdict"]) != settle.side(two[i]["verdict"]) or parted(one[i], two[i]) or crossed(one[i], two[i]))}
    if split and not (pack.dir / "settle" / "index.json").exists():
        far = sum(w == "지나가는 주소가 다름" for w in split.values())
        say(f"두 번 본 {len(two)}개 중 {len(split)}개가 갈렸다" + (f" (그중 {far}개는 뚫린다는 데는 같고 지나가는 주소가 다르다)" if far else ""))
        return todo("3/3 합의", start(pack, "settle", split, batch_lines, lambda i: views(pack, i, one[i], two[i]), lambda i: "doors" if parted(one[i], two[i]) else ""))
    three = pack.answers("settle") if split else {}
    left = pending(pack, "settle", three) if split else []
    if (left or pack.errors) and not skip:
        return todo("3/3 합의", left or sorted({e.split(":")[0] for e in pack.errors}))
    res = finish(pack, one, two, three)
    v: dict = {}
    for r in res["packets"]:
        v[r["verdict"]] = v.get(r["verdict"], 0) + 1
    say(f"끝. 묶음 {len(res['packets'])}개 결론: " + " · ".join(f"{k} {n}" for k, n in v.items()))
    say("  " + " · ".join(f"{settle.HOW[k]} {n}" for k, n in res["how"].items()))
    if pack.asides:
        say(f"  첫 검토가 따로 적은 다른 위험 {len(pack.asides)}개를 다시 물어 {res['asides']['kept']}개가 맞았다")
    gone = [i for i in pack.refs if i not in {r["packet"] for r in res["packets"]} and i not in pack.asides]
    if gone:
        say(f"  답을 받지 못한 묶음 {len(gone)}개: " + ", ".join(gone[:20]))
    say(f"  {pack.dir / 'final.json'} — 대시보드 'AI 분석 기록' 에 나타난다")
    return 0


def main() -> int:
    a = sys.argv[1:]
    if not a or a[0].startswith("-"):
        print(__doc__)
        return 0

    def opt(k, d):
        return a[a.index(k) + 1] if k in a and a.index(k) + 1 < len(a) else d
    return run(Path(a[0]), opt("--again", "p1"), int(opt("--batch-lines", 700)), "--skip-missing" in a)


if __name__ == "__main__":
    for _st in (sys.stdout, sys.stderr):
        if hasattr(_st, "reconfigure"):
            _st.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
