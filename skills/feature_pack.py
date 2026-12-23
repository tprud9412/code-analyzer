"""남용 검토 자료 만들기 — 로그인·발송·쿠폰·잔액처럼 **반복·동시 요청으로 남용될 수 있는 기능**을 전부 모아 AI 가 제한을 확인하게 한다.

  python skills/feature_pack.py <소스 폴더> --analysis <분석기 결과 폴더> --out <자료 폴더> [--top 40] [--batch-lines 700]

review_pack.py 와 따로 만든다: 그쪽 예산을 쓰면 다른 취약점의 정답을 밀어낸다 (docs/HANDOFF.md §38).
입력은 분석기가 만든 ai/features.json (analyzer/code/features.py). 이것은 취약점 목록이 아니라 **확인할 기능의 목록**이다.
제한은 기능 코드가 아니라 라우트 설정·미들웨어·설정 파일에 있는 일이 많다 → 저장소 전체에서 제한으로 보이는 줄을 모아 맨 앞에 싣는다.
--top: 저장소마다 싣는 기능 수. 넣지 못한 것은 화면과 index.json 에 개수로 남긴다.
"""
from __future__ import annotations

import io
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import review_pack as RP  # noqa: E402

LIMIT = ("ratelimit", "rate_limit", "rate-limit", "throttl", "limiter", "limit_req", "bucket4j", "slowdown", "toomanyrequests", "too_many_requests",
         "captcha", "turnstile", "lockout", "locked_until", "lockeduntil", "max_attempts", "maxattempts", "login_attempt", "loginattempt", "failed_login",
         "failedlogin", "failed_attempt", "failedattempt", "bruteforce", "brute_force", "brute-force", "axes", "fail2ban", "cooldown", "tarpit")
LOCK = ("for update", "select_for_update", "with_for_update", "lockforupdate", "pessimistic", "optimisticlock", "@version", "redlock", "advisory_lock",
        "setnx", "synchronized", "idempoten", "on conflict", "uniqueconstraint", "unique_together", "->unique(", "unique=true", "unique index")
CONF_EXT = (".yml", ".yaml", ".conf", ".toml", ".xml", ".properties", ".php", ".py", ".go", ".java", ".kt", ".ts", ".js", ".rb", ".cs", ".sql", ".prisma")
SKIP_DIR = ("node_modules", "vendor", "dist", ".git", "locales", "lang", "i18n", "docs", "changelog")
MAX_LIMIT_LINES = 40

GUIDE = """# 남용 검토 사용법

여기 있는 함수는 **취약하다는 뜻이 아니다**. 여러 번·동시에 부르면 문제가 될 수 있는 일을 하는 함수를 모은 것이다. 함수마다 아래를 답한다.

1. **밖에서 부를 수 있는가** — 사용자가 보낸 요청으로 이 함수까지 오는가. 테스트·명령줄·관리 스크립트·클라이언트(남의 서버를 부르는 쪽) 코드면 `N/A`.
2. **종류별 확인**
   - `guess` (인증값 확인): 틀린 값을 계속 보내면 무엇이 막는가 — 실패 횟수 세기, 잠금, 요청 제한, 캡차. 비밀번호 변경의 현재 비밀번호 확인도 해당한다. 일회용 값이면 같은 값을 동시에 두 번 보내도 한 번만 통과하는가.
   - `send` (발송): 같은 수신자에게 연속으로 보내면 무엇이 막는가. 수신자를 요청이 정하는가.
   - `once` (한 번만·정해진 만큼만): 동시에 여러 요청이 오면 잔액·재고·한도 확인을 모두 통과하는가. 행 잠금, `WHERE 잔액 >= ?` 같은 조건부 갱신, 유일 조건이 있는가. **트랜잭션만으로는 막지 못한다.**
3. **"이 저장소에서 제한으로 보이는 줄" 을 먼저 읽는다.** 제한이 있다면 **이 기능에 걸려 있는지** 줄 번호로 확인한다. 다른 기능에만 걸려 있으면 없는 것이다. 설정 이름만 있고 켜져 있는지 모르면 `UNSURE`.

답은 JSON 배열 하나: `[{"id": "F01", "verdict": "MISSING|LIMITED|UNSURE|N/A", "line": "막는 줄 또는 없음을 확인한 줄 (파일:줄)", "reason": "한 문장"}]`
- `MISSING`: 밖에서 부를 수 있고, 막는 줄이 함수에도 목록에도 없다. `LIMITED`: 막는 줄을 짚을 수 있다.
"""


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
        spans = [(s, s + 11), (a, b)]
    else:
        spans = [(s, e)]
    return "\n   ...\n".join("\n".join(f"{i:>5}  {ls[i - 1][:200]}" for i in range(a, b + 1)) for a, b in spans)


def make(root: Path, analysis: Path, out: Path | None, top: int = 40, batch_lines: int = 700) -> dict:
    p = analysis / "ai" / "features.json"
    if not p.exists():
        sys.exit(f"{p} 가 없다 — 이 분석기 버전으로 다시 분석할 것")
    rows = json.loads(p.read_text(encoding="utf-8"))
    src = RP.Src(root)
    for r in rows:
        r["file"] = src.resolve(r["file"], r["repo"]) or r["file"]
    rows = [r for r in rows if src.lines(r["file"])]
    use, files = rows[:top], []
    for d, _dirs, names in __import__("os").walk(root):
        _dirs[:] = [x for x in _dirs if x.lower() not in SKIP_DIR and not x.startswith(".")]
        files += [(Path(d) / n).relative_to(root).as_posix() for n in names]
    files.sort()
    lim = limit_lines(src, files, LIMIT)
    lock = limit_lines(src, files, LOCK) if any(r["kind"] == "once" for r in use) else []
    head = ["## 이 저장소에서 제한으로 보이는 줄" + (f" ({len(lim)}줄 중 {MAX_LIMIT_LINES}줄)" if len(lim) > MAX_LIMIT_LINES else "")]
    head += [f"- `{f}:{n}` {t}" for f, n, t in lim[:MAX_LIMIT_LINES]] or ["- 없음 (요청 제한·잠금·캡차로 보이는 낱말이 저장소에 없다)"]
    if any(r["kind"] == "once" for r in use):
        head += ["", "## 잠금·유일 조건으로 보이는 줄"] + ([f"- `{f}:{n}` {t}" for f, n, t in lock[:MAX_LIMIT_LINES // 2]] or ["- 없음"])
    batches, cur, size = [], [], 0
    for i, r in enumerate(use, 1):
        r["id"] = f"F{i:02d}"
        ent = " · ".join(x for x in r["entries"] if x) or "정적으로 이어진 진입점 없음 (라우트 설정을 볼 것)"
        t = (f"### {r['id']} [{r['kind']}] {r['fn']} — {r['what']}\n`{r['file']}:{r['line']}` · 진입점: {ent}" +
             (f" · 근처에서 본 제한 낱말: `{r['limit']}`" if r["limit"] else "") +
             (" · 부르는 곳: " + ", ".join(r["callers"]) if r.get("callers") else "") + f"\n```\n{excerpt(src, r)}\n```\n")
        n = t.count("\n")
        if cur and size + n > batch_lines:
            batches.append(cur)
            cur, size = [], 0
        cur.append(t)
        size += n
    if cur:
        batches.append(cur)
    if out:
        out.mkdir(parents=True, exist_ok=True)
        for old in out.glob("features_[0-9][0-9].md"):
            old.unlink()
        for i, b in enumerate(batches, 1):
            io.open(out / f"features_{i:02d}.md", "w", encoding="utf-8", newline="\n").write(GUIDE + "\n" + "\n".join(head) + "\n\n" + "\n".join(b))
    ix = {"features": len(rows), "used": len(use), "left_out": len(rows) - len(use), "batches": len(batches), "limit_lines": len(lim),
          "items": [{k: r[k] for k in ("id", "kind", "fn", "file", "line", "limit")} for r in use]}
    if out:
        io.open(out / "index.json", "w", encoding="utf-8", newline="\n").write(json.dumps(ix, ensure_ascii=False, indent=1))
    return ix


def main() -> int:
    a = sys.argv[1:]
    if not a or a[0].startswith("-") or "--analysis" not in a or "--out" not in a:
        print(__doc__)
        return 0

    def opt(k, d):
        return a[a.index(k) + 1] if k in a and a.index(k) + 1 < len(a) else d

    ix = make(Path(a[0]), Path(opt("--analysis", "")), Path(opt("--out", "")), int(opt("--top", 40)), int(opt("--batch-lines", 700)))
    print(f"기능 {ix['features']}개 중 {ix['used']}개 · 파일 {ix['batches']}개(features_NN.md) · 넣지 못한 것 {ix['left_out']} · 제한으로 보이는 줄 {ix['limit_lines']}")
    return 0


if __name__ == "__main__":
    for _st in (sys.stdout, sys.stderr):
        if hasattr(_st, "reconfigure"):
            _st.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
