"""접근통제(IDOR/인가 누락/인증 우회) 실제 CVE 벤치마크 채점기.

사용:
  python -I eval_authz.py --truth authz_truth.json --pre <pre 분석 출력 폴더> [--post <post 분석 출력 폴더>] [--json out.json]

입력 스키마 (analyzer/code/report.py, candidates.py, logic.py 확인):
  <out>/candidates.json : [{type, cat, priority, score, repo, file, line, fn, entry{method,path,file,line,...},
                            flags[], facts{baseline, ...}, evidence[{file,line,...}]}]
      접근통제 관련 type : AUTHZ (IDOR 는 별도 type 이 아니라 AUTHZ 의 flag '(IDOR 후보)'), MASS_ASSIGN,
                           CLIENT_STATE / STATE_SKIP / STATE_FLOW (cat=STATE), INJECTION 중 cat=AUTH (JWT/세션/쿠키 sink)
  <out>/findings.json   : [{sink{repo,file,line,cat,...}, fn_label, verdict, ...}]  → sink.cat == 'AUTH' 만 사용
  candidate repo 는 'grp/<CVE>' 형식 (분석 root = authz/pre 또는 authz/post)

판정:
  hit(후보, 정답 CVE) = 후보 파일이 정답 파일과 같고
        (a) 후보 줄(또는 entry 줄)이 정답 함수 범위 안  또는  (b) 후보 함수 이름이 정답 함수 이름과 같음
        또는 (c) 후보 줄이 변경 hunk 범위 ±10줄 안
  TP(CVE)          : pre 에서 hit 하는 접근통제 후보가 있음
      strict       : baseline(특이 근거 없음) 이 아닌 후보만 인정 (AUTHZ 의 facts.baseline == False, 나머지 type 은 모두 인정)
      loose        : baseline AUTHZ 도 인정 (진입점 전수 패킷이 해당 라우트를 포함했는지)
  fixed-but-still-flagged : post 의 대응 위치(post 함수 범위/post hunk ±10)에 같은 기준의 후보가 여전히 있음
  precision proxy  : pre 의 접근통제 후보 중 정답 파일에 있는 비율 (+ 정답 함수/hunk 에 맞는 비율)
"""
from __future__ import annotations

import argparse
import json
import re
from collections import defaultdict
from pathlib import Path

AC_TYPES = {"AUTHZ", "MASS_ASSIGN", "CLIENT_STATE", "STATE_SKIP", "STATE_FLOW"}
AC_INJ_CATS = {"AUTH", "TRUST", "CONFIG", "PROTO", "CMDI", "CODE", "SSTI", "HEADER", "SSRF", "REQ_PATH", "SQLI", "NOSQLI",
               "LDAP", "XPATH", "XSS"}
REL = {"A": {"AUTH", "TRUST", "AC"}, "B": {"PROTO", "CMDI", "CODE", "SSTI", "HEADER", "SSRF", "REQ_PATH"},
       "C": {"SQLI", "NOSQLI", "CMDI", "CODE", "SSTI", "LDAP", "XPATH", "XSS"}}
WIN = 10
CVE_RE = re.compile(r"(CVE-\d{4}-\d+)")


def norm(p: str) -> str:
    return (p or "").replace("\\", "/").lstrip("./")


def load_json(p: Path, default):
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def cve_of(repo: str, file: str = "") -> str | None:
    m = CVE_RE.search(f"{repo}/{file}")
    return m.group(1) if m else None


def strip_repo_prefix(repo: str, file: str) -> str:
    """후보 file 이 repo 기준 상대경로가 아닐 때(드물게 root 기준) CVE 폴더 뒤만 남긴다."""
    f = norm(file)
    m = re.search(r"CVE-\d{4}-\d+/(.*)$", f)
    return m.group(1) if m else f


def ac_items(out_dir: Path) -> list[dict]:
    """접근통제 관련 후보/결과를 공통 형식으로 모은다."""
    items = []
    for c in load_json(out_dir / "candidates.json", []):
        t, cat = c.get("type"), c.get("cat")
        if t in AC_TYPES or (t == "INJECTION" and cat in AC_INJ_CATS):
            cve = cve_of(c.get("repo", ""), c.get("file", ""))
            if not cve:
                continue
            ent = c.get("entry") or {}
            flags = c.get("flags") or []
            baseline = bool((c.get("facts") or {}).get("baseline")) if t == "AUTHZ" else False
            sub = t
            if t == "AUTHZ":
                sub = "AUTHZ:IDOR" if any("IDOR" in f for f in flags) else "AUTHZ:baseline" if baseline else "AUTHZ:flag"
            lines = {int(c.get("line") or 0)}
            if ent.get("line") and norm(ent.get("file", "")) == norm(c.get("file", "")):
                lines.add(int(ent["line"]))
            if t == "INJECTION":
                sub = f"INJECTION:{cat}"
            items.append({"src": "candidate", "type": t, "sub": sub, "kcat": "AC" if t in AC_TYPES else cat, "cve": cve, "file": strip_repo_prefix(c.get("repo", ""), c.get("file", "")),
                          "lines": sorted(x for x in lines if x > 0), "fn": c.get("fn") or "", "priority": c.get("priority"),
                          "baseline": baseline, "route": f"{ent.get('method', '')} {ent.get('path', '')}".strip(),
                          "flags": flags[:4]})
            for a in c.get("also") or ():                   # 다른 파일의 같은 것을 한 후보에 모아 적은 자리
                if a.get("file"):
                    items.append({**items[-1], "file": strip_repo_prefix(c.get("repo", ""), a["file"]), "lines": [int(a["line"])], "fn": a.get("fn") or ""})
    for f in load_json(out_dir / "findings.json", []):
        s = f.get("sink") or {}
        if s.get("cat") not in AC_INJ_CATS or f.get("verdict") == "SANITIZED":          # 도구가 안전하다고 판정한 것은 찾은 것이 아니다
            continue
        cve = cve_of(s.get("repo", ""), s.get("file", ""))
        if not cve:
            continue
        items.append({"src": "finding", "type": "FINDING:" + s.get("cat"), "sub": "FINDING:" + s.get("cat"), "kcat": s.get("cat"), "cve": cve,
                      "file": strip_repo_prefix(s.get("repo", ""), s.get("file", "")), "lines": [int(s.get("line") or 0)],
                      "fn": f.get("fn_label") or "", "priority": f.get("verdict"), "baseline": False, "route": "", "flags": []})
    # 같은 위치 중복 제거 (finding 과 그 INJECTION 후보가 같은 sink 를 가리킴)
    seen, out = set(), []
    for it in items:
        k = (it["cve"], it["file"], tuple(it["lines"]), it["sub"], it["fn"])
        if k not in seen:
            seen.add(k)
            out.append(it)
    return out


def _fn_tail(name: str) -> tuple[str, str]:
    parts = re.split(r"[.:#]+|::", name or "")
    parts = [p for p in parts if p]
    return (parts[-2] if len(parts) >= 2 else "", parts[-1] if parts else "")


def fn_name_match(a: str, b: str) -> bool:
    ca, fa = _fn_tail(a)
    cb, fb = _fn_tail(b)
    if not fa or not fb or fa != fb or fa in ("<anonymous>", "anonymous", "<module>", "handler", "default"):
        return False
    return not (ca and cb) or ca == cb


def hit(it: dict, tf: dict, side: str) -> str | None:
    """후보 it 이 정답 파일 tf 에 맞으면 맞은 방식('function'|'name'|'hunk')을, 아니면 None."""
    if norm(tf["path"]) != norm(it["file"]):
        return None
    spans = tf["function_spans"] if side == "pre" else tf.get("post_function_spans", [])
    rngs = tf["pre_ranges"] if side == "pre" else tf.get("post_ranges", [])
    for ln in it["lines"]:
        if any(s["start"] <= ln <= s["end"] for s in spans):
            return "function"
    if it["fn"] and any(fn_name_match(it["fn"], s["name"]) for s in spans):
        return "name"
    for ln in it["lines"]:
        if any(a - WIN <= ln <= b + WIN for a, b in rngs):
            return "hunk"
    return None


def score(truth: list[dict], pre_items: list[dict], post_items: list[dict] | None) -> dict:
    by_cve_pre, by_cve_post = defaultdict(list), defaultdict(list)
    for it in pre_items:
        by_cve_pre[it["cve"]].append(it)
    for it in post_items or []:
        by_cve_post[it["cve"]].append(it)
    rows = []
    prec = {"ac_total": 0, "in_truth_file": 0, "in_truth_loc": 0, "ac_nonbaseline": 0, "nb_in_truth_file": 0, "nb_in_truth_loc": 0}
    for t in truth:
        cve = t["cve"]
        tfiles = t["files"]
        pre = by_cve_pre.get(cve, [])
        r = {"cve": cve, "lang": t["lang_group"], "cwe": t["cwe"], "pattern": t["fix_pattern"], "n_ac_pre": len(pre),
             "tp_loose": False, "tp_strict": False, "tp_strict_primary": False, "tp_shown": False, "how": "", "types": [],
             "post_loose": None, "post_strict": None, "n_ac_post": len(by_cve_post.get(cve, [])) if post_items is not None else None}
        for it in pre:
            prec["ac_total"] += 1
            nb = not it["baseline"]
            prec["ac_nonbaseline"] += nb
            in_file = any(norm(tf["path"]) == norm(it["file"]) for tf in tfiles)
            prec["in_truth_file"] += in_file
            prec["nb_in_truth_file"] += in_file and nb
            hs = [(tf, hit(it, tf, "pre")) for tf in tfiles]
            hs = [(tf, h) for tf, h in hs if h]
            if hs:
                prec["in_truth_loc"] += 1
                prec["nb_in_truth_loc"] += nb
                r["tp_loose"] = True
                if nb:
                    r["tp_strict"] = True
                    r["tp_shown"] |= it["src"] != "finding"          # 참고 목록이 아니라 검토 후보로 나왔는가
                    r["types"].append(it["sub"])
                    r["how"] = r["how"] or hs[0][1]
                    if any(tf["primary"] for tf, _ in hs):
                        r["tp_strict_primary"] = True
        if post_items is not None:
            post = by_cve_post.get(cve, [])
            pl = [it for it in post if any(hit(it, tf, "post") for tf in tfiles)]
            r["post_loose"] = bool(pl)
            r["post_strict"] = any(not it["baseline"] for it in pl)
        r["types"] = sorted(set(r["types"]))
        rows.append(r)
    return {"rows": rows, "precision": prec}


def _agg(rows, key):
    g = defaultdict(lambda: {"n": 0, "loose": 0, "strict": 0, "strict_primary": 0, "fixed_still": 0, "fixed_clean": 0, "post_known": 0})
    for r in rows:
        ks = r[key] if isinstance(r[key], list) else [r[key]]
        for k in ks + ["ALL"]:
            a = g[k]
            a["n"] += 1
            a["loose"] += r["tp_loose"]
            a["strict"] += r["tp_strict"]
            a["strict_primary"] += r["tp_strict_primary"]
            if r["post_strict"] is not None and r["tp_strict"]:
                a["post_known"] += 1
                a["fixed_still"] += r["post_strict"]
                a["fixed_clean"] += not r["post_strict"]
    return dict(sorted(g.items(), key=lambda kv: (kv[0] == "ALL", kv[0])))


def report(res: dict) -> str:
    rows, P = res["rows"], res["precision"]
    out = []
    pct = lambda a, b: f"{a}/{b} ({100 * a / b:.0f}%)" if b else f"{a}/0"
    for key, title in (("lang", "언어"), ("cwe", "CWE"), ("pattern", "수정 패턴")):
        out.append(f"\n## {title}별 (recall)")
        out.append(f"{'그룹':22} {'n':>3} {'loose':>12} {'strict':>12} {'strict(핵심파일)':>16} {'수정후에도 남음':>14}")
        for k, a in _agg(rows, key).items():
            fs = f"{a['fixed_still']}/{a['post_known']}" if a["post_known"] else "-"
            out.append(f"{k:22} {a['n']:>3} {pct(a['loose'], a['n']):>12} {pct(a['strict'], a['n']):>12} "
                       f"{pct(a['strict_primary'], a['n']):>16} {fs:>14}")
    out.append(f"\n검토 후보 목록(candidates.json)에 나온 것만 세면 {pct(sum(r['tp_shown'] for r in rows), len(rows))}")
    out.append("\n## precision proxy (pre 의 접근통제 후보 기준)")
    out.append(f"  전체 후보 {P['ac_total']} 중 정답 파일 {pct(P['in_truth_file'], P['ac_total'])}, 정답 함수/hunk {pct(P['in_truth_loc'], P['ac_total'])}")
    out.append(f"  baseline 제외 {P['ac_nonbaseline']} 중 정답 파일 {pct(P['nb_in_truth_file'], P['ac_nonbaseline'])}, "
               f"정답 함수/hunk {pct(P['nb_in_truth_loc'], P['ac_nonbaseline'])}")
    out.append("\n## CVE 별")
    for r in rows:
        post = "" if r["post_strict"] is None or not r["tp_strict"] else (" post:남음(수정 후에도 지적)" if r["post_strict"] else " post:사라짐")
        out.append(f"  {r['cve']:16} {r['lang']:7} {r['pattern']:18} 후보{r['n_ac_pre']:>4}  "
                   f"{'STRICT' if r['tp_strict'] else 'loose ' if r['tp_loose'] else 'miss  '} {r['how']:8} {','.join(r['types'])}{post}")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--truth", default=str(Path(__file__).resolve().parent / "authz_truth.json"))
    ap.add_argument("--pre", required=True)
    ap.add_argument("--post")
    ap.add_argument("--json")
    a = ap.parse_args()
    truth = load_json(Path(a.truth), [])
    truth_cat = {t["cve"]: t.get("cat") or "A" for t in json.load(open(a.truth, encoding="utf-8"))}
    keep = lambda its: [i for i in its if i["kcat"] in REL.get(truth_cat.get(i["cve"], "A"), REL["A"])]
    pre = keep(ac_items(Path(a.pre)))
    post = keep(ac_items(Path(a.post))) if a.post else None
    res = score(truth, pre, post)
    print(f"# 접근통제 CVE 벤치마크: 정답 {len(truth)}건, pre 접근통제 후보 {len(pre)}건" + (f", post {len(post)}건" if post is not None else ""))
    print(report(res))
    if a.json:
        Path(a.json).write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
