"""결제 · 지갑 · 스마트 컨트랙트 · AI 서비스 규칙마다 검토 안내가 붙는가 (skills/types/*.md, skills/review_pack.py).

  · 코드에 있는 규칙 이름마다 그것을 다루는 섹션이 하나 있다 (없으면 AI 는 무엇을 볼지 모른 채 코드만 받는다)
  · 안내에 적은 규칙은 코드에 있다 (없어진 규칙의 안내가 남지 않는다)
  · 후보로 묶음을 만들면 그 규칙의 안내 · 유형에 맞는 절차 · 붙은 modifier 의 본문이 코드 옆에 실린다
  · 대시보드의 AI 검토(analyzer/review)도 같은 안내를 코드 뒤에 받는다. 규칙이 없는 인가 후보에는 붙이지 않는다

  python tests/rule_cards_test.py
"""
from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

import tmpdir

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "skills"), str(ROOT)]
import review_pack as RP  # noqa: E402
import search as SR  # noqa: E402

from analyzer.review import gates, store  # noqa: E402
from analyzer.review.agent import packet_text  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8")
MODULES = {"pay": ("PAY", "pay.py", "wallet.py"), "contract": ("CONTRACT", "contracts.py"), "llm": ("LLM", "llm.py"), "guard": ("GUARD", "guards.py", "limits.py", "issued.py", "inner.py", "hops.py"), "mobile": ("MOBILE", "mobile.py"), "race": ("RACE", "races.py")}
SOL = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Till {
    address keeper;
    mapping(address => uint256) balances;

    modifier onlyKeeper() {
        require(tx.origin == keeper, "no");
        _;
    }

    function drain(address payable to, uint256 amount) external onlyKeeper {
        to.transfer(amount);
    }
}
"""


SETUP = """const fs = require('fs');
const https = require('https');
https.get('https://example.test/tool', (res) => res.pipe(fs.createWriteStream('tool')).on('finish', () => {
  fs.chmodSync('tool', 0o755);
}));
"""


def rules_in(name: str) -> set:
    """x.add("규칙", …) 의 첫 글자열. 규칙 이름을 변수로 넘기면 규칙마다의 CWE 표에서 읽는다"""
    tree = ast.parse((ROOT / "analyzer" / "code" / name).read_text(encoding="utf-8"))
    out = set()
    if name in ("races.py", "mobile.py"):
        return {k.value for n in ast.walk(tree) if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "CWE" for k in n.value.keys}
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "add" and len(n.args) >= 6:
            out |= {c.value for c in ast.walk(n.args[0]) if isinstance(c, ast.Constant) and isinstance(c.value, str)}
    return out


def rules_told(name: str) -> set:
    """{"rule": "규칙"} 으로 적은 것"""
    tree = ast.parse((ROOT / "analyzer" / "code" / name).read_text(encoding="utf-8"))
    return {v.value for n in ast.walk(tree) if isinstance(n, ast.Dict) for k, v in zip(n.keys, n.values)
            if isinstance(k, ast.Constant) and k.value == "rule" and isinstance(v, ast.Constant) and isinstance(v.value, str)}


def main() -> int:
    bad, idx, count = [], json.loads((ROOT / "skills" / "index.json").read_text(encoding="utf-8")), 0
    told = {r for r in idx["by_rule"]} if "by_rule" in idx else {r for s in idx["sections"].values() for r in s.get("rule") or s.get("rules") or []}
    for fam, (cat, *files) in MODULES.items():
        have = set().union(*(rules_in(f) for f in files))
        count += len(have)
        if not have:
            bad.append(f"{files}: 규칙을 하나도 읽지 못함")
        for r in sorted(have):
            one = {"cat": cat, "type": cat, "facts": {"rule": r}}
            if not (sid := SR.for_rule(idx, one)):
                bad.append(f"안내가 없는 규칙 {fam}/{r}")
            elif idx["sections"][sid[0]]["title"] not in (said := gates.guide(one)) or "**AI 지시**" not in said or "방어로 세지 않는 것" not in said or len(said) > 3000:
                bad.append(f"대시보드의 AI 검토에 붙는 안내가 다름 {fam}/{r} ({len(said)}자)")
        bad += [f"코드에 없는 규칙의 안내 {r}" for r in sorted(told) if r.startswith(fam + "/") and r.split("/", 1)[1] not in have]
        if cat not in store.AI_TYPES:
            bad.append(f"AI 가 새로 찾은 후보로 받지 않는 유형 {cat}")
        if cat not in RP.FLOW_STEPS:
            bad.append(f"유형에 맞는 절차가 없음 {cat}")

    td = tmpdir.make("ca_cards_")
    src, an = td / "src", td / "an"
    (src / "contracts").mkdir(parents=True)
    an.mkdir()
    (src / "contracts" / "Till.sol").write_text(SOL, encoding="utf-8")
    row = {"key": "c1", "type": "CONTRACT", "cat": "CONTRACT", "priority": "P1", "score": 10, "title": "Till.drain — `tx.origin` 으로 주인인지 가린다", "file": "contracts/Till.sol", "line": 14, "fid": "", "fn": "Till.drain",
           "flags": ["`tx.origin` 은 거래를 처음 시작한 지갑이다"], "evidence": [{"kind": "sink", "detail": "보내는 곳", "file": "contracts/Till.sol", "line": 14, "code": "to.transfer(amount);"}],
           "facts": {"rule": "origin", "spots": [["contracts/Till.sol", 8], ["contracts/Till.sol", 5]]}}
    (an / "candidates.json").write_text(json.dumps([row]), encoding="utf-8")
    (an / "candidates_low.json").write_text("[]", encoding="utf-8")
    RP.make(src, an, td / "pack", only="A")
    text = "\n".join(p.read_text(encoding="utf-8") for p in sorted((td / "pack").glob("batch_*.md")))
    for piece, why in (("to.transfer(amount)", "후보의 코드"), ("require(tx.origin == keeper", "붙은 modifier 의 본문"), ("address keeper", "쓰는 상태 변수의 선언"), ("되돌려지는(revert)", "컨트랙트 절차"), ("`c1`", "후보 번호")):
        if piece not in text:
            bad.append(f"묶음에 {why}이(가) 없음")
    lines = [{"repo": "", "file": "contracts/Till.sol", "start": 13, "focus": 14, "code": "to.transfer(amount);"}]
    if "이 규칙을 볼 때" not in packet_text(row, lines) or "이 규칙을 볼 때" in packet_text({**row, "type": "AUTHZ", "cat": "AUTHZ", "facts": {}}, lines):
        bad.append("대시보드의 AI 검토 자료에 붙는 안내가 다름")
    sid = SR.for_rule(idx, row)
    if not sid or sid[0] not in text:
        bad.append(f"묶음에 규칙의 안내 {sid} 가 없음")
    # 물을 것이 다른 규칙은 제 절차를 받는다
    (src / "setup.js").write_text(SETUP, encoding="utf-8")
    one = {"key": "g1", "type": "GUARD", "cat": "GUARD", "priority": "P2", "score": 7, "title": "받아 온 실행 파일을 확인하지 않고 실행 권한을 준다", "file": "setup.js", "line": 4, "fid": "", "repo": "", "flags": [], "evidence": [],
           "facts": {"rule": "fetch"}}
    (an / "candidates.json").write_text(json.dumps([one]), encoding="utf-8")
    RP.make(src, an, td / "pack2", only="A")
    text = "\n".join(p.read_text(encoding="utf-8") for p in sorted((td / "pack2").glob("batch_*.md")))
    if "코드에 적힌 해시" not in text or "막으려는 것" in text or "guard.fetched-binary" not in text:
        bad.append("받아 온 실행 파일의 묶음에 제 절차가 붙지 않음")
    own = [k for k in RP.FLOW_STEPS if "/" in k]
    for fam, r in (k.split("/") for k in own):
        if r not in (set().union(*(rules_in(f) for f in MODULES[fam][1:])) if fam in MODULES else rules_told("logic.py")):
            bad.append(f"절차는 있는데 규칙이 없음 {fam}/{r}")
        if not SR.for_rule(idx, {"cat": fam.upper(), "facts": {"rule": r}}):
            bad.append(f"절차는 있는데 안내가 없음 {fam}/{r}")
    print("\n".join(bad))
    print(f"규칙 {count}가지의 검토 안내(제 절차 {len(own)}가지), 틀린 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
