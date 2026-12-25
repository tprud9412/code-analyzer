"""분야별 CVE 세트를 만든다: 웹3·결제(지갑, 서명, 입출금, 주문 금액)와 AI 서비스(챗봇, 에이전트, RAG, MCP). 조회만 한다.

usage: python domain_build.py <adv_fetch.py 로 받은 폴더> <세트를 만들 폴더> <web3|ai> [--n 100] [--per 2] [--since 2021-01-01]

  고르는 기준: 철회·중복 아닌 검토된 권고, 수정 커밋 링크, 지원하는 언어의 테스트 아닌 소스 1~12개만 고친 커밋(전체 40개 이하).
              저장소당 --per 건, 최신순. 웹3 은 낱말로 고르면 노드·컴파일러의 서비스 거부가 대부분이라 유형으로 한 번 더 거른다.
  나누는 기준: 저장소 이름의 해시로 다듬는 세트(tune)와 마지막에 한 번만 재는 세트(held)를 나눈다. 손으로 나누지 않는다.
  결과: <폴더>/<tune|held>/{meta,fetch_plan,annot}.json  (다음: cve2_fetch.py → cve2_truth_build.py → eval_domain.py)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

COMMIT = re.compile(r"github\.com/([^/\s]+/[^/\s#?]+)/(?:pull/\d+/)?commits?/([0-9a-f]{7,40})")
SRC = re.compile(r"\.(java|kt|py|js|jsx|ts|tsx|mjs|cjs|php|go|rb|cs|sol|vue|svelte)$")
NOISE = re.compile(r"(?i)(^|/)(tests?|spec|specs|__tests__|testing|e2e|docs?|fixtures?|examples?|dist|\.github|mocks?|migrations?|scripts)(/|$)|"
                   r"(Test|Tests|IT|Spec)\.(java|kt|php|cs)$|\.(test|spec)\.[jt]sx?$|(^|/)test_[^/]*\.py$|_test\.(py|go|rb)$|_spec\.rb$|\.min\.js$|\.t\.sol$|\.d\.ts$")
LANG = {".java": "java", ".kt": "kotlin", ".py": "python", ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js", ".ts": "ts", ".tsx": "ts", ".vue": "js", ".svelte": "js",
        ".php": "php", ".go": "go", ".rb": "ruby", ".cs": "csharp", ".sol": "solidity"}
_W = (r"wallets?|ethereum|solidity|web3|blockchains?|bitcoin|btc(?:pay)?|lnurl|lnbits|metamask|smart[- ]contracts?|openzeppelin|erc-?(?:20|721|1155|4626|2771|777|7984)|evm|cosmos[- ]?sdk|"
      r"hyperledger|solana|nfts?|staking|mnemonic|seed phrase|xrpl?|stellar|monero|polkadot|ethermint|evmos|secp256k1|crypto-?currenc\w+|coinbase|starknet|tokens? mint\w*|mppx?|pympp|klever|ton ?api|"
      r"payments?|checkout sessions?|refunds?|coupons?|gift ?cards?|invoices?|withdraw(?:al|s)?|stripe|paypal|mollie|omnipay|price manipulation|shopping cart|store credit|vouchers?|discounts?|e-?commerce|"
      r"commerce|order (?:total|amount|status|confirmation)|billing|currency|payouts?|double[- ]spend\w*|quota (?:billing|bypass)|customer orders?|product amount|specified quantity|wechat pay|/pay")
DOMAIN = {"web3": re.compile(rf"(?i)(?<!\w)(?:{_W})(?!\w)"),
          "ai": re.compile(r"(?i)(?<!\w)(?:llms?|langchain\w*|llama[-_ ]?\w*|gpt\w*|openai|chatbots?|chat ui|prompt[- ]injection|rag|vector (?:store|database|db)|embeddings?|mcp|model context protocol|"
                           r"ai[- ]agents?|agentic|gradio|langflow|flowise|litellm|vllm|ollama|mlflow|open[- ]webui|chainlit|dify|n8n|crewai|autogen|autogpt|semantic kernel|comfyui|huggingface|transformers|"
                           r"copilot|claude|gemini|anthropic|ai gateway|ai assistant|praisonai|openclaw|agent sdk)(?!\w)")}
# 이 분야의 낱말이 들어 있어도 보려는 것이 아닌 것 (노드의 서비스 거부, 컴파일러, 이름만 겹치는 도구)
AWAY = re.compile(r"(?i)^(vyperlang/|cometbft/|tendermint/|cosmwasm/|jenkinsci/|siyuan-note/|slackhq/|forgekeep/|kerberos-io/|nats-io/|libp2p/|gitpython|isomorphic-git|jelmer/|electron/|vitest-dev|quasarframework|tauri-apps|"
                  r"steeltoeoss|sshnet/|pyca/|elastic/|digitalbazaar/|chainguard-dev|semihalev|edgelesssys|signalk|naturalintelligence|yamcs|ardatan|strawberry-graphql|docling|parse-community|grokability|phpoffice|huggingface/transformers|"
                  r"open-policy-agent|tsparticles|kubev2v|cilium/|kubeshark|grafana/|storybookjs|rhuss|qbee-io|eclipse-theia|stripe/(smokescreen|stripe-cli)|paypal/|ninofiliu|solidusio)")
SKIP_CWE = {"web3": {"400", "770", "1333", "79", "674", "476", "125", "787", "789", "129", "835", "248", "755", "1395", "506"}, "ai": {"1333", "506", "1395", "1321"}}
CAT = [("P", "TRANSACTION", "294,345,346,347,354,362,367,440,472,669,670,682,190,191,697,837,840,841,1284,1288,372,436,703,754,20"), ("A", "ACCESS", "284,285,287,288,290,306,307,352,269,425,613,639,862,863,668,441,732,749"),
       ("E", "SSRF", "918"), ("D", "PATH_TRAVERSAL", "22,23,24,29,35,36,59,73,434,552,61"), ("H", "CODE_EXEC", "77,78,88,74,94,95,96,184,693,470,913,915,1336,1427"), ("G", "DESERIALIZATION", "502"),
       ("F", "XSS", "79,80,83,87,116,1021"), ("I", "SQL_INJECTION", "89,943,90,943"), ("J", "XXE_REDIRECT", "611,601"), ("R", "EXPOSURE", "200,201,209,212,215,256,312,319,377,497,522,524,532,538,540,798,311,316,359"),
       ("S", "RESOURCE", "400,409,674,770,789,834,835,1050,1333,407"), ("Q", "WEAK_CRYPTO", "326,327,328,330,331,335,338,340,203,208,295,325,1023,1240")]
CWE_CAT = {c: (k, n) for k, n, cs in reversed(CAT) for c in cs.split(",")}


def gh(path: str):
    for wait in (2, 20, 60):
        r = subprocess.run(["gh", "api", path], capture_output=True, text=True, encoding="utf-8", errors="replace")
        if r.returncode == 0:
            return json.loads(r.stdout)
        if "rate limit" not in (r.stderr + r.stdout).lower():
            return None
        time.sleep(wait)
    return None


def cat_of(cwes: list) -> tuple:
    """권고에 적힌 CWE 가운데 가장 좁은 것으로 유형을 정한다 (20·284 처럼 넓은 것은 다른 것이 없을 때만)"""
    ids = [c.removeprefix("CWE-") for c in cwes]
    for broad in (False, True):
        for i in ids:
            if i in CWE_CAT and (i in ("20", "284", "703", "693", "668", "200", "400")) == broad:
                return CWE_CAT[i]
    return ("P", "TRANSACTION")


def look(a: dict, repo: str, sha: str):
    c = gh(f"/repos/{repo}/commits/{sha}")
    if not c or len(c.get("parents") or []) != 1:
        return None
    files = c.get("files") or []
    src = [f for f in files if SRC.search(f["filename"]) and not NOISE.search(f["filename"])]
    if not (1 <= len(src) <= 12) or len(files) > 40 or sum(f["additions"] + f["deletions"] for f in src) > 900:
        return None
    return {"repo": repo, "sha": c["sha"], "parents": [p["sha"] for p in c["parents"]], "msg": c["commit"]["message"][:300],
            "files": [{"filename": f["filename"], "status": f["status"], "additions": f["additions"], "deletions": f["deletions"], "patch": f.get("patch", "")} for f in files]}, src


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("adv")
    ap.add_argument("out")
    ap.add_argument("domain", choices=sorted(DOMAIN))
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--per", type=int, default=2)
    ap.add_argument("--since", default="2021-01-01")
    a = ap.parse_args()
    rows = {}
    for f in sorted(Path(a.adv).glob("*.json")):
        for x in json.loads(f.read_text(encoding="utf-8")):
            if x["withdrawn"] or x["summary"].lower().startswith("duplicate advisory") or x["published"] < a.since or x["ghsa"] in rows:
                continue
            m = [COMMIT.search(u) for u in x["references"]]
            cm = list(dict.fromkeys((k.group(1).removesuffix(".git"), k.group(2)[:10]) for k in m if k))
            text = " ".join([x["summary"], *x["packages"], x["source"], cm[0][0] if cm else ""])
            if cm and len(cm) <= 3 and DOMAIN[a.domain].search(text) and not AWAY.search(cm[0][0]) and not all(c.removeprefix("CWE-") in SKIP_CWE[a.domain] for c in x["cwes"] or ["CWE-0"]):
                rows[x["ghsa"]] = {**x, "eco": f.stem, "commits": cm}
    cand = sorted(rows.values(), key=lambda x: (x["published"], x["ghsa"]), reverse=True)
    print(f"낱말로 걸린 권고 {len(cand)}건, 저장소 {len({x['commits'][0][0].lower() for x in cand})}곳", flush=True)
    seen_sha, per, got = set(), {}, []

    def one(x):
        for repo, sha in x["commits"]:
            r = look(x, repo, sha)
            if r:
                return x, r
        return x, None
    with ThreadPoolExecutor(8) as ex:                        # 앞에서부터 보되, 저장소마다 넉넉히 살펴본다
        tries: dict = {}
        todo = [x for x in cand if (n := tries.get(x["commits"][0][0].lower(), 0)) < a.per * 3 and not tries.update({x["commits"][0][0].lower(): n + 1})]
        for x, r in ex.map(one, todo):
            if not r or r[0]["sha"] in seen_sha:
                continue
            repo = r[0]["repo"].lower()
            if per.get(repo, 0) >= a.per or len(got) >= a.n:
                continue
            seen_sha.add(r[0]["sha"])
            per[repo] = per.get(repo, 0) + 1
            got.append((x, *r))
    sets = {"tune": [], "held": []}
    for x, c, src in got:
        side = "held" if int(hashlib.sha256(c["repo"].lower().encode()).hexdigest(), 16) % 5 < 2 else "tune"
        sets[side].append((x, c, src))
    for side, items in sets.items():
        d = Path(a.out) / side
        d.mkdir(parents=True, exist_ok=True)
        meta, plan, annot = [], [], {}
        for x, c, src in items:
            key = x["cve"] or x["ghsa"]
            cat, pat = cat_of(x["cwes"])
            ext = [Path(f["filename"]).suffix.lower() for f in sorted(src, key=lambda f: -(f["additions"] + f["deletions"]))]
            meta.append({"cve": key, "ghsa": x["ghsa"], "cwe": x["cwes"], "ecosystem": x["eco"], "package": (x["packages"] or [""])[0], "summary": x["summary"], "description": x["description"][:3000], "commits": [c]})
            plan.append({"cve": key, "repo": c["repo"], "post": c["sha"], "pre": c["parents"][0], "cat": cat})
            annot[key] = {"lang": LANG[ext[0]], "pat": [pat], "prim": ".", "s": x["summary"][:200], "cat": cat}
            print(f"{side} {cat} {LANG[ext[0]]:10} {key:20} {c['repo'][:42]:42} src={len(src):2} {x['summary'][:80]}", flush=True)
        for name, v in (("meta", meta), ("fetch_plan", plan), ("annot", annot)):
            (d / f"{name}.json").write_text(json.dumps(v, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"== {side}: {len(plan)}건, 저장소 {len({p['repo'] for p in plan})}곳", flush=True)


if __name__ == "__main__":
    main()
