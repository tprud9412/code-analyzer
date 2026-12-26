"""요청 본문을 통째로 저장하는 자리만 '필드 추가' 후보가 되는가 (analyzer/code/logic.py _mass_assign, extract.py _js_pattern_parts).

  · const { amount } = req.body 의 amount 는 값 하나다. 그것을 넘기는 것은 본문 전체를 넘기는 것이 아니다
  · ...rest, { ...req.body }, const { body } = req 는 본문 전체다
  · const { user } = req.body 의 user 를 그대로 저장하면 그 안의 필드는 보내는 쪽이 정한다
표본은 이 시험을 위해 지어낸 것이다.

  python tests/whole_body_test.py
"""
from __future__ import annotations

import json
import subprocess
import sys

import tmpdir
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.stdout.reconfigure(encoding="utf-8")
# 주소 → (본문, 후보가 나와야 하는가)
JS = {
    "/bad/rest": ("const { txHash, ...rest } = req.body;\n  await User.create(rest);", True),
    "/bad/copy": ("const copy = { ...req.body };\n  await User.create(copy);", True),
    "/bad/spread": ("const input = req.body;\n  await User.create({ ...input, at: 1 });", True),
    "/bad/named": ("const { body } = req;\n  await User.findByIdAndUpdate(req.params.id, { ...body, at: 1 });", True),
    "/bad/lump": ("const { user, note } = req.body;\n  await User.findByIdAndUpdate(req.params.id, user);", True),
    "/bad/lumpspread": ("const { profile } = req.body;\n  await User.updateOne({ _id: req.params.id }, { ...profile });", True),
    "/bad/direct": ("await User.create(req.body);", True),
    "/ok/one": ("const { txHash, amount } = req.body;\n  const total = Number(amount);\n  await Pay.create({ txHash, total });", False),
    "/ok/fallback": ("const { enabled, fields } = req.body || {};\n  const seen = new Set(fields);\n  await User.create({ enabled, n: seen.size });", False),
    "/ok/model": ("const { username, password } = req.body;\n  const user = new User({ username, password });\n  await user.save();", False),
    "/ok/args": ("const {\n    userId,\n    start\n  } = req.body;\n  await benefits.updateBenefits(userId, start);", False),
    "/ok/lumpfield": ("const { user } = req.body;\n  await User.findByIdAndUpdate(req.params.id, { note: user.note });", False),
    "/ok/first": ("const [first] = req.body;\n  await User.create({ name: first });", False),
}
TS = {
    "/bad/typed": ("const { id, ...others } = req.body as any;\n  await User.create(others);", True),
    "/bad/cast": ("await User.create(req.body as UserInput);", True),
    "/ok/typed": ("const { txHash, amount }: { txHash: string; amount: number } = req.body;\n  await User.update(amount, txHash);", False),
}


def app(cases: dict, head: str) -> str:
    return head + "".join(f"app.post('{p}', async (req, res) => {{\n  {b}\n  res.end();\n}});\n" for p, (b, _bad) in cases.items())


def main() -> int:
    td = tmpdir.make("ca_whole_")
    src = td / "src" / "shop"
    src.mkdir(parents=True)
    (src / "package.json").write_text('{"name":"shop","dependencies":{"express":"4.19.2","mongoose":"8.0.0"}}', encoding="utf-8")
    (src / "a.js").write_text(app(JS, "const express = require('express');\nconst { User, Pay } = require('./models');\nconst app = express();\n"), encoding="utf-8")
    (src / "b.ts").write_text(app(TS, "import express from 'express';\nimport { User } from './models';\nconst app = express();\n"), encoding="utf-8")
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "o"), "--workers", "2"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode or "Traceback" in r.stdout + r.stderr:
        print(r.stdout[-1500:], r.stderr[-1500:])
        return 1
    rows = json.loads((td / "o" / "candidates.json").read_text(encoding="utf-8"))
    got = {c["entry"]["path"] for c in rows if c["type"] == "MASS_ASSIGN"}
    want = {p for d in (JS, TS) for p, (_b, bad) in d.items() if bad}
    bad = [f"못 찾음 {p}" for p in sorted(want - got)] + [f"헛것 {p}" for p in sorted(got - want)]
    print("\n".join(bad))
    print(f"요청 본문 전체: 주소 {len(JS) + len(TS)}개 가운데 틀린 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
