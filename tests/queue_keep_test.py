"""검토 대기열에서 뒤로 미루는 분류(저우선) 가운데 근거가 있어 대기열에 남겨야 하는 것, 그리고 처리기 표 진입점.

  1. 여러 쓰기가 트랜잭션 없이 이어지는데 SQL 상대 갱신(balance = balance - ?)이 있다 → 남긴다. 단순 INSERT 두 번은 미룬다.
  2. 약한 난수가 그 문장에서 비밀값이 된다 (해시로 감싸거나 token·otp 등에 대입) → 남긴다. 주사위 값은 미룬다.
  3. 요청 처리 함수가 같은 파일의 객체 리터럴에서 요청 값으로 함수를 골라 부른다 → 표의 함수가 진입점 (SSRF 후보).
     요청과 무관한 표(시작할 때 한 번 도는 작업 표)는 진입점이 아니다.

  4. 호출자 없는 함수라도 sink 에 닿는 매개변수 이름이 사용자 입력이라고 적혀 있으면 (userPath) 후보다. 이름이 평범하면 아니다.
  5. 약한 난수를 받은 변수가 뒤 줄에서 세션·쿠키에 들어가면 탐지 (findings). 화면 좌표로만 쓰이면 아니다.

  python tests/queue_keep_test.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVLET = '''package demo;
import java.io.IOException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import javax.servlet.ServletException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

@WebServlet("/%s")
public class %s extends HttpServlet {
    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        try {
            String to = request.getParameter("to");
            int amount = Integer.parseInt(request.getParameter("amount"));
            Connection con = Db.connect();
            PreparedStatement a = con.prepareStatement(
                    "%s");
            a.setInt(1, amount);
            a.setString(2, to);
            a.executeUpdate();
            PreparedStatement b = con.prepareStatement(
                    "%s");
            b.setInt(1, amount);
            b.setString(2, to);
            b.executeUpdate();
        } catch (Exception ex) {
            response.sendError(500);
        }
    }
}
'''
FILES = {
    "bank/pom.xml": "<project></project>\n",
    "bank/src/main/java/demo/Transfer.java": SERVLET % ("transfer", "Transfer", "UPDATE users SET balance = balance + ? WHERE username = ?",
                                                        "UPDATE users SET balance = balance - ? WHERE username = ?"),
    "bank/src/main/java/demo/Audit.java": SERVLET % ("audit", "Audit", "INSERT INTO audit(amount, username) VALUES (?, ?)",
                                                     "INSERT INTO history(amount, username) VALUES (?, ?)"),
    "keys/requirements.txt": "flask\n",
    "keys/app.py": '''import hashlib
import random
from flask import Flask, request, session

app = Flask(__name__)


@app.route("/keygen")
def keygen():
    key = hashlib.sha256(str(random.getrandbits(2048)).encode()).hexdigest()
    return key


@app.route("/reset_token")
def reset_token():
    die = random.randint(1, 6)
    return str(die)


@app.route("/remember")
def remember():
    value = str(random.normalvariate())[2:]
    label = "rememberMe"
    session[label] = value
    return "ok"


@app.route("/jiggle")
def jiggle():
    offset = random.uniform(0, 3)
    left = 10 + offset
    return str(left)
''',
    "lib/package.json": '{"name": "lib"}' + chr(10),
    "lib/index.js": '''const fs = require("fs");
const path = require("path");

function readFileFor(baseDir, userPath) {
  const full = path.join(baseDir, userPath);
  return fs.readFileSync(full, "utf8");
}

function readPart(baseDir, part) {
  const full = path.join(baseDir, part);
  return fs.readFileSync(full, "utf8");
}

module.exports = { readFileFor, readPart };
''',
    "rpc/package.json": '{"name": "rpc", "dependencies": {"express": "4", "needle": "3"}}\n',
    "rpc/server.js": '''var express = require('express');
var needle = require('needle');
var router = express.Router();

var methods = {
  'sys.version': function (params, callback) {
    callback(null, '1.0');
  },
  'sys.checkUptime': function (params, callback) {
    var url = params.toString();
    needle.get(url, { timeout: 3000 }, function (error, response) {
      callback(null, 'checked');
    });
  }
};

var startup = {
  'warm': function (target, callback) {
    needle.get(target, {}, function (error, response) { callback(null, 'ok'); });
  }
};

router.post('/rpc', function (req, res) {
  var handler = methods[req.body.method];
  if (!handler) {
    res.status(404).send('no such method');
    return;
  }
  handler(req.body.params, function (error, result) {
    res.send(result);
  });
});

module.exports = router;
''',
}


def main() -> int:
    with tempfile.TemporaryDirectory() as td:
        for rel, text in FILES.items():
            p = Path(td) / "src" / "grp" / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            (Path(td) / "src" / "grp" / rel.split("/")[0] / ".git").mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        out = Path(td) / "out"
        r = subprocess.run([sys.executable, "-W", "ignore", str(ROOT / "cli.py"), "analyze", str(Path(td) / "src"), "--out", str(out),
                            "--workers", "1"], cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace")
        if not (out / "candidates.json").exists():
            print("FAIL 분석 실패:", r.stdout[-400:], r.stderr[-400:])
            return 1
        cands = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
        finds = json.loads((out / "findings.json").read_text(encoding="utf-8"))
        low = json.loads((out / "candidates_low.json").read_text(encoding="utf-8")) if (out / "candidates_low.json").exists() else []
    bad = []
    race = sorted({c["file"].split("/")[-1] for c in cands if c.get("type") == "RACE"})
    race_low = sorted({c["file"].split("/")[-1] for c in low if c.get("type") == "RACE"})
    if race != ["Transfer.java"] or race_low != ["Audit.java"]:
        bad.append(f"동시성: 대기열 ['Transfer.java'] / 저우선 ['Audit.java'] 이어야 한다 → {race} / {race_low}")
    rnd = sorted(c.get("fn") for c in cands if "weak-random" in ((c.get("facts") or {}).get("rule") or ""))
    rnd_low = sorted(c.get("fn") for c in low if "weak-random" in ((c.get("facts") or {}).get("rule") or ""))
    if rnd != ["keygen"] or rnd_low != ["remember", "reset_token"]:
        bad.append(f"약한 난수: 대기열 ['keygen'] / 저우선 ['remember', 'reset_token'] 이어야 한다 → {rnd} / {rnd_low}")
    ssrf = sorted(c.get("fn") for c in cands if c.get("cat") == "SSRF")
    if ssrf != ["sys.checkUptime"]:
        bad.append(f"처리기 표: SSRF ['sys.checkUptime'] 이어야 한다 → {ssrf}")
    pth = sorted(c.get("fn") for c in cands if c.get("cat") == "PATH" and c["repo"].endswith("lib"))
    if pth != ["readFileFor"]:
        bad.append(f"사용자 입력 이름: PATH ['readFileFor'] 이어야 한다 → {pth}")
    fr = sorted(f["sink"]["line"] for f in finds if "weak-random" in (f["sink"].get("rule") or ""))
    src = FILES["keys/app.py"].split(chr(10))
    want = sorted(i + 1 for i, ln in enumerate(src) if "random." in ln and "uniform" not in ln)
    if fr != want:
        bad.append(f"약한 난수 탐지 줄 {want} 이어야 한다 → {fr}")
    if bad:
        print("FAIL " + " | ".join(bad))
        return 1
    print("OK 대기열 유지·처리기 표 (상대 갱신 1, 비밀값 난수 2, 처리기 표 1, 사용자 입력 이름 1 / 단순 쓰기·주사위·좌표·무관한 표·평범한 이름 5는 제외)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
