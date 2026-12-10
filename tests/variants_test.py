"""규칙 변형 테스트: 같은 취약 패턴의 변형은 모두 잡고, 닮은꼴 안전 코드는 잡지 않는지 확인한다.

  python tests/variants_test.py

임시 폴더에 작은 저장소를 만들어 전체 분석(추출 → 그래프 → 역추적)을 돌린 뒤 findings.json 을 본다.
파일 이름이 `bad_*` 이면 EXPECT 의 규칙이 그 파일에서 나와야 하고, `ok_*` 이면 나오면 안 된다.
새 규칙을 추가하거나 노이즈 필터를 넣을 때 여기에 변형과 반례를 같이 넣는다 (정탐을 미탐으로 만들지 않았는지 확인).
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.code.logic import _infra_state_action  # noqa: E402
from analyzer.code.run import analyze  # noqa: E402
from analyzer.code.templates import _benign_template_hit  # noqa: E402

# 규칙 → {파일: 내용}
FILES: dict[str, dict[str, str]] = {
    # ------------------------------------------------------------ 비밀값 미설정 시 통과 (fail-open)
    "auth-fail-open-unset-secret": {
        "bad_env_const.py": '''
import os
from fastapi import FastAPI, HTTPException, Request
app = FastAPI()
CALL_TOKEN = os.getenv("CALL_TOKEN")

@app.post("/call")
async def call(request: Request):
    if CALL_TOKEN:
        token = request.query_params.get("token")
        if token != CALL_TOKEN:
            raise HTTPException(status_code=401)
    return {"ok": True}
''',
        "bad_self_attr.py": '''
import hmac
from flask import abort, request


class Gate:
    def __init__(self, api_key=None):
        self.api_key = api_key

    def check(self):
        if self.api_key:
            if not hmac.compare_digest(request.headers.get("X-Key", ""), self.api_key):
                abort(403)
        return True
''',
        "bad_ws_close.py": '''
import os
SERVER_SECRET = os.environ.get("SERVER_SECRET")


async def stream(websocket):
    if SERVER_SECRET:
        if websocket.query_params.get("s") != SERVER_SECRET:
            await websocket.close(code=4003)
            return
    await websocket.accept()
''',
        "ok_fail_closed.py": '''
import os
from fastapi import HTTPException
CALL_TOKEN = os.getenv("CALL_TOKEN")


async def call(request):
    if not CALL_TOKEN:
        raise HTTPException(status_code=503)
    token = request.query_params.get("token")
    if token != CALL_TOKEN:
        raise HTTPException(status_code=401)
    return {"ok": True}
''',
        "ok_else_denies.py": '''
import os
from fastapi import HTTPException
CALL_TOKEN = os.getenv("CALL_TOKEN")


async def call(request):
    if CALL_TOKEN:
        if request.query_params.get("token") != CALL_TOKEN:
            raise HTTPException(status_code=401)
    else:
        raise HTTPException(status_code=503)
    return {"ok": True}
''',
        "ok_local_value.py": '''
def same(token, other):
    if token:
        if other != token:
            return False
    return True
''',
    },
    # ------------------------------------------------------------ 파라미터를 SQL 문자열에 직접 끼움
    "php-sql-raw-param": {
        "bad_quoted.php": '''<?php
class PageStore {
    public function recent($limit, $minDate) {
        return $this->db->loadAll("select id from pages where latest = 'Y' and time >= '$minDate' order by time desc");
    }
}
''',
        "bad_braced.php": '''<?php
class UserStore {
    public function byName($name) {
        return $this->dao->fetchRows("SELECT * FROM users WHERE name = '{$name}'");
    }
}
''',
        "bad_concat.php": '''<?php
class TagStore {
    public function byTag($tag) {
        return $this->dao->rows('select * from tags where tag = \\'' . $tag . '\\'');
    }
}
''',
        "ok_escaped.php": '''<?php
class PageStore2 {
    public function linking($tag) {
        $tag = $this->db->escape($tag);
        return $this->db->loadAll("select from_tag from links where to_tag = '$tag'");
    }
}
''',
        "ok_cast.php": '''<?php
class PageStore3 {
    public function byId($id) {
        $id = (int)$id;
        return $this->db->loadAll("select * from pages where id = '$id'");
    }
}
''',
        "ok_typed.php": '''<?php
class PageStore4 {
    public function byId(int $id) {
        return $this->db->loadAll("select * from pages where id = '$id'");
    }
}
''',
        "ok_allowlist.php": '''<?php
class PageStore5 {
    public function byKind($kind) {
        if (!in_array($kind, ['a', 'b'], true)) { return []; }
        return $this->db->loadAll("select * from pages where kind = '$kind'");
    }
}
''',
    },
    # ------------------------------------------------------------ Jenkins 도구 메서드 권한 검사 누락
    "jenkins-tool-missing-permission": {
        "src/main/java/p/BadTools.java": '''package p;
import hudson.model.Run;
import jenkins.model.Jenkins;

public class BadTools {
    @Tool(description = "scripts")
    public String getReplayScripts(String jobFullName) {
        Run run = find(jobFullName);
        ReplayAction replayAction = run.getAction(ReplayAction.class);
        return replayAction.getOriginalScript();
    }
}
''',
        "src/main/java/p/OkTools.java": '''package p;
import hudson.model.Item;
import hudson.model.Run;
import jenkins.model.Jenkins;

public class OkTools {
    @Tool(description = "scripts")
    public String getReplayScriptsChecked(String jobFullName) {
        Run run = find(jobFullName);
        if (!run.getParent().hasPermission(Item.EXTENDED_READ)) {
            return "";
        }
        ReplayAction replayAction = run.getAction(ReplayAction.class);
        return replayAction.getOriginalScript();
    }

    @Tool(description = "name only")
    public String getJobName(String jobFullName) {
        return find(jobFullName).getDisplayName();
    }
}
''',
    },
    # ------------------------------------------------------------ Jupyter 서버 인증 끔
    "py-jupyter-auth-disabled": {
        "bad_empty_token.py": '''
def build(argv):
    new_argv = list(argv)
    new_argv.append("--IdentityProvider.token=''")
    return new_argv
''',
        "bad_xsrf_off.py": '''
def build2(argv):
    new_argv = list(argv)
    new_argv.append("--ServerApp.disable_check_xsrf=True")
    return new_argv
''',
        "ok_real_token.py": '''
def build3(argv, tok):
    new_argv = list(argv)
    new_argv.append(f"--IdentityProvider.token='{tok}'")
    return new_argv
''',
    },
}


def _is_bad(rel: str) -> bool:
    return Path(rel).name.lower().startswith("bad")


def run_rule_variants() -> list[str]:
    errs = []
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:   # Windows: analyzer.db 가 열려 있을 수 있다
        root, out = Path(td) / "src", Path(td) / "out"
        for rule, files in FILES.items():
            for rel, body in files.items():
                p = root / "grp" / rule / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(body.lstrip("\n"), encoding="utf-8")
        analyze(root, out, workers=1)
        found = set()
        for f in json.loads((out / "findings.json").read_text(encoding="utf-8")):
            s = f["sink"]
            found.add((s["rule"], (s["repo"] + "/" + s["file"]).replace("\\", "/")))
        for rule, files in FILES.items():
            for rel in files:
                # 저장소 경계는 분석기가 정하므로(폴더 전체가 한 저장소일 수 있다) 경로 끝부분으로 맞춘다
                got = any(r == rule and f.endswith(rule + "/" + rel) for r, f in found)
                if _is_bad(rel) and not got:
                    errs.append(f"미탐: {rule} 이 {rel} 에서 나와야 한다")
                if not _is_bad(rel) and got:
                    errs.append(f"오탐: {rule} 이 {rel} 에서 나오면 안 된다")
    return errs


# (규칙, 줄, 무해 여부)
TEMPLATE_CASES = [
    ("inline-dom-sink", "el.innerHTML = '<span class=\"a\">Loading</span>';", True),
    ("inline-dom-sink", 'el.innerHTML = "";', True),
    ("inline-dom-sink", "el.innerHTML = '<b>' + err.message + '</b>';", False),
    ("inline-dom-sink", "el.innerHTML = res.data;", False),
    ("inline-dom-sink", "el.innerHTML = `<b>${name}</b>`;", False),
    ("inline-dom-sink", "document.write(location.hash);", False),
    ("jinja-safe", "var tags = {{ pageTags|json_encode|raw }}", True),
    ("jinja-safe", "{{ data | tojson | safe }}", True),
    ("jinja-safe", "{{ _t('HELP_TEXT')|raw }}", True),
    ("jinja-safe", "{{ xsrf_form_html() | safe }}", True),
    ("jinja-safe", "{{ form_widget(form.name)|raw }}", True),
    ("jinja-safe", "{{ output|raw }}", False),
    ("jinja-safe", "{{ comment.body | safe }}", False),
    ("jinja-safe", "{{ _t('X')|replace({X: userValue})|raw }}", False),
    ("jinja-safe", "{{ _t(userKey)|raw }}", False),
    ("jinja-safe", "{{ a|e|raw }} {{ b|raw }}", False),
    ("jinja-safe", "})|raw }}", False),
    ("jinja-safe", "{% autoescape false %}", False),
]

# (근거 라벨, 코드, 인프라 호출 여부)
STATE_CASES = [
    ("Tpl.execute: setStatus()", "transaction.setStatus(Transaction.SUCCESS);", True),
    ("Tpl.execute: complete()", "transaction.complete();", True),
    ("Auth.is_valid: verify_session()", "return self.verify_session(token) is not None", True),
    ("Login.check: verify()", "if (!$hasher->verify($hash, $plain)) {", True),
    ("home: markdown()", "html = markdown.markdown(text)", True),
    ("H.login: Unlock()", "h.mu.Unlock()", True),
    ("C.q: setStatus()", "response.setStatus(HttpServletResponse.SC_NOT_MODIFIED);", True),
    ("C.create: publishEvent()", "publisher.publishEvent(event);", True),
    ("ws: accept()", "await websocket.accept()", True),
    ("OrderController.pay: approve()", "order.approve();", False),
    ("OrderController.ship: setStatus()", "order.setStatus(OrderStatus.SHIPPED);", False),
    ("Refund.run: refund()", "paymentService.refund(orderId);", False),
    ("Coupon.use: redeem()", "coupon.redeem(user)", False),
    ("Release.publish: publish()", "releaseService.publish(model);", False),
    ("Account.verify: verifyEmail()", "user.verifyEmail(code);", False),
    ("Door.open: unlock()", "account.unlock(userId);", False),
]


def main() -> int:
    errs = []
    for rid, line, benign in TEMPLATE_CASES:
        if _benign_template_hit(rid, line) != benign:
            errs.append(f"템플릿 {rid}: {'무해로 봐야' if benign else '보고해야'} 한다 — {line}")
    for detail, code, infra in STATE_CASES:
        if _infra_state_action(detail, code) != infra:
            errs.append(f"상태 변경 {detail}: {'인프라 호출로 빼야' if infra else '업무 상태 변경으로 남겨야'} 한다 — {code}")
    errs += run_rule_variants()
    n = len(TEMPLATE_CASES) + len(STATE_CASES) + sum(len(v) for v in FILES.values())
    if errs:
        print(f"FAIL {len(errs)}/{n}")
        for e in errs:
            print("  " + e)
        return 1
    print(f"OK 변형 테스트 {n}건")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
