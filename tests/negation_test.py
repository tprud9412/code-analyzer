"""문법 해석기가 잘못 읽는 글을 바르게 읽는가.

Kotlin · Swift 의 `!a.b(c)`: 해석기는 `!` 를 맨 앞 이름에만 붙인다. 그대로 두면 `if (!sessions.login(request)) return 401` 이
"로그인했으면 거절" 로 읽혀, 로그인이 필요한 주소를 열려 있다고 하고 그 반대도 한다.
Kotlin 의 `f<T>(x)`: 해석기는 `(f < T) > (x)` 라는 크기 비교로 읽는다. 그대로 두면 부른 적이 없는 함수가 되어 흐름이 끊긴다.
Kotlin 의 `open(x)`: 문장 맨 앞의 open 을 선언 앞에 붙는 말로 읽다가 실패해 부르기가 사라진다.

  python tests/negation_test.py
"""
import contextlib
import io
import json
import re
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
import tmpdir  # noqa: E402
from analyzer.code import bangs, gsnap, run  # noqa: E402
from marked import check  # noqa: E402

# (언어, 적힌 글, 고쳐 읽을 글)
TEXT = [
    ("kotlin", "if (!sessions.login(request)) return", "if (!(sessions.login(request))) return"),
    ("kotlin", "if (!a.b(c) && !d) x()", "if (!(a.b(c)) && !d) x()"),
    ("kotlin", "val x = !list.any { it == q }", "val x = !(list.any { it == q })"),
    ("kotlin", "if (a != b) x()", "if (a != b) x()"),
    ("kotlin", "if (q !in ALLOWED) return", "if (q !in ALLOWED) return"),
    ("kotlin", "if (o !is Opts) return", "if (o !is Opts) return"),
    ("kotlin", "val n = o!!.name", "val n = o!!.name"),
    ("kotlin", 'val s = "!a.b(c)"', 'val s = "!a.b(c)"'),
    ("kotlin", "// !a.b(c)\nval y = 1", "// !a.b(c)\nval y = 1"),
    ("kotlin", "if (!ok) return", "if (!ok) return"),
    ("kotlin", "if (!File(p).exists()) return", "if (!(File(p).exists())) return"),
    ("kotlin", "val u = findViewById<EditText>(R.id.user)", "val u = findViewById<EditText>(R.id.user,)"),
    ("kotlin", 'val s = "x " + enumValueOf<Color>(q)', 'val s = "x " + (enumValueOf<Color>(q,))'),
    ("kotlin", "val s = a ?: load<T>(q)", "val s = a ?: (load<T>(q,))"),
    ("kotlin", "run<Unit> { go(q) }", "run<Unit>() { go(q) }"),
    ("kotlin", "val m = mutableMapOf<String, List<Int>>()", "val m = mutableMapOf<String, List<Int>>()"),
    ("kotlin", "if (a < b && c > (d)) x()", "if (a < b && c > (d)) x()"),
    ("kotlin", "class Box<T>(val v: T)", "class Box<T>(val v: T)"),
    ("kotlin", "fun <T> pick(x: T): T = x", "fun <T> pick(x: T): T = x"),
    ("kotlin", "fun f() {\n    open(q)\n    x = open(q)\n    a.open(q)\n}", "fun f() {\n    (open(q))\n    x = open(q)\n    a.open(q)\n}"),
    ("kotlin", "fun f() {\n    run(1)\n    open(g(q)).use { go(it) }\n}", "fun f() {\n    run(1)\n    (open(g(q))).use { go(it) }\n}"),
    ("kotlin", "class A {\n    fun open(q: String) = 1\n    open fun b() {}\n}", "class A {\n    fun open(q: String) = 1\n    open fun b() {}\n}"),
    ("swift", "if !sessions.login(request) { return }", "if !(sessions.login(request)) { return }"),
    ("swift", "guard !list.contains(q) else { return }", "guard !(list.contains(q)) else { return }"),
    ("swift", "let n = user!.name", "let n = user!.name"),
    ("swift", "if a != b { return }", "if a != b { return }"),
    ("swift", 'let s = "!a.b(c)"', 'let s = "!a.b(c)"'),
]

KT = '''package shop

import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController

class Sessions(private val store: MutableMap<String, String>) {
    fun login(request: HttpServletRequest): Boolean = request.session.getAttribute("user") != null
}

@RestController
class Desk(private val sessions: Sessions, private val orders: OrderRepository) {
    @GetMapping("/closed")
    fun closed(request: HttpServletRequest, response: HttpServletResponse): String {
        if (!sessions.login(request)) {
            response.sendError(401)
            return ""
        }
        return orders.findAll().toString()
    }

    @GetMapping("/flipped")
    fun flipped(request: HttpServletRequest, response: HttpServletResponse): String {
        if (sessions.login(request)) {
            response.sendError(401)
            return ""
        }
        return orders.findAll().toString()
    }

    @GetMapping("/listed")
    fun listed(@RequestParam cmd: String): String {
        if (!setOf("ls", "pwd").contains(cmd)) return "no"
        Runtime.getRuntime().exec(cmd) // NOT
        return "ok"
    }

    @GetMapping("/matched")
    fun matched(@RequestParam cmd: String): String {
        if (!cmd.matches(Regex("[a-z]+"))) return "no"
        Runtime.getRuntime().exec(cmd) // NOT
        return "ok"
    }

    @GetMapping("/upside")
    fun upside(@RequestParam cmd: String): String {
        if (cmd.matches(Regex("[a-z]+"))) return "no"
        Runtime.getRuntime().exec(cmd) // RUN
        return "ok"
    }
}
'''
LOGIN = {"/closed": True, "/flipped": False}
# 화면의 입력 칸에 적은 것도 밖에서 온 값이다
APP = {"n_droid": {
    "build.gradle.kts": 'plugins { id("com.android.application") version "8.1.0" apply false }\n',
    "app/build.gradle.kts": 'plugins { id("com.android.application") }\n',
    "app/src/main/AndroidManifest.xml": '<manifest package="shop"><application><activity android:name=".Login" android:exported="true"/></application></manifest>\n',
    "app/src/main/java/shop/Login.kt": '''package shop

import android.database.sqlite.SQLiteDatabase
import android.os.Bundle
import android.widget.EditText
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity

class Login : AppCompatActivity() {
    private lateinit var note: EditText

    fun open(db: SQLiteDatabase) {
        val user = findViewById<EditText>(R.id.user)
        val title = findViewById<TextView>(R.id.title)
        db.rawQuery("select * from users where name = '" + user.text.toString() + "'", null) // RUN:SQLI typed
        db.rawQuery("select * from users where name = '" + note.text + "'", null) // RUN:SQLI field
        db.rawQuery("select * from users where name = '" + title.text + "'", null) // NOT:SQLI label
        db.rawQuery("select * from users where name = ?", arrayOf(user.text.toString())) // NOT:SQLI bound
    }

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        open(openOrCreateDatabase("a", 0, null))
    }
}
'''}}


def main() -> int:
    bad = []
    for lang, said, want in TEXT:
        got = bangs.fixed(said.encode(), lang).decode()
        if got != want:
            bad.append(f"{lang}: {said!r} → {got!r} (바라는 것 {want!r})")
    td = tmpdir.make("ca_negation_")
    p = td / "src" / "n_kt" / "src" / "main" / "kotlin" / "shop" / "App.kt"
    p.parent.mkdir(parents=True)
    p.write_text(KT, encoding="utf-8", newline="\n")
    (td / "src" / "n_kt" / "build.gradle.kts").write_text('dependencies { implementation("org.springframework.boot:spring-boot-starter-web") }\n', encoding="utf-8")
    log = io.StringIO()
    with contextlib.redirect_stdout(log):
        run.analyze(td / "src", td / "out", workers=1)
        g = gsnap.load(td / "out", None)
    bad += [x for x in log.getvalue().splitlines() if any(w in x for w in ("실패", "건너뜀", "일부만"))]
    seen = {e["path"]: g.auth[f]["status"] for f, e in g.entries.items()}
    for path, closed in LOGIN.items():
        if (seen.get(path) == "REQUIRED") != closed:
            bad.append(f"{path}: {seen.get(path)} (로그인이 필요한가: {closed})")
    rows = json.loads((td / "out" / "findings.json").read_text(encoding="utf-8"))
    hit = {x["sink"]["line"] for x in rows if x["sink"]["cat"] == "CMDI" and x["source_confirmed"] and x["verdict"] != "SANITIZED"}
    for no, line in enumerate(KT.split("\n"), 1):
        if (m := re.search(r"// (RUN|NOT)$", line)) and (no in hit) != (m[1] == "RUN"):
            bad.append(f"App.kt:{no} {'놓침' if m[1] == 'RUN' else '헛후보'}")
    more, want, _known = check(APP, "ca_droid_")
    bad += more
    for x in bad:
        print("틀림", x)
    print(f"고쳐 읽는 글 {len(TEXT)}개 · 로그인 주소 {len(LOGIN)}개 · 명령 {KT.count('// NOT') + KT.count('// RUN')}곳 · 앱의 입력 칸 {len(want)}곳, 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
