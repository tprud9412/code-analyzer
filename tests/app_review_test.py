"""푼 앱의 점검표(analyzer/appreview.py)와 AI 자료(appareas.py · skills/feature_pack.py --kinds app · cross_check.py)가 맞게 만들어지는가.

작은 앱 하나를 분석해 본다: 볼 자리가 갈래마다 실리는가, 함께 든 외부 도구는 빠지는가, 점검표의 상태, 질문지, 다시 보는 자료, AI 의 답이 점검표에 붙는가."""
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "skills")]
import tmpdir  # noqa: E402
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

PKG = "sources/com/mini/bank/"
APP = {
    "resources/AndroidManifest.xml": """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.mini.bank" android:versionCode="7">
    <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34"/>
    <uses-permission android:name="android.permission.CAMERA"/>
    <application android:name="com.mini.bank.App" android:allowBackup="false" android:usesCleartextTraffic="false">
        <activity android:name="com.mini.bank.LinkActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.VIEW"/>
                <category android:name="android.intent.category.BROWSABLE"/>
                <data android:scheme="minibank" android:host="open"/>
            </intent-filter>
        </activity>
        <activity android:name="com.mini.bank.LockActivity" android:exported="false"/>
        <activity android:name="com.mini.bank.SendActivity" android:exported="false"/>
    </application>
</manifest>
""",
    PKG + "LinkActivity.java": """package com.mini.bank;
import android.app.Activity;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.WebView;
public class LinkActivity extends Activity {
    private WebView web;
    @Override
    public void onCreate(Bundle bundle) {
        super.onCreate(bundle);
        this.web = new WebView(this);
        this.web.getSettings().setJavaScriptEnabled(true);
        this.web.addJavascriptInterface(new Bridge(this), "bank");
        Uri data = getIntent().getData();
        this.web.loadUrl(data.getQueryParameter("url"));
    }
}
""",
    PKG + "Bridge.java": """package com.mini.bank;
import android.content.Context;
import android.webkit.JavascriptInterface;
public class Bridge {
    private final Context context;
    public Bridge(Context context) {
        this.context = context;
    }
    @JavascriptInterface
    public String accessToken() {
        return Session.token(this.context);
    }
}
""",
    PKG + "Session.java": """package com.mini.bank;
import android.content.Context;
public class Session {
    public static void save(Context context, String accessToken) {
        context.getSharedPreferences("session", 0).edit().putString("access_token", accessToken).apply();
    }
    public static String token(Context context) {
        return context.getSharedPreferences("session", 0).getString("access_token", null);
    }
    public static void logout(Context context) {
        context.getSharedPreferences("session", 0).edit().putBoolean("logged_in", false).apply();
    }
}
""",
    PKG + "Sealer.java": """package com.mini.bank;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
public class Sealer {
    public static byte[] seal(byte[] plain, byte[] keyFromServer) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(1, new SecretKeySpec(keyFromServer, "AES"));
        return cipher.doFinal(plain);
    }
}
""",
    PKG + "LockActivity.java": """package com.mini.bank;
import android.app.Activity;
import android.content.Intent;
import android.hardware.biometrics.BiometricPrompt;
public class LockActivity extends Activity {
    public void unlock(BiometricPrompt prompt) {
        prompt.authenticate(null, getMainExecutor(), new BiometricPrompt.AuthenticationCallback() {
            @Override
            public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                LockActivity.this.startActivity(new Intent(LockActivity.this, SendActivity.class));
            }
        });
    }
}
""",
    PKG + "SendActivity.java": """package com.mini.bank;
import android.app.Activity;
import android.view.View;
import android.view.WindowManager;
public class SendActivity extends Activity {
    private BankApi api;
    public void onClickTransfer(View view) {
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);
        this.api.transfer("110-222", 5000L, Session.token(this));
    }
}
""",
    PKG + "BankApi.java": """package com.mini.bank;
import retrofit2.Call;
import retrofit2.http.Field;
import retrofit2.http.Header;
import retrofit2.http.POST;
public interface BankApi {
    @POST("/v1/transfer")
    Call<String> transfer(@Field("account") String account, @Field("amount") long amount, @Header("Authorization") String token);
    @POST("/v1/withdraw")
    Call<String> withdraw(@Field("account") String account, @Field("amount") String amount);
}
""",
    PKG + "CancelViewModel.java": """package com.mini.bank;
public class CancelViewModel {
    private BankApi api;
    public void cancel(String account) {
        this.api.withdraw(account, "all");
    }
}
""",
    PKG + "databinding/DialogCancelBindingImpl.java": """package com.mini.bank.databinding;
import android.view.View;
import com.mini.bank.CancelViewModel;
public class DialogCancelBindingImpl {
    private CancelViewModel mVm;
    private String mAccount;
    private long mDirtyFlags;
    public final void _internalCallbackOnClick(int sourceId, View view) {
        CancelViewModel vm = this.mVm;
        String account = this.mAccount;
        boolean ready = vm != null;
        if (sourceId == 1) {
            if (ready) {
                vm.cancel(account);
            }
        }
        this.mDirtyFlags = 0L;
    }
}
""",
    PKG + "NoticeDialog.java": """package com.mini.bank;
import android.util.Log;
public class NoticeDialog {
    public void onResume() {
        Log.w("notice", "[EmergencyDialogFragment] constructor parameter is null");
    }
}
""",
    PKG + "App.java": """package com.mini.bank;
import android.app.Application;
import java.io.File;
public class App extends Application {
    @Override
    public void onCreate() {
        super.onCreate();
        if (isRooted()) {
            System.exit(0);
        }
    }
    private boolean isRooted() {
        return new File("/system/xbin/su").exists() || new File("/sbin/su").exists();
    }
}
""",
    "sources/com/adkit/sdk/AdView.java": """package com.adkit.sdk;
import android.content.Context;
import android.webkit.WebView;
public class AdView {
    public void show(Context context, String page) {
        WebView web = new WebView(context);
        web.getSettings().setJavaScriptEnabled(true);
        web.addJavascriptInterface(new AdBridge(), "ads");
        web.loadUrl(page);
    }
}
""",
    "sources/com/adkit/sdk/AdBridge.java": """package com.adkit.sdk;
import android.webkit.JavascriptInterface;
public class AdBridge {
    @JavascriptInterface
    public void close() {
    }
}
""",
}


def table() -> None:
    """점검표에 적은 규칙 이름과 번호가 정말 있는 것인가"""
    from app_questions import APP_GUIDE, CHECK_ALSO, CHECK_WHERE
    from analyzer import appreview
    from analyzer.code.mobile import Mobile
    code = "\n".join(p.read_text(encoding="utf-8") for p in [*(ROOT / "analyzer").glob("*.py"), *(ROOT / "analyzer" / "code").glob("*.py")] if p.name != "appreview.py")
    nos = set()
    for n in (n for it in appreview.ITEMS for n in it[0].split(" · ")):
        a, _dash, b = n.partition("–")
        nos |= {f"{i:04d}" for i in range(int(a), int(b or a) + 1)}
    assert nos == {f"{i:04d}" for i in range(1, 79)}, ("빠진 항목", {f"{i:04d}" for i in range(1, 79)} ^ nos)
    used = set()
    for it in appreview.ITEMS:
        for r in it[3]:
            if not r.startswith("@"):
                used.add(r)
                assert f'"{r.rstrip("*")}' in code, ("없는 규칙 이름", it[0], r)
    assert set(Mobile.CWE) <= used, ("점검표에 자리가 없는 규칙", set(Mobile.CWE) - used)
    for n in [*CHECK_WHERE, *CHECK_ALSO]:
        assert n in nos, ("점검표에 없는 번호", n)
    ask = {it[0].split(" · ")[0] for it in appreview.ITEMS if not it[3] and not it[4].startswith("@")}
    assert ask - set(CHECK_WHERE) - set(CHECK_ALSO) == {"0052", "0067"}, ("찾아볼 말이 없는 항목", ask - set(CHECK_WHERE) - set(CHECK_ALSO))      # 보호 솔루션의 설정 · 문서를 보아야 하는 둘은 묻지 않는다
    assert "check" in APP_GUIDE


def unread() -> None:
    """로직이 읽지 못하는 파일에 있는 앱은 "없다" 고 적지 않는다"""
    from types import SimpleNamespace
    from analyzer import appchecks, appreview
    td = tmpdir.make("ca_appreview_")
    (td / "one" / "resources" / "assets" / "flutter_assets").mkdir(parents=True)
    (td / "two" / "resources" / "assets").mkdir(parents=True)
    (td / "two" / "resources" / "assets" / "index.android.bundle").write_bytes(b"var a = 1;")
    (td / "three" / "Payload" / "A.app").mkdir(parents=True)
    (td / "three" / "Payload" / "A.app" / "main.jsbundle").write_bytes(b"\xc6\x1f\xbc\x03rest")
    got = {n: appchecks.frameworks(td / n) for n in ("one", "two", "three")}
    assert "Flutter" in got["one"][0] and got["two"] == ["React Native"] and "Hermes" in got["three"][0], got
    g = SimpleNamespace(repo_files={}, funcs={}, root=str(td))
    for n, blind in (("one", True), ("two", False), ("three", True)):
        app = appreview.App(g, n, {"platform": "ios" if n == "three" else "android", "frameworks": got[n], "guards_read": len(appchecks.MORE)}, {}, [])
        state = {i[0]: app.row(i)["state"] for i in appreview.ITEMS}
        g.repo_files = {n: [f"sources/com/bank/app/A{i}.java" for i in range(60)]}          # 화면 일부만 Flutter 인 앱: 읽은 코드의 결과를 그대로 적고, 읽지 못한 부분을 밝힌다
        part = appreview.App(g, n, {"platform": "android", "package": "com.bank.app", "frameworks": got["one"], "guards_read": len(appchecks.MORE)}, {}, [])
        row, g.repo_files = part.row(next(i for i in appreview.ITEMS if i[0] == "0007")), {}
        assert row["state"] == "나온 것 없음" and "Flutter" in row["why"], row
        assert (state["0028"], state["0007"], state["0006"]) == (("판단 불가", "판단 불가", "나온 것 없음") if blind else ("방어 없음", "나온 것 없음", "나온 것 없음")), (n, state)


def main() -> int:
    table()
    unread()
    td = tmpdir.make("ca_appreview_")
    src = td / "bank"
    for rel, text in APP.items():
        p = src / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")
    os.environ.pop("CA_NO_HISTORY", None)
    os.environ["CA_HISTORY_DIR"] = str(td / "hist")
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    run = lambda *a: subprocess.run([sys.executable, "-W", "ignore", *map(str, a)], capture_output=True, text=True, encoding="utf-8", env=env)
    r = run(ROOT / "cli.py", "analyze", src, "--out", td / "o", "--workers", "1")
    assert r.returncode == 0, r.stderr[-800:]

    # ---- 볼 자리: 갈래마다 앱이 쓴 코드가 실리고, 앱 코드에 서버용 갈래는 없다
    rows = json.loads((td / "o" / "ai" / "features.json").read_text(encoding="utf-8"))
    at = {}
    for x in rows:
        at.setdefault(x["kind"], set()).add(x["file"].rsplit("/", 1)[-1].split(".")[0])
    for kind, want in (("link", {"LinkActivity"}), ("web", {"LinkActivity"}), ("key", {"Sealer"}), ("bio", {"LockActivity"}), ("store", {"Session"}), ("act", {"SendActivity", "CancelViewModel"}), ("guard", {"App"})):
        assert want <= at.get(kind, set()), (kind, want, at)
    assert "DialogCancelBindingImpl" not in at["act"] and "NoticeDialog" not in at["guard"], ("저절로 만들어진 이음 코드 · 다른 낱말 속의 글자", at)
    assert not {"AdView", "AdBridge"} & set().union(*at.values()), ("외부 도구의 코드가 실렸다", at)
    assert not {"guess", "once", "send", "step", "trust"} & set(at), at
    assert any("logout" in x["fn"] for x in rows if x["kind"] == "store"), "로그아웃하는 자리"

    # ---- 점검표
    lists = json.loads((td / "o" / "app_checklist.json").read_text(encoding="utf-8"))
    assert len(lists) == 1 and lists[0]["package"] == "com.mini.bank" and lists[0]["platform"] == "android", lists[0].get("package")
    state = {x["no"].split(" · ")[0]: x["state"] for x in lists[0]["rows"]}
    for no, want in (("0001", "문제"), ("0020", "문제"), ("0033", "문제"), ("0038", "방어 있음"), ("0028", "방어 없음"), ("0025", "직접 확인"), ("0014", "나온 것 없음")):
        assert state.get(no) == want, (no, want, state.get(no))
    assert "com.mini.bank" in (td / "o" / "APP_CHECKLIST.md").read_text(encoding="utf-8")
    assert all(r["todo"] or r["why"] or r["places"] for r in lists[0]["rows"] if r["state"] == "직접 확인"), "무엇을 볼지 적는다"
    assert state["0035"] == "문제" and state["0029"] == "문제", "링크로 받은 주소를 웹뷰가 연다"

    # ---- 질문지: 화면 도구와 같은 명령
    pack = td / "pack"
    r = run(ROOT / "skills" / "feature_pack.py", src, "--analysis", td / "o", "--out", pack, "--kinds", "app")
    assert r.returncode == 0, r.stderr[-800:]
    ix = json.loads((pack / "index.json").read_text(encoding="utf-8"))
    kinds = {x["kind"] for x in ix["items"]}
    assert {"link", "web", "key", "bio", "store", "act", "guard", "check"} <= kinds and all(x.get("no") for x in ix["items"] if x["kind"] == "check"), kinds
    t = (pack / "features_link_01.md").read_text(encoding="utf-8")
    assert "minibank://open" in t and "getQueryParameter" in t and "adb shell am start" in t, t[-1500:]
    t = (pack / "features_check_01.md").read_text(encoding="utf-8")
    assert "찾아볼 말" in t and "CertificatePinner" in t, t[:1500]
    nos = {x["no"] for x in ix["items"] if x["kind"] == "check"}
    assert not nos & {x["no"] for x in lists[0]["rows"] if x["state"] in ("문제", "양호", "방어 있음", "나온 것 없음")}, ("이미 정해진 항목은 묻지 않는다", nos)

    # ---- 다시 보는 자료: 답을 적는 말이 하나여야 한다
    def answer(where: Path, name: str, items: list) -> None:
        (where / name).write_text(json.dumps(items, ensure_ascii=False), encoding="utf-8")
    first = {}
    for x in ix["items"]:
        first.setdefault(x["kind"], []).append({"id": x["id"], "verdict": "MISSING" if x["kind"] == "link" else "N/A", "line": f"{x['file']}:{x['line'] or 1}", "reason": "막는 줄이 없다", "summary": "링크로 아무 페이지나 열립니다"})
    for kind, items in first.items():
        answer(pack, f"answers_{kind}_01.json", items)
    r = run(ROOT / "skills" / "cross_check.py", pack)
    assert r.returncode == 3 and "second/batch_01.md" in r.stdout, r.stdout[-800:] + r.stderr[-400:]
    t = "".join(p.read_text(encoding="utf-8") for p in sorted((pack / "second").glob("batch_*.md")))
    assert "# L01 " in t and "같은 기기의 다른 앱" in t and "`MISSING`" in t and "`N/A`" in t, t[:2500]
    assert "답은 이 폴더의" not in t and "`FP`" not in t and "FINDING`" not in t, "첫 검토의 답 쓰는 법이나 후보 판정의 낱말이 섞였다"

    # ---- AI 의 답이 점검표에 붙는다. 점검표의 답은 검토 대상을 늘리지 않고, 링크 답은 후보가 된다
    from analyzer.review import sessions
    from analyzer.server import State
    st = State(td / "dash", 1)
    st.load(json.loads((td / "o" / "run.json").read_text(encoding="utf-8"))["run_id"])
    assert st.stats["apps"] == 1 and len(st.app_list()[0]["rows"]) == len(lists[0]["rows"])
    before = len(st.candidates)
    sessions.sync(st)
    apps = st.app_list()
    told = {r["no"]: r["ai"] for r in apps[0]["rows"] if r.get("ai")}
    assert set(told) == nos and all(a["answer"] == "N/A" and a["reason"] for a in told.values()), (told, nos)
    links = [x for x in ix["items"] if x["kind"] == "link"]
    said = [c for c in st.candidates if c.get("origin") == "ai" or c["key"] not in {k["key"] for k in st.code_candidates}]
    assert len(st.candidates) == before + len(said) and len(said) <= len(links) and all(c["type"] == "MOBILE" and c["title"].startswith("밖에서 열리는 화면") for c in said), [(c["type"], c["title"]) for c in said]
    print("OK 앱 점검표 · 볼 자리 · 질문지 · 다시 보기 · AI 답이 점검표에 붙기")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
