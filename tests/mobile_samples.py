"""mobile_test.py 의 표본: 결함이 있는 함수와 똑같은 일을 바르게 하는 함수의 짝. 모두 지어낸 앱이다.

  // HIT 규칙     그 함수에서 규칙이 나와야 한다
  // OK           그 함수에서 모바일 후보가 하나도 나오면 안 된다"""

# 풀어낸 앱(jadx): import 없이 이름을 끝까지 적는다
_CRYPTO = '''package com.bank.app;

public final class Crypto {
    private static final byte[] KEY = com.bank.app.Seeds.first();
    private static final java.lang.String SALT = "bank-salt-2019";
    private final android.content.SharedPreferences store;

    public Crypto(android.content.Context context) {
        this.store = context.getSharedPreferences("conf", 0);
    }

    public static byte[] sealAccount(byte[] data) throws java.lang.Exception { // HIT key-fixed
        javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/CBC/PKCS5Padding");
        byte[] iv = new byte[16];
        new java.security.SecureRandom().nextBytes(iv);
        cipher.init(1, new javax.crypto.spec.SecretKeySpec(KEY, "AES"), new javax.crypto.spec.IvParameterSpec(iv));
        return cipher.doFinal(data);
    }

    public static javax.crypto.spec.SecretKeySpec apiKey() { // HIT key-fixed
        return new javax.crypto.spec.SecretKeySpec(android.util.Base64.decode(com.bank.app.BuildConfig.API_SIGN, 0), "HmacSHA256");
    }

    public javax.crypto.spec.SecretKeySpec named(android.content.Context context) { // HIT key-fixed
        java.lang.String value = context.getString(R.string.sign_key);
        return new javax.crypto.spec.SecretKeySpec(value.getBytes(java.nio.charset.StandardCharsets.UTF_8), "AES");
    }

    public static javax.crypto.SecretKey perDevice(android.content.Context context) throws java.lang.Exception { // HIT key-device
        java.lang.String id = android.provider.Settings.Secure.getString(context.getContentResolver(), "android_id");
        byte[] raw = java.security.MessageDigest.getInstance("SHA-256").digest((id + "x9").getBytes());
        return new javax.crypto.spec.SecretKeySpec(raw, "AES");
    }

    public javax.crypto.SecretKey saved() { // HIT key-plain
        java.lang.String text = this.store.getString("db_seed", "");
        return new javax.crypto.spec.SecretKeySpec(android.util.Base64.decode(text, 0), "AES");
    }

    public static byte[] sealWith(javax.crypto.SecretKey key, byte[] data) throws java.lang.Exception { // HIT iv-fixed
        javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(1, key, new javax.crypto.spec.IvParameterSpec(new byte[16]));
        return cipher.doFinal(data);
    }

    public static byte[] sealGcm(javax.crypto.SecretKey key, byte[] data) throws java.lang.Exception { // HIT iv-fixed
        byte[] nonce = "unique-nonce".getBytes();
        javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(1, key, new javax.crypto.spec.GCMParameterSpec(128, nonce));
        return cipher.doFinal(data);
    }

    public static byte[] openGcm(javax.crypto.SecretKey key, byte[] box) throws java.lang.Exception { // OK
        byte[] nonce = java.util.Arrays.copyOfRange(box, 0, 12);
        javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(2, key, new javax.crypto.spec.GCMParameterSpec(128, nonce));
        return cipher.doFinal(box, 12, box.length - 12);
    }

    public static javax.crypto.SecretKey fromPin(char[] pin) throws java.lang.Exception { // HIT kdf-weak
        javax.crypto.spec.PBEKeySpec spec = new javax.crypto.spec.PBEKeySpec(pin, SALT.getBytes(), 1000, 256);
        return javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec);
    }

    public static javax.crypto.SecretKey fromPassword(char[] password, byte[] salt) throws java.lang.Exception { // OK
        javax.crypto.spec.PBEKeySpec spec = new javax.crypto.spec.PBEKeySpec(password, salt, 310000, 256);
        byte[] raw = javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        return new javax.crypto.spec.SecretKeySpec(raw, "AES");
    }

    public static javax.crypto.SecretKey fromStore(java.lang.String alias) throws java.lang.Exception { // OK
        java.security.KeyStore store = java.security.KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        return (javax.crypto.SecretKey) store.getKey(alias, null);
    }

    public static javax.crypto.SecretKey fromServer(com.bank.app.Session session) { // OK
        return new javax.crypto.spec.SecretKeySpec(session.exchange().shared(), "AES");
    }

    public static java.security.KeyPair pair() throws java.lang.Exception { // HIT key-short
        java.security.KeyPairGenerator gen = java.security.KeyPairGenerator.getInstance("RSA");
        gen.initialize(1024);
        return gen.generateKeyPair();
    }

    public static java.security.KeyPair pairLong() throws java.lang.Exception { // OK
        java.security.KeyPairGenerator gen = java.security.KeyPairGenerator.getInstance("RSA");
        gen.initialize(3072);
        return gen.generateKeyPair();
    }

    public static int code() { // HIT seed-fixed
        java.security.SecureRandom random = new java.security.SecureRandom("bank".getBytes());
        return random.nextInt(1000000);
    }

    public static int freshCode() { // OK
        return new java.security.SecureRandom().nextInt(1000000);
    }
}
'''

_SEEDS = '''package com.bank.app;

final class Seeds {
    static byte[] first() {
        return new java.lang.String(new char[]{'k', '3', 'y', '-', 'b', 'a', 'n', 'k', '-', '2', '0', '1', '9', '-', '0', '1'}).getBytes();
    }
}
'''

_CONFIG = '''package com.bank.app;

public final class BuildConfig {
    public static final java.lang.String API_SIGN = "bWFkZS11cC1zaWduaW5nLWtleQ==";
    public static final boolean DEBUG = false;
}
'''

_LOCK = '''package com.bank.app;

public class LockActivity extends androidx.fragment.app.FragmentActivity {
    private android.widget.EditText pinInput;

    void askFinger(androidx.biometric.BiometricPrompt prompt, androidx.biometric.BiometricPrompt.PromptInfo info) { // HIT bio-bool
        prompt.authenticate(info);
    }

    void unlock() { // HIT pin-local
        java.lang.String saved = getSharedPreferences("lock", 0).getString("app_pin", "");
        if (this.pinInput.getText().toString().equals(saved)) {
            open();
        }
    }

    void unlockHashed() { // HIT pin-local
        android.content.SharedPreferences prefs = getSharedPreferences("lock", 0);
        java.lang.String typed = com.bank.app.Hashes.md5(this.pinInput.getText().toString());
        if (kotlin.jvm.internal.Intrinsics.areEqual(prefs.getString("pin_hash", null), typed)) {
            open();
        }
    }

    void changePin(android.widget.EditText first, android.widget.EditText again) { // OK
        java.lang.String pin = first.getText().toString();
        if (!pin.equals(again.getText().toString())) {
            return;
        }
        com.bank.app.Api.changePin(pin);
    }

    void adminMenu(android.widget.EditText code) { // HIT secret-local
        if (code.getText().toString().equals("OPS-7788")) {
            open();
        }
    }

    void amount(android.widget.EditText amount, android.widget.TextView kind) { // OK
        if (amount.getText().toString().equals("0") || kind.getText().toString().equals("직접 입력") || kind.getText().toString().equals("ALL")) {
            open();
        }
    }

    void open() { // OK
        startActivity(new android.content.Intent(this, com.bank.app.HomeActivity.class));
    }
}
'''

_HASHES = '''package com.bank.app;

final class Hashes {
    static java.lang.String md5(java.lang.String text) {
        try {
            byte[] raw = java.security.MessageDigest.getInstance("MD5").digest(text.getBytes());
            return new java.math.BigInteger(1, raw).toString(16);
        } catch (java.security.NoSuchAlgorithmException e) {
            return "";
        }
    }
}
'''

_KEYED = '''package com.bank.app;

public class FingerLogin {
    void ask(androidx.biometric.BiometricPrompt prompt, androidx.biometric.BiometricPrompt.PromptInfo info, javax.crypto.Cipher cipher) { // HIT bio-key-free
        prompt.authenticate(info, new androidx.biometric.BiometricPrompt.CryptoObject(cipher));
    }

    void done(androidx.biometric.BiometricPrompt.AuthenticationResult result) throws java.lang.Exception {
        com.bank.app.Api.login(result.getCryptoObject().getCipher().doFinal(com.bank.app.Vault.sealed()));
    }

    void make() throws java.lang.Exception {
        javax.crypto.KeyGenerator gen = javax.crypto.KeyGenerator.getInstance("AES", "AndroidKeyStore");
        gen.init(new android.security.keystore.KeyGenParameterSpec.Builder("login", 3).setBlockModes("GCM").setEncryptionPaddings("NoPadding").build());
        gen.generateKey();
    }
}
'''

_NET = '''package com.bank.app;

public class Net {
    static class Trust implements javax.net.ssl.X509TrustManager {
        @Override
        public void checkClientTrusted(java.security.cert.X509Certificate[] chain, java.lang.String type) {
        }

        @Override
        public void checkServerTrusted(java.security.cert.X509Certificate[] chain, java.lang.String type) { // HIT tls-any
        }

        @Override
        public java.security.cert.X509Certificate[] getAcceptedIssuers() {
            return new java.security.cert.X509Certificate[0];
        }
    }

    static class Pinned implements javax.net.ssl.X509TrustManager {
        private final javax.net.ssl.X509TrustManager inner;

        Pinned(javax.net.ssl.X509TrustManager inner) {
            this.inner = inner;
        }

        @Override
        public void checkClientTrusted(java.security.cert.X509Certificate[] chain, java.lang.String type) throws java.security.cert.CertificateException {
            this.inner.checkClientTrusted(chain, type);
        }

        @Override
        public void checkServerTrusted(java.security.cert.X509Certificate[] chain, java.lang.String type) throws java.security.cert.CertificateException { // OK
            this.inner.checkServerTrusted(chain, type);
        }

        @Override
        public java.security.cert.X509Certificate[] getAcceptedIssuers() {
            return this.inner.getAcceptedIssuers();
        }
    }

    static class Names implements javax.net.ssl.HostnameVerifier {
        @Override
        public boolean verify(java.lang.String host, javax.net.ssl.SSLSession session) { // HIT tls-any
            return true;
        }
    }

    static class StrictNames implements javax.net.ssl.HostnameVerifier {
        @Override
        public boolean verify(java.lang.String host, javax.net.ssl.SSLSession session) { // OK
            return javax.net.ssl.HttpsURLConnection.getDefaultHostnameVerifier().verify("api.bank.example", session);
        }
    }

    static javax.net.ssl.SSLSocket raw(java.lang.String host) throws java.io.IOException { // HIT tls-host
        javax.net.ssl.SSLSocketFactory factory = (javax.net.ssl.SSLSocketFactory) javax.net.ssl.SSLSocketFactory.getDefault();
        return (javax.net.ssl.SSLSocket) factory.createSocket(host, 8443);
    }

    static java.lang.String endpoint(boolean test) { // HIT dev-left
        return test ? "https://dev-api.bankapp.co.kr/v1" : "https://api.bankapp.co.kr/v1";
    }
}
'''

_SMS = '''package com.bank.app;

public class ShareReceiver extends android.content.BroadcastReceiver {
    @Override
    public void onReceive(android.content.Context context, android.content.Intent intent) { // HIT sms-out
        java.lang.String to = intent.getStringExtra("to");
        android.telephony.SmsManager.getDefault().sendTextMessage(to, null, "가입을 축하합니다", null, null);
    }

    static void invite(android.widget.EditText phone) { // OK
        android.telephony.SmsManager.getDefault().sendTextMessage(phone.getText().toString(), null, "같이 써요", null, null);
    }
}
'''

_MANIFEST = '''<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.bank.app" android:versionCode="1">
    <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34"/>
    <application android:name="com.bank.app.App" android:allowBackup="false">
        <activity android:name="com.bank.app.LockActivity" android:exported="false"/>
        <receiver android:name="com.bank.app.ShareReceiver" android:exported="true"/>
        <activity android:name="com.bank.app.Inbox" android:exported="true"/>
    </application>
</manifest>
'''

# 열쇠를 생성자에서 넣고 getter 로 꺼내 암호화 도구에 넘긴다. 부르는 곳 가운데 하나는 출처를 알 수 없다
_KEEPER = '''package com.bank.app;

public final class Keeper {
    public static final com.bank.app.Keeper INSTANCE = new com.bank.app.Keeper();
    private java.lang.String boxWord;

    private Keeper() {
        this.boxWord = "Qm9va3NoZWxmLWJveC13b3JkLTAx";
    }

    public final java.lang.String getBoxWord() {
        return this.boxWord;
    }

    public final void setBoxWord(java.lang.String str) {
        this.boxWord = str;
    }
}
'''

_BOXER = '''package com.bank.app;

public final class Boxer {
    private static byte[] start = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};

    public static java.lang.String a(java.lang.String str, java.lang.String word) throws java.lang.Exception { // HIT key-fixed
        byte[] bytes = word.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(1, new javax.crypto.spec.SecretKeySpec(bytes, "AES"), new javax.crypto.spec.IvParameterSpec(start));
        return android.util.Base64.encodeToString(cipher.doFinal(str.getBytes()), 0);
    }

    public static java.lang.String b(java.lang.String str, javax.crypto.SecretKey key) throws java.lang.Exception { // HIT iv-fixed
        javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(1, key, new javax.crypto.spec.IvParameterSpec(start));
        return android.util.Base64.encodeToString(cipher.doFinal(str.getBytes()), 0);
    }

    public static java.lang.String c(java.lang.String str, javax.crypto.SecretKey key) throws java.lang.Exception { // OK
        java.lang.StringBuilder sb = new java.lang.StringBuilder();
        sb.append(new java.security.SecureRandom().nextInt(90000000) + 10000000).append(java.lang.System.nanoTime());
        javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(1, key, new javax.crypto.spec.IvParameterSpec(sb.toString().substring(0, 16).getBytes()));
        return sb.toString().substring(0, 16) + android.util.Base64.encodeToString(cipher.doFinal(str.getBytes()), 0);
    }

    public static void setStart(byte[] bArr) {
        start = bArr;
    }
}
'''

_DRAWER = '''package com.bank.app;

public final class Drawer {
    private final android.content.SharedPreferences prefs;

    public Drawer(android.content.Context context) {
        this.prefs = context.getSharedPreferences("drawer", 0);
    }

    public final void keep(java.lang.String refreshToken, java.lang.String word) throws java.lang.Exception { // OK
        this.prefs.edit().putString("RefreshToken", com.bank.app.Boxer.a(refreshToken, word)).apply();
    }

    public final void afterLogin(com.bank.app.Session session) throws java.lang.Exception { // OK
        keep(session.getRefreshToken(), com.bank.app.Keeper.INSTANCE.getBoxWord());
    }

    public final void afterRenew(com.bank.app.Session session, com.bank.app.Remote remote) throws java.lang.Exception { // OK
        keep(session.getRefreshToken(), remote.word());
    }
}
'''

_ACCOUNTS = '''package com.bank.app;

public final class Accounts {
    private final java.util.HashMap<java.lang.String, java.lang.String> known() {
        java.util.HashMap<java.lang.String, java.lang.String> map = new java.util.HashMap<>();
        map.put("ops", "0ps!desk77");
        return map;
    }

    public final boolean check(android.widget.EditText id, android.widget.EditText password) { // HIT secret-local
        java.lang.String saved = known().get(id.getText().toString());
        return kotlin.text.StringsKt.equals$default(saved, password.getText().toString(), false, 2, null);
    }

    public final boolean same(java.util.Map<java.lang.String, java.lang.String> fromServer, android.widget.EditText code) { // OK
        return kotlin.text.StringsKt.equals$default(fromServer.get("code"), code.getText().toString(), false, 2, null);
    }
}
'''

# 소스 저장소: Kotlin
_KT_STORE = '''package com.shop.data

import android.content.Context
import android.content.SharedPreferences
import android.util.Log
import androidx.appcompat.app.AppCompatActivity
import java.io.File

class SettingsActivity : AppCompatActivity() {
    private val prefs: SharedPreferences by lazy { getSharedPreferences("shop", Context.MODE_PRIVATE) }

    fun keep(accessToken: String, refreshToken: String) { // HIT store-plain
        prefs.edit().putString("access_token", accessToken).putString(KEY_REFRESH, refreshToken).apply()
    }

    fun keepPush(token: String, expiresAt: String) {
        prefs.edit().putString("push_token", token).putString("token_expires_at", expiresAt).apply()
    }

    fun signIn(id: String, password: String) { // HIT leak-log
        Log.d("SignIn", "id=$id password=$password")
        api.signIn(id, password)
    }

    fun refresh(token: String?) { // OK
        Log.d("SignIn", "token refreshed, length=${token?.length}")
        Log.i("SignIn", "has token: ${token != null}")
    }

    fun export(refreshToken: String) { // HIT store-shared
        val file = File(getExternalFilesDir(null), "session.txt")
        file.writeText(refreshToken)
    }

    fun exportPhoto(bytes: ByteArray) { // OK
        File(getExternalFilesDir(null), "photo.jpg").writeBytes(bytes)
    }

    companion object {
        const val KEY_REFRESH = "refresh_token"
    }
}
'''

_KT_SAFE = '''package com.shop.data

import android.content.Context
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

class TokenVault(context: Context) {
    private val prefs = EncryptedSharedPreferences.create(context, "vault", MasterKey.Builder(context).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV, EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM)

    fun keep(accessToken: String) { // OK
        prefs.edit().putString("access_token", accessToken).apply()
    }
}
'''

_KT_SEALED = '''package com.shop.data

import android.content.SharedPreferences

class SealedStore(private val prefs: SharedPreferences, private val box: KeystoreBox) {
    fun keep(refreshToken: String) { // OK
        prefs.edit().putString("refresh_token", box.encrypt(refreshToken)).apply()
    }
}
'''

_KT_WEB = '''package com.shop.web

import android.content.Context
import android.net.http.SslError
import android.webkit.GeolocationPermissions
import android.webkit.JavascriptInterface
import android.webkit.PermissionRequest
import android.webkit.SslErrorHandler
import android.webkit.WebChromeClient
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast

class ShopBridge(private val context: Context, private val session: Session) {
    @JavascriptInterface
    fun getAccessToken(): String = session.accessToken // HIT bridge-power
}

class CheckedBridge(private val webView: WebView, private val session: Session) {
    @JavascriptInterface
    fun getAccessToken(): String { // OK
        val host = Uri.parse(webView.url).host
        return if (host == "www.shop.example") session.accessToken else ""
    }
}

class PopupBridge(private val webView: WebView, private val session: Session) {
    @JavascriptInterface
    fun openPopup(page: PopupPage) { // HIT bridge-power
        val target = page.getUrl()
        session.remember(session.accessToken)
        webView.post { webView.loadUrl(Config.SERVER.getHost() + target) }
    }
}

class PrefixBridge(private val webView: WebView, private val session: Session) {
    @JavascriptInterface
    fun getRefreshToken(): String { // OK
        val page = webView.getUrl() ?: ""
        if (!page.startsWith("https://www.shop.example/")) return ""
        return session.refreshToken
    }
}

class ToastBridge(private val context: Context) {
    @JavascriptInterface
    fun showToast(text: String) { // OK
        Toast.makeText(context, text, Toast.LENGTH_SHORT).show()
    }
}

class OpenChrome : WebChromeClient() {
    override fun onPermissionRequest(request: PermissionRequest) { // HIT web-grant
        request.grant(request.resources)
    }

    override fun onGeolocationPermissionsShowPrompt(origin: String, callback: GeolocationPermissions.Callback) { // HIT web-grant
        callback.invoke(origin, true, true)
    }
}

class CarefulChrome : WebChromeClient() {
    override fun onPermissionRequest(request: PermissionRequest) { // OK
        if (request.origin.host == "www.shop.example") request.grant(request.resources) else request.deny()
    }
}

class LooseClient : WebViewClient() {
    override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) { // HIT tls-any
        handler.proceed()
    }
}

class StrictClient : WebViewClient() {
    override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) { // OK
        handler.cancel()
    }
}

class Setup {
    fun prepare(web: WebView) { // HIT web-safe-off
        web.settings.safeBrowsingEnabled = false
        web.settings.setSafeBrowsingEnabled(false)
    }
}
'''

_KT_NET = '''package com.shop.net

import okhttp3.OkHttpClient

object Clients {
    fun loose(): OkHttpClient = OkHttpClient.Builder().hostnameVerifier { _, _ -> true }.build() // HIT tls-any

    fun strict(): OkHttpClient = OkHttpClient.Builder().build() // OK
}
'''

_KT_BIO = '''package com.shop.auth

import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import javax.crypto.Cipher

class KeyedLogin(private val prompt: BiometricPrompt, private val keys: KeyVault) {
    fun ask(cipher: Cipher) { // HIT bio-weak
        val info = BiometricPrompt.PromptInfo.Builder().setTitle("결제 확인").setAllowedAuthenticators(BIOMETRIC_STRONG or DEVICE_CREDENTIAL).build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
        keys.open(result.cryptoObject!!.cipher!!)
    }

    fun spec(alias: String) = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
        .setUserAuthenticationRequired(true).setInvalidatedByBiometricEnrollment(false).setBlockModes(KeyProperties.BLOCK_MODE_GCM).build()
}
'''

_KT_DB = '''package com.shop.db

import android.content.Context
import net.sqlcipher.database.SQLiteDatabase
import net.sqlcipher.database.SQLiteOpenHelper

class CartDb(context: Context) : SQLiteOpenHelper(context, "cart.db", null, 1) {
    fun open(): SQLiteDatabase = getWritableDatabase("cart-secret-1") // HIT key-fixed

    fun openWith(vault: KeyVault): SQLiteDatabase = getWritableDatabase(vault.databaseKey()) // OK
}
'''

_KT_NOTE = '''package com.shop.push

import android.content.Context
import androidx.core.app.NotificationCompat

class Notes(private val context: Context) {
    fun otp(otp: String) = NotificationCompat.Builder(context, "auth").setContentTitle("인증번호").setContentText("인증번호 " + otp).build() // HIT leak-notify

    fun order(orderNo: String) = NotificationCompat.Builder(context, "order").setContentText("주문 " + orderNo + " 이 출발했어요").build() // OK
}
'''

# iOS 소스
_IOS_AUTH = '''import Foundation
import LocalAuthentication
import CryptoKit
import UIKit

final class LockViewController: UIViewController {
    func unlock() { // HIT bio-bool
        let context = LAContext()
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "잠금 해제") { ok, _ in
            if ok { self.open() }
        }
    }

    func seal(_ text: Data) throws -> Data { // HIT key-fixed
        let key = SymmetricKey(data: "0123456789abcdef0123456789abcdef".data(using: .utf8)!)
        return try AES.GCM.seal(text, using: key).combined!
    }

    func sealFresh(_ text: Data) throws -> Data { // OK
        let key = SymmetricKey(size: .bits256)
        return try AES.GCM.seal(text, using: key).combined!
    }

    func sealShared(_ text: Data, secret: Data) throws -> Data { // OK
        return try AES.GCM.seal(text, using: SymmetricKey(data: secret)).combined!
    }

    func pay(code: UITextField) { // HIT secret-local
        guard code.text == "TEST-9911-OK" else { return }
        open()
    }

    func confirm(first: UITextField, again: UITextField) { // OK
        if first.text == again.text && first.text != "" { open() }
    }

    func checkPin(field: UITextField) { // HIT pin-local
        if field.text == UserDefaults.standard.string(forKey: "app_pin") { open() }
    }

    func open() {}
}
'''

_IOS_STORE = '''import Foundation
import Security
import UIKit

final class SessionStore {
    func keep(accessToken: String) { // HIT store-plain
        UserDefaults.standard.set(accessToken, forKey: "access_token")
    }

    func keepTheme(_ theme: String) { // OK
        UserDefaults.standard.set(theme, forKey: "theme")
    }

    func keepAlways(token: Data) { // HIT keychain-open
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: "token",
                                    kSecAttrAccessible as String: kSecAttrAccessibleAlways, kSecValueData as String: token]
        SecItemAdd(query as CFDictionary, nil)
    }

    func keepSafely(token: Data) { // OK
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: "token",
                                    kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly, kSecValueData as String: token]
        SecItemAdd(query as CFDictionary, nil)
    }

    func copyPassword(password: String) { // HIT leak-clip
        UIPasteboard.general.string = password
    }

    func copyLink(shareLink: String) { // OK
        UIPasteboard.general.string = shareLink
    }

    func writeOpen(_ data: Data, to url: URL) throws { // HIT file-open
        try data.write(to: url, options: .noFileProtection)
    }

    func signIn(id: String, password: String) { // HIT leak-log
        print("sign in \\(id) \\(password)")
    }
}
'''

_IOS_NET = '''import Foundation
import WebKit

final class LooseDelegate: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) { // HIT tls-any
        completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))
    }
}

final class StrictDelegate: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) { // OK
        guard let trust = challenge.protectionSpace.serverTrust, SecTrustEvaluateWithError(trust, nil) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }
}

final class Page: NSObject, WKScriptMessageHandler {
    let session = Session()

    func prepare(_ web: WKWebView) { // HIT web-file
        web.configuration.preferences.setValue(true, forKey: "allowFileAccessFromFileURLs")
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) { // HIT bridge-power
        message.webView?.evaluateJavaScript("done('\\(session.accessToken)')")
    }
}
'''

# 기계어를 되짚은 iOS 코드: 상수가 숫자로 나온다
_IPA = '''// Pay 의 기계어를 되짚은 코드. 원본 소스가 아니며 지역 변수의 이름은 새로 지은 것이다

class PayLock: NSObject {
    var _pin: NSString?

    // 0x100004000 -[PayLock ask]
    func ask() { // HIT bio-bool
        let context = LAContext()
        context.evaluatePolicy(1, localizedReason: "확인", reply: { (ok, error) in
            if ok {
                self.open()
            }
        })
    }

    // 0x100004400 -[PayLock save:]
    func save(_ token: Any?) { // HIT store-plain
        let defaults = NSUserDefaults.standardUserDefaults()
        defaults.setObject(token, forKey: "refreshToken")
    }

    // 0x100004600 -[PayLock connection:willSendRequestForAuthenticationChallenge:]
    func connection(_ connection: Any?, willSendRequestForAuthenticationChallenge challenge: Any?) { // HIT tls-any
        let serverTrust = challenge.protectionSpace.serverTrust
        challenge.sender.useCredential(NSURLCredential(trust: serverTrust), forAuthenticationChallenge: challenge)
    }

    // 0x100004800 -[PayLock open]
    func open() {
    }

    // 0x100004900 -[PayLock seal:]
    func seal(_ data: Any?) -> Any? { // HIT key-fixed
        var error = nil
        return RNEncryptor.encryptData(data, withSettings: kRNCryptorAES256Settings, password: "p4y-l0ck-key", error: &error)
    }
}
'''

_IPA_USER = '''// Pay 의 기계어를 되짚은 코드. 원본 소스가 아니며 지역 변수의 이름은 새로 지은 것이다

class PayUser: NSObject {

    // 0x100005000 -[PayUser keepUser:password:]
    func keepUser(_ user: Any?, password: Any?) { // HIT store-plain
        let dictionary = NSMutableDictionary()
        dictionary.setValue(user, forKey: "username")
        dictionary.setValue(password, forKey: "password")
        dictionary.write(toFile: self.path(), atomically: true)
    }
}
'''

# 데이터베이스에 넣는 비밀값
_ROWS_JAVA = '''package com.bank.app;

public final class AccountTable extends android.database.sqlite.SQLiteOpenHelper {
    public AccountTable(android.content.Context context) {
        super(context, "account.db", (android.database.sqlite.SQLiteDatabase.CursorFactory) null, 1);
    }

    @java.lang.Override
    public void onCreate(android.database.sqlite.SQLiteDatabase db) {
        db.execSQL("CREATE TABLE account (id INTEGER PRIMARY KEY, name TEXT, access_token TEXT)");
    }

    public void keep(java.lang.String name, java.lang.String token) { // HIT store-plain
        android.content.ContentValues values = new android.content.ContentValues();
        values.put("name", name);
        values.put("access_token", token);
        getWritableDatabase().insert("account", null, values);
    }

    public void theme(java.lang.String theme) { // OK
        android.content.ContentValues values = new android.content.ContentValues();
        values.put("theme", theme);
        getWritableDatabase().insert("settings", null, values);
    }
}
'''

_ROWS_SCHEMA = '''package com.bank.app;

public final class MemberTable {
    private static final java.lang.String MAKE = "CREATE TABLE member (id INTEGER PRIMARY KEY, password TEXT)";

    public void make(android.database.sqlite.SQLiteDatabase db) { // HIT store-plain
        db.execSQL(MAKE);
    }
}
'''

_ROWS_HASHED = '''package com.bank.app;

public final class LoginTable {
    public void make(android.database.sqlite.SQLiteDatabase db) { // OK
        db.execSQL("CREATE TABLE login (id INTEGER PRIMARY KEY, password_hash TEXT, push_token TEXT, token_expire_at INTEGER)");
    }

    public void share(android.content.Context context, java.lang.String token) { // OK
        org.json.JSONObject body = new org.json.JSONObject();
        body.put("access_token", token);
        com.bank.app.Net.send(body);
    }
}
'''

# 변수 이름이 지워진 앱의 로그: 글에 적힌 이름표만 남는다
_LABELS = '''package com.bank.app;

public final class C0451a {
    public void m1(java.lang.String str, java.lang.String str2) { // HIT leak-log
        android.util.Log.d("Login", "id=" + str + ", password=" + str2);
    }

    public void m2(java.lang.String str) { // HIT leak-log
        android.util.Log.d("accesstoken", str);
    }

    public void m3(java.lang.String str) { // HIT leak-log
        android.util.Log.i("Pay", java.lang.String.format("card number: %s", str));
    }

    public void m4(java.lang.String str, boolean z, int i) { // OK
        android.util.Log.d("Login", "password length = " + str.length());
        android.util.Log.d("Login", "password=" + z + ", token count: " + i);
        android.util.Log.d("token", "refresh failed");
        android.util.Log.d("Login", "password changed: " + str);
    }

    public void onNewToken(java.lang.String str) { // OK
        android.util.Log.d("Messaging", "token: " + str);
    }
}
'''

# 앱이 만든 로그 함수: 이 배포판에서 정말 남기는 것만 문제다
_LOG_OFF = '''package com.bank.app;

public final class QuietLog {
    private static final boolean m5() {
        return false;
    }

    public static void m6(java.lang.String str, java.lang.String str2) {
        if (!m5()) {
            return;
        }
        android.util.Log.d(str, str2);
    }

    public static void m7(java.lang.String str) {
    }
}
'''

_LOG_ON = '''package com.bank.app;

public final class LoudLog {
    public static void m8(java.lang.String str) {
        m9("bank", str);
    }

    private static void m9(java.lang.String str, java.lang.String str2) {
        android.util.Log.e(str, str2);
    }
}
'''

_LOG_USE = '''package com.bank.app;

public final class Entrance {
    public void quiet(java.lang.String str) { // OK
        com.bank.app.QuietLog.m6("Login", "password : " + str);
        com.bank.app.QuietLog.m7("password : " + str);
    }

    public void loud(java.lang.String str) { // HIT leak-log
        com.bank.app.LoudLog.m8("password : " + str);
    }

    public void address(java.lang.String accessToken) { // OK
        com.bank.app.QuietLog.m6("Login", "url : https://bank.example/home?accessToken=" + accessToken);
    }
}
'''

_LOG_KT = '''package com.shop.data

import android.app.Application
import android.util.Log
import timber.log.Timber

class ShopApp : Application() {
    override fun onCreate() {
        if (BuildConfig.DEBUG) Timber.plant(Timber.DebugTree())
    }
}

class LoginNote {
    fun debugOnly(password: String) { // OK
        if (BuildConfig.DEBUG) {
            Log.d("LoginNote", "password=$password")
        }
    }

    fun noTree(password: String) { // OK
        Timber.d("password=%s", password)
    }

    fun release(password: String) { // HIT leak-log
        if (!BuildConfig.DEBUG) {
            Log.d("LoginNote", "password=$password")
        }
    }
}
'''

_LOG_TREE = '''package com.shop.vault

import android.app.Application
import timber.log.Timber

class VaultApp : Application() {
    override fun onCreate() {
        Timber.plant(CrashTree())
    }
}

class VaultNote {
    fun note(password: String) { // HIT leak-log
        Timber.d("password=%s", password)
    }
}
'''

_LOG_IOS = '''import Foundation

final class SignNote {
    func debugOnly(password: String) { // OK
        #if DEBUG
        print("password: \\(password)")
        #endif
    }

    func always(password: String) { // HIT leak-log
        #if DEBUG
        print("sign in")
        #endif
        print("password: \\(password)")
    }
}
'''

_ROWS_KT = '''package com.shop.data

import android.content.ContentValues
import android.content.SharedPreferences
import android.database.sqlite.SQLiteDatabase
import androidx.core.content.edit
import androidx.room.Entity
import androidx.room.PrimaryKey

class CardTable(private val db: SQLiteDatabase, private val prefs: SharedPreferences) {
    fun keepCard(cardNumber: String) { // HIT store-plain
        val values = ContentValues().apply {
            put("card_number", cardNumber)
        }
        db.insert("card", null, values)
    }
}

class PinTable(private val prefs: SharedPreferences) {
    fun note(memo: String) { // OK
        prefs.edit { putString("memo", memo) }
    }
}
'''

_ROWS_KTX = '''package com.shop.data

import android.content.SharedPreferences
import androidx.core.content.edit

class PinPrefs(private val prefs: SharedPreferences) {
    fun keepPin(pin: String) { // HIT store-plain
        prefs.edit { putString("login_pin", pin) }
    }
}
'''

_ROWS_ROOM = '''package com.shop.data

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "session") // HIT store-plain
data class SessionRow(
    @PrimaryKey val id: Long,
    @ColumnInfo(name = "refresh_token") val refreshToken: String,
)
'''

_ROWS_ROOM_OK = '''package com.shop.data

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "recent") // OK
data class RecentRow(
    @PrimaryKey val id: Long,
    val title: String,
    val encryptedToken: String,
)
'''

_ROWS_LOCKED = '''package com.shop.vault

import android.content.ContentValues
import net.zetetic.database.sqlcipher.SQLiteDatabase
import net.zetetic.database.sqlcipher.SupportOpenHelperFactory

class VaultTable(private val db: SQLiteDatabase) {
    fun open(key: ByteArray) = SupportOpenHelperFactory(key) // OK

    fun keep(password: String) { // OK
        val values = ContentValues()
        values.put("password", password)
        db.insert("vault", null, values)
    }
}
'''

_POD = '''import Foundation

final class PodDelegate: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) { // OK
        completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))
    }
}
'''

_ROWS_IOS = '''import CoreData
import Foundation

final class MemberStore {
    let context: NSManagedObjectContext

    init(context: NSManagedObjectContext) {
        self.context = context
    }

    func keep(name: String, password: String) throws { // HIT store-plain
        let member = Member(context: context)
        member.name = name
        member.password = password
        try context.save()
    }
}

final class LoginForm {
    var password = ""

    func fill(from form: LoginForm, password: String) { // OK
        form.password = password
        self.password = password
    }
}
'''

_ROWS_IPA = '''// Pay 의 기계어를 되짚은 코드. 원본 소스가 아니며 지역 변수의 이름은 새로 지은 것이다

class PayRows: NSObject {

    // 0x100005f00 -[PayRows note:]
    func note(_ a1: Any?) { // HIT leak-log
        let text2 = self.field.text
        print("password: \\(text2)")
    }

    // 0x100005f80 -[PayRows noteCount:]
    func noteCount(_ a1: Any?) { // OK
        print("password length: \\(a1.count)")
        NSLog("token refreshed at %@", a1)
    }

    // 0x100006000 -[PayRows keepRow:password:]
    func keepRow(_ user: Any?, password: Any?) { // HIT store-plain
        self.connection.readWriteWithBlock({ (transaction) in
            transaction.setObject(user, forKey: "Username", inCollection: "Pay")
            transaction.setObject(password, forKey: "Password", inCollection: "Pay")
        })
    }
}
'''

_ROWS_REALM = '''// Pay 의 기계어를 되짚은 코드. 원본 소스가 아니며 지역 변수의 이름은 새로 지은 것이다

class PayMember {
    var name: String?
    var password: String?
}

class PayRealm: UIViewController {

    // 0x100008000 -[PayRealm keepTapped:]
    func keepTapped(_ a1: Any) { // HIT store-plain
        let realm = Realm()
        let member = PayMember()
        member.method_c8(self.nameField.text)
        realm.write({
            realm.add(member)
        })
    }
}
'''

_ROWS_IPA2 = '''// Pay 의 기계어를 되짚은 코드. 원본 소스가 아니며 지역 변수의 이름은 새로 지은 것이다

class PayDocs: NSObject {

    // 0x100007000 -[PayDocs keepDoc:password:]
    func keepDoc(_ user: Any?, password: Any?) { // HIT store-plain
        var error = nil
        let document = self.database.createDocument()
        document.putProperties(["username": user, "password": password], error: &error)
    }

    // 0x100007200 -[PayDocs keepTheme:]
    func keepTheme(_ theme: Any?) { // OK
        var error = nil
        self.database.createDocument().putProperties(["theme": theme], error: &error)
    }
}
'''

# 앱이 아닌 서버: 같은 부르기가 있어도 모바일 규칙은 보지 않는다
_SERVER = '''package com.shop.server;

import javax.crypto.spec.SecretKeySpec;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SignController {
    @GetMapping("/sign")
    public String sign(String body) throws Exception { // OK
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec("server-side-secret-key".getBytes(), "HmacSHA256"));
        return java.util.Base64.getEncoder().encodeToString(mac.doFinal(body.getBytes()));
    }
}
'''

# 다른 앱이 건네준 파일의 이름 · 주소에 싣는 비밀값 · 오류를 모으는 도구에 보내는 비밀값
_INBOX = '''package com.bank.app;

public final class Inbox extends android.app.Activity {
    private java.lang.String nameOf(android.net.Uri uri) { // OK
        android.database.Cursor query = getContentResolver().query(uri, null, null, null, null);
        java.lang.String str = null;
        if (query != null && query.moveToFirst()) {
            str = query.getString(query.getColumnIndex("_display_name"));
            query.close();
        }
        if (str != null) {
            return str;
        }
        java.lang.String path = uri.getPath();
        return path.substring(path.lastIndexOf(47) + 1);
    }

    private java.io.File keep(android.net.Uri uri) throws java.io.IOException { // HIT share-name
        java.io.InputStream openInputStream = getContentResolver().openInputStream(uri);
        java.io.File file = new java.io.File(getCacheDir(), nameOf(uri));
        com.bank.app.Streams.copy(openInputStream, new java.io.FileOutputStream(file));
        return file;
    }

    @Override // android.app.Activity
    public void onActivityResult(int i, int i2, android.content.Intent intent) { // HIT share-name
        android.database.Cursor query = getContentResolver().query(intent.getData(), new java.lang.String[]{"_display_name"}, null, null, null);
        query.moveToFirst();
        java.lang.String string = query.getString(0);
        java.lang.String str = getFilesDir() + "/inbox/" + string;
        query.close();
        com.bank.app.Streams.copy(getContentResolver().openInputStream(intent.getData()), new java.io.FileOutputStream(new java.io.File(str)));
    }

    private java.io.File base(android.net.Uri uri) throws java.io.IOException { // OK
        java.io.File file = new java.io.File(getCacheDir(), new java.io.File(nameOf(uri)).getName());
        com.bank.app.Streams.copy(getContentResolver().openInputStream(uri), new java.io.FileOutputStream(file));
        return file;
    }

    private java.io.File random(android.net.Uri uri, android.widget.TextView textView) throws java.io.IOException { // OK
        textView.setText(nameOf(uri));
        java.io.File file = new java.io.File(getCacheDir(), java.util.UUID.randomUUID() + ".tmp");
        com.bank.app.Streams.copy(getContentResolver().openInputStream(uri), new java.io.FileOutputStream(file));
        return file;
    }

    private java.io.File inside(android.net.Uri uri) throws java.io.IOException { // OK
        java.lang.String nameOf = nameOf(uri);
        java.io.File file = new java.io.File(getCacheDir(), nameOf);
        if (!file.getCanonicalPath().startsWith(getCacheDir().getCanonicalPath() + java.io.File.separator)) {
            throw new java.io.IOException(nameOf);
        }
        com.bank.app.Streams.copy(getContentResolver().openInputStream(uri), new java.io.FileOutputStream(file));
        return file;
    }

    private boolean known(android.net.Uri uri) { // OK
        return new java.io.File(getCacheDir(), nameOf(uri)).exists();
    }
}
'''
_LINKS = '''package com.bank.app;

public final class Links {
    private static final java.lang.String HOME = "https://m.bank.example";

    public java.lang.String event(com.bank.app.User user) { // HIT leak-url
        return HOME + "/event?id=" + user.id + "&accessToken=" + user.accessToken;
    }

    public android.net.Uri shop(java.lang.String str) { // HIT leak-url
        return android.net.Uri.parse(HOME).buildUpon().appendPath("shop").appendQueryParameter("refresh_token", str).build();
    }

    public byte[] body(java.lang.String str, java.lang.String str2) { // OK
        return ("id=" + str + "&password=" + str2).getBytes();
    }

    public java.lang.String next(java.lang.String str, java.lang.String str2) { // OK
        return HOME + "/list?size=20&page_token=" + str + "&pushToken=" + str2;
    }

    public android.net.Uri fixed() { // OK
        return android.net.Uri.parse(HOME).buildUpon().appendQueryParameter("token", "none").build();
    }

    public void crash(com.bank.app.User user) { // HIT leak-log
        com.google.firebase.crashlytics.FirebaseCrashlytics.getInstance().setCustomKey("login", user.getPassword());
    }

    public void crashed(com.bank.app.User user, java.lang.Throwable th) { // OK
        com.google.firebase.crashlytics.FirebaseCrashlytics.getInstance().setCustomKey("screen", "login");
        com.google.firebase.crashlytics.FirebaseCrashlytics.getInstance().recordException(th);
    }
}
'''

_KT_SHARE = '''package com.shop.share

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import java.io.File

class ReceiveActivity : Activity() {
    private fun displayName(uri: Uri): String? = contentResolver.query(uri, null, null, null, null)?.use { c ->
        c.moveToFirst()
        c.getString(c.getColumnIndexOrThrow(OpenableColumns.DISPLAY_NAME))
    }

    fun receive(intent: Intent) { // HIT share-name
        val uri = intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM) ?: return
        val name = displayName(uri) ?: "file"
        contentResolver.openInputStream(uri)?.use { input -> File(filesDir, name).outputStream().use { input.copyTo(it) } }
    }

    fun receiveSafely(intent: Intent) { // OK
        val uri = intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM) ?: return
        val name = File(displayName(uri) ?: "file").name.substringAfterLast('/')
        contentResolver.openInputStream(uri)?.use { input -> File(filesDir, name).outputStream().use { input.copyTo(it) } }
    }

    fun eventUrl(session: Session): String = "https://shop.example/event?from=app&accessToken=${session.accessToken}" // HIT leak-url

    fun listUrl(cursor: String): String = "https://shop.example/list?size=20&cursor=$cursor" // OK
}
'''
_IOS_LINKS = '''import Foundation

final class Links {
    let home = "https://shop.example"

    func event(_ user: User) -> URL? { // HIT leak-url
        return URL(string: "\\(home)/event?id=\\(user.id)&accessToken=\\(user.accessToken)")
    }

    func detail(_ user: User) -> [URLQueryItem] { // HIT leak-url
        return [URLQueryItem(name: "id", value: user.id), URLQueryItem(name: "refreshToken", value: user.refreshToken)]
    }

    func list(_ cursor: String) -> URL? { // OK
        return URL(string: "\\(home)/list?size=20&nextPageToken=\\(cursor)")
    }
}
'''

SRC = {
    "bankapp": {"resources/AndroidManifest.xml": _MANIFEST, **{f"sources/com/bank/app/{n}.java": t for n, t in
                (("Crypto", _CRYPTO), ("Seeds", _SEEDS), ("BuildConfig", _CONFIG), ("LockActivity", _LOCK), ("Hashes", _HASHES), ("Net", _NET), ("ShareReceiver", _SMS), ("Inbox", _INBOX), ("Links", _LINKS))}},
    "boxapp": {"resources/AndroidManifest.xml": _MANIFEST, **{f"sources/com/bank/app/{n}.java": t for n, t in
               (("Keeper", _KEEPER), ("Boxer", _BOXER), ("Drawer", _DRAWER), ("Accounts", _ACCOUNTS), ("LockActivity", "package com.bank.app;\n\npublic class LockActivity extends android.app.Activity {\n}\n"))}},
    "fingerapp": {"resources/AndroidManifest.xml": _MANIFEST, "sources/com/bank/app/FingerLogin.java": _KEYED,
                  "sources/com/bank/app/LockActivity.java": "package com.bank.app;\n\npublic class LockActivity extends android.app.Activity {\n}\n"},
    "shopapp": {f"app/src/main/java/com/shop/{n}.kt": t for n, t in
                (("data/SettingsActivity", _KT_STORE), ("data/TokenVault", _KT_SAFE), ("data/SealedStore", _KT_SEALED), ("web/Web", _KT_WEB), ("net/Clients", _KT_NET), ("auth/KeyedLogin", _KT_BIO), ("db/CartDb", _KT_DB), ("push/Notes", _KT_NOTE), ("share/ReceiveActivity", _KT_SHARE))},
    "shopios": {"Shop/LockViewController.swift": _IOS_AUTH, "Shop/SessionStore.swift": _IOS_STORE, "Shop/Net.swift": _IOS_NET, "Shop/Links.swift": _IOS_LINKS},
    "payipa": {"sources/objc/PayLock.swift": _IPA, "sources/objc/PayUser.swift": _IPA_USER, "sources/objc/PayRows.swift": _ROWS_IPA, "sources/objc/PayDocs.swift": _ROWS_IPA2, "sources/Pay/PayRealm.swift": _ROWS_REALM},
    "rowsapp": {"resources/AndroidManifest.xml": _MANIFEST, "sources/com/bank/app/LockActivity.java": "package com.bank.app;\n\npublic class LockActivity extends android.app.Activity {\n}\n",
                **{f"sources/com/bank/app/{n}.java": t for n, t in (("AccountTable", _ROWS_JAVA), ("MemberTable", _ROWS_SCHEMA), ("LoginTable", _ROWS_HASHED), ("C0451a", _LABELS), ("QuietLog", _LOG_OFF), ("LoudLog", _LOG_ON), ("Entrance", _LOG_USE))}},
    "rowskt": {f"data/src/main/java/com/shop/data/{n}.kt": t for n, t in (("CardTable", _ROWS_KT), ("PinPrefs", _ROWS_KTX), ("SessionRow", _ROWS_ROOM), ("RecentRow", _ROWS_ROOM_OK), ("ShopApp", _LOG_KT))},
    "rowsvault": {"data/src/main/java/com/shop/vault/VaultTable.kt": _ROWS_LOCKED, "data/src/main/java/com/shop/vault/VaultApp.kt": _LOG_TREE},
    "rowsios": {"Shop/MemberStore.swift": _ROWS_IOS, "Shop/SignNote.swift": _LOG_IOS, "Pods/Wire/Sources/PodDelegate.swift": _POD},
    "shopserver": {"src/main/java/com/shop/server/SignController.java": _SERVER},
}
