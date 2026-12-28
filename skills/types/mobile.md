# 모바일 앱
> 분류: MOBILE · CWE: 22, 200, 276, 287, 295, 297, 311, 312, 321, 326, 329, 330, 335, 489, 522, 532, 598, 603, 693, 749, 798, 916, 926, 927, 939, 940 · 요약: 앱 파일은 누구나 풀어 볼 수 있고, 기기는 잃어버리거나 루팅될 수 있고, 다른 앱과 웹 페이지가 말을 걸어 온다. 앱 안에 숨긴 것은 숨긴 것이 아니고, 앱 혼자 내린 판단은 바꿀 수 있다.
> 방어 아님: 난독화하거나 이름을 바꾼 것; Base64 · XOR · 나눠 적기; 앱에 적힌 열쇠로 한 암호화; 스킴이나 주소를 아무도 모른다는 것; 인증 창을 띄우고 참 · 거짓만 받는 것; 앱 안에 센 틀린 횟수; 앱 전용 폴더라는 것(백업 · 루팅 · 분실); `http` 로 시작하는지만 보는 것; 호스트에 `contains` · 앞에 점이 없는 `endsWith` · 뒤에 `/` 가 없는 `startsWith`
> 방어: 기기 보관소(Keystore · Secure Enclave)에서 만들어 꺼낼 수 없는 열쇠; 인증해야만 쓸 수 있는 열쇠로 값을 풀거나 서명함; 서버가 다시 확인함; 호스트 전체를 정해 둔 목록과 견줌; 공개하지 않은 화면(`exported=false`)이나 서명 권한; 로그아웃 때 모두 지우고 서버의 로그인도 끊음

## mobile.fixed-key — 암호 열쇠가 앱에 적혀 있거나 누구나 만들 수 있다
> 키워드: 암호 열쇠, 하드코딩, SecretKeySpec, AES, 키 보관, Keystore, Keychain, ANDROID_ID, 기기 번호, 데이터베이스 암호 · CWE: 321, 330, 522, 798 · 규칙: mobile/key-fixed, mobile/key-device, mobile/key-plain, app-key-file, android-strings-secret, ios-embedded-secret · 신호: SecretKeySpec, SymmetricKey, CCCrypt, getWritableDatabase
- **이슈**: 값을 암호화하지만 그 열쇠가 앱에 적혀 있거나(코드 · 리소스 · 네이티브), 기기 번호 · 전화번호처럼 다른 앱도 아는 값으로 만들거나, 암호문과 같은 파일에 그대로 둔다. 앱을 한 번 풀어 본 사람은 모든 사용자의 값을 풀 수 있다.
- **정적 탐지**: 잘 되는 편. 열쇠가 여러 함수를 거쳐 와도 한 길이라도 앱에 적힌 값이 통째로 닿으면 잡는다. 네이티브 라이브러리가 만드는 열쇠와 서버가 내려주는 열쇠는 보이지 않는다.
- **볼 것**: 이 열쇠로 지키는 값(토큰 · 비밀번호 · 앱 잠금 번호 · 통신 내용). 같은 열쇠를 쓰는 다른 자리. 값이 정말 이 열쇠로 암호화되는지, 다른 길로 들어오는 열쇠가 있는지.
- **AI 지시**: "열쇠로 넘기는 값이 처음 생기는 줄까지 거슬러 올라가 줄마다 적어라. 끝이 앱에 적힌 글자 · 숫자 · 리소스면 그 값으로 지키는 것을 이름으로 모두 적어라. 끝이 보관소 · 서버 · 사용자가 넣은 비밀번호면 그 줄을 적고 기각하라. 갈래가 여럿이면 앱에 적힌 열쇠를 쓰는 갈래가 실제로 도는지 답하라. 열쇠 파일(`.p12` · `.jks` · `.bks` · `.pem`)이면 그 파일을 여는 줄과 비밀번호가 적힌 줄을 적고, 무엇을 증명하는 열쇠인지(기기 인증 · 서명 · 서버 접속) 답하라."
- **오탐 구분**: 지키는 것이 공개된 값(화면 설정, 앱 안의 이미지)이면 낮춘다. 서버에 저장할 때만 쓰는 공개 열쇠는 비밀이 아니다. 시험 코드의 열쇠는 제외. 외부 서비스의 공개용 키(지도 표시용)는 열쇠가 아니라 `mobile.local-check` 로 본다.
- **사례**: 로그인 토큰과 앱 잠금 번호를 상수로 적은 AES 열쇠로 암호화해 설정 파일에 저장, `ANDROID_ID` 의 해시를 데이터베이스 암호로 씀.

## mobile.weak-crypto — 암호를 쓰는 방법이 약하다
> 키워드: IV, nonce, ECB, CBC, PBKDF2, 되풀이 횟수, 솔트, 난수, SecureRandom, setSeed, 열쇠 길이 · CWE: 326, 327, 329, 335, 916 · 규칙: mobile/iv-fixed, mobile/kdf-weak, mobile/key-short, mobile/seed-fixed, android-custom-xor · 신호: IvParameterSpec, GCMParameterSpec, PBEKeySpec
- **이슈**: 늘 같은 IV 를 쓰면 같은 글은 늘 같은 암호문이 되고, GCM · CTR 에서는 두 암호문을 견주어 내용까지 나온다. 되풀이 횟수가 적거나 솔트가 늘 같으면 비밀번호를 빠르게 맞혀 볼 수 있다. 난수의 씨앗을 정해 두면 다음 값이 정해진다.
- **정적 탐지**: 잘 되는 편. 0 으로 채운 배열, 상수로 적은 IV · 솔트 · 씨앗, 숫자로 적은 횟수와 길이를 본다. 서버와 맞춘 규격인지는 모른다.
- **볼 것**: 무엇을 암호화하는지(저장 · 통신), 같은 열쇠로 여러 값을 암호화하는지, 방식(GCM · CTR 이면 더 위험), 암호문에 인증값이 붙는지.
- **AI 지시**: "이 함수로 암호화하는 값과 방식(ECB · CBC · GCM · CTR)을 적어라. IV 나 nonce 를 만드는 줄을 적고 부를 때마다 달라지는지 답하라. 비밀번호로 열쇠를 만들면 횟수와 솔트의 출처를 적어라. 공격하는 사람이 두 암호문이나 저장 파일을 얻었을 때 알아내는 것을 한 문장으로 적어라."
- **오탐 구분**: 열쇠를 한 번만 쓰고 버리면(값마다 새 열쇠) 늘 같은 IV 도 괜찮다. 복호화 쪽에서 암호문 앞에 붙은 IV 를 읽는 것은 정상이다. 해시로 파일이 같은지만 보면 제외.
- **사례**: `new byte[16]` 을 IV 로 넘김, PBKDF2 를 1000 번만 되풀이, `SecureRandom` 에 시각을 씨앗으로 넣음.

## mobile.bio — 생체 인증을 참 · 거짓으로만 쓴다
> 키워드: 지문, 얼굴, BiometricPrompt, FingerprintManager, LAContext, evaluatePolicy, CryptoObject, 새로 등록한 지문 · CWE: 287, 603 · 규칙: mobile/bio-bool, mobile/bio-key-free, mobile/bio-weak, android-biometric-no-crypto · 신호: onAuthenticationSucceeded, evaluatePolicy, CryptoObject
- **이슈**: 인증 창은 뜨지만 앱은 "성공했다" 는 신호만 받아 화면을 연다. 루팅한 기기에서는 그 신호를 바꿔치기해 지문 없이 지나간다. 인증과 열쇠가 묶이지 않으면 저장한 토큰도 인증 없이 꺼낼 수 있다.
- **정적 탐지**: 잘 되는 편. 암호 객체 없이 부르는 인증, 인증 조건 없이 만든 열쇠, 새 지문을 받아들이는 설정을 본다. 성공한 뒤 서버가 다시 확인하는지는 보이지 않는다.
- **볼 것**: 성공했을 때 실행되는 줄 전부. 인증 결과의 암호 객체를 실제로 쓰는지. 지문이 안 될 때 넘어가는 PIN 확인. 백그라운드에서 돌아왔을 때 다시 묻는지.
- **AI 지시**: "인증이 성공한 뒤 실행되는 줄을 차례로 적어라. 그 줄들이 인증 결과에서 받은 암호 객체로 값을 풀거나 서명하는지 답하라. 풀지 않으면, 성공 함수를 바로 불렀을 때 열리는 화면이나 기능을 적어라. 푼다면 그 열쇠를 만드는 줄에서 `setUserAuthenticationRequired(true)` 가 있는지 확인하라."
- **오탐 구분**: 열쇠가 인증에 묶여 있고 그 결과로 값을 풀면 기각. 서버가 낸 문제에 기기 열쇠로 서명해 보내면(FIDO) 기각하되 서버가 확인하는지 적는다. 화면을 가리는 용도뿐이고 중요한 기능은 서버가 다시 인증하면 낮춘다.
- **사례**: `onAuthenticationSucceeded` 에서 다음 화면만 엶, iOS 에서 `evaluatePolicy` 의 참 값으로 잠금을 품.

## mobile.local-check — 비밀번호 · 코드가 맞는지 앱 혼자 정한다
> 키워드: 앱 잠금, PIN, 비밀번호 비교, 하드코딩된 계정, 쿠폰 코드, 관리자 비밀번호, API 키 · CWE: 603, 798 · 규칙: mobile/pin-local, mobile/secret-local · 신호: equals, getText, SharedPreferences
- **이슈**: 사용자가 넣은 값을 앱에 저장했거나 적어 둔 값과 견준다. 앱에 적힌 값은 풀어 보면 나오고, 비교 결과는 바꿀 수 있고, 틀린 횟수도 앱 안에 있어 되돌릴 수 있다.
- **정적 탐지**: 잘 되는 편. 입력칸의 값과 상수 · 저장한 값을 견주는 줄을 본다. 네이티브 라이브러리가 견주면 보이지 않는다.
- **볼 것**: 맞았을 때 열리는 것(화면만인지, 토큰 · 결제까지인지). 저장한 값의 모양(그대로 · 해시 · 암호화). 틀린 횟수를 세는 곳과 지워지는 때.
- **AI 지시**: "견주는 두 값의 출처를 적어라. 하나가 앱에 적혀 있거나 앱에 저장한 값이면, 맞았을 때 실행되는 줄을 적고 서버가 다시 확인하는 요청이 있는지 답하라. 틀렸을 때 몇 번까지 되는지, 그 횟수가 어디에 저장되는지 줄 번호로 적어라."
- **오탐 구분**: 비밀번호를 두 번 입력해 서로 같은지 보는 것은 해당하지 않는다. 입력 모양(길이 · 글자 종류)만 보는 것도 제외. 앱 잠금이 저장한 해시와 견주고 횟수를 넘기면 다시 로그인하게 하면 낮춘다.
- **사례**: 코드에 적힌 계정 목록과 견주는 로그인, 앱에만 저장한 PIN 으로 여는 지갑, 앱 안에 적힌 할인 코드.

## mobile.store — 비밀값을 그대로 저장한다
> 키워드: SharedPreferences, UserDefaults, 데이터베이스, 외부 저장소, 키체인, 백업, 토큰 저장 · CWE: 276, 311, 312, 522, 530 · 규칙: mobile/store-plain, mobile/store-shared, mobile/file-open, mobile/keychain-open, android-prefs-secret, android-prefs-tainted, android-sql-secret, android-temp-external, android-world-mode-num, android-backup-debug, swift-defaults-secret, swift-plaintext-store · 신호: putString, UserDefaults, getExternalStorage, kSecAttrAccessible
- **이슈**: 토큰 · 비밀번호 · 개인정보를 설정 파일이나 데이터베이스에 그대로 적는다. 기기를 주운 사람, 백업을 얻은 사람, 루팅한 기기의 다른 앱이 읽는다. 외부 저장소라면 아무 앱이나 읽는다.
- **정적 탐지**: 가능한 편. 저장하는 이름과 값의 이름으로 비밀인지 짐작하고, 앱의 암호화 함수를 거치는지 따라간다. 데이터베이스는 넣는 줄(ContentValues · CoreData · Realm · YapDatabase · Couchbase Lite)과 표의 칸 이름(CREATE TABLE · Room 의 @Entity)으로 보고, 앱이 데이터베이스를 암호화하면(SQLCipher · Realm 의 encryptionKey) 말하지 않는다. 이름에서 뜻이 지워진 값은 놓친다.
- **볼 것**: 저장하는 값이 정말 비밀인지, 넣기 전에 암호화하는지와 그 열쇠의 출처, 백업에 들어가는지, 로그아웃 때 지우는지.
- **AI 지시**: "저장하는 값이 만들어지는 줄을 찾아 무엇인지 적어라(로그인 토큰 · 비밀번호 · 개인정보 · 화면 설정). 비밀이면 넣기 직전의 값이 그대로인지 암호문인지 답하고, 암호문이면 열쇠의 출처를 적어라. 이 값을 얻은 사람이 할 수 있는 일을 한 문장으로 적어라."
- **오탐 구분**: 푸시 등록 번호, 토큰의 만료 시각, 화면 설정, 약관 동의 여부는 비밀이 아니다. `EncryptedSharedPreferences` 나 보관소 열쇠를 거치면 기각. 바로 지우는 임시 값은 그 줄을 적고 낮춘다. 제목이 "칸이 있다" 인 후보는 표만 본 것이다 — 그 칸에 넣는 줄을 찾아 암호문을 넣는지 확인한다.
- **사례**: 로그인 비밀번호를 설정 파일에 저장, 새로 받은 토큰을 외부 저장소의 로그 파일에 적음, 키체인 값을 늘 읽을 수 있게 저장.

## mobile.leak — 비밀값이 로그 · 알림 · 클립보드 · 문자 · 주소로 나간다
> 키워드: 로그, 알림, 클립보드, 문자 발송, 화면 캡처, 키보드 기억, 최근 앱, 주소의 매개변수, 오류 수집 도구 · CWE: 200, 532, 598 · 규칙: mobile/leak-log, mobile/leak-notify, mobile/leak-clip, mobile/leak-url, mobile/sms-out, android-log-secret, android-log-secret2, android-log-secret-var, android-clipboard-secret, android-keyboard-cache, android-no-flag-secure · 신호: Log.d, setContentText, setPrimaryClip, sendTextMessage
- **이슈**: 토큰 · 비밀번호 · 인증번호가 로그에 남거나, 잠금 화면의 알림에 보이거나, 클립보드로 다른 앱에 넘어간다. 문자로 보내는 기능에 받는 번호를 밖에서 정할 수 있으면 요금이 나가거나 비밀이 새어 나간다. 주소의 매개변수에 실은 토큰은 서버와 중계 장비의 기록, 웹뷰의 방문 기록, 다음 페이지로 넘어갈 때의 Referer 에 남는다.
- **정적 탐지**: 가능한 편. 이름이 비밀로 보이는 값이 로그 · 알림 · 클립보드에 들어가는 줄을 본다. 변수 이름이 지워진 앱은 글에 적힌 이름표(`"password=" + str2`)로 본다. 배포판에서 로그를 끄는 빌드 설정은 디컴파일한 코드에 그 호출이 남아 있는지로 안다. 앱이 만든 로그 함수는 그 함수의 몸까지 따라가, 켜는 스위치가 늘 거짓이거나 몸이 비었으면 말하지 않는다.
- **볼 것**: 넣는 값이 무엇인지, 배포판에서도 도는지, 로그를 모아 밖으로 보내는 도구가 있는지.
- **AI 지시**: "나가는 값을 만드는 줄을 찾아 무엇인지 적어라. 이 줄이 배포판에서도 도는지(디버그 조건 · 빌드 설정) 답하라. 그 값을 본 사람이 할 수 있는 일을 적어라. 문자 발송이면 받는 번호와 내용을 누가 정하는지 적어라."
- **오탐 구분**: 푸시 등록 번호나 요청 번호는 비밀이 아니다. 지갑 주소처럼 사용자가 스스로 복사하는 공개된 값은 제외. 배포판의 코드에서 지워진 로그는 후보가 되지 않는다.
- **사례**: 로그인 응답의 토큰을 `Log.d` 로 남김, 인증번호를 알림 본문에 표시, 복구 문구를 클립보드에 복사.

## mobile.webview — 웹뷰와 웹 페이지에 내준 기능
> 키워드: WebView, loadUrl, addJavascriptInterface, WKScriptMessageHandler, 브리지, 파일 접근, 카메라 권한 · CWE: 79, 200, 749, 940 · 규칙: mobile/bridge-power, mobile/web-grant, mobile/web-safe-off, mobile/web-file, android-webview-url, android-webview-file, android-js-enabled, android-js-iface, android-webview-html, android-webview-dom-xss, swift-webview-load, swift-webview-html, embedded-html-dom-sink · 신호: JavascriptInterface, shouldOverrideUrlLoading, setAllowFileAccess
- **이슈**: 웹뷰에 남의 페이지가 한 번이라도 뜨면 그 페이지의 스크립트가 앱이 내준 기능(토큰 읽기, 화면 열기, 파일 쓰기)을 그대로 부른다. 남의 페이지는 딥링크로 받은 주소, 페이지 안의 링크와 광고, 우리 페이지에 끼워 넣은 스크립트로 뜬다.
- **정적 탐지**: 가능한 편. 내준 기능이 하는 일과, 부르기 전에 페이지의 주소를 견주는지 본다. 웹 페이지 쪽의 취약점과 서버가 내려주는 주소는 보이지 않는다.
- **볼 것**: 여는 주소를 누가 정하는지, 다른 사이트로 옮겨 갈 때 막는지, 내준 기능마다 하는 일, iframe 에서도 부를 수 있는지.
- **AI 지시**: "이 웹뷰가 여는 주소의 출처를 모두 적어라. 모르는 주소로 옮겨 갈 때 무엇이 도는지 `shouldOverrideUrlLoading` 을 읽고 답하라. 내준 기능 가운데 토큰 · 파일 · 화면 · 결제를 다루는 것을 적고, 실행 전에 지금 페이지의 호스트를 견주는 줄이 있는지 답하라. 남의 페이지를 띄우는 길 하나와 그 페이지가 부를 스크립트 한 줄을 적어라."
- **오탐 구분**: 여는 주소가 앱에 적혀 있고 다른 사이트로 옮겨 가지 못하면 낮춘다. 내준 기능이 화면을 닫거나 글자를 보여 주는 것뿐이면 기각. 페이지의 호스트를 정해 둔 목록과 견준 뒤 실행하면 기각.
- **사례**: 딥링크의 `url` 값을 그대로 연 웹뷰에서 `getToken()` 을 부를 수 있음, 내준 기능이 받은 주소로 앱을 설치하게 함.

## mobile.tls — 서버의 인증서를 확인하지 않는다
> 키워드: 인증서 검증, TrustManager, HostnameVerifier, onReceivedSslError, 인증서 고정, 평문 통신, ATS · CWE: 295, 297, 319 · 규칙: mobile/tls-any, mobile/tls-host, android-cleartext, cleartext-http-const, android-nsc-user-ca, ios-ats-off, ios-cleartext-url · 신호: checkServerTrusted, hostnameVerifier, handler.proceed, usesCleartextTraffic
- **이슈**: 아무 인증서나 받으면 같은 와이파이의 누구나 중간에서 통신을 읽고 바꾼다. 로그인 정보와 토큰이 그대로 나가고, 응답을 바꿔 다른 화면이나 주소로 보낼 수 있다.
- **정적 탐지**: 잘 되는 편. 빈 확인 함수, 늘 참인 이름 확인, 오류를 무시하는 웹뷰를 본다. 어느 연결이 그 설정을 쓰는지는 부르는 곳을 따라가야 한다.
- **볼 것**: 그 설정이 배포판에서도 도는지, 어떤 요청이 그 연결을 쓰는지(로그인 · 결제 · 이미지), 웹뷰라면 사용자에게 묻는지.
- **AI 지시**: "확인을 없애는 코드를 쓰는 연결을 찾아 그 연결로 보내는 요청을 적어라. 디버그 조건 안에 있으면 그 조건 줄을 적고 배포판에서 참이 될 수 있는지 답하라. 함수가 오류를 던지는 길이 하나라도 있으면 그 조건을 적어라."
- **오탐 구분**: 기본 확인을 한 뒤 고정한 값을 더 견주는 코드는 방어다. 디버그 빌드에서만 등록되면 기각. 인증서 고정이 없는 것은 이 규칙이 아니라 점검표에서 본다. `http://` 가 XML 이름 공간이나 도움말 링크면 제외.
- **사례**: 본문이 빈 `checkServerTrusted`, 웹뷰에서 `handler.proceed()`, 모든 주소에 평문을 허용한 설정.

## mobile.deeplink — 딥링크로 들어온 값을 믿는다
> 키워드: 딥링크, URL 스킴, 앱 링크, 유니버설 링크, intent, getQueryParameter, 자동 실행 · CWE: 601, 939 · 규칙: android-deeplink, android-nav-deeplink, ios-url-scheme-entry, ios-input-handler, ios-universal-link · 신호: getData, getQueryParameter, onOpenURL, webpageURL
- **이슈**: 웹 페이지나 문자의 링크 하나로 앱의 화면이 열리고, 링크에 적은 값이 웹뷰의 주소, 열 화면의 이름, 서버 주소, 송금할 사람으로 들어간다. 스킴은 다른 앱도 똑같이 등록할 수 있어 되돌아오는 인증 코드를 가로챌 수 있다.
- **정적 탐지**: 목록까지. 어떤 링크가 어떤 화면을 여는지 보여 주고, 그 값이 위험한 자리에 닿으면 다른 규칙이 후보로 낸다. 확인이 충분한지는 읽어야 안다.
- **볼 것**: 링크마다 읽는 매개변수, 로그인 여부를 먼저 보는지, 호스트를 견주는 방법, 인증 코드가 스킴으로 돌아오는지.
- **AI 지시**: "이 화면을 여는 링크를 적고, 링크에서 읽는 값마다 끝까지 따라가 닿는 곳을 적어라. 웹뷰 주소로 가면 호스트를 견주는 줄에 `https://bank.com.evil.com` · `https://evilbank.com` · `javascript:alert(1)` 을 넣어 지나가는지 답하라. 누르지 않아도 실행되는 일이 있으면 적어라."
- **오탐 구분**: 화면만 열고 값은 화면 번호나 글 번호로만 쓰면(서버가 권한을 봄) 낮춘다. 정해 둔 호스트 목록과 전체가 같은지 견주면 기각. 도메인을 확인받은 앱 링크(autoVerify)는 가로채기가 어렵다.
- **사례**: `myapp://web?url=` 로 앱 안에 가짜 로그인 화면을 띄움, 링크로 서버 주소를 바꿔 로그인 정보를 받음.

## mobile.shared-file — 다른 앱이 건네준 파일의 이름을 믿는다
> 키워드: 파일 공유 받기, _display_name, OpenableColumns, EXTRA_STREAM, 파일 고르기, 경로 이탈, 덮어쓰기 · CWE: 22 · 규칙: mobile/share-name · 신호: _display_name, OpenableColumns, openInputStream
- **이슈**: 파일을 공유받거나 고를 때 파일의 이름은 상대 앱이 알려 준다. 그 이름을 그대로 붙여 앱 폴더에 저장하면 `../` 를 넣은 이름으로 앱의 설정 파일 · 데이터베이스 · 불러올 라이브러리를 덮어쓴다.
- **정적 탐지**: 잘 되는 편. 이름을 읽는 함수와 그 결과로 파일을 만드는 자리를 잇는다. 이름을 고치는 일을 다른 클래스에 맡기면 보이지 않을 수 있다.
- **볼 것**: 이름이 파일을 만드는 줄까지 가는 동안 폴더를 떼어 내는지(`new File(name).getName()`), 만든 뒤 정해 둔 폴더 안인지 다시 보는지(`getCanonicalPath`), 이 화면에 다른 앱이 파일을 건넬 수 있는지.
- **AI 지시**: "이름을 읽는 줄부터 파일을 만드는 줄까지 이름이 바뀌는 줄을 차례로 적어라. 이름이 `../../shared_prefs/login.xml` 일 때 만들어지는 경로를 적어라. 폴더를 떼어 내거나 경로를 확인하는 줄이 있으면 그 줄을 적고 기각하라. 덮어쓸 수 있는 파일 가운데 앱이 다시 읽거나 실행하는 것을 하나 짚어라."
- **오탐 구분**: 이름을 화면에만 보이면 제외. 앱이 스스로 지은 이름(시각 · 난수)으로 저장하면 기각. 상대가 시스템의 파일 고르기뿐이라도 이름은 파일을 가진 앱이 정한다.
- **사례**: 공유받은 사진을 상대가 알려 준 이름으로 캐시 폴더에 저장하다가 설정 파일이 바뀜.

## mobile.exported — 다른 앱이 부를 수 있는 화면 · 기능
> 키워드: exported, 인텐트, 프로바이더, 리시버, 서비스, FileProvider, PendingIntent, 되돌려 주는 값 · CWE: 926, 927, 940 · 규칙: android-exported-activity, android-exported-receiver, android-exported-service, android-exported-provider, android-intent-redirect, android-setresult-intent, android-implicit-intent, android-implicit-broadcast, android-pendingintent-mutable, android-provider-grant-uri, android-provider-sql, android-open-uri, android-dynamic-receiver, android-parse-uri, fileprovider-broad · 신호: exported, getParcelableExtra, setResult, openFile
- **이슈**: 권한 없이 공개한 화면은 로그인 뒤의 화면까지 바로 열리고, 받은 인텐트를 다시 띄우면 공개하지 않은 화면도 열린다. 프로바이더는 조건이나 경로로 앱의 데이터와 파일을 내준다. 받는 앱을 정하지 않은 인텐트는 다른 앱이 가로챈다.
- **정적 탐지**: 잘 되는 편. 매니페스트의 공개 여부와 권한, 받은 값이 화면 열기 · SQL · 파일로 가는 길을 본다. 화면이 열렸을 때 무엇이 보이는지는 읽어야 안다.
- **볼 것**: 화면이 채워지기 전에 로그인 여부를 보는지, 받은 인텐트를 그대로 쓰는지, 프로바이더가 조건 · 경로를 가리는지, 권한의 보호 수준. 서비스가 연결한 앱에 내주는 메서드(AIDL 의 `Stub` · `Messenger` 의 `handleMessage`)는 `Binder.getCallingUid()` 로 부른 앱을 확인하는지.
- **AI 지시**: "이 화면이나 기능을 다른 앱이 바로 불렀을 때 실행되는 줄을 차례로 적어라. 로그인 여부를 보는 줄이 있으면 화면 내용을 채우는 줄보다 앞인지 답하라. 받은 값이 다른 화면 열기 · 파일 · SQL · 되돌려 주는 값에 들어가면 그 줄을 적고, 얻는 것을 한 문장으로 적어라."
- **오탐 구분**: 첫 화면(로그인 · 시작 화면)은 공개되는 것이 정상이다. 권한이 서명 수준이면 기각. 시스템만 보낼 수 있는 방송을 받는 리시버, 화면만 열고 데이터는 서버가 로그인으로 가리는 화면은 낮춘다.
- **사례**: 로그인 뒤 화면이 `adb` 한 줄로 열림, 받은 인텐트를 `startActivity` 로 넘겨 비공개 화면을 엶, 프로바이더의 조건에 따옴표를 넣어 비밀번호 표를 읽음.

## mobile.dev-left — 시험용 설정과 주소가 배포판에 남아 있다
> 키워드: 개발 서버, 스테이징, 디버그, debuggable, 시험용 서명, 숨은 메뉴 · CWE: 489, 1188 · 규칙: mobile/dev-left, android-app-debuggable, android-debuggable, android-app-testonly, android-debug-cert, android-v1-signature-only, ios-get-task-allow · 신호: dev, stage, debuggable, get-task-allow
- **이슈**: 시험 서버의 주소가 남아 있으면 보호가 약한 서버의 위치를 알려 준다. 디버그가 켜진 채 나가면 누구나 앱에 붙어 메모리를 읽고 값을 바꾼다.
- **정적 탐지**: 잘 되는 편. 주소의 이름과 매니페스트 · 서명을 본다. 그 서버가 밖에서 열려 있는지는 모른다.
- **볼 것**: 배포판에서 시험 서버로 바꿀 수 있는 길(숨은 메뉴 · 딥링크 · 설정 파일), 시험용 계정이 함께 적혀 있는지.
- **AI 지시**: "서버 주소를 고르는 코드를 찾아 배포판에서 어떤 값이 되는지, 밖에서 바꿀 수 있는지 적어라. 바꿀 수 있으면 그 방법과, 바꿨을 때 로그인 정보가 어디로 가는지 적어라."
- **오탐 구분**: 주소만 남아 있고 고를 수 없으면 참고 사항(낮음)이다. 외부 서비스의 시험용 주소는 제외.
- **사례**: 배포판에 남은 개발자 메뉴로 서버를 바꿔 통신을 돌림, `debuggable` 이 켜진 채 나간 앱.
