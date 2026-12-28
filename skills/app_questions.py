"""모바일 앱의 코드를 AI 에게 묻는 글 (feature_pack.py 가 쓴다). 갈래마다 하나: 제목 · 무엇을 모은 것인가 · 차례로 답할 것.

규칙이 이미 정한 것은 후보로 나간다. 여기서 묻는 것은 코드를 따라 읽어야 정해지는 것이다."""

APP = ("link", "web", "key", "bio", "store", "net", "act", "guard", "check")
APP_LETTER = {"link": "L", "web": "W", "key": "E", "bio": "B", "store": "D", "net": "N", "act": "A", "guard": "R", "check": "C"}

APP_HEAD = """# {title}

모바일 앱의 코드다. 여기 있는 것은 **취약하다는 뜻이 아니다**. {why} 자리마다 아래를 차례로 답한다.

1. **앱에서 실제로 쓰이는가.** "들어가는 길" 과 "부르는 곳" 을 본다. 광고 · 통계 같은 외부 도구의 코드이거나, 시험용 빌드에서만 돌면(`BuildConfig.DEBUG` · `#if DEBUG` 안) `N/A`.
{ask}

이름이 `a` · `m1234b` 처럼 지워진 함수는 부르는 줄에서 무엇을 넘기고 무엇을 받는지로 하는 일을 정한다. 이름만 보고 짐작하지 않는다.

답은 이 폴더의 `answers_{kind}_NN.json` (NN = 받은 파일 번호)에 JSON 배열 하나로 쓴다: `[{{"id": "{letter}01", "verdict": "MISSING|LIMITED|UNSURE|N/A", "line": "막는 줄 또는 없음을 확인한 줄 (파일:줄)", "reason": "한 문장"{extra}}}]`
`MISSING` 이면 `summary`, `locations`, `access`, `request` 도 적는다(맨 아래 "기록하는 법"). `reason` 이 자세한 설명(`why`) 자리다.
- `MISSING`: 막는 줄이 없고, **그래서 공격하는 사람이 얻는 것**을 `attack` 에 적을 수 있다.
- `LIMITED`: 막는 줄을 `파일:줄` 로 짚을 수 있다. **이유에 "그래도 이렇게 하면 된다" 를 적게 되면 `MISSING` 이다.**
- `UNSURE`: 서버나 네이티브 라이브러리가 정해서 이 코드로는 알 수 없다. 무엇을 확인하면 정해지는지 한 가지만 적는다.
- 한 자리에서 문제가 둘 이상이면 가장 큰 것을 `reason` 앞에 쓰고 나머지를 이어 적는다.
"""

APP_GUIDE = {
    "link": ("밖에서 열리는 화면", "딥링크나 다른 앱이 바로 열 수 있는 화면 · 프로바이더 · 서비스를 모은 것이다.",
             """2. **밖에서 정할 수 있는 값**을 모두 적는다: 주소의 경로와 매개변수, 인텐트에 담긴 값(`getStringExtra` …), 프로바이더에 넘기는 조건.
3. 값마다 **어디에 쓰이는지** 끝까지 따라간다. 아래에 닿으면 막는 줄이 있는지 본다.
   - **웹뷰가 여는 주소** → 호스트 **전체가 같은지** 견주어야 막는 것이다. `contains("bank.com")`, `startsWith("https://bank.com")`(뒤에 `/` 없음), `endsWith("bank.com")`(앞에 `.` 없음)은 `https://bank.com.evil.com` · `https://evilbank.com` 이 지나간다. `javascript:` 와 `file:` 도 막는가.
   - **다시 여는 화면**(`startActivity`, 이름으로 고르는 화면, `Intent.parseUri`) → 공개하지 않은 화면까지 열리는가. 받은 인텐트를 그대로 넘기는가.
   - **로그인 정보 · 서버 주소 · 설정**을 바꾸는 줄 → 남의 토큰을 넣거나 앱이 다른 서버로 말하게 되는가.
   - **되돌리기 어려운 일**(송금 · 주문 · 동의 · 로그아웃) → 사용자가 누르지 않아도 링크만으로 시작되는가. 받는 사람이나 금액이 미리 채워지는가.
   - **파일 경로 · 파일 이름 · SQL 조건** → `../` 나 따옴표가 그대로 들어가는가. 공유받은 파일의 이름은 상대 앱이 정한다.
   - **로그인 결과**(인증 코드 · 토큰)가 앱 전용 스킴으로 돌아오면 → 같은 스킴을 등록한 다른 앱이 가로챈다. `code_challenge`(PKCE)나 도메인을 확인받은 앱 링크가 있는가.
   - **서비스가 내주는 메서드**(AIDL · Messenger) → 부른 앱을 `getCallingUid()` 로 확인하는가.
4. **로그인하지 않았거나 앱 잠금이 걸린 상태**에서 열면 내용이 보이는가. 로그인 화면으로 보내는 줄이 화면을 채우기 **전에** 있는가.
5. **되돌려 주는 값**(`setResult`, 프로바이더의 `query` · `openFile`)에 토큰이나 개인정보가 있는가.

**공격하는 사람**: 같은 기기에 깔린 다른 앱, 링크를 누르게 하는 웹 페이지나 문자.
**막는 것이 아닌 것**: 스킴이나 매개변수 이름을 아무도 모른다는 것, 확인 창을 띄우지만 값은 이미 쓴 것, 권한이 `normal` 인 것, `getCallingPackage()` 가 비었을 때 지나가는 비교."""),
    "web": ("웹뷰와 웹 페이지에 내준 기능", "앱 안에서 웹 페이지를 여는 코드와, 그 페이지의 스크립트가 부를 수 있는 앱 기능을 모은 것이다.",
            """2. **여는 주소를 누가 정하는가**: 코드에 적힌 주소 / 서버가 내려준 주소 / 딥링크 · 푸시 · 다른 화면이 넘긴 값.
3. **다른 사이트로 옮겨 갈 때 막는가**: `shouldOverrideUrlLoading`(iOS `decidePolicyFor`)이 모르는 주소를 웹뷰 안에 그대로 여는가. 바깥 브라우저로 넘기거나 열지 않으면 막는 것이다. 그 함수가 없으면 어디로든 옮겨 간다.
4. **내준 기능마다**(`@JavascriptInterface`, `messageHandlers`) 하는 일을 적는다: 토큰을 돌려주는가, 파일 · 연락처 · 위치 · 다른 화면 · 결제를 다루는가, 받은 글을 그대로 `loadUrl("javascript:…")` · 명령 · 경로에 넣는가. 실행하기 전에 **지금 열린 페이지의 주소**를 견주는가.
5. **설정**: 파일 접근(`setAllowFileAccess…`), http 와 https 섞기, 디버그가 배포판에서도 켜지는가. 쿠키나 토큰을 주소를 가리지 않고 넣는가.
6. 2 나 3 이 열려 있고 4 에 위험한 기능이 있으면 `MISSING` 이다. 기능이 위험해도 남의 페이지가 뜰 길이 없으면 `LIMITED`(그 줄을 적는다).

**공격하는 사람**: 링크 · 광고 · 게시글로 이 웹뷰에 자기 페이지를 띄우는 사람, 우리 페이지에 스크립트를 끼워 넣은 사람.
**막는 것이 아닌 것**: 지금 여는 주소가 우리 서버라는 것만으로는 부족하다(그 페이지 안의 링크와 이동을 본다), `http` 로 시작하는지만 보는 것, 기능 이름을 알아보기 어렵게 바꾼 것."""),
    "key": ("암호와 열쇠", "값을 암호화하거나 열쇠를 만들고 꺼내는 코드를 모은 것이다.",
            """2. **열쇠가 어디서 오는지** 끝까지 따라가 하나를 고른다: 기기의 보관소(Keystore · Keychain · Secure Enclave) / 서버가 사용자마다 내려줌 / **앱에 적힌 글자나 숫자** / **기기 번호 · 전화번호 · 사용자 번호로 만듦** / 사용자가 넣은 비밀번호로 만듦. 나눠 적어 이어 붙이거나, 리소스 · 네이티브 라이브러리에 둔 것도 앱에 적힌 것이다.
3. **무엇을 지키는 열쇠인가**: 토큰 · 비밀번호 · 앱 잠금 번호 · 개인정보 · 통신 내용 · 비밀이 아닌 것. 부르는 곳에서 확인한다.
4. 앱에 적혀 있거나 기기 번호로 만든 열쇠로 비밀을 지키면 `MISSING` 이다. 앱을 풀어 본 사람은 누구나 같은 열쇠를 만든다.
5. 열쇠를 저장하는가. 암호문과 같은 곳에 두면 암호화하지 않은 것과 같다.
6. **방식**: ECB, 늘 같은 IV, 인증값 없는 CBC 로 통신 내용을 지키는 것, 비밀번호를 해시 한 번으로 바꾸는 것, 되풀이 횟수 10만 번 미만.
7. 보관소의 열쇠라면 만들 때의 조건을 본다: 인증해야 쓸 수 있는가, 잠금 화면이 풀려 있어야 하는가. 토큰이나 서명을 지키는데 조건이 없으면 그 점을 적는다.

**공격하는 사람**: 앱을 풀어 코드를 읽은 사람, 저장 파일이나 백업을 얻은 사람, 통신을 가로챈 사람.
**막는 것이 아닌 것**: Base64 · XOR · 글자 뒤집기, 이름을 바꾼 상수, 앱의 서명값으로 만든 열쇠(서명값은 누구나 읽는다), 난독화."""),
    "bio": ("생체 인증과 앱 잠금", "지문 · 얼굴 · PIN 으로 앱이나 기능을 여는 코드를 모은 것이다.",
            """2. **인증이 성공하면 실행되는 줄**을 적고 하나를 고른다.
   - (가) 화면을 열거나 참 · 거짓을 넘기기만 한다 → 성공 신호만 바꿔치기하면 지나간다. `MISSING`.
   - (나) 인증해야 쓸 수 있는 열쇠로 값을 푼다: 인증 결과에서 받은 암호 객체(`getCryptoObject().getCipher()`)로 `doFinal` 을 부르고, 그 열쇠를 `setUserAuthenticationRequired(true)` 로 만들었는가. iOS 는 `SecAccessControl` 이 걸린 키체인 값을 읽는가. 둘 다 맞으면 `LIMITED`.
   - (다) 기기의 열쇠로 서명해 서버에 보낸다 → 서버가 낸 문제(challenge)에 서명하는가. 맞으면 `LIMITED`.
3. **지문이 안 될 때의 다른 길**(PIN · 패턴 · 비밀번호): 맞는지 어디서 견주는가. 앱에 저장한 값과 견주면 앱 혼자 판단하는 것이다. 그 값은 어떻게 저장했는가(그대로 · 해시 · 어떤 열쇠로 암호화).
4. **틀린 횟수**를 세는가, 어디에 두는가. 앱에 세면 앱 데이터를 지우거나 값을 고쳐 다시 할 수 있다. 다섯 번쯤에서 멈추거나 서버가 막는가.
5. **건너뛰는 길**: 백그라운드에서 돌아올 때, 알림이나 딥링크로 바로 열 때, 잠금 화면에서 뒤로 가기를 눌렀을 때 잠금이 풀리는가.
6. **새로 등록한 지문**으로도 통과되는가 (`setInvalidatedByBiometricEnrollment(true)`, `.biometryCurrentSet`, `evaluatedPolicyDomainState` 비교가 있는가).

**공격하는 사람**: 기기를 잠깐 손에 넣은 사람, 루팅한 기기에서 앱의 판단을 바꾸는 사람.
**막는 것이 아닌 것**: 인증 창을 띄우는 것 자체, `onAuthenticationSucceeded` 안에서 변수만 참으로 바꾸는 것, 암호 객체를 넘기지만 결과의 암호 객체를 쓰지 않는 것."""),
    "store": ("저장하는 값과 로그아웃", "비밀로 보이는 값을 기기에 저장하는 코드와 로그아웃하는 코드를 모은 것이다.",
              """2. 저장하는 값 가운데 **비밀**을 적는다: 토큰 · 비밀번호 · 앱 잠금 번호 · 열쇠 · 주민번호 · 계좌 · 카드. 화면 설정 · 날짜 · 횟수는 비밀이 아니다. 비밀이 하나도 없으면 `N/A`.
3. **저장하기 전에 암호화하는가.** 넣는 값이 어떤 함수를 거치는지 따라가고, 그 열쇠가 어디서 오는지 적는다. 앱에 적힌 열쇠면 암호화하지 않은 것으로 본다.
4. **어디에 두는가**: 앱 전용 / 외부 저장소 · 공유 폴더 · 임시 파일 / 키체인(`Always` · `AfterFirstUnlock` 이면 잠겨 있어도 읽힌다) / 백업에 들어가는가.
5. **로그아웃 · 탈퇴 · 계정 바꾸기 함수라면**: "저장하는 이름" 표의 비밀마다 지우는 줄이 있는지 하나씩 맞춰 본다. 쿠키, 웹뷰 저장소, 데이터베이스, 캐시 파일, 메모리에 둔 값, 푸시 등록, **서버의 로그인 상태를 끊는 요청**까지 본다. 빠진 이름을 `reason` 에 모두 적는다.
6. 비밀이 **다른 데로 나가는가**: 로그, 오류 보고 도구, 통계 도구(`logEvent`, `setUserId`), 알림, 클립보드. `LogUtil.a(…)` 처럼 앱이 만든 로그 함수라면 그 함수를 열어 본다 — 켜는 스위치가 늘 `false` 이거나 몸이 비었으면 배포판에는 남지 않는다.

**공격하는 사람**: 기기를 주운 사람, 백업을 얻은 사람, 루팅한 기기에서 도는 악성 앱, 같은 기기를 이어 쓰는 사람.
**막는 것이 아닌 것**: 앱 전용 폴더라는 것만으로는 비밀번호 저장이 괜찮아지지 않는다, Base64, `MODE_PRIVATE`, 이름을 `a1` 처럼 바꾼 것."""),
    "net": ("인증서와 토큰", "서버와 연결하는 설정, 요청에 토큰이나 서명을 붙이는 코드를 모은 것이다.",
            """2. **인증서를 모두 통과시키는 코드**(빈 `checkServerTrusted`, 늘 참인 `verify`, `handler.proceed()`, `completionHandler(.useCredential…)` 를 조건 없이)가 배포판에서도 쓰이는가. 어느 연결이 그 설정을 쓰는지 부르는 곳에서 확인한다.
3. **인증서 고정**이 있으면: 어느 도메인에 걸리는가, 앱이 부르는 다른 도메인이 빠졌는가, 틀렸을 때 정말 연결을 끊는가, 오류가 나면 고정 없이 다시 연결하지 않는가.
4. **토큰을 붙이는 곳**(인터셉터): 보내는 주소를 보지 않고 모든 요청에 붙이면, 이미지 · 이벤트 · 외부 주소로 보내는 요청에도 토큰이 실린다. 도메인을 견주는 줄이 있는가.
5. **요청 서명 · 본문 암호화**가 있으면: 열쇠가 앱에 적혀 있는가, 서명에 주소 · 본문 · 시각이 모두 들어가는가, 같은 요청을 다시 보내면 거절할 값(시각 · 한 번 쓰는 번호)이 있는가.
6. **토큰을 새로 받는 곳**: 실패하면 저장한 토큰을 지우고 로그인으로 보내는가. 토큰을 주소 뒤(`?token=`)에 붙이거나 로그에 남기는가.
7. `http://` 로 나가는 요청이 있는가.

**공격하는 사람**: 같은 와이파이에서 통신을 가로채는 사람, 가짜 인증서를 넣은 사람, 앱이 연결하는 다른 서버의 운영자.
**막는 것이 아닌 것**: 고정할 값을 적어 두고 쓰지 않는 것, 오류를 로그로만 남기는 것. 인증서 고정이 없는 것만으로는 `MISSING` 이 아니다(기본 확인이 되고 있으면 `LIMITED` 로 두고 그 사실을 적는다)."""),
    "act": ("중요한 기능", "출금 · 송금 · 주문 · 비밀번호 변경 · 기기 등록처럼 되돌리기 어려운 요청을 보내는 코드를 모은 것이다.",
            """2. 요청을 보내기 **바로 앞에 다시 인증**(PIN · 생체 · OTP · 비밀번호)을 거치는가. 부르는 곳이 여럿이면 곳마다 본다. 한 곳이라도 건너뛰면 적는다.
3. **인증한 결과를 서버에 보내는가**: 요청에 OTP 값, 인증 토큰, 기기 열쇠의 서명이 들어가는가. 앱 안의 참 · 거짓만 보고 보내면 요청을 직접 만들어 건너뛸 수 있다.
   - 요청에 인증한 값이 **하나도 없으면** `MISSING`. 있으면 `LIMITED` 로 두고 "서버가 이 값을 확인하는지" 를 확인할 것으로 적는다.
4. **앱이 정해 보내는 값**: 금액 · 수수료 · 받는 사람 · 사용자 번호 · 한도. 서버가 다시 셈하거나 견주어야 할 값을 `reason` 에 적는다. 조회처럼 남의 번호를 넣어도 피해가 없는 요청이면 `N/A`.
5. **두 번 보내면** 두 번 되는가: 버튼을 막는 것 말고, 요청마다 다른 번호가 붙는가.

**공격하는 사람**: 로그인한 채 놓아둔 기기를 만지는 사람, 토큰을 훔쳐 요청을 직접 보내는 사람.
**막는 것이 아닌 것**: 버튼을 감추거나 막는 것, 화면을 순서대로 거치게 한 것, 앱 안의 확인 창."""),
    "guard": ("변조 대응", "루팅 · 탈옥 · 디버거 · 후킹 · 앱 고침을 알아내는 코드를 모은 것이다.",
              """2. 알아낸 뒤 **무엇을 하는가**: 앱을 끝낸다 / 안내 창만 띄운다 / 서버에 알린다 / 아무것도 하지 않는다. 안내 창을 닫으면 계속 쓸 수 있는가.
3. 판단이 **참 · 거짓 하나로 모이는가**. 그 함수 하나만 고치면 모두 지나가는가, 아니면 여러 곳이나 네이티브 코드가 따로 보는가.
4. **언제 보는가**: 시작할 때 한 번뿐인가, 로그인 · 출금 앞에서도 보는가.
5. **서버가 아는가**: 증명(Play Integrity · App Attest)을 서버로 보내 확인하는가.
6. 앱 혼자 판단하고 한 곳만 고치면 지나가면 `MISSING`. `attack` 에는 지나간 뒤 함께 약해지는 것(앱 잠금, 저장한 토큰, 통신 고정)을 적는다. 그 자체로 돈이 새는 문제가 아니라는 점도 적는다.

**공격하는 사람**: 루팅한 자기 기기에서 앱을 고쳐 돌리는 사람, 피해자의 기기에 고친 앱을 깔게 하는 사람.
**막는 것이 아닌 것**: 결과를 로그에만 남기는 것, 조건이 늘 거짓이 되는 값과 견주는 것, 시험용 빌드에서만 켜지는 것."""),
    "check": ("점검표의 남은 항목", "규칙만으로 정하지 못한 점검 항목을 모은 것이다.",
              """2. 항목이 묻는 것이 이 앱에 있는지 **소스에서 직접 찾는다**. "찾아볼 말" 로 찾고, 나온 곳의 앞뒤를 읽는다. 못 찾았으면 무엇으로 찾았는지 `line` 에 적는다.
3. 결론:
   - 문제가 있다 → `MISSING`. 막는 기능이 있어야 하는 항목(인증서 고정, 화면 캡처 막기, 루팅 탐지 …)은 **없으면** `MISSING` 이고, `attack` 에 없어서 생기는 일을 적는다.
   - 제대로 되어 있다 → `LIMITED` 와 그 줄.
   - 서버 · 문서 · 화면을 보아야 안다 → `UNSURE` 와 확인할 것 한 가지.
   - 이 앱에 없는 기능이다 → `N/A` 와 그 까닭. **어떻게 하는지**를 묻는 항목(서명을 만드는 방법 …)도 앱이 그 일을 하지 않으면 `N/A` 다.
4. 앱이 다루는 것의 무게를 생각한다. 돈 · 개인정보를 다루지 않는 앱에서 변조 대응이 없는 것은 문제가 아니라 참고 사항이다(`N/A` 로 두고 적는다)."""),
}

# 점검표 번호 → 같은 것을 이미 묻는 갈래 (갈래, 로그아웃 자리인가). 그 갈래에 볼 자리가 있으면 점검표 쪽에서는 묻지 않는다
CHECK_ALSO = {"0018": ("link", False), "0029": ("link", False), "0023": ("act", False), "0024": ("store", True)}
# 점검표 번호 → 소스에서 찾아볼 말
CHECK_WHERE = {
    "0006": "allowBackup · dataExtractionRules · fullBackupContent · isExcludedFromBackup",
    "0009": "HmacSHA · Mac.getInstance · Signature.getInstance · CCHmac · 요청 머리글의 sign · signature · hash",
    "0015": "KeyGenParameterSpec · deleteEntry · keyVersion · rotate",
    "0017": "isDeviceSecure · isKeyguardSecure · kSecAttrAccessibleWhenPasscodeSet",
    "0018": "exported=\"true\" 인 화면의 onCreate 첫 줄들 · isLogin · checkLogin",
    "0019": "autofillHints · importantForAutofill · textContentType",
    "0023": "withdraw · transfer · remit · changePassword 를 부르는 곳의 바로 앞 · authenticate( · otp · pin",
    "0024": "logout · signOut · clear() · removeAllCookies · deleteDatabase · WebStorage · removeObject(forKey",
    "0025": "Signature · sign( · SecKeyCreateSignature · 거래 요청의 본문을 만드는 곳",
    "0026": "http:// · usesCleartextTraffic · NSAllowsArbitraryLoads",
    "0028": "CertificatePinner · pin-set · sha256/ · TrustKit · SecTrustEvaluate · ServerTrustManager",
    "0029": "getIntent().getData() · getQueryParameter · application(_:open: · onOpenURL",
    "0030": "ClipboardManager · setPrimaryClip · UIPasteboard",
    "0031": "shouldAllowExtensionPointIdentifier · App Group",
    "0036": "inputType · textPassword · isSecureTextEntry · 보안 키패드",
    "0037": "setContentText · NotificationCompat · FirebaseMessagingService · setVisibility",
    "0038": "FLAG_SECURE · setRecentsScreenshotEnabled · isCaptured · userDidTakeScreenshot",
    "0039": "filterTouchesWhenObscured · setHideOverlayWindows",
    "0040": "getEnabledAccessibilityServiceList · accessibilityDataSensitive",
    "0043": "forceUpdate · minVersion · AppUpdateManager · 버전을 견주는 곳",
    "0048": "함께 들어간 광고 · 통계 도구의 초기화 (initialize · setUserId · logEvent)",
    "0051": "RootBeer · isRooted · /system/xbin/su · Superuser · Cydia · 보호 솔루션의 초기화",
    "0053": "isEmulator · goldfish · generic · SIMULATOR",
    "0054": "IntegrityManager · requestIntegrityToken · DCAppAttestService",
    "0057": "getPackageInfo · signatures · getSigningCertificateHistory · embedded.mobileprovision",
    "0058": "frida · xposed · substrate · ptrace",
    "0061": "dev · stage · test 주소 · 숨은 메뉴 · BuildConfig",
    "0062": "요청 본문을 만드는 인터셉터 · encrypt( · Cipher",
    "0064": "isDebuggerConnected · TracerPid · ptrace · sysctl",
    "0066": "uses-permission · requestPermissions",
    "0068": "ANDROID_ID · getDeviceId · AdvertisingIdClient · identifierForVendor",
}
