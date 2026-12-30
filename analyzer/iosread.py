"""iOS 실행 파일(기계어)을 읽을 수 있는 코드로 되짚는다. 외부 도구 없이 파일에 적힌 것만 읽는다.

  App(바이트)     함수의 자리 · 이름 · 부르는 것의 뜻. 함수 하나의 본문은 Body(앱, 함수, Lift(…).run()).lines()
                 클래스마다 한 파일로 적는 것은 iosapp.restore

적어 내는 꼴은 Swift 다: [NSUserDefaults standardUserDefaults] 는 NSUserDefaults.standardUserDefaults() 로. 분석기의 Swift 규칙과 소스 화면을 그대로 쓰려는 것이다.
되짚은 코드이지 원본이 아니다. 지역 변수의 이름은 부른 메서드의 이름으로 지은 것이고, 이름이 지워진 함수는 sub_주소 로 적는다.

  macho     구역 · 심볼 · 가져온 이름        objcmeta  클래스 · 메서드 · 변수 (배포판에도 남는다)
  arm64     명령 해독                       lifter    값의 흐름 → 문장
  swiftname Swift 심볼의 이름

App Store 에서 받은 앱은 코드가 암호화돼 있다(Image.locked). 풀지 않는다: 앱을 만든 쪽의 ipa 가 있어야 읽을 수 있다."""
from __future__ import annotations

import re
import struct
from bisect import bisect_right
from collections import defaultdict

from . import macho, objcmeta, swiftname
from .arm64 import decode
from .lifter import Call, Lift, Load, floats, real
from .pseudo import Body, argnames, cxx, ident, low, naming

U64 = 0xFFFFFFFFFFFFFFFF
PASS = set("""_objc_retain _objc_autorelease _objc_retainAutorelease _objc_retainAutoreleasedReturnValue _objc_unsafeClaimAutoreleasedReturnValue _objc_claimAutoreleasedReturnValue
 _objc_autoreleaseReturnValue _objc_retainAutoreleaseReturnValue _objc_retainBlock __Block_copy _objc_opt_self _swift_retain _swift_retain_n _swift_bridgeObjectRetain _swift_bridgeObjectRetain_n
 _swift_unknownObjectRetain _swift_unknownObjectRetain_n _swift_getObjectType _swift_dynamicCastClass _swift_dynamicCastClassUnconditional _swift_dynamicCastObjCClass
 _swift_dynamicCastObjCClassUnconditional _swift_dynamicCastUnknownClass _swift_dynamicCastUnknownClassUnconditional _swift_getObjCClassFromMetadata _swift_getObjCClassMetadata
 _swift_getInitializedObjCClass ___swift_project_boxed_opaque_existential_1 ___swift_project_boxed_opaque_existential_0 ___swift_mutable_project_boxed_opaque_existential_1 ___swift_allocate_boxed_opaque_existential_1
 ___swift_allocate_boxed_opaque_existential_0 _swift_errorRetain _swift_convertNSErrorToError _swift_convertErrorToNSError _CFRetain _CFAutorelease _CFMakeCollectable _swift_projectBox _swift_nonatomic_retain""".split())
DROP = set("""_objc_release _objc_destroyWeak _swift_release _swift_release_n _swift_bridgeObjectRelease _swift_bridgeObjectRelease_n _swift_unknownObjectRelease _swift_unknownObjectRelease_n
 _swift_unknownObjectWeakDestroy _swift_weakDestroy _swift_beginAccess _swift_endAccess _objc_enumerationMutation __Block_object_dispose _objc_autoreleasePoolPop _objc_autoreleasePoolPush
 ___chkstk_darwin _objc_end_catch _CFRelease _swift_errorRelease _swift_deallocClassInstance _swift_deallocObject _swift_deallocPartialClassInstance _swift_deallocBox _swift_setDeallocating
 _swift_arrayDestroy _swift_isUniquelyReferenced_nonNull_native _swift_isUniquelyReferenced_native __Block_object_assign _swift_nonatomic_release _swift_willThrow __Block_release _swift_deallocUninitializedObject ___swift_destroy_boxed_opaque_existential_1 ___swift_destroy_boxed_opaque_existential_0 _swift_getWitnessTable _swift_getAssociatedConformanceWitness __swift_FORCE_LOAD_COMPATIBILITY_SYMBOL""".split())
STOPS = set("""___stack_chk_fail _objc_exception_throw _objc_exception_rethrow _abort __Unwind_Resume _objc_terminate _swift_unexpectedError ___assert_rtn _swift_deletedMethodError __ZSt9terminatev
 ___cxa_throw ___cxa_rethrow _swift_abortRetainUnowned _swift_errorInMain ___clang_call_terminate ___cxa_pure_virtual""".split())
TYPES = {"___swift_instantiateConcreteTypeFromMangledName", "___swift_instantiateConcreteTypeFromMangledNameAbstract", "___swift_instantiateConcreteTypeFromMangledNameV2", "_swift_getTypeByMangledNameInContext",
         "_swift_getTypeByMangledNameInContextInMetadataState", "_swift_getGenericMetadata", "_swift_getAssociatedTypeWitness", "_swift_getForeignTypeMetadata", "_swift_getSingletonMetadata", "_swift_getFunctionTypeMetadata1"}
SAME = {"_convertBoolToObjCBool", "_convertObjCBoolToBool", "_dictionaryUpCast", "_arrayForceCast"}      # Swift 의 함수 가운데 값의 꼴만 바꾸는 것
GIVES_1 = {"_swift_initStaticObject", "___swift_project_value_buffer", "___swift_allocate_value_buffer"}
DO = {**dict.fromkeys(("_objc_alloc", "_objc_allocWithZone"), "alloc"), **dict.fromkeys(("_objc_alloc_init", "_objc_opt_new"), "make"), **dict.fromkeys(("_objc_opt_class", "_object_getClass"), "isa"),
      "_objc_opt_isKindOfClass": "kind", "_objc_opt_respondsToSelector": "responds",
      **dict.fromkeys(("_objc_loadWeakRetained", "_objc_loadWeak", "_swift_unknownObjectWeakLoadStrong", "_swift_weakLoadStrong"), "load"),
      **dict.fromkeys(("_objc_storeStrong", "_objc_storeWeak", "_objc_initWeak", "_swift_unknownObjectWeakInit", "_swift_unknownObjectWeakAssign", "_swift_weakInit", "_swift_weakAssign"), "store"),
      **dict.fromkeys(("_objc_copyWeak", "_objc_moveWeak", "_swift_unknownObjectWeakCopyInit"), "copy"),
      **dict.fromkeys(("_objc_setProperty", "_objc_setProperty_atomic", "_objc_setProperty_nonatomic", "_objc_setProperty_atomic_copy", "_objc_setProperty_nonatomic_copy"), "setprop"),
      "_objc_getProperty": "getprop", "_swift_initStackObject": "second", "_swift_allocObject": "object", "_swift_allocBox": "object"}
MSG = {"_objc_msgSend", "_objc_msgSend_stret", "_objc_msgSend_noarg"}
SUPER = {"_objc_msgSendSuper2", "_objc_msgSendSuper"}
# 흔히 쓰는 C 함수가 받는 값의 수. + 는 뒤에 더 올 수 있다는 뜻
_ARGS = """strcmp 2 strncmp 3 strcasecmp 2 strncasecmp 3 strcpy 2 strncpy 3 strcat 2 strncat 3 strlcpy 3 strlcat 3 strlen 1 strstr 2 strchr 2 strrchr 2 strdup 1 strtol 3 strtok 2 atoi 1 atof 1 memcpy 3 memmove 3
 memset 3 memcmp 3 memset_s 4 bzero 2 malloc 1 calloc 2 realloc 2 free 1 open 2 read 3 write 3 close 1 lseek 3 unlink 1 remove 1 rename 2 mkdir 2 rmdir 1 chmod 2 access 2 stat 2 lstat 2 statfs 2 fopen 2 fclose 1 fread 4
 fwrite 4 fgets 3 fputs 2 fseek 3 ftell 1 fork 0 vfork 0 system 1 popen 2 pclose 1 getenv 1 setenv 3 dlopen 2 dlsym 2 dladdr 2 dlclose 1 ptrace 4 sysctl 6 sysctlbyname 5 getppid 0 getpid 0 isatty 1 ioctl 3 exit 1 _exit 1
 printf 1+ fprintf 2+ sprintf 2+ snprintf 3+ vsnprintf 4 __sprintf_chk 4+ __snprintf_chk 5+ __strcpy_chk 3 __memcpy_chk 4 __strcat_chk 3 sscanf 2+ syslog 2+ asl_log 4+ NSLog 1+ NSLogv 2 perror 1 rand 0 srand 1 random 0 srandom 1 rand_r 1
 arc4random 0 arc4random_uniform 1 arc4random_buf 2 time 1 gettimeofday 2 sleep 1 usleep 1 socket 3 connect 3 send 4 recv 4 bind 3 listen 2 accept 3 getaddrinfo 4 inet_addr 1 inet_ntoa 1 task_for_pid 3 mach_task_self 0
 CC_MD2 3 CC_MD4 3 CC_MD5 3 CC_SHA1 3 CC_SHA224 3 CC_SHA256 3 CC_SHA384 3 CC_SHA512 3 CC_MD5_Init 1 CC_MD5_Update 3 CC_MD5_Final 2 CC_SHA1_Init 1 CC_SHA1_Update 3 CC_SHA1_Final 2 CC_SHA256_Init 1 CC_SHA256_Update 3 CC_SHA256_Final 2
 CCHmac 6 CCHmacInit 4 CCHmacUpdate 3 CCHmacFinal 2 CCCrypt 11 CCCryptorCreate 6 CCCryptorCreateWithMode 12 CCCryptorUpdate 6 CCCryptorFinal 4 CCCryptorRelease 1 CCCryptorGetOutputLength 3 CCKeyDerivationPBKDF 9 CCRandomGenerateBytes 2
 SecRandomCopyBytes 3 SecItemAdd 2 SecItemCopyMatching 2 SecItemUpdate 2 SecItemDelete 1 SecTrustEvaluate 2 SecTrustEvaluateWithError 2 SecTrustEvaluateAsync 3 SecTrustSetAnchorCertificates 2 SecTrustSetPolicies 2
 SecTrustGetCertificateAtIndex 2 SecTrustGetCertificateCount 1 SecTrustCopyPublicKey 1 SecTrustCopyExceptions 1 SecTrustSetExceptions 2 SecTrustCreateWithCertificates 3 SecTrustGetTrustResult 2 SecCertificateCopyData 1
 SecCertificateCreateWithData 2 SecPolicyCreateSSL 2 SecPolicyCreateBasicX509 0 SecKeyEncrypt 6 SecKeyDecrypt 6 SecKeyRawSign 6 SecKeyRawVerify 6 SecKeyGetBlockSize 1 SecKeyCreateRandomKey 2 SecKeyCreateEncryptedData 4
 SecKeyCreateDecryptedData 4 SecKeyCreateSignature 4 SecKeyVerifySignature 5 SecKeyCopyPublicKey 1 SecKeyGeneratePair 3 SecAccessControlCreateWithFlags 4 SecPKCS12Import 3 SecIdentityCopyPrivateKey 2 SecCopyErrorMessageString 2
 sqlite3_open 2 sqlite3_open_v2 4 sqlite3_exec 5 sqlite3_prepare 5 sqlite3_prepare_v2 5 sqlite3_prepare_v3 6 sqlite3_step 1 sqlite3_bind_text 5 sqlite3_bind_int 3 sqlite3_bind_int64 3 sqlite3_bind_blob 5 sqlite3_bind_null 2
 sqlite3_bind_double 2 sqlite3_column_text 2 sqlite3_column_int 2 sqlite3_column_int64 2 sqlite3_column_blob 2 sqlite3_column_bytes 2 sqlite3_column_count 1 sqlite3_column_name 2 sqlite3_finalize 1 sqlite3_reset 1 sqlite3_close 1
 sqlite3_close_v2 1 sqlite3_errmsg 1 sqlite3_errcode 1 sqlite3_free 1 sqlite3_mprintf 1+ sqlite3_key 3 sqlite3_key_v2 4 sqlite3_rekey 3 sqlite3_changes 1 sqlite3_last_insert_rowid 1 sqlite3_busy_timeout 2
 dispatch_async 2 dispatch_sync 2 dispatch_barrier_async 2 dispatch_after 3 dispatch_once 2 dispatch_get_global_queue 2 dispatch_get_main_queue 0 dispatch_queue_create 2 dispatch_time 2 dispatch_group_create 0 dispatch_group_enter 1
 dispatch_group_leave 1 dispatch_group_async 3 dispatch_group_notify 3 dispatch_group_wait 2 dispatch_semaphore_create 1 dispatch_semaphore_wait 2 dispatch_semaphore_signal 1 dispatch_source_create 4 dispatch_resume 1
 dispatch_source_set_timer 4 dispatch_source_set_event_handler 2 dispatch_queue_get_label 1 objc_sync_enter 1 objc_sync_exit 1 objc_begin_catch 1 objc_getAssociatedObject 2 objc_setAssociatedObject 4 objc_getClass 1 objc_lookUpClass 1
 objc_getProtocol 1 object_getClassName 1 object_setClass 2 class_getInstanceMethod 2 class_getClassMethod 2 class_getName 1 class_addMethod 4 class_replaceMethod 4 class_copyMethodList 2 class_copyPropertyList 2 class_getSuperclass 1
 method_exchangeImplementations 2 method_getImplementation 1 method_setImplementation 2 method_getTypeEncoding 1 method_getName 1 sel_registerName 1 sel_getName 1 imp_implementationWithBlock 1 property_getName 1
 NSClassFromString 1 NSSelectorFromString 1 NSStringFromClass 1 NSStringFromSelector 1 NSStringFromProtocol 1 NSHomeDirectory 0 NSTemporaryDirectory 0 NSSearchPathForDirectoriesInDomains 3 NSUserName 0 NSFullUserName 0
 NSStringFromCGRect 0 NSStringFromCGPoint 0 NSStringFromCGSize 0 UIApplicationMain 4 UIGraphicsGetCurrentContext 0 UIGraphicsGetImageFromCurrentImageContext 0 UIGraphicsEndImageContext 0 UIImagePNGRepresentation 1
 UIImageJPEGRepresentation 1 UIImageWriteToSavedPhotosAlbum 4 UIPasteboardGeneral 0 AudioServicesPlaySystemSound 1 CFStringCreateWithCString 3 CFStringCreateWithFormat 3+ CFStringGetCString 4 CFStringGetCStringPtr 2 CFStringCompare 3
 CFDictionaryCreate 6 CFDictionaryCreateMutable 4 CFDictionarySetValue 3 CFDictionaryAddValue 3 CFDictionaryGetValue 2 CFArrayGetCount 1 CFArrayGetValueAtIndex 2 CFArrayAppendValue 2 CFArrayCreate 4 CFDataCreate 3 CFDataGetBytePtr 1
 CFDataGetLength 1 CFEqual 2 CFUUIDCreate 1 CFUUIDCreateString 2 CFPreferencesSetAppValue 3 CFPreferencesCopyAppValue 2 CFBundleGetMainBundle 0 CFURLCreateStringByAddingPercentEscapes 5 CFNotificationCenterGetDarwinNotifyCenter 0
 CFNotificationCenterAddObserver 6 CFNotificationCenterPostNotification 5 CFRunLoopGetCurrent 0 CFRunLoopRun 0 CFAbsoluteTimeGetCurrent 0 SCNetworkReachabilityCreateWithAddress 2 SCNetworkReachabilityCreateWithName 2
 SCNetworkReachabilityGetFlags 2 CGColorSpaceCreateDeviceRGB 0 CGRectMake 0 CGPointMake 0 CGSizeMake 0 CACurrentMediaTime 0 _NSGetExecutablePath 2 _dyld_image_count 0 _dyld_get_image_name 1 _dyld_get_image_header 1
 _dyld_register_func_for_add_image 1 getuid 0 geteuid 0 geteuid 0 setuid 1 setgid 1 JSStringCreateWithUTF8CString 1 JSEvaluateScript 6 os_log_create 2 os_log_type_enabled 2 _os_log_impl 6 _os_log_default 0 swift_once 2 pthread_create 4
 pthread_mutex_lock 1 pthread_mutex_unlock 1 pthread_mutex_init 2 pthread_self 0 xmlParseMemory 2 xmlReadMemory 5 xmlParseFile 1 xmlCtxtReadMemory 6 deflate 2 inflate 2 uncompress 4 compress 4 crypt 2 MD5 3 SHA1 3 RSA_public_encrypt 5
 LAContextCreate 0 notify_register_dispatch 4 IORegistryEntryCreateCFProperty 4 UTTypeCreatePreferredIdentifierForTag 3 ___cxa_atexit 3 __error 0 objc_copyClassList 1 objc_getClassList 2 objc_getMetaClass 1 objc_allocateClassPair 3"""
ARGS = {}
for _n, _c in zip(*[iter(_ARGS.split())] * 2):
    ARGS["_" + _n] = (int(_c.rstrip("+")), _c.endswith("+"))
# 받는 값에 소수가 섞인 흔한 메서드 (앱의 메서드는 꼴이 적혀 있어 필요 없다)
TAKES = {"performSelector:withObject:afterDelay:": "@:@d", "initWithFrame:": "R", "setFrame:": "R", "setBounds:": "R", "setAlpha:": "d", "dateWithTimeIntervalSinceNow:": "d", "dateWithTimeIntervalSince1970:": "d",
         "timerWithTimeInterval:target:selector:userInfo:repeats:": "d@:@B", "scheduledTimerWithTimeInterval:target:selector:userInfo:repeats:": "d@:@B", "animateWithDuration:animations:": "d@", "animateWithDuration:animations:completion:": "d@@",
         "animateWithDuration:delay:options:animations:completion:": "ddQ@@", "colorWithRed:green:blue:alpha:": "dddd", "initWithRed:green:blue:alpha:": "dddd", "colorWithWhite:alpha:": "dd", "systemFontOfSize:": "d", "boldSystemFontOfSize:": "d",
         "fontWithName:size:": "@d", "requestWithURL:cachePolicy:timeoutInterval:": "@Qd", "initWithURL:cachePolicy:timeoutInterval:": "@Qd", "setTimeoutInterval:": "d", "setTimeoutIntervalForRequest:": "d", "setTimeoutIntervalForResource:": "d",
         "numberWithDouble:": "d", "numberWithFloat:": "f", "initWithDouble:": "d", "setCornerRadius:": "d", "setBorderWidth:": "d", "setContentSize:": "S", "setContentOffset:animated:": "SB", "sleepForTimeInterval:": "d", "dateByAddingTimeInterval:": "d",
         "initWithFrame:style:": "Rq", "initWithFrame:configuration:": "R@", "setContentInset:": "I", "rangeOfString:options:range:": "@QN", "substringWithRange:": "N", "stringByReplacingCharactersInRange:withString:": "N@", "characterAtIndex:": "Q",
         "subdataWithRange:": "N", "deleteCharactersInRange:": "N", "getBytes:range:": "^N", "replaceBytesInRange:withBytes:length:": "N^Q", "enumerateObjectsInRange:": "N", "objectsAtIndexes:": "@", "setValue:": "d", "setTransform:": "^",
         "drawInRect:": "R", "drawAtPoint:": "S", "initWithTimeInterval:sinceDate:": "d@", "setMinimumFontSize:": "d", "setPreferredFontSize:": "d", "scheduledTimerWithTimeInterval:repeats:block:": "dB@", "convertRect:toView:": "R@"}
# 돌려주는 값의 종류를 알아야 하는 흔한 메서드
GIVES = {**dict.fromkeys("rangeOfString: rangeOfString:options: rangeOfString:options:range: rangeOfString:options:range:locale: rangeOfCharacterFromSet: rangeOfCharacterFromSet:options: rangeValue range rangeAtIndex: rangeOfData:options:range:".split(), "{_NSRange=QQ}"),
         **dict.fromkeys("doubleValue timeIntervalSinceNow timeIntervalSince1970 timeIntervalSinceDate: timeIntervalSinceReferenceDate duration".split(), "d"), "floatValue": "f"}
_BOOLISH = re.compile(r"^(is|are|has|can|should|contains|equals?|responds|conforms|exists|write|remove|create|copy|move|open|save|execute|evaluate|validate|allow|uses|enable|did|will|become|resign|fileExists)(?=[A-Z:]|$)")
_NUMBER = re.compile(r"(?i)(length|count|(integer|int|long|short|char)Value|index|indexOf\w*|status|tag|hash|state|code|type|version|compare)$")
SHAPE = {"R": "{CGRect={CGPoint=dd}{CGSize=dd}}", "S": "{CGSize=dd}", "I": "{UIEdgeInsets=dddd}", "N": "{_NSRange=QQ}"}
def place(entry: dict, x: int, names: list, kinds: list) -> None:
    """메서드가 받는 값들이 들어오는 칸: 수와 객체는 x, 소수는 d, 넘치면 스택"""
    f, at = 32, 0
    for i, (n, t) in enumerate(zip(names, kinds)):
        v = "arg", n, i
        c = "^" if t[:1] == "^" else t.lstrip("rnNoORV^Aj")[:1]
        if c in ("d", "f") and f < 40:
            entry[f] = v
            f += 1
        elif t[:1] == "{" and (k := floats(t)) and f + k <= 40:
            for j in range(k):
                entry[f + j] = "part", v, j
            f += k
        elif t.startswith("{_NSRange=") and x < 7:
            entry[x], entry[x + 1] = ("part", v, 0), ("hi", v)
            x += 2
        elif x < 8:
            entry[x] = v
            x += 1
        else:
            entry["s", at] = v
            at += 8


class Fn:
    """함수 하나. kind: meth ObjC 메서드 · swift 이름을 아는 Swift 함수 · block 블록과 클로저 · c 이름 있는 함수 · fn 이름을 모르는 함수"""
    __slots__ = ("addr", "end", "cls", "name", "kind", "names", "types", "ret", "static", "entry", "swift", "void", "me")

    def __init__(self, addr, end, cls="", name="", kind="fn"):
        self.addr, self.end, self.cls, self.name, self.kind = addr, end, cls, name, kind
        self.names, self.types, self.ret, self.static, self.entry, self.swift, self.void, self.me = [], [], "", False, {}, None, False, False


class App:
    def __init__(self, data: bytes, extra: dict | None = None):
        """extra: 다른 곳(dSYM)에서 얻은 {주소: 이름}"""
        self.img = macho.Image(data)
        if extra:
            self.img.syms.update(extra)
        self.meta = objcmeta.read(self.img)
        self._memo, self._callee, self._arity, self._takes, self._gives, self._sign, self.used, self.fns = {}, {}, {}, {}, {}, {}, {}, {}
        every = [*self.meta.classes.values(), *self.meta.cats, *self.meta.protos.values()]
        self.props = {n for c in every for n, _ in c.props}
        self.mine = {m.sel for c in (*self.meta.classes.values(), *self.meta.cats) for m in c.meths}
        self.ivars, self.offs, self.shown, self.kinds = {}, defaultdict(dict), defaultdict(dict), defaultdict(dict)
        for c in every:
            for n, t in sorted(c.props):                               # 속성의 값을 두는 변수: V_password → password
                if ",V" in t:
                    self.shown[c.name][t.rsplit(",V", 1)[1]] = n
        for c in self.meta.classes.values():
            for v in c.ivars:
                self.kinds[c.name][v.name] = v.type
                if v.at:
                    self.ivars[v.at] = v.name
                    self.offs[c.name][self.img.u32(v.at)] = v.name
        for n, t in self.meta.swift.items():
            for f, k in t.fields:
                if k:
                    self.kinds[n][f] = k
        self.sup = {c.name: c.sup for c in self.meta.classes.values()}
        self.at = {c.name: a for a, c in self.meta.classes.items()}
        self.modules = self.meta.modules
        self._functions()
        self.owners, self.cores, self.shells = self._tables(), {}, set()
        self._cores()
        self.fns.clear()                                       # 알맹이를 찾는 동안 이름 없이 만들어 둔 것

    # ------------------------------------------------------------------ 함수의 자리
    def _functions(self) -> None:
        img = self.img
        text = [s for s in img.sects if s.name == "__text"]
        self.lo, self.hi = (text[0].addr, text[0].addr + text[0].size) if text else (0, 0)
        self.starts, self.stops, self.known_starts = [], set(), set()
        if img.locked or not text:
            return
        starts = {a for a in (*img.starts, *self.meta.impl) if self.lo <= a < self.hi}
        if not img.starts:                                     # 시작 목록이 없으면 심볼과 부르는 곳으로
            starts |= {a for a in img.syms if self.lo <= a < self.hi}
            size = min(text[0].size, len(img.d) - text[0].off) // 4
            for i, w in enumerate(struct.unpack_from(f"<{size}I", img.d, text[0].off)):
                if w >> 26 == 0x25:
                    t = self.lo + 4 * i + macho.sign(w & 0x3FFFFFF, 26) * 4
                    if self.lo <= t < self.hi:
                        starts.add(t)
        self.starts = sorted(a for a in starts if not a & 3)
        self.known_starts = set(self.starts)
        self.stops = {a for a, n in img.stubs.items() if self.known(n)[0] == "stop"} | {a for a, n in img.syms.items() if n in STOPS}

    # ------------------------------------------------------------------ 이름이 지워진 Swift 함수의 임자
    def _tables(self) -> dict:
        """Swift 클래스가 적어 둔 메서드 표: 이름이 지워져도 어느 클래스의 무엇인지는 남는다 → {함수: (클래스, 갈래)}. 갈래: 0 메서드 1 생성자 2 읽기 3 쓰기"""
        img, out = self.img, {}
        for at, c in self.meta.classes.items():
            d = img.ptr(at + 64) if c.swift else 0
            w = img.u32(d) if isinstance(d, int) and d else 0
            if w & 0x9F != 16 or not w >> 31:                  # 표가 없거나 제네릭
                continue
            p = d + 44 + (4 if w >> 29 & 1 else 0) + {1: 12, 2: 4}.get(w >> 16 & 3, 0)
            n = img.u32(p + 4)
            for i in range(n if n < 4096 else 0):
                to = img.rel(p + 12 + 8 * i)
                if to in self.known_starts:
                    out.setdefault(to, (c.name, img.u32(p + 8 + 8 * i) & 15))
        return out

    def calls(self, addr: int) -> list:
        """함수가 곧바로 부르는 것들: 밖의 것은 이름(글), 앱 안의 것은 주소"""
        img, end, out = self.img, self.end_of(addr), []
        for a in range(addr, min(end, addr + 80_000), 4):
            w = img.u32(a)
            if w >> 26 == 0x25 or w >> 26 == 5:
                t = a + macho.sign(w & 0x3FFFFFF, 26) * 4
                if not addr <= t < end or w >> 26 == 0x25:
                    out.append(img.stubs.get(t) or (f"-{img.msgs[t]}" if t in img.msgs else t))
        return out

    def _cores(self) -> None:
        """Swift 메서드를 ObjC 에서도 부를 수 있게 하려고 컴파일러가 씌운 겉의 함수 → 알맹이. 이름은 겉에만 남아 있다"""
        got, names = {}, {n: a for a, n in self.img.syms.items() if n.startswith("_$s")}
        for a, (c, m) in self.meta.impl.items():
            sym = self.img.syms.get(a, "")
            if sym.endswith("To"):
                if core := names.get(sym[:-2]):
                    self.shells.add(a)
                    self.cores[core] = c, m
            elif not sym and (c.name in self.modules or c.swift) and a in self.known_starts and self.end_of(a) - a <= 600:
                ins, bad = set(), False
                for t in self.calls(a):
                    k = self.callee(t)[0] if isinstance(t, int) else "sent" if t[:1] == "-" else self.known(t)[0]
                    if k == "app":
                        ins.add(t)
                    elif k not in ("pass", "drop", "type", "stop") and not (isinstance(t, str) and ("ridge" in t or "ObjCBool" in t)):
                        bad = True
                if len(ins) == 1 and not bad and (t := ins.pop()) not in self.meta.impl:
                    got.setdefault(t, []).append(a)
        for t, by in got.items():
            if len(by) == 1 and t not in self.img.syms:
                self.shells.add(by[0])
                self.cores[t] = self.meta.impl[by[0]]

    def named(self, addr: int):
        """함수의 Swift 이름. 없으면 None"""
        n = self.img.syms.get(addr, "")
        return swiftname.read(n) if n.startswith("_$") else None

    def end_of(self, addr: int) -> int:
        i = bisect_right(self.starts, addr)
        return self.starts[i] if i < len(self.starts) else self.hi

    # ------------------------------------------------------------------ 부르는 함수가 하는 일
    def known(self, name: str) -> tuple:
        """이름을 아는 함수가 하는 일"""
        got = self._memo.get(name)
        if got is None:
            got = self._memo[name] = self._known(name)
        return got

    def _known(self, n: str) -> tuple:
        if n in PASS:
            return "pass", 0
        if n in DROP:
            return ("drop",)
        if n in DO:
            return "do", DO[n]
        if n in MSG:
            return ("msg",)
        if n in SUPER:
            return ("super",)
        for p, how in (("_objc_retain_x", "pass"), ("_swift_retain_x", "pass"), ("_objc_release_x", "drop"), ("_swift_release_x", "drop")):
            if n.startswith(p) and n[len(p):].isdigit():
                return how, int(n[len(p):])
        if n.startswith("_objc_msgSend$"):
            return "sent", n[14:]
        c, var = ARGS.get(n, (-1, False))
        if n in STOPS:
            return "stop", n, max(c, 1 if n == "_objc_exception_throw" else 0), var
        if n in GIVES_1:
            return "pass", 1
        if n in TYPES:
            return "type", ""
        if n.startswith(("_$s", "$s")) and (s := swiftname.read(n)) is not None:
            e = s.extra
            if e == "Ma" or e == "N":
                return "type", s.base
            if s.base in SAME:
                return "pass", 0
            if e in ("WOb", "WOc", "WOd", "WOf"):              # 큰 값 옮기기 · 베끼기
                return "do", "move"
            if e in ("WOy", "WOr"):
                return "pass", 0
            if e[:1] in ("M", "W", "w"):
                return "type", ""
            if s.kind == "func" and s.ret == "Never":
                return "stop", n, -1, False
            if s.extra != "?" and (s.params is not None or s.base.startswith("default") and s.kind == "other"):
                return "swift", s
        return "fn", n, c, var

    def callee(self, to: int) -> tuple:
        got = self._callee.get(to)
        if got is None:
            n = self.img.stubs.get(to, "")
            got = self.known(n) if n else self._own(to)
            self._callee[to] = got
        return got

    def _own(self, to: int) -> tuple:
        """앱 안의 함수를 부를 때"""
        n = self.img.syms.get(to, "")
        if n:
            got = self.known(n)
            if got[0] not in ("fn", "swift", "stop") or got[0] == "swift" and got[1].kind == "other" or n in ARGS and to not in self.known_starts:
                return got
        if to in self.metas:
            return "type", self.metas[to]
        if not self.lo <= to < self.hi:
            return "fn", n or f"_sub_{to:x}", -1, False
        if to in self.meta.impl:
            return ("drop",) if self.meta.impl[to][1].sel == ".cxx_destruct" else ("app", to)
        return (None if n else self._short(to)) or ("app", to)

    def _short(self, to: int) -> tuple | None:
        """이름이 지워진 짧은 함수가 컴파일러의 심부름꾼인가: 값을 붙잡고 놓기 · 종류 정보 꺼내기 · 값 옮기기. 그런 것은 부른 자리에 적지 않는다"""
        if to not in self.known_starts or to in self.owners or self.end_of(to) - to > 320:
            return None
        self._callee[to] = "app", to                           # 스스로를 부르는 함수
        f = self.fn(to)
        try:
            x = [s.strip() for s in Body(self, f, Lift(self, to, f.end, f.cls, f.entry).run()).lines()]
        except Exception:
            return None
        one = " ".join(x)
        if not x or one == "return a1" or ".at_8.at80 & 0x20000" in one:
            return "pass", 0
        for s in x if len(x) <= 9 else ():                     # return UIView.self · g_10040a0 = UIView.self
            to, _, what = s.rpartition(" ")
            if what.endswith(".self") and what[:-5].isidentifier() and (to == "return" or to.endswith(".pointee =") or to.startswith("g_") and to.endswith(" =")):
                return "type", what[:-5].strip("_")
        return ("do", "move") if x[-1] == "return a2" and all(re.match(r"(let \w+ = a1\.|a2\.\w+ = )\S+$", s) for s in x[:-1]) else None

    @property
    def metas(self) -> dict:
        """Swift 종류의 정보를 돌려주는 함수 → 종류 이름"""
        got = self.__dict__.get("_metas")
        if got is None:
            got = self._metas = {}
            for s in self.img.sect("__swift5_types"):
                for i in range(min(s.size // 4, 100_000)):
                    at = self.meta._to(s.addr + 4 * i)
                    if isinstance(at, int) and at and (f := self.img.rel(at + 12)):
                        n, k, outer = self.meta._label(at)
                        if n and k >= 16:
                            got[f] = f"{outer}.{n}".strip(".")
        return got

    def signed(self, to: int):
        """받는 값의 종류까지 이름에 적힌 Swift 함수면 그 이름"""
        got = self._sign.get(to, 0)
        if got == 0:
            s = swiftname.read(self.img.syms.get(to, ""))
            got = self._sign[to] = s if s is not None and s.params is not None and s.extra in ("", "TO") and s.kind not in ("other", "closure") else None
        return got

    # ------------------------------------------------------------------ 정해진 값
    def value(self, addr: int, size: int = 8, isf: bool = False):
        """정해진 자리에서 읽은 값. 바뀔 수 있는 곳이면 None"""
        key = addr, size, isf
        if key not in self._memo:
            self._memo[key] = self._value(addr, size, isf)
        return self._memo[key]

    def _value(self, addr: int, size: int, isf: bool):
        img = self.img
        if addr in img.binds:
            return self.outside(img.binds[addr])
        if addr in self.ivars:
            return "ivar", self.ivars[addr]
        s = img.where(addr)
        if s is None:
            return None
        if s.name == "__objc_selrefs":
            to = img.ptr(addr)
            return ("sel", img.cstr(to)) if isinstance(to, int) else None
        if s.name in ("__objc_classrefs", "__objc_superrefs"):
            n = self.meta.cls(addr)
            return ("cls", n) if n else None
        if s.name == "__objc_protorefs":
            to = img.ptr(addr)
            return ("proto", objcmeta.swift_class(img.cstr(img.ptr(to + 8)))[1]) if isinstance(to, int) and to else None
        if not s.off or s.seg.startswith("__DATA") and s.name in ("__data", "__common", "__bss", "__objc_data", "__objc_ivar"):
            return None
        raw = img.raw(addr, size)
        if len(raw) < size:
            return None
        if isf:
            if size == 16:
                a, b = struct.unpack("<2d", raw)
                return "two", ("f", a), ("f", b)
            return ("f", struct.unpack("<d" if size == 8 else "<f", raw)[0]) if size in (4, 8) else None
        if size == 8 and s.seg != "__TEXT":
            to = img.ptr(addr)
            if isinstance(to, int) and img.where(to) is not None:
                return self.mean(to)
        return "n", int.from_bytes(raw[:8], "little")

    @staticmethod
    def outside(name: str) -> tuple:
        for p in ("_OBJC_CLASS_$_", "_OBJC_METACLASS_$_"):
            if name.startswith(p):
                return "cls", objcmeta.swift_class(name[len(p):])[1]
        if name.startswith("_$s") and name.endswith("N") and (s := swiftname.read(name)) is not None and s.extra == "N" and s.base:
            return "cls", s.base
        return "ext", name

    def mean(self, addr: int) -> tuple:
        """앱 안의 주소가 뜻하는 것: 글 · 클래스 · 함수 · 블록. 모르면 ("at", 주소)"""
        key = "m", addr
        if key not in self._memo:
            self._memo[key] = self._mean(addr)
        return self._memo[key]

    def _mean(self, addr: int) -> tuple:
        img, s = self.img, self.img.where(addr)
        if s is None:
            return "at", addr
        if s.name == "__cfstring":
            return "ns", self.cfstring(addr)
        if s.kind == 2:
            return "str", img.cstr(addr)
        if s.name == "__text":
            return ("fn", addr) if addr in self.known_starts else ("at", addr)
        if addr in self.meta.classes:
            return "cls", self.meta.classes[addr].name
        b = img.binds.get(addr, "")
        if b == "__NSConcreteGlobalBlock":
            fn, form = img.ptr(addr + 16), img.ptr(addr + 24)
            return "block", fn if isinstance(fn, int) else 0, self.block_form(form, img.u32(addr + 8)), ()
        if b.startswith("_OBJC_CLASS_$_NSConstant"):
            return self._constant(addr, b[14:])
        return "at", addr

    def _constant(self, addr: int, kind: str) -> tuple:
        """실행 파일에 통째로 적어 둔 @1 · @[…] · @{…}"""
        img = self.img
        if kind == "NSConstantIntegerNumber":
            return "n", img.u64(addr + 16)
        if kind in ("NSConstantDoubleNumber", "NSConstantFloatNumber"):
            raw = img.raw(addr + 8, 8)
            return ("f", struct.unpack("<d", raw)[0] if "Double" in kind else struct.unpack("<f", raw[:4])[0]) if len(raw) == 8 else ("at", addr)
        if kind in ("NSConstantArray", "NSConstantDictionary"):
            d = kind.endswith("Dictionary")
            n = img.u64(addr + (16 if d else 8))
            lists = [img.ptr(addr + o) for o in ((24, 32) if d else (16,))]
            if n <= 256 and all(isinstance(x, int) and x for x in lists):
                got = [[self.at_ptr(p + 8 * i) for i in range(n)] for p in lists]
                return ("dict", *zip(*got)) if d else ("list", *got[0])
        return "at", addr

    def at_ptr(self, slot: int) -> tuple:
        to = self.img.ptr(slot)
        return self.mean(to) if isinstance(to, int) else self.outside(to)

    def cfstring(self, addr: int) -> str:
        img = self.img
        flags, to, n = img.u32(addr + 8), img.ptr(addr + 16), img.u64(addr + 24)
        if not isinstance(to, int) or n > 1 << 20:
            return ""
        return img.raw(to, 2 * n).decode("utf-16-le", "replace") if flags & 0x10 else img.raw(to, n).decode("utf-8", "replace")

    def block_form(self, at, flags: int) -> str:
        """블록이 받고 돌려주는 종류를 적은 글"""
        if not isinstance(at, int) or not at or not flags >> 30 & 1:
            return ""
        to = self.img.ptr(at + (32 if flags >> 25 & 1 else 16))
        return self.img.cstr(to, 4096) if isinstance(to, int) else ""

    def text2(self, a, n) -> str | None:
        """Swift 의 String 이 쓰는 두 칸 → 글. 글이 아니면 None"""
        if not (isinstance(a, tuple) and a[0] == "n" and isinstance(n, tuple)):
            return None
        if n[0] == "n":                                        # 15 바이트까지는 칸 안에 적는다
            top, k = n[1] >> 60, n[1] >> 56 & 15
            if top not in (0xE, 0xA) or not k and a[1]:
                return None
            raw = a[1].to_bytes(8, "little") + (n[1] & (1 << 56) - 1).to_bytes(7, "little")
            if raw[k:].strip(b"\0"):
                return None
            try:
                return raw[:k].decode("utf-8")
            except UnicodeDecodeError:
                return None
        if n[0] == "op" and n[1] in "|+" and n[3] == ("n", 1 << 63) and isinstance(n[2], tuple) and n[2][0] == "at":
            k = a[1] & 0xFFFFFFFFFFFF
            raw = self.img.raw(n[2][1] + 32, k) if 0 < k < 1 << 20 else b""
            return raw.decode("utf-8", "replace") if raw else None
        return None

    # ------------------------------------------------------------------ 클래스의 변수와 메서드
    def field(self, cls: str, off: int) -> str:
        """객체 안의 거리 → 변수 이름. 부모 클래스까지 본다"""
        for _ in range(12):
            if off in self.offs.get(cls, ()):
                return self.offs[cls][off]
            cls = self.sup.get(cls, "")
            if not cls:
                break
        return ""

    def _up(self, table: dict, cls: str, key: str) -> str:
        for _ in range(12):
            if key in table.get(cls, ()):
                return table[cls][key]
            cls = self.sup.get(cls, "")
            if not cls:
                break
        return ""

    def field_name(self, cls: str, var: str) -> str:
        if var.startswith("$__lazy_storage_$_"):
            return var[18:]
        got = self._up(self.shown, cls, var) if cls else ""
        return got or (var[1:] if var[:1] == "_" and var[1:] in self.props else var)

    def field_type(self, cls: str, var: str) -> str:
        return self._up(self.kinds, cls, var) if cls else ""

    def kind_of(self, v, lift) -> str:
        """값의 클래스 이름. 모르면 "" """
        v = real(v)
        if isinstance(v, tuple):
            if v[0] == "me":
                return lift.cls
            if v[0] == "fld":
                t = self.field_type(self.kind_of(v[1], lift), v[2])
                return objcmeta.held(t) or (t.rstrip("?") if t.rstrip("?") in self.at else "")
        elif isinstance(v, Load):
            return self.kind_of(v.of, lift) if v.of[0] == "fld" else ""
        elif isinstance(v, Call) and v.kind == "new" and isinstance(v.to[0], str):
            return v.to[0]
        return ""

    def method(self, cls: str, off: int) -> int:
        """Swift 클래스의 표에서 그 거리에 있는 메서드의 주소"""
        at = self.at.get(cls)
        to = self.img.ptr(at + off) if at and 0x50 <= off < 0x8000 and self.meta.classes[at].swift else 0
        return to if isinstance(to, int) and to in self.known_starts else 0

    def takes(self, sel: str) -> list:
        """메시지가 받는 값의 종류들"""
        got = self._takes.get(sel)
        if got is None:
            n = sel.count(":")
            t = self.meta.types.get(sel)
            got = objcmeta.signature(t)[1] if t else []
            if len(got) != n:
                got = [SHAPE.get(c, c) for c in TAKES.get(sel, "")]
                got = got if len(got) == n else ["@"] * n
            self._takes[sel] = got
        return got

    def sure(self, sel: str) -> bool:
        """받는 값의 종류를 아는 메시지인가"""
        return sel in self.meta.types or sel in TAKES

    def gives(self, sel: str) -> str:
        got = self._gives.get(sel)
        if got is None:
            t = self.meta.types.get(sel)
            got = self._gives[sel] = objcmeta.signature(t)[0] if t else GIVES.get(sel, "")
        return got

    def truth(self, sel: str) -> bool:
        """참 · 거짓을 돌려주는 메시지인가. 종류를 모르면 이름으로"""
        t = self.gives(sel)
        return t.lstrip("rnNoORV")[:1] in ("B", "c") if t else bool(_BOOLISH.match(sel))

    def number(self, sel: str) -> bool:
        """수를 돌려주는 메시지인가 (종류를 모를 때)"""
        return bool(_NUMBER.search(sel.split(":")[0]))

    def prop_name(self, s: str) -> str:
        """userName 도 UserName(setUserName:)도 userName 으로 · 밖의 HTTPMethod 는 httpMethod 로"""
        if s in self.props:
            return ident(s)
        t = s[:1].lower() + s[1:]
        return ident(t if t in self.props else low(s))

    # ------------------------------------------------------------------ 이름
    def plain(self, n: str) -> str:
        """밖의 이름 → 글"""
        if n.startswith(("_$s", "$s")):
            s = swiftname.read(n)
            return ".".join((*s.ctx[1:], s.base)) if s is not None else ident(n)
        return cxx(n) if n.startswith(("__Z", "_Z")) else ident(n[1:] if n.startswith("_") else n)

    def global_name(self, addr: int) -> str:
        n = self.img.syms.get(addr, "")
        return self.plain(n) if n and not n.startswith(("ltmp", "l_")) else f"g_{addr:x}"

    def fn_name(self, addr: int) -> str:
        f = self.fn(addr)
        return ident(f.name.replace(":", "_").strip("_")) if f.kind == "meth" else f.name

    def fn(self, addr: int) -> Fn:
        f = self.fns.get(addr)
        if f is None:
            f = self.fns[addr] = self._fn(addr)
        return f

    def _fn(self, addr: int) -> Fn:
        f = Fn(addr, self.end_of(addr))
        e = f.entry
        if addr in self.meta.impl:
            c, m = self.meta.impl[addr]
            f.cls, f.name, f.kind, f.static = c.name, m.sel, "meth", m.static
            f.ret, kinds = objcmeta.signature(m.types)
            n = m.sel.count(":")
            f.types, f.names, f.void = kinds if len(kinds) == n else ["@"] * n, argnames(m.sel), f.ret.lstrip("rnNoORV")[:1] == "v"
            e[0], e[1] = ("me",), ("sel", m.sel)
            place(e, 2, f.names, f.types)
            return f
        sym = self.img.syms.get(addr, "")
        s = swiftname.read(sym) if sym.startswith("_$") else None
        if s is not None:
            f.cls, f.static = ".".join(s.ctx[1:]), s.static
            if s.params is not None and s.extra in ("", "TO") and s.kind != "other":
                return self._swift_fn(f, s)
            f.name = ident("_".join(x for x in (s.base if s.kind != "init" or s.extra[:2] not in ("Tg", "TG", "Tf") else s.ctx[-1], s.extra.strip("?") if s.extra[:2] not in ("Tg", "TG", "Tf") else "") if x)) or f"sub_{addr:x}"
            if f.cls not in self.at:
                f.cls = next((".".join(s.ctx[1:i]) for i in range(len(s.ctx), 1, -1) if ".".join(s.ctx[1:i]) in self.at), "")
        elif sym:
            f.name, f.kind = self.plain(sym), "c"
        else:
            f.name = f"sub_{addr:x}"
            if addr in self.cores:                             # 겉의 함수에 남은 이름
                c, m = self.cores[addr]
                f.cls, f.name, f.static, f.ret = c.name, naming(m.sel, False)[0], m.static, objcmeta.signature(m.types)[0]
                f.void = f.ret.lstrip("rnNoORV")[:1] == "v"
            elif addr in self.owners:
                f.cls = self.owners[addr][0]
        n, f.me = self.count(addr)
        if n and sym in ARGS and ARGS[sym][0] >= 0:
            n = ARGS[sym][0]
        f.names, f.types = [f"a{i + 1}" for i in range(n)], [""] * n
        if addr in self.cores and not sym and self.cores[addr][1].sel.count(":") == n:
            f.names = argnames(self.cores[addr][1].sel)
        for i in range(n):
            e[i] = "arg", f.names[i], i
        if f.me:
            e[20] = ("me",) if f.cls else ("self",)
        return f

    def _swift_fn(self, f: Fn, s) -> Fn:
        """이름에 받는 종류가 적힌 Swift 함수"""
        f.kind, f.swift, f.name, e, x, d = "swift", s, s.base, f.entry, 0, 32
        if s.size < 0:
            e[8] = ("out",)
        for i, (t, n) in enumerate(zip(s.params, s.sizes)):
            name = s.labels[i] if i < len(s.labels) else ""
            name = ident(name) if name else typed(t) or f"a{i + 1}"
            while name in f.names:
                name = f"{name}{i + 1}"
            f.names.append(name + "_" if name in ("self", "in", "is", "as", "for", "if", "default", "where", "while", "switch", "case", "return", "repeat", "do", "try", "let", "var", "func", "import", "class", "true", "false", "nil", "super") else name)
            f.types.append(t)
            v = "arg", f.names[-1], i
            k = 4 if t.startswith("CGRect") else 2 if t in ("CGPoint", "CGSize") else 1
            if n == 0 and k > 1 and d + k <= 40:
                for j in range(k):
                    e[d + j] = "part", v, j
                d += k
            elif n == 0:
                e[d] = v
                d += 1
            elif x < 8:
                e[x] = ("ptr", v) if n < 0 else v
                if n >= 2 and x < 7:
                    e[x + 1] = "hi", v
                x += abs(n)
        owner = s.ctx[-1] if len(s.ctx) > 1 else ""
        if s.kind == "closure":
            f.cls = next((".".join(s.ctx[1:i]) for i in range(len(s.ctx), 1, -1) if ".".join(s.ctx[1:i]) in self.at), "")
            e[20] = ("self",)
        elif owner and not s.static and (s.kind != "init" or f.cls in self.at):
            k = s.own
            if k == 2 and x < 7:
                e[x], e[x + 1] = ("me",), ("hi", ("me",))
            else:
                e[20] = ("ptr", ("me",)) if k < 0 else ("me",)
            f.me = True
        return f

    def closure(self, addr: int, form: str, caps: tuple, outer: Fn) -> Fn:
        """블록 · 클로저. caps: 바깥에서 붙잡아 온 값들"""
        f = Fn(addr, self.end_of(addr), outer.cls, "", "block")
        e = f.entry
        e["caps"] = dict(caps)
        if form:
            f.ret, kinds = block_sig(form)
            f.void, f.types = f.ret == "v", kinds
            for i, k in enumerate(kinds):
                n = low(re.sub(r"^(NS|UI|WK|CF|SK|CL|LA|AV)(?=[A-Z])", "", objcmeta.held(k).split(".")[-1])) if objcmeta.held(k) else "ok" if k[:1] in "Bc" else "a"
                n = ident(n) + ("_" if n in ("self", "in", "is", "default", "class") else "")
                k2, base = 2, n
                while n in f.names:
                    n, k2 = f"{base}{k2}", k2 + 1
                f.names.append(n)
            e[0] = ("self",)
            place(e, 1, f.names, kinds)
            return f
        s = swiftname.read(self.img.syms.get(addr, ""))
        if s is not None and s.kind == "closure" and s.params is not None and s.extra == "":
            self._swift_fn(f, s)
            f.cls, f.kind = outer.cls, "block"
            return f
        n, _ = self.count(addr)
        e[20] = ("self",)
        f.names, f.types = [f"a{i + 1}" for i in range(n)], [""] * n
        for i in range(n):
            e[i] = "arg", f.names[i], i
        return f

    # ------------------------------------------------------------------ 받는 값의 수
    def count(self, to: int) -> tuple:
        """앱의 함수가 받는 값의 수와, Swift 의 self 를 받는가"""
        got = self._arity.get(to)
        if got is None:
            self._arity[to] = 0, False                         # 서로 부르는 함수
            got = self._arity[to] = self._count(to) if to in self.known_starts else (0, False)
        return got

    def _count(self, to: int) -> tuple:
        """들어서자마자 읽는 칸: 바꾸기 전에 읽으면 받은 값이다"""
        if to in self.meta.impl:
            return min(8, 2 + sum(1 for t in objcmeta.signature(self.meta.impl[to][1].types)[1] if t[:1] not in "df")), False
        img, end = self.img, self.end_of(to)
        need, me, seen, todo, left = 0, False, {}, [(to, 0)], 400
        while todo and left > 0:
            a, done = todo.pop()
            while to <= a < end and left > 0:
                old = seen.get(a)
                if old is not None and old & done == old:      # 이미 더 적게 바꾼 채로 지나갔다
                    break
                seen[a] = done if old is None else old & done
                left -= 1
                x = decode(img.u32(a))
                k = x[0]
                if k == "bl" or k == "b" and not to <= a + x[1] < end:
                    t = a + x[1]
                    sel, c = img.msgs.get(t), ("msg",) if t in img.msgs else self.callee(t)
                    if len(todo) + len(seen) < 200 or c[0] != "app":
                        n, m = (2 + sel.count(":"), False) if sel is not None else (1, False) if c[0] in ("pass", "do") else (max(c[2], 0), False) if c[0] in ("fn", "stop") else (2, False) if c[0] == "msg" else self.count(t) if c[0] == "app" else (0, False)
                        for r in range(min(n, 8)):
                            if not done >> r & 1 and not (sel is not None and r == 1):
                                need = max(need, r + 1)
                        me = me or m and not done >> 20 & 1
                    done |= 0x3FFFF
                    if k == "b" or t in self.stops:
                        break
                    a += 4
                    continue
                reads, writes = touched(x)
                for r in reads:
                    if r < 8 and not done >> r & 1:
                        need = max(need, r + 1)
                    elif r == 20 and not done >> 20 & 1 and (k not in ("st", "stp") or k == "st" and done >> 29 & 1):
                        me = True
                for r in writes:
                    done |= 1 << r
                if k in ("ret", "br", "brk"):
                    break
                if k == "blr":
                    done |= 0x3FFFF
                if k == "b":
                    a += x[1]
                    continue
                if k in ("bc", "cbz", "cbnz", "tbz", "tbnz"):
                    todo.append((a + x[-1], done))
                a += 4
        return need, me


def typed(t: str) -> str:
    """이름 없이 받는 값에 종류에서 딴 이름: UITableView → tableView · URLResponse? → response"""
    b = t.rstrip("?").split("<")[0]
    if not b.isidentifier() or b in ("Any", "Int", "UInt", "Bool", "String", "Double", "Float", "CGFloat", "T", "some", "Self", "AnyObject", "Int32", "UInt32", "Int64", "UInt64", "UInt8"):
        return ""
    n = re.sub(r"^(NS|UI|WK|CF|SK|CL|LA|AV)(?=[A-Z])", "", b)
    return ident(low({"URLResponse": "response", "HTTPURLResponse": "response"}.get(n, n)))


def block_sig(form: str) -> tuple:
    """블록의 꼴 → (돌려주는 종류, 받는 종류들)"""
    out, i = [], 0
    while i < len(form):
        j = objcmeta.one(form, i)
        if j <= i:
            break
        out.append(form[i:j])
        i = j
        while i < len(form) and (form[i].isdigit() or form[i] in "+-"):
            i += 1
    return (out[0], out[2:]) if len(out) >= 2 else ("v", [])


def touched(x: tuple) -> tuple:
    """명령이 읽는 칸 · 바꾸는 칸"""
    k = x[0]
    r = lambda o: (o[1],) if o[0] in "rx" else ()
    if k == "ld":
        return (x[2], *(r(x[5]) if isinstance(x[5], tuple) else ())), (x[1], *((x[2],) if x[5] in ("pre", "post") else ()))
    if k == "st":
        return (x[1], x[2], *(r(x[5]) if isinstance(x[5], tuple) else ())), ()
    if k == "stp":
        return (x[1], x[2], x[3]), ()
    if k == "ldp":
        return (x[3],), (x[1], x[2])
    if k in ("mov", "movw", "cvt"):
        return (x[2],), (x[1],)
    if k in ("op", "ops"):
        return (x[2], *r(x[4])), (x[1],)
    if k in ("cmp", "cmn", "tst"):
        return (x[1], *r(x[2])), ()
    if k in ("cbz", "cbnz", "tbz", "tbnz", "br", "blr"):
        return (x[1],), ()
    if k == "sel":
        return (x[2], x[3]), (x[1],)
    if k in ("ext", "put", "un"):
        return (x[3] if k == "un" else x[2],), (x[1],)
    if k in ("ins", "low", "movk"):
        return (x[1], *((x[2],) if k != "movk" else ())), (x[1],)
    if k == "mad":
        return (x[2], x[3], x[4]), (x[1],)
    if k == "ccmp":
        return (x[1], *r(x[2])), ()
    if k in ("adrp", "adr", "imm", "fimm", "ldl", "?"):
        return (), (x[1],) if x[1] is not None else ()
    return (), ()
