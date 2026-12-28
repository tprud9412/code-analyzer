"""Semgrep 공개 룰셋(semgrep/semgrep-rules) 에서 자동 변환한 sink / sanitizer 규칙.

원본: https://github.com/semgrep/semgrep-rules @ a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2
생성: scratchpad/scripts/semgrep_import.py (직접 수정하지 말고 변환기를 다시 실행)
각 규칙 위 주석 = 원본 룰 경로#id (sg_src 키에도 기록). 기존 sinks.py 규칙과 (fam, 이름, 수신자) 가 겹치는 이름은 카테고리와 무관하게 제외 (중복 보고 방지).
go / csharp 규칙은 추출기에 파서가 없어 현재는 매칭되지 않음 (향후 파서 추가 시 바로 동작).

사용: sinks.py 끝에서
    from .sinks_semgrep import register as _register_semgrep
    _register_semgrep(rule, sanitizer)
"""
from __future__ import annotations



def register(rule, sanitizer) -> None:
    # ====================================================================== csharp
    # src: csharp/dotnet/security/audit/misconfigured-lockout-option.yaml#misconfigured-lockout-option
    rule('sg-cs-auth-1', 'AUTH', 'medium', 'csharp', ['CheckPasswordSignInAsync', 'PasswordSignInAsync'], recv=None, kind='call', args='all', ctx='(?<![\\w$])lockoutOnFailure[\'\\"]?\\s*[=:]\\s*(?<![\\w$])false(?![\\w$])', always=True, sg_src='csharp/dotnet/security/audit/misconfigured-lockout-option.yaml#misconfigured-lockout-option')
    # src: csharp/lang/security/injections/os-command.yaml#os-command-injection
    rule('sg-cs-cmdi-1', 'CMDI', 'critical', 'csharp', ['Start'], recv=r'(^|\.)Process$', kind='call', args='all', require_source=True, sg_src='csharp/lang/security/injections/os-command.yaml#os-command-injection')
    # src: csharp/lang/security/injections/os-command.yaml#os-command-injection
    rule('sg-cs-cmdi-2', 'CMDI', 'critical', 'csharp', ['Start'], recv=r'^Process$', kind='call', args=(0,), require_source=True, sg_src='csharp/lang/security/injections/os-command.yaml#os-command-injection')
    # src: csharp/dotnet/security/audit/open-directory-listing.yaml#open-directory-listing
    rule('sg-cs-config-1', 'CONFIG', 'low', 'csharp', ['AddDirectoryBrowser'], recv='(^|[.\\\\])[\\w$.\\[\\]()\'\\"]+?\\.Services$', kind='call', args='all', always=True, sg_src='csharp/dotnet/security/audit/open-directory-listing.yaml#open-directory-listing')
    # src: csharp/dotnet/security/audit/open-directory-listing.yaml#open-directory-listing
    rule('sg-cs-config-2', 'CONFIG', 'low', 'csharp', ['UseDirectoryBrowser'], recv=r'(^|\.)IApplicationBuilder$|(?i:^\w*IApplicationBuilder$)', kind='call', args='all', always=True, sg_src='csharp/dotnet/security/audit/open-directory-listing.yaml#open-directory-listing')
    # src: csharp/dotnet/security/use_weak_rsa_encryption_padding.yaml#use_weak_rsa_encryption_padding
    rule('sg-cs-config-3', 'CONFIG', 'medium', 'csharp', ['DecryptKeyExchange'], recv=r'(^|\.)RSAPKCS1KeyExchangeDeformatter$|(?i:^\w*RSAPKCS1KeyExchangeDeformatter$)', kind='call', args='all', always=True, sg_src='csharp/dotnet/security/use_weak_rsa_encryption_padding.yaml#use_weak_rsa_encryption_padding')
    # src: csharp/dotnet/security/use_weak_rsa_encryption_padding.yaml#use_weak_rsa_encryption_padding
    rule('sg-cs-config-4', 'CONFIG', 'medium', 'csharp', ['CreateKeyExchange'], recv=r'(^|\.)RSAPKCS1KeyExchangeFormatter$|(?i:^\w*RSAPKCS1KeyExchangeFormatter$)', kind='call', args='all', always=True, sg_src='csharp/dotnet/security/use_weak_rsa_encryption_padding.yaml#use_weak_rsa_encryption_padding')
    # src: csharp/dotnet/security/use_deprecated_cipher_algorithm.yaml#use_deprecated_cipher_algorithm
    rule('sg-cs-config-5', 'CONFIG', 'high', 'csharp', ['Create'], recv=r'^DES$|^RC2$', kind='call', args='all', always=True, sg_src='csharp/dotnet/security/use_deprecated_cipher_algorithm.yaml#use_deprecated_cipher_algorithm')
    # src: csharp/lang/security/cryptography/X509-subject-name-validation.yaml#X509-subject-name-validation
    rule('sg-cs-config-6', 'CONFIG', 'medium', 'csharp', ['Equals'], recv=r'^String$', kind='call', args=(0,), always=True, sg_src='csharp/lang/security/cryptography/X509-subject-name-validation.yaml#X509-subject-name-validation')
    # src: csharp/lang/security/cryptography/X509-subject-name-validation.yaml#X509-subject-name-validation
    rule('sg-cs-config-7', 'CONFIG', 'medium', 'csharp', ['Equals'], recv=r'^String$', kind='call', args=(1,), always=True, sg_src='csharp/lang/security/cryptography/X509-subject-name-validation.yaml#X509-subject-name-validation')
    # src: csharp/dotnet/security/use_weak_rng_for_keygeneration.yaml#use_weak_rng_for_keygeneration
    rule('sg-cs-config-8', 'CONFIG', 'high', 'csharp', ['AesCcm', 'AesGcm', 'ChaCha20Poly1305'], recv=r'new', kind='new', args='all', sg_src='csharp/dotnet/security/use_weak_rng_for_keygeneration.yaml#use_weak_rng_for_keygeneration')
    # src: csharp/lang/security/insecure-deserialization/fs-pickler.yaml#insecure-fspickler-deserialization
    rule('sg-cs-deser-1', 'DESER', 'medium', 'csharp', ['CreateJsonSerializer'], recv=r'^FsPickler$', kind='call', args='all', require_source=True, sg_src='csharp/lang/security/insecure-deserialization/fs-pickler.yaml#insecure-fspickler-deserialization')
    # src: csharp/lang/security/insecure-deserialization/newtonsoft.yaml#insecure-newtonsoft-deserialization
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-cs-deser-2', 'DESER', 'medium', 'csharp', ['DeserializeObject'], recv=r'^JsonConvert$', kind='call', args='all', require_source=True, sg_src='csharp/lang/security/insecure-deserialization/newtonsoft.yaml#insecure-newtonsoft-deserialization')
    # src: csharp/lang/security/memory/memory-marshal-create-span.yaml#memory-marshal-create-span
    rule('sg-cs-deser-3', 'DESER', 'medium', 'csharp', ['CreateReadOnlySpan', 'CreateSpan'], recv=r'^MemoryMarshal$', kind='call', args='all', require_source=True, sg_src='csharp/lang/security/memory/memory-marshal-create-span.yaml#memory-marshal-create-span')
    # src: csharp/lang/security/insecure-deserialization/binary-formatter.yaml#insecure-binaryformatter-deserialization
    # src: csharp/lang/security/insecure-deserialization/insecure-typefilterlevel-full.yaml#insecure-typefilterlevel-full
    # src: csharp/lang/security/insecure-deserialization/los-formatter.yaml#insecure-losformatter-deserialization
    # src: csharp/lang/security/insecure-deserialization/net-data-contract.yaml#insecure-netdatacontract-deserialization
    # src: csharp/lang/security/insecure-deserialization/soap-formatter.yaml#insecure-soapformatter-deserialization
    rule('sg-cs-deser-4', 'DESER', 'medium', 'csharp', ['BinaryFormatter', 'BinaryServerFormatterSinkProvider', 'LosFormatter', 'NetDataContractSerializer', 'SoapFormatter'], recv=r'new', kind='new', args='all', require_source=True, sg_src='csharp/lang/security/insecure-deserialization/binary-formatter.yaml#insecure-binaryformatter-deserialization')
    # src: csharp/lang/security/insecure-deserialization/javascript-serializer.yaml#insecure-javascriptserializer-deserialization
    rule('sg-cs-deser-5', 'DESER', 'critical', 'csharp', ['JavaScriptSerializer'], recv=r'new', kind='new', args=(0,), require_source=True, sg_src='csharp/lang/security/insecure-deserialization/javascript-serializer.yaml#insecure-javascriptserializer-deserialization')
    # src: csharp/lang/security/regular-expression-dos/regular-expression-dos.yaml#regular-expression-dos
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-cs-dos-1', 'DOS', 'medium', 'csharp', ['Match'], recv=r'(^|[.\\]).*\ Regex$', kind='call', args=(0,), require_source=True, sg_src='csharp/lang/security/regular-expression-dos/regular-expression-dos.yaml#regular-expression-dos')
    # src: csharp/lang/security/regular-expression-dos/regular-expression-dos.yaml#regular-expression-dos
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-cs-dos-2', 'DOS', 'medium', 'csharp', ['Match'], recv=r'(^|\.)Regex$', kind='call', args=(0,), require_source=True, sg_src='csharp/lang/security/regular-expression-dos/regular-expression-dos.yaml#regular-expression-dos')
    # src: csharp/lang/security/regular-expression-dos/regular-expression-dos-infinite-timeout.yaml#regular-expression-dos-infinite-timeout
    rule('sg-cs-dos-3', 'DOS', 'medium', 'csharp', ['Regex'], recv=r'new', kind='new', args='all', ctx=r'TimeSpan\.InfiniteMatchTimeout', require_source=True, sg_src='csharp/lang/security/regular-expression-dos/regular-expression-dos-infinite-timeout.yaml#regular-expression-dos-infinite-timeout')
    # src: csharp/lang/security/regular-expression-dos/regular-expression-dos-infinite-timeout.yaml#regular-expression-dos-infinite-timeout
    # 근사 변환 (표현 못한 조건): metavariable-comparison
    rule('sg-cs-dos-4', 'DOS', 'medium', 'csharp', ['Regex'], recv=r'new', kind='new', args='all', ctx=r'TimeSpan\.FromSeconds\(\s*[\w$.]+\s*\)', require_source=True, sg_src='csharp/lang/security/regular-expression-dos/regular-expression-dos-infinite-timeout.yaml#regular-expression-dos-infinite-timeout')
    # src: csharp/lang/security/regular-expression-dos/regular-expression-dos-infinite-timeout.yaml#regular-expression-dos-infinite-timeout
    rule('sg-cs-dos-5', 'DOS', 'medium', 'csharp', ['Regex'], recv=r'new', kind='new', args='all', ctx=r'TimeSpan\.FromMinutes\(\s*[\s\S]*?\s*\)', require_source=True, sg_src='csharp/lang/security/regular-expression-dos/regular-expression-dos-infinite-timeout.yaml#regular-expression-dos-infinite-timeout')
    # src: csharp/lang/security/regular-expression-dos/regular-expression-dos-infinite-timeout.yaml#regular-expression-dos-infinite-timeout
    rule('sg-cs-dos-6', 'DOS', 'medium', 'csharp', ['Regex'], recv=r'new', kind='new', args='all', ctx=r'TimeSpan\.FromHours\(\s*[\s\S]*?\s*\)', require_source=True, sg_src='csharp/lang/security/regular-expression-dos/regular-expression-dos-infinite-timeout.yaml#regular-expression-dos-infinite-timeout')
    # src: csharp/dotnet/security/audit/ldap-injection.yaml#ldap-injection
    rule('sg-cs-ldap-1', 'LDAP', 'high', 'csharp', ['Concat', 'Format'], recv=r'^String$', kind='call', args='all', sg_src='csharp/dotnet/security/audit/ldap-injection.yaml#ldap-injection')
    # src: csharp/lang/security/filesystem/unsafe-path-combine.yaml#unsafe-path-combine
    rule('sg-cs-path-1', 'PATH', 'medium', 'csharp', [], recv=r'^File$', kind='call', args=(0,), name_re=r'(?i:^(?:^(read|write)))', sg_src='csharp/lang/security/filesystem/unsafe-path-combine.yaml#unsafe-path-combine')
    # src: csharp/lang/security/open-redirect.yaml#open-redirect
    rule('sg-cs-redirect-1', 'REDIRECT', 'high', 'csharp', ['Redirect'], recv=r'', kind='call', args='all', noctx=r'(?<![\w$])Redirect\s*\(', sg_src='csharp/lang/security/open-redirect.yaml#open-redirect')
    # src: csharp/lang/security/sqli/csharp-sqli.yaml#csharp-sqli
    rule('sg-cs-sqli-1', 'SQLI', 'critical', 'csharp', ['CommandText', 'OdbcCommand', 'OleDbCommand', 'OracleCommand', 'SqlCommand'], recv=r'new', kind='new', args=(0,), sg_src='csharp/lang/security/sqli/csharp-sqli.yaml#csharp-sqli')
    # src: csharp/lang/security/ssrf/web-request.yaml#ssrf
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-cs-ssrf-1', 'SSRF', 'high', 'csharp', ['Create'], recv=r'(^|[.\\]).*\ WebRequest$', kind='call', args=(0,), require_source=True, sg_src='csharp/lang/security/ssrf/web-request.yaml#ssrf')
    # src: csharp/lang/security/ssrf/http-client.yaml#ssrf
    # src: csharp/lang/security/ssrf/web-client.yaml#ssrf
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-cs-ssrf-2', 'SSRF', 'high', 'csharp', ['DownloadString', 'GetAsync', 'GetStringAsync', 'OpenRead', 'OpenReadAsync'], recv='(^|[.\\\\]).*\\ [\\w$.\\[\\]()\'\\"]+?$', kind='call', args=(0,), require_source=True, sg_src='csharp/lang/security/ssrf/http-client.yaml#ssrf')
    # src: csharp/dotnet/security/razor-template-injection.yaml#razor-template-injection
    rule('sg-cs-ssti-1', 'SSTI', 'medium', 'csharp', ['Parse'], recv=r'^Razor$', kind='call', args='all', sg_src='csharp/dotnet/security/razor-template-injection.yaml#razor-template-injection')
    # src: csharp/dotnet/security/audit/xpath-injection.yaml#xpath-injection
    rule('sg-cs-xpath-1', 'XPATH', 'high', 'csharp', ['Compile', 'Evaluate', 'Select'], recv=None, kind='call', args=(0,), concat=True, require_source=True, sg_src='csharp/dotnet/security/audit/xpath-injection.yaml#xpath-injection')
    # src: csharp/lang/security/xxe/xmlreadersettings-unsafe-parser-override.yaml#xmlreadersettings-unsafe-parser-override
    rule('sg-cs-xxe-1', 'XXE', 'medium', 'csharp', ['Create'], recv=r'^XmlReader$', kind='call', args='all', sg_src='csharp/lang/security/xxe/xmlreadersettings-unsafe-parser-override.yaml#xmlreadersettings-unsafe-parser-override')
    # ====================================================================== go
    # src: go/jwt-go/security/audit/jwt-parse-unverified.yaml#jwt-go-parse-unverified
    rule('sg-go-auth-1', 'AUTH', 'medium', 'go', ['ParseUnverified'], recv=None, kind='call', args='all', if_file='(require\\(\\s*|from\\s+|import\\s+)[\'"](github\\.com/dgrijalva/jwt\\-go)[\'"]', always=True, sg_src='go/jwt-go/security/audit/jwt-parse-unverified.yaml#jwt-go-parse-unverified')
    # src: go/lang/security/audit/dangerous-command-write.yaml#dangerous-command-write
    # 근사 변환 (표현 못한 조건): pattern-not-inside
    rule('sg-go-cmdi-1', 'CMDI', 'critical', 'go', ['Write'], recv=None, kind='call', args=(0,), noctx='(?:^(?=[\\s\\S]*?(?:\\[\\]byte\\(\\s*[[\'"]"][\\s\\S]*?[[\'"]"]\\s*\\))))|(?:^(?=[\\s\\S]*?(?:\\[\\]byte\\(\\s*[[\'"]"][\\s\\S]*?[[\'"]"]\\+[[\'"]"][\\s\\S]*?[[\'"]"]\\s*\\))))', if_file='(require\\(\\s*|from\\s+|import\\s+)[\'"](os/exec)[\'"]', require_source=True, sg_src='go/lang/security/audit/dangerous-command-write.yaml#dangerous-command-write')
    # src: go/otto/security/audit/dangerous-execution.yaml#dangerous-execution
    rule('sg-go-code-1', 'CODE', 'critical', 'go', ['Run'], recv=None, kind='call', args='all', require_source=True, sg_src='go/otto/security/audit/dangerous-execution.yaml#dangerous-execution')
    # src: go/lang/security/audit/dangerous-exec-command.yaml#dangerous-exec-command
    # 근사 변환 (표현 못한 조건): pattern-not-inside
    rule('sg-go-code-2', 'CODE', 'critical', 'go', ['Command'], recv=r'^exec$', kind='call', args=(0,), noctx=r'(?:(?<![\w$])CommandContext\s*\()|(?:(?<![\w$])LookPath\s*\()', require_source=True, sg_src='go/lang/security/audit/dangerous-exec-command.yaml#dangerous-exec-command')
    # src: go/lang/security/audit/dangerous-exec-command.yaml#dangerous-exec-command
    # 근사 변환 (표현 못한 조건): pattern-not-inside
    rule('sg-go-code-3', 'CODE', 'critical', 'go', ['Command'], recv=r'^exec$', kind='call', args=(2,), ctx='^(?=[\\s\\S]*?(?:[\'"`][^\'"`\\n]*?(?:(sh|bash|ksh|csh|tcsh|zsh))))(?=[\\s\\S]*?(?:[\'"`]\\-c[\'"`]))', noctx=r'(?:(?<![\w$])CommandContext\s*\()|(?:(?<![\w$])LookPath\s*\()', require_source=True, sg_src='go/lang/security/audit/dangerous-exec-command.yaml#dangerous-exec-command')
    # src: go/lang/security/audit/dangerous-exec-command.yaml#dangerous-exec-command
    # 근사 변환 (표현 못한 조건): pattern-not-inside
    rule('sg-go-code-4', 'CODE', 'critical', 'go', ['Command'], recv=r'^exec$', kind='call', args=(3,), ctx='^(?=[\\s\\S]*?(?:[\'"`][^\'"`\\n]*?(?:\\/bin\\/env)))(?=[\\s\\S]*?(?:[\'"`][^\'"`\\n]*?(?:(sh|bash|ksh|csh|tcsh|zsh))))(?=[\\s\\S]*?(?:[\'"`]\\-c[\'"`]))', noctx=r'(?<![\w$])LookPath\s*\(', require_source=True, sg_src='go/lang/security/audit/dangerous-exec-command.yaml#dangerous-exec-command')
    # src: go/lang/security/audit/dangerous-exec-command.yaml#dangerous-exec-command
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), pattern-not-inside
    rule('sg-go-code-5', 'CODE', 'critical', 'go', ['CommandContext'], recv=r'^exec$', kind='call', args=(0,), noctx=r'(?:(?<![\w$])Command\s*\()|(?:(?<![\w$])LookPath\s*\()', require_source=True, sg_src='go/lang/security/audit/dangerous-exec-command.yaml#dangerous-exec-command')
    # src: go/lang/security/audit/dangerous-exec-command.yaml#dangerous-exec-command
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), pattern-not-inside
    rule('sg-go-code-6', 'CODE', 'critical', 'go', ['CommandContext'], recv=r'^exec$', kind='call', args=(0,), ctx='^(?=[\\s\\S]*?(?:[\'"`][^\'"`\\n]*?(?:(sh|bash|ksh|csh|tcsh|zsh))))(?=[\\s\\S]*?(?:[\'"`]\\-c[\'"`]))', noctx=r'(?:(?<![\w$])Command\s*\()|(?:(?<![\w$])LookPath\s*\()', require_source=True, sg_src='go/lang/security/audit/dangerous-exec-command.yaml#dangerous-exec-command')
    # src: go/lang/security/audit/dangerous-exec-command.yaml#dangerous-exec-command
    # 근사 변환 (표현 못한 조건): pattern-not-inside
    rule('sg-go-code-7', 'CODE', 'critical', 'go', ['CommandContext'], recv=r'^exec$', kind='call', args=(0,), ctx='^(?=[\\s\\S]*?(?:[\'"`][^\'"`\\n]*?(?:\\/bin\\/env)))(?=[\\s\\S]*?(?:[\'"`][^\'"`\\n]*?(?:(sh|bash|ksh|csh|tcsh|zsh))))(?=[\\s\\S]*?(?:[\'"`]\\-c[\'"`]))', noctx=r'(?<![\w$])LookPath\s*\(', require_source=True, sg_src='go/lang/security/audit/dangerous-exec-command.yaml#dangerous-exec-command')
    # src: go/lang/security/audit/net/dynamic-httptrace-clienttrace.yaml#dynamic-httptrace-clienttrace
    # 근사 변환 (표현 못한 조건): pattern-not-inside
    rule('sg-go-code-8', 'CODE', 'medium', 'go', ['WithClientTrace'], recv=r'^httptrace$', kind='call', args=(0,), require_source=True, sg_src='go/lang/security/audit/net/dynamic-httptrace-clienttrace.yaml#dynamic-httptrace-clienttrace')
    # src: go/lang/security/audit/reflect-makefunc.yaml#reflect-makefunc
    rule('sg-go-code-9', 'CODE', 'critical', 'go', ['MakeFunc'], recv=r'^reflect$', kind='call', args='all', require_source=True, sg_src='go/lang/security/audit/reflect-makefunc.yaml#reflect-makefunc')
    # src: go/lang/security/audit/dangerous-syscall-exec.yaml#dangerous-syscall-exec
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가)
    rule('sg-go-code-10', 'CODE', 'critical', 'go', ['Exec', 'ForkExec'], recv=r'^syscall$', kind='call', args=(0,), require_source=True, sg_src='go/lang/security/audit/dangerous-syscall-exec.yaml#dangerous-syscall-exec')
    # src: go/lang/security/audit/crypto/use_of_weak_crypto.yaml#use-of-DES
    rule('sg-go-config-1', 'CONFIG', 'medium', 'go', ['NewCipher', 'NewTripleDESCipher'], recv=r'^des$', kind='call', args='all', always=True, sg_src='go/lang/security/audit/crypto/use_of_weak_crypto.yaml#use-of-DES')
    # src: go/lang/security/audit/net/fs-directory-listing.yaml#fs-directory-listing
    # src: go/lang/security/audit/net/pprof.yaml#pprof-debug-exposure
    # src: go/lang/security/audit/net/use-tls.yaml#use-tls
    rule('sg-go-config-2', 'CONFIG', 'medium', 'go', ['Handle', 'HandleFunc', 'ListenAndServe', 'ListenAndServeTLS'], recv=r'^http$', kind='call', args='all', always=True, sg_src='go/lang/security/audit/net/fs-directory-listing.yaml#fs-directory-listing')
    # src: go/lang/security/bad_tmp.yaml#bad-tmp-file-creation
    rule('sg-go-config-3', 'CONFIG', 'medium', 'go', ['WriteFile'], recv=r'^ioutil$', kind='call', args='all', ctx='[\'"`][^\'"`\\n]*?(?:/tmp/.*)', always=True, sg_src='go/lang/security/bad_tmp.yaml#bad-tmp-file-creation')
    # src: go/lang/security/audit/crypto/use_of_weak_crypto.yaml#use-of-md5
    rule('sg-go-config-4', 'CONFIG', 'medium', 'go', ['New', 'Sum'], recv=r'^md5$', kind='call', args='all', always=True, sg_src='go/lang/security/audit/crypto/use_of_weak_crypto.yaml#use-of-md5')
    # src: go/lang/security/audit/net/bind_all.yaml#avoid-bind-to-all-interfaces
    rule('sg-go-config-5', 'CONFIG', 'medium', 'go', ['Listen'], recv=r'^net$', kind='call', args=(0,), ctx='[\'"`][^\'"`\\n]*?(?:0.0.0.0:.*)', always=True, sg_src='go/lang/security/audit/net/bind_all.yaml#avoid-bind-to-all-interfaces')
    # src: go/lang/security/audit/net/bind_all.yaml#avoid-bind-to-all-interfaces
    rule('sg-go-config-6', 'CONFIG', 'medium', 'go', ['Listen'], recv=r'^net$', kind='call', args=(0,), ctx='[\'"`][^\'"`\\n]*?(?::.*)', always=True, sg_src='go/lang/security/audit/net/bind_all.yaml#avoid-bind-to-all-interfaces')
    # src: go/lang/security/bad_tmp.yaml#bad-tmp-file-creation
    rule('sg-go-config-7', 'CONFIG', 'medium', 'go', ['Create', 'WriteFile'], recv=r'^os$', kind='call', args='all', ctx='[\'"`][^\'"`\\n]*?(?:/tmp/.*)', always=True, sg_src='go/lang/security/bad_tmp.yaml#bad-tmp-file-creation')
    # src: go/lang/security/audit/crypto/use_of_weak_crypto.yaml#use-of-rc4
    rule('sg-go-config-8', 'CONFIG', 'medium', 'go', ['NewCipher'], recv=r'^rc4$', kind='call', args='all', always=True, sg_src='go/lang/security/audit/crypto/use_of_weak_crypto.yaml#use-of-rc4')
    # src: go/lang/security/audit/crypto/use_of_weak_rsa_key.yaml#use-of-weak-rsa-key
    # 근사 변환 (표현 못한 조건): metavariable-comparison
    rule('sg-go-config-9', 'CONFIG', 'medium', 'go', ['GenerateKey', 'GenerateMultiPrimeKey'], recv=r'^rsa$', kind='call', args='all', always=True, sg_src='go/lang/security/audit/crypto/use_of_weak_rsa_key.yaml#use-of-weak-rsa-key')
    # src: go/lang/security/audit/crypto/use_of_weak_crypto.yaml#use-of-sha1
    rule('sg-go-config-10', 'CONFIG', 'medium', 'go', ['New', 'Sum'], recv=r'^sha1$', kind='call', args='all', always=True, sg_src='go/lang/security/audit/crypto/use_of_weak_crypto.yaml#use-of-sha1')
    # src: go/lang/security/audit/crypto/sha224-hash.yaml#sha224-hash
    rule('sg-go-config-11', 'CONFIG', 'medium', 'go', ['New224', 'Sum224'], recv=r'^sha256$', kind='call', args='all', always=True, sg_src='go/lang/security/audit/crypto/sha224-hash.yaml#sha224-hash')
    # src: go/lang/security/audit/crypto/sha224-hash.yaml#sha224-hash
    rule('sg-go-config-12', 'CONFIG', 'medium', 'go', ['New224', 'Sum224'], recv=r'^sha3$', kind='call', args='all', always=True, sg_src='go/lang/security/audit/crypto/sha224-hash.yaml#sha224-hash')
    # src: go/lang/security/audit/crypto/insecure_ssh.yaml#avoid-ssh-insecure-ignore-host-key
    rule('sg-go-config-13', 'CONFIG', 'medium', 'go', ['InsecureIgnoreHostKey'], recv=r'^ssh$', kind='call', args='all', always=True, sg_src='go/lang/security/audit/crypto/insecure_ssh.yaml#avoid-ssh-insecure-ignore-host-key')
    # src: go/lang/security/audit/net/bind_all.yaml#avoid-bind-to-all-interfaces
    rule('sg-go-config-14', 'CONFIG', 'medium', 'go', ['Listen'], recv=r'^tls$', kind='call', args=(0,), ctx='[\'"`][^\'"`\\n]*?(?:0.0.0.0:.*)', always=True, sg_src='go/lang/security/audit/net/bind_all.yaml#avoid-bind-to-all-interfaces')
    # src: go/lang/security/audit/net/bind_all.yaml#avoid-bind-to-all-interfaces
    rule('sg-go-config-15', 'CONFIG', 'medium', 'go', ['Listen'], recv=r'^tls$', kind='call', args=(0,), ctx='[\'"`][^\'"`\\n]*?(?::.*)', always=True, sg_src='go/lang/security/audit/net/bind_all.yaml#avoid-bind-to-all-interfaces')
    # src: go/lang/security/deserialization/unsafe-deserialization-interface.yaml#go-unsafe-deserialization-interface
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    # 뺌: Go encoding/json 은 메모리 안전·코드 실행 없음 — 역직렬화 sink 가 아니다 (세 검증 세트 121건 중 정답 0)
    # rule('sg-go-deser-1', 'DESER', 'medium', 'go', ['Unmarshal'], recv=r'^json$', kind='call', args=(0,), require_source=True, sg_src='go/lang/security/deserialization/unsafe-deserialization-interface.yaml#go-unsafe-deserialization-interface')
    # src: go/lang/security/deserialization/unsafe-deserialization-interface.yaml#go-unsafe-deserialization-interface
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    # 뺌: Go encoding/xml 은 외부 엔티티를 풀지 않는다 — 역직렬화/XXE sink 가 아니다
    # rule('sg-go-deser-2', 'DESER', 'medium', 'go', ['Unmarshal'], recv=r'^xml$', kind='call', args=(0,), require_source=True, sg_src='go/lang/security/deserialization/unsafe-deserialization-interface.yaml#go-unsafe-deserialization-interface')
    # src: go/lang/security/deserialization/unsafe-deserialization-interface.yaml#go-unsafe-deserialization-interface
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    # 뺌: Go 의 yaml 은 받는 쪽이 정한 형에만 담고 코드를 부르지 않는다 (CVE 세트 일곱에서 15건 중 정답 0)
    # rule('sg-go-deser-3', 'DESER', 'medium', 'go', ['Unmarshal'], recv=r'^yaml$', kind='call', args=(0,), require_source=True, sg_src='go/lang/security/deserialization/unsafe-deserialization-interface.yaml#go-unsafe-deserialization-interface')
    # src: go/lang/security/decompression_bomb.yaml#potential-dos-via-decompression-bomb
    rule('sg-go-dos-1', 'DOS', 'medium', 'go', ['Copy', 'CopyBuffer'], recv=r'^io$', kind='call', args='all', require_source=True, sg_src='go/lang/security/decompression_bomb.yaml#potential-dos-via-decompression-bomb')
    # src: go/lang/security/filepath-clean-misuse.yaml#filepath-clean-misuse
    # 뺌: filepath.Clean 은 sink 가 아니다 (검증으로 믿으면 안 된다는 뜻의 규칙) — 실제 파일 접근은 go-file 이 잡는다
    # rule('sg-go-path-1', 'PATH', 'high', 'go', ['Clean'], recv=r'^filepath$', kind='call', args='all', require_source=True, sg_src='go/lang/security/filepath-clean-misuse.yaml#filepath-clean-misuse')
    # src: go/lang/security/zip.yaml#path-traversal-inside-zip-extraction
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-go-path-2', 'PATH', 'medium', 'go', ['Join'], recv=r'^filepath$', kind='call', args=(0,), ctx=r'[\w$.]+\.Name', require_source=True, sg_src='go/lang/security/zip.yaml#path-traversal-inside-zip-extraction')
    # src: go/lang/security/filepath-clean-misuse.yaml#filepath-clean-misuse
    rule('sg-go-path-3', 'PATH', 'high', 'go', ['Clean'], recv=r'^path$', kind='call', args='all', sg_src='go/lang/security/filepath-clean-misuse.yaml#filepath-clean-misuse')
    # src: go/lang/security/injection/open-redirect.yaml#open-redirect
    rule('sg-go-redirect-1', 'REDIRECT', 'medium', 'go', ['Redirect'], recv=r'^http$', kind='call', args=(2,), sg_src='go/lang/security/injection/open-redirect.yaml#open-redirect')
    # src: go/lang/security/audit/unsafe-reflect-by-name.yaml#unsafe-reflect-by-name
    rule('sg-go-reflect-1', 'REFLECT', 'medium', 'go', ['FieldByName'], recv=None, kind='call', args=(0,), noctx=r'(?<![\w$])MethodByName\s*\(', if_file='(require\\(\\s*|from\\s+|import\\s+)[\'"](reflect)[\'"]', require_source=True, sg_src='go/lang/security/audit/unsafe-reflect-by-name.yaml#unsafe-reflect-by-name')
    # src: go/lang/security/audit/unsafe-reflect-by-name.yaml#unsafe-reflect-by-name
    rule('sg-go-reflect-2', 'REFLECT', 'medium', 'go', ['MethodByName'], recv=None, kind='call', args=(0,), noctx=r'(?<![\w$])FieldByName\s*\(', if_file='(require\\(\\s*|from\\s+|import\\s+)[\'"](reflect)[\'"]', require_source=True, sg_src='go/lang/security/audit/unsafe-reflect-by-name.yaml#unsafe-reflect-by-name')
    # src: go/lang/security/audit/database/string-formatted-query.yaml#string-formatted-query
    # 근사 변환 (표현 못한 조건): pattern-not-inside
    rule('sg-go-sqli-1', 'SQLI', 'medium', 'go', ['Exec', 'Query'], recv=r'(?i:^(?:.*(db|database)))', kind='call', args=(0,), noctx=r'(?:(?<![\w$])ExecContext\s*\()|(?:(?<![\w$])QueryContext\s*\()|(?:(?<![\w$])QueryRow\s*\()|(?:(?<![\w$])QueryRowContext\s*\()', require_source=True, sg_src='go/lang/security/audit/database/string-formatted-query.yaml#string-formatted-query')
    # src: go/lang/security/audit/database/string-formatted-query.yaml#string-formatted-query
    # 근사 변환 (표현 못한 조건): pattern-not-inside
    rule('sg-go-sqli-2', 'SQLI', 'medium', 'go', ['Exec', 'Query'], recv=r'(?i:^(?:.*(db|database)))', kind='call', args=(0,), noctx=r'(?:(?<![\w$])ExecContext\s*\()|(?:(?<![\w$])QueryContext\s*\()|(?:(?<![\w$])QueryRow\s*\()|(?:(?<![\w$])QueryRowContext\s*\()', concat=True, require_source=True, sg_src='go/lang/security/audit/database/string-formatted-query.yaml#string-formatted-query')
    # src: go/lang/security/audit/database/string-formatted-query.yaml#string-formatted-query
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), pattern-not-inside
    rule('sg-go-sqli-3', 'SQLI', 'medium', 'go', ['ExecContext'], recv=r'(?i:^(?:.*(db|database)))', kind='call', args=(0,), noctx=r'(?:(?<![\w$])QueryContext\s*\()|(?:(?<![\w$])QueryRow\s*\()|(?:(?<![\w$])QueryRowContext\s*\()', require_source=True, sg_src='go/lang/security/audit/database/string-formatted-query.yaml#string-formatted-query')
    # src: go/lang/security/audit/database/string-formatted-query.yaml#string-formatted-query
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), pattern-not-inside
    rule('sg-go-sqli-4', 'SQLI', 'medium', 'go', ['ExecContext'], recv=r'(?i:^(?:.*(db|database)))', kind='call', args=(0,), noctx=r'(?:(?<![\w$])QueryContext\s*\()|(?:(?<![\w$])QueryRow\s*\()|(?:(?<![\w$])QueryRowContext\s*\()', concat=True, require_source=True, sg_src='go/lang/security/audit/database/string-formatted-query.yaml#string-formatted-query')
    # src: go/lang/security/audit/database/string-formatted-query.yaml#string-formatted-query
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), pattern-not-inside
    rule('sg-go-sqli-5', 'SQLI', 'medium', 'go', ['QueryContext'], recv=r'(?i:^(?:.*(db|database)))', kind='call', args=(0,), noctx=r'(?:(?<![\w$])ExecContext\s*\()|(?:(?<![\w$])QueryRow\s*\()|(?:(?<![\w$])QueryRowContext\s*\()', require_source=True, sg_src='go/lang/security/audit/database/string-formatted-query.yaml#string-formatted-query')
    # src: go/lang/security/audit/database/string-formatted-query.yaml#string-formatted-query
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), pattern-not-inside
    rule('sg-go-sqli-6', 'SQLI', 'medium', 'go', ['QueryContext'], recv=r'(?i:^(?:.*(db|database)))', kind='call', args=(0,), noctx=r'(?:(?<![\w$])ExecContext\s*\()|(?:(?<![\w$])QueryRow\s*\()|(?:(?<![\w$])QueryRowContext\s*\()', concat=True, require_source=True, sg_src='go/lang/security/audit/database/string-formatted-query.yaml#string-formatted-query')
    # src: go/lang/security/audit/database/string-formatted-query.yaml#string-formatted-query
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), pattern-not-inside
    rule('sg-go-sqli-7', 'SQLI', 'medium', 'go', ['QueryRow'], recv=r'(?i:^(?:.*(db|database)))', kind='call', args=(0,), noctx=r'(?:(?<![\w$])ExecContext\s*\()|(?:(?<![\w$])QueryContext\s*\()|(?:(?<![\w$])QueryRowContext\s*\()', require_source=True, sg_src='go/lang/security/audit/database/string-formatted-query.yaml#string-formatted-query')
    # src: go/lang/security/audit/database/string-formatted-query.yaml#string-formatted-query
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), pattern-not-inside
    rule('sg-go-sqli-8', 'SQLI', 'medium', 'go', ['QueryRow'], recv=r'(?i:^(?:.*(db|database)))', kind='call', args=(0,), noctx=r'(?:(?<![\w$])ExecContext\s*\()|(?:(?<![\w$])QueryContext\s*\()|(?:(?<![\w$])QueryRowContext\s*\()', concat=True, require_source=True, sg_src='go/lang/security/audit/database/string-formatted-query.yaml#string-formatted-query')
    # src: go/lang/security/audit/database/string-formatted-query.yaml#string-formatted-query
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), pattern-not-inside
    rule('sg-go-sqli-9', 'SQLI', 'medium', 'go', ['QueryRowContext'], recv=r'(?i:^(?:.*(db|database)))', kind='call', args=(0,), noctx=r'(?:(?<![\w$])ExecContext\s*\()|(?:(?<![\w$])QueryContext\s*\()|(?:(?<![\w$])QueryRow\s*\()', require_source=True, sg_src='go/lang/security/audit/database/string-formatted-query.yaml#string-formatted-query')
    # src: go/lang/security/audit/database/string-formatted-query.yaml#string-formatted-query
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), pattern-not-inside
    rule('sg-go-sqli-10', 'SQLI', 'medium', 'go', ['QueryRowContext'], recv=r'(?i:^(?:.*(db|database)))', kind='call', args=(0,), noctx=r'(?:(?<![\w$])ExecContext\s*\()|(?:(?<![\w$])QueryContext\s*\()|(?:(?<![\w$])QueryRow\s*\()', concat=True, require_source=True, sg_src='go/lang/security/audit/database/string-formatted-query.yaml#string-formatted-query')
    # src: go/lang/security/audit/sqli/pg-orm-sqli.yaml#pg-orm-sqli
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), pattern-not(비호출), pattern-not-inside
    rule('sg-go-sqli-11', 'SQLI', 'critical', 'go', ['ColumnExpr', 'GroupExpr', 'Join', 'OrderExpr', 'Where', 'WhereOr'], recv=None, kind='call', args=(0,), noctx=r'(?<![\w$])strings\.Join\s*\(', require_source=True, sg_src='go/lang/security/audit/sqli/pg-orm-sqli.yaml#pg-orm-sqli')
    # src: go/lang/security/audit/sqli/pg-orm-sqli.yaml#pg-orm-sqli
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), pattern-not(비호출), pattern-not-inside
    rule('sg-go-sqli-12', 'SQLI', 'critical', 'go', ['ColumnExpr', 'GroupExpr', 'Join', 'OrderExpr', 'Where', 'WhereOr'], recv=None, kind='call', args='all', noctx=r'(?:(?<![\w$])Join\s*\()|(?:(?<![\w$])Sprintf\s*\()', concat=True, require_source=True, sg_src='go/lang/security/audit/sqli/pg-orm-sqli.yaml#pg-orm-sqli')
    # src: go/gorm/security/audit/gorm-dangerous-methods-usage.yaml#gorm-dangerous-method-usage
    # src: go/aws-lambda/security/database-sqli.yaml#database-sqli
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-go-sqli-13', 'SQLI', 'medium', 'go', ['Distinct', 'Group', 'Having', 'Order', 'Pluck', 'Raw', 'Select'], recv=None, kind='call', args=(0,), require_source=True, sg_src='go/gorm/security/audit/gorm-dangerous-methods-usage.yaml#gorm-dangerous-method-usage')
    # src: go/lang/security/audit/sqli/gosql-sqli.yaml#gosql-sqli
    # src: go/lang/security/audit/sqli/pg-sqli.yaml#pg-sqli
    # src: go/lang/security/audit/sqli/pgx-sqli.yaml#pgx-sqli
    # src: go/lang/security/injection/tainted-sql-string.yaml#tainted-sql-string
    # src: go/aws-lambda/security/database-sqli.yaml#database-sqli
    # src: go/gorm/security/audit/gorm-dangerous-methods-usage.yaml#gorm-dangerous-method-usage
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), pattern-not-inside
    rule('sg-go-sqli-14', 'SQLI', 'critical', 'go', ['Exec', 'ExecContent', 'ExecContext', 'ExecEx', 'ExecOne', 'ExecOneContext', 'Query', 'QueryContext', 'QueryEx', 'QueryOne', 'QueryOneContext', 'QueryRow', 'QueryRowContext', 'QueryRowEx', 'WriteString'], recv=None, kind='call', args='all', require_source=True, sg_src='go/lang/security/audit/sqli/gosql-sqli.yaml#gosql-sqli')
    # src: go/aws-lambda/security/tainted-sql-string.yaml#tainted-sql-string
    # src: go/lang/security/injection/tainted-sql-string.yaml#tainted-sql-string
    # 근사 변환 (표현 못한 조건): pattern-not-inside
    rule('sg-go-sqli-15', 'SQLI', 'critical', 'go', ['Fprintf', 'Printf', 'Sprintf'], recv=r'^fmt$', kind='call', args=(0,), ctx='[\'"`][^\'"`\\n]*?((?i:\\s*(select|delete|insert|create|update|alter|drop)\\b.*%(v|s|q).*))', sg_src='go/aws-lambda/security/tainted-sql-string.yaml#tainted-sql-string')
    # src: go/lang/security/audit/database/string-formatted-query.yaml#string-formatted-query
    # 근사 변환 (표현 못한 조건): pattern-not-inside
    rule('sg-go-sqli-16', 'SQLI', 'medium', 'go', ['Fprintf', 'Printf', 'Sprintf'], recv=r'^fmt$', kind='call', args=(0,), noctx=r'(?:(?<![\w$])ExecContext\s*\()|(?:(?<![\w$])QueryContext\s*\()|(?:(?<![\w$])QueryRow\s*\()|(?:(?<![\w$])QueryRowContext\s*\()', require_source=True, sg_src='go/lang/security/audit/database/string-formatted-query.yaml#string-formatted-query')
    # src: go/lang/security/audit/sqli/pg-orm-sqli.yaml#pg-orm-sqli
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), pattern-not(비호출), pattern-not-inside
    rule('sg-go-sqli-17', 'SQLI', 'critical', 'go', ['Connect'], recv=r'^pg$', kind='call', args='all', noctx=r'(?:(?<![\w$])Join\s*\()|(?:(?<![\w$])Sprintf\s*\()', require_source=True, sg_src='go/lang/security/audit/sqli/pg-orm-sqli.yaml#pg-orm-sqli')
    # src: go/lang/security/injection/tainted-url-host.yaml#tainted-url-host
    rule('sg-go-ssrf-1', 'SSRF', 'medium', 'go', ['Get', 'Head', 'Post', 'PostForm'], recv=r'(?i)(^|[.])(http|\w*client|resty|req)$', kind='call', args=(0,), require_source=True, sg_src='go/lang/security/injection/tainted-url-host.yaml#tainted-url-host')
    # src: go/lang/security/injection/tainted-url-host.yaml#tainted-url-host
    rule('sg-go-ssrf-2', 'SSRF', 'medium', 'go', ['Get', 'Head', 'Post', 'PostForm'], recv=r'^http$', kind='call', args=(0,), sg_src='go/lang/security/injection/tainted-url-host.yaml#tainted-url-host')
    # src: go/lang/security/injection/tainted-url-host.yaml#tainted-url-host
    rule('sg-go-ssrf-3', 'SSRF', 'medium', 'go', ['NewRequest'], recv=r'^http$', kind='call', args=(1,), ctx='[\'"`][^\'"`\\n]*?((?:(?<![\\w$])(GET|HEAD|POST|POSTFORM)(?![\\w$])))', sg_src='go/lang/security/injection/tainted-url-host.yaml#tainted-url-host')
    # src: go/template/security/ssti.yaml#go-ssti
    rule('sg-go-ssti-1', 'SSTI', 'critical', 'go', ['Sprintf'], recv=r'^fmt$', kind='call', args=(1,), require_source=True,
         ctx=r'(?i)template|tmpl|[.]Parse[(]', sg_src='go/template/security/ssti.yaml#go-ssti')
    # src: go/lang/security/audit/xss/no-direct-write-to-responsewriter.yaml#no-direct-write-to-responsewriter
    rule('sg-go-xss-1', 'XSS', 'medium', 'go', ['Write'], recv='(^|[.\\\\])\\(\\*[\\w$.\\[\\]()\'\\"]+?\\)$', kind='call', args='all', noctx='^(?=[\\s\\S]*?(?:\\[\\]byte\\(\\s*[[\'"]"][\\s\\S]*?[[\'"]"]\\s*\\)))', require_source=True, sg_src='go/lang/security/audit/xss/no-direct-write-to-responsewriter.yaml#no-direct-write-to-responsewriter')
    # src: go/lang/security/audit/net/wip-xss-using-responsewriter-and-printf.yaml#wip-xss-using-responsewriter-and-printf
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-go-xss-2', 'XSS', 'medium', 'go', ['Write'], recv=None, kind='call', args=(0,), ctx=r'\[\]byte\(\s*fmt\.[\w$.]+\(\s*[\s\S]*?,\s*[\w$.]+,\s*[\s\S]*?\s*\)\s*\)', require_source=True, sg_src='go/lang/security/audit/net/wip-xss-using-responsewriter-and-printf.yaml#wip-xss-using-responsewriter-and-printf')
    # src: go/lang/security/audit/xss/no-direct-write-to-responsewriter.yaml#no-direct-write-to-responsewriter
    rule('sg-go-xss-3', 'XSS', 'medium', 'go', ['Write'], recv=r'(?i)^(?:w|rw|res|rsp|resp|ctx|c|response|responsewriter|httpwriter)$|\.(?:writer|resp|response|responsewriter|rw)(?:\(\))?$', kind='call', args='all', noctx='^(?=[\\s\\S]*?(?:\\[\\]byte\\(\\s*[[\'"]"][\\s\\S]*?[[\'"]"]\\s*\\)))', require_source=True, sg_src='go/lang/security/audit/xss/no-direct-write-to-responsewriter.yaml#no-direct-write-to-responsewriter')
    # src: go/lang/security/audit/xss/no-printf-in-responsewriter.yaml#no-printf-in-responsewriter
    rule('sg-go-xss-4', 'XSS', 'medium', 'go', ['Write'], recv=None, kind='call', args=(0,), ctx=r'<[\s\S]*?\s*fmt\.[\w$.]+\(\s*[\s\S]*?\s*\)\s*[\s\S]*?>', require_source=True, sg_src='go/lang/security/audit/xss/no-printf-in-responsewriter.yaml#no-printf-in-responsewriter')
    # src: go/lang/security/injection/raw-html-format.yaml#raw-html-format
    rule('sg-go-xss-5', 'XSS', 'medium', 'go', ['Fprintf', 'Printf', 'Sprintf'], recv=r'^fmt$', kind='call', args=(0,),
         code=r'<[a-zA-Z/!]', sg_src='go/lang/security/injection/raw-html-format.yaml#raw-html-format')
    # src: go/lang/security/audit/xss/no-io-writestring-to-responsewriter.yaml#no-io-writestring-to-responsewriter
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가)
    rule('sg-go-xss-6', 'XSS', 'medium', 'go', ['WriteString'], recv=r'^io$', kind='call', args=(0,), require_source=True, sg_src='go/lang/security/audit/xss/no-io-writestring-to-responsewriter.yaml#no-io-writestring-to-responsewriter')
    # src: go/lang/security/audit/xss/template-html-does-not-escape.yaml#unsafe-template-type
    # src: go/lang/security/audit/net/formatted-template-string.yaml#formatted-template-string
    # src: go/lang/security/audit/net/unescaped-data-in-htmlattr.yaml#unescaped-data-in-htmlattr
    # src: go/lang/security/audit/net/unescaped-data-in-js.yaml#unescaped-data-in-js
    # src: go/lang/security/audit/net/unescaped-data-in-url.yaml#unescaped-data-in-url
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가)
    rule('sg-go-xss-7', 'XSS', 'medium', 'go', ['CSS', 'HTML', 'HTMLAttr', 'JS', 'JSStr', 'Srcset', 'URL'], recv=r'^template$', kind='call', args='all', require_source=True, sg_src='go/lang/security/audit/xss/template-html-does-not-escape.yaml#unsafe-template-type')
    # src: go/lang/security/audit/xxe/parsing-external-entities-enabled.yaml#parsing-external-entities-enabled
    rule('sg-go-xxe-1', 'XXE', 'medium', 'go', ['New'], recv=r'^parser$', kind='call', args='all', ctx=r'parser\.XMLParseNoEnt', require_source=True, sg_src='go/lang/security/audit/xxe/parsing-external-entities-enabled.yaml#parsing-external-entities-enabled')
    # ====================================================================== java
    # src: java/java-jwt/security/jwt-none-alg.yaml#java-jwt-none-alg
    rule('sg-java-auth-1', 'AUTH', 'high', 'java', ['sign'], recv=None, kind='call', args='all', ctx=r'Algorithm\.none\(\s*\s*\)', always=True, sg_src='java/java-jwt/security/jwt-none-alg.yaml#java-jwt-none-alg')
    # src: java/lang/security/do-privileged-use.yaml#do-privileged-use
    rule('sg-java-auth-2', 'AUTH', 'medium', 'java', ['doPrivileged'], recv=r'^AccessController$', kind='call', args='all', always=True, sg_src='java/lang/security/do-privileged-use.yaml#do-privileged-use')
    # src: java/java-jwt/security/audit/jwt-decode-without-verify.yaml#java-jwt-decode-without-verify
    rule('sg-java-auth-3', 'AUTH', 'medium', 'java', ['decode'], recv=r'^JWT$', kind='call', args='all', noctx=r'(?<![\w$])verify\s*\(', always=True, sg_src='java/java-jwt/security/audit/jwt-decode-without-verify.yaml#java-jwt-decode-without-verify')
    # src: java/jjwt/security/jwt-none-alg.yaml#jjwt-none-alg
    rule('sg-java-auth-4', 'AUTH', 'high', 'java', ['builder'], recv=r'^Jwts$', kind='call', args='all', noctx=r'(?<![\w$])signWith\s*\(', always=True, sg_src='java/jjwt/security/jwt-none-alg.yaml#jjwt-none-alg')
    # src: java/spring/security/injection/tainted-system-command.yaml#tainted-system-command
    rule('sg-java-cmdi-1', 'CMDI', 'critical', 'java', ['load', 'loadLibrary'], recv=r'(^|[.\\])Runtime\.getRuntime\(.*\)$', kind='call', args='all', require_source=True, sg_src='java/spring/security/injection/tainted-system-command.yaml#tainted-system-command')
    # src: java/spring/security/injection/tainted-system-command.yaml#tainted-system-command
    rule('sg-java-cmdi-2', 'CMDI', 'critical', 'java', ['addAll'], recv='(^|[.\\\\])[\\w$.\\[\\]()\'\\"]+?\\.command\\(.*\\)$', kind='call', args='all', require_source=True, sg_src='java/spring/security/injection/tainted-system-command.yaml#tainted-system-command')
    # src: java/spring/security/injection/tainted-system-command.yaml#tainted-system-command
    rule('sg-java-cmdi-3', 'CMDI', 'critical', 'java', ['start'], recv=r'(^|\.)ProcessBuilder$', kind='call', args='all', require_source=True, sg_src='java/spring/security/injection/tainted-system-command.yaml#tainted-system-command')
    # src: java/lang/security/audit/java-reverse-shell.yaml#java-reverse-shell
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-java-cmdi-4', 'CMDI', 'medium', 'java', ['flush'], recv=None, kind='call', args='all', require_source=True, sg_src='java/lang/security/audit/java-reverse-shell.yaml#java-reverse-shell')
    # src: java/spring/security/injection/tainted-system-command.yaml#tainted-system-command
    rule('sg-java-cmdi-5', 'CMDI', 'critical', 'java', ['start'], recv=r'new', kind='new', args='all', require_source=True, sg_src='java/spring/security/injection/tainted-system-command.yaml#tainted-system-command')
    # src: java/lang/security/audit/ognl-injection.yaml#ognl-injection
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), 여러 문장 패턴(마지막 호출만)
    rule('sg-java-code-1', 'CODE', 'medium', 'java', ['getGetMethod'], recv=r'(^|\.)OgnlReflectionProvider$', kind='call', args=(0,), noctx=r'(?:(?<![\w$])getSetMethod\s*\()|(?:(?<![\w$])getField\s*\()|(?:(?<![\w$])setProperties\s*\()|(?:(?<![\w$])setProperty\s*\()|(?:(?<![\w$])getValue\s*\()|(?:(?<![\w$])setValue\s*\()|(?:(?<![\w$])translateVariables\s*\()|(?:(?<![\w$])translateVariablesCollection\s*\()|(?:(?<![\w$])shallBeIncluded\s*\()|(?:(?<![\w$])commaDelimitedStringToSet\s*\()|(?:(?<![\w$])evaluate\s*\()|(?:(?<![\w$])callMethod\s*\()|(?:(?<![\w$])isTrue\s*\()|(?:(?<![\w$])findString\s*\()|(?:(?<![\w$])findValue\s*\()|(?:(?<![\w$])getText\s*\()|(?:(?<![\w$])makeSelectList\s*\()|(?:(?<![\w$])setParameter\s*\()', require_source=True, sg_src='java/lang/security/audit/ognl-injection.yaml#ognl-injection')
    # src: java/lang/security/audit/ognl-injection.yaml#ognl-injection
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), 여러 문장 패턴(마지막 호출만)
    rule('sg-java-code-2', 'CODE', 'medium', 'java', ['getSetMethod'], recv=r'(^|\.)OgnlReflectionProvider$', kind='call', args=(0,), noctx=r'(?:(?<![\w$])getGetMethod\s*\()|(?:(?<![\w$])getField\s*\()|(?:(?<![\w$])setProperties\s*\()|(?:(?<![\w$])setProperty\s*\()|(?:(?<![\w$])getValue\s*\()|(?:(?<![\w$])setValue\s*\()|(?:(?<![\w$])translateVariables\s*\()|(?:(?<![\w$])translateVariablesCollection\s*\()|(?:(?<![\w$])shallBeIncluded\s*\()|(?:(?<![\w$])commaDelimitedStringToSet\s*\()|(?:(?<![\w$])evaluate\s*\()|(?:(?<![\w$])callMethod\s*\()|(?:(?<![\w$])isTrue\s*\()|(?:(?<![\w$])findString\s*\()|(?:(?<![\w$])findValue\s*\()|(?:(?<![\w$])getText\s*\()|(?:(?<![\w$])makeSelectList\s*\()|(?:(?<![\w$])setParameter\s*\()', require_source=True, sg_src='java/lang/security/audit/ognl-injection.yaml#ognl-injection')
    # src: java/lang/security/audit/ognl-injection.yaml#ognl-injection
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), 여러 문장 패턴(마지막 호출만)
    rule('sg-java-code-3', 'CODE', 'medium', 'java', ['evaluate'], recv=r'(^|\.)OgnlTextParser$', kind='call', args=(0,), noctx=r'(?:(?<![\w$])getGetMethod\s*\()|(?:(?<![\w$])getSetMethod\s*\()|(?:(?<![\w$])getField\s*\()|(?:(?<![\w$])setProperties\s*\()|(?:(?<![\w$])setProperty\s*\()|(?:(?<![\w$])getValue\s*\()|(?:(?<![\w$])setValue\s*\()|(?:(?<![\w$])translateVariables\s*\()|(?:(?<![\w$])translateVariablesCollection\s*\()|(?:(?<![\w$])shallBeIncluded\s*\()|(?:(?<![\w$])commaDelimitedStringToSet\s*\()|(?:(?<![\w$])callMethod\s*\()|(?:(?<![\w$])isTrue\s*\()|(?:(?<![\w$])findString\s*\()|(?:(?<![\w$])findValue\s*\()|(?:(?<![\w$])getText\s*\()|(?:(?<![\w$])makeSelectList\s*\()|(?:(?<![\w$])setParameter\s*\()', require_source=True, sg_src='java/lang/security/audit/ognl-injection.yaml#ognl-injection')
    # src: java/lang/security/audit/ognl-injection.yaml#ognl-injection
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), 여러 문장 패턴(마지막 호출만)
    rule('sg-java-code-4', 'CODE', 'medium', 'java', ['getGetMethod'], recv=r'(^|\.)ReflectionProvider$', kind='call', args=(0,), noctx=r'(?:(?<![\w$])getSetMethod\s*\()|(?:(?<![\w$])getField\s*\()|(?:(?<![\w$])setProperties\s*\()|(?:(?<![\w$])setProperty\s*\()|(?:(?<![\w$])getValue\s*\()|(?:(?<![\w$])setValue\s*\()|(?:(?<![\w$])translateVariables\s*\()|(?:(?<![\w$])translateVariablesCollection\s*\()|(?:(?<![\w$])shallBeIncluded\s*\()|(?:(?<![\w$])commaDelimitedStringToSet\s*\()|(?:(?<![\w$])evaluate\s*\()|(?:(?<![\w$])callMethod\s*\()|(?:(?<![\w$])isTrue\s*\()|(?:(?<![\w$])findString\s*\()|(?:(?<![\w$])findValue\s*\()|(?:(?<![\w$])getText\s*\()|(?:(?<![\w$])makeSelectList\s*\()|(?:(?<![\w$])setParameter\s*\()', require_source=True, sg_src='java/lang/security/audit/ognl-injection.yaml#ognl-injection')
    # src: java/lang/security/audit/ognl-injection.yaml#ognl-injection
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), 여러 문장 패턴(마지막 호출만)
    rule('sg-java-code-5', 'CODE', 'medium', 'java', ['getSetMethod'], recv=r'(^|\.)ReflectionProvider$', kind='call', args=(0,), noctx=r'(?:(?<![\w$])getGetMethod\s*\()|(?:(?<![\w$])getField\s*\()|(?:(?<![\w$])setProperties\s*\()|(?:(?<![\w$])setProperty\s*\()|(?:(?<![\w$])getValue\s*\()|(?:(?<![\w$])setValue\s*\()|(?:(?<![\w$])translateVariables\s*\()|(?:(?<![\w$])translateVariablesCollection\s*\()|(?:(?<![\w$])shallBeIncluded\s*\()|(?:(?<![\w$])commaDelimitedStringToSet\s*\()|(?:(?<![\w$])evaluate\s*\()|(?:(?<![\w$])callMethod\s*\()|(?:(?<![\w$])isTrue\s*\()|(?:(?<![\w$])findString\s*\()|(?:(?<![\w$])findValue\s*\()|(?:(?<![\w$])getText\s*\()|(?:(?<![\w$])makeSelectList\s*\()|(?:(?<![\w$])setParameter\s*\()', require_source=True, sg_src='java/lang/security/audit/ognl-injection.yaml#ognl-injection')
    # src: java/lang/security/audit/ognl-injection.yaml#ognl-injection
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), 여러 문장 패턴(마지막 호출만)
    rule('sg-java-code-6', 'CODE', 'medium', 'java', ['getValue'], recv=r'(^|\.)ReflectionProvider$', kind='call', args=(0,), noctx=r'(?:(?<![\w$])getGetMethod\s*\()|(?:(?<![\w$])getSetMethod\s*\()|(?:(?<![\w$])getField\s*\()|(?:(?<![\w$])setProperties\s*\()|(?:(?<![\w$])setProperty\s*\()|(?:(?<![\w$])setValue\s*\()|(?:(?<![\w$])translateVariables\s*\()|(?:(?<![\w$])translateVariablesCollection\s*\()|(?:(?<![\w$])shallBeIncluded\s*\()|(?:(?<![\w$])commaDelimitedStringToSet\s*\()|(?:(?<![\w$])evaluate\s*\()|(?:(?<![\w$])callMethod\s*\()|(?:(?<![\w$])isTrue\s*\()|(?:(?<![\w$])findString\s*\()|(?:(?<![\w$])findValue\s*\()|(?:(?<![\w$])getText\s*\()|(?:(?<![\w$])makeSelectList\s*\()|(?:(?<![\w$])setParameter\s*\()', require_source=True, sg_src='java/lang/security/audit/ognl-injection.yaml#ognl-injection')
    # src: java/lang/security/audit/ognl-injection.yaml#ognl-injection
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), 여러 문장 패턴(마지막 호출만)
    rule('sg-java-code-7', 'CODE', 'medium', 'java', ['setProperties'], recv=r'(^|\.)ReflectionProvider$', kind='call', args=(0,), noctx=r'(?:(?<![\w$])getGetMethod\s*\()|(?:(?<![\w$])getSetMethod\s*\()|(?:(?<![\w$])getField\s*\()|(?:(?<![\w$])setProperty\s*\()|(?:(?<![\w$])getValue\s*\()|(?:(?<![\w$])setValue\s*\()|(?:(?<![\w$])translateVariables\s*\()|(?:(?<![\w$])translateVariablesCollection\s*\()|(?:(?<![\w$])shallBeIncluded\s*\()|(?:(?<![\w$])commaDelimitedStringToSet\s*\()|(?:(?<![\w$])evaluate\s*\()|(?:(?<![\w$])callMethod\s*\()|(?:(?<![\w$])isTrue\s*\()|(?:(?<![\w$])findString\s*\()|(?:(?<![\w$])findValue\s*\()|(?:(?<![\w$])getText\s*\()|(?:(?<![\w$])makeSelectList\s*\()|(?:(?<![\w$])setParameter\s*\()', require_source=True, sg_src='java/lang/security/audit/ognl-injection.yaml#ognl-injection')
    # src: java/lang/security/audit/ognl-injection.yaml#ognl-injection
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), 여러 문장 패턴(마지막 호출만)
    rule('sg-java-code-8', 'CODE', 'medium', 'java', ['setValue'], recv=r'(^|\.)ReflectionProvider$', kind='call', args=(0,), noctx=r'(?:(?<![\w$])getGetMethod\s*\()|(?:(?<![\w$])getSetMethod\s*\()|(?:(?<![\w$])getField\s*\()|(?:(?<![\w$])setProperties\s*\()|(?:(?<![\w$])setProperty\s*\()|(?:(?<![\w$])getValue\s*\()|(?:(?<![\w$])translateVariables\s*\()|(?:(?<![\w$])translateVariablesCollection\s*\()|(?:(?<![\w$])shallBeIncluded\s*\()|(?:(?<![\w$])commaDelimitedStringToSet\s*\()|(?:(?<![\w$])evaluate\s*\()|(?:(?<![\w$])callMethod\s*\()|(?:(?<![\w$])isTrue\s*\()|(?:(?<![\w$])findString\s*\()|(?:(?<![\w$])findValue\s*\()|(?:(?<![\w$])getText\s*\()|(?:(?<![\w$])makeSelectList\s*\()|(?:(?<![\w$])setParameter\s*\()', require_source=True, sg_src='java/lang/security/audit/ognl-injection.yaml#ognl-injection')
    # src: java/lang/security/audit/ognl-injection.yaml#ognl-injection
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), 여러 문장 패턴(마지막 호출만)
    rule('sg-java-code-9', 'CODE', 'medium', 'java', ['makeSelectList'], recv=r'(^|\.)StrutsUtil$', kind='call', args=(0,), noctx=r'(?:(?<![\w$])getGetMethod\s*\()|(?:(?<![\w$])getSetMethod\s*\()|(?:(?<![\w$])getField\s*\()|(?:(?<![\w$])setProperties\s*\()|(?:(?<![\w$])setProperty\s*\()|(?:(?<![\w$])getValue\s*\()|(?:(?<![\w$])setValue\s*\()|(?:(?<![\w$])translateVariables\s*\()|(?:(?<![\w$])translateVariablesCollection\s*\()|(?:(?<![\w$])shallBeIncluded\s*\()|(?:(?<![\w$])commaDelimitedStringToSet\s*\()|(?:(?<![\w$])evaluate\s*\()|(?:(?<![\w$])callMethod\s*\()|(?:(?<![\w$])isTrue\s*\()|(?:(?<![\w$])findString\s*\()|(?:(?<![\w$])findValue\s*\()|(?:(?<![\w$])getText\s*\()|(?:(?<![\w$])setParameter\s*\()', require_source=True, sg_src='java/lang/security/audit/ognl-injection.yaml#ognl-injection')
    # src: java/lang/security/audit/ognl-injection.yaml#ognl-injection
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), 여러 문장 패턴(마지막 호출만)
    rule('sg-java-code-10', 'CODE', 'medium', 'java', ['commaDelimitedStringToSet'], recv=r'(^|\.)TextParseUtil$', kind='call', args=(0,), noctx=r'(?:(?<![\w$])getGetMethod\s*\()|(?:(?<![\w$])getSetMethod\s*\()|(?:(?<![\w$])getField\s*\()|(?:(?<![\w$])setProperties\s*\()|(?:(?<![\w$])setProperty\s*\()|(?:(?<![\w$])getValue\s*\()|(?:(?<![\w$])setValue\s*\()|(?:(?<![\w$])translateVariables\s*\()|(?:(?<![\w$])translateVariablesCollection\s*\()|(?:(?<![\w$])shallBeIncluded\s*\()|(?:(?<![\w$])evaluate\s*\()|(?:(?<![\w$])callMethod\s*\()|(?:(?<![\w$])isTrue\s*\()|(?:(?<![\w$])findString\s*\()|(?:(?<![\w$])findValue\s*\()|(?:(?<![\w$])getText\s*\()|(?:(?<![\w$])makeSelectList\s*\()|(?:(?<![\w$])setParameter\s*\()', require_source=True, sg_src='java/lang/security/audit/ognl-injection.yaml#ognl-injection')
    # src: java/lang/security/audit/ognl-injection.yaml#ognl-injection
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), 여러 문장 패턴(마지막 호출만)
    rule('sg-java-code-11', 'CODE', 'medium', 'java', ['shallBeIncluded'], recv=r'(^|\.)TextParseUtil$', kind='call', args=(0,), noctx=r'(?:(?<![\w$])getGetMethod\s*\()|(?:(?<![\w$])getSetMethod\s*\()|(?:(?<![\w$])getField\s*\()|(?:(?<![\w$])setProperties\s*\()|(?:(?<![\w$])setProperty\s*\()|(?:(?<![\w$])getValue\s*\()|(?:(?<![\w$])setValue\s*\()|(?:(?<![\w$])translateVariables\s*\()|(?:(?<![\w$])translateVariablesCollection\s*\()|(?:(?<![\w$])commaDelimitedStringToSet\s*\()|(?:(?<![\w$])evaluate\s*\()|(?:(?<![\w$])callMethod\s*\()|(?:(?<![\w$])isTrue\s*\()|(?:(?<![\w$])findString\s*\()|(?:(?<![\w$])findValue\s*\()|(?:(?<![\w$])getText\s*\()|(?:(?<![\w$])makeSelectList\s*\()|(?:(?<![\w$])setParameter\s*\()', require_source=True, sg_src='java/lang/security/audit/ognl-injection.yaml#ognl-injection')
    # src: java/lang/security/audit/ognl-injection.yaml#ognl-injection
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), 여러 문장 패턴(마지막 호출만)
    rule('sg-java-code-12', 'CODE', 'medium', 'java', ['evaluate'], recv=r'(^|\.)TextParser$', kind='call', args=(0,), noctx=r'(?:(?<![\w$])getGetMethod\s*\()|(?:(?<![\w$])getSetMethod\s*\()|(?:(?<![\w$])getField\s*\()|(?:(?<![\w$])setProperties\s*\()|(?:(?<![\w$])setProperty\s*\()|(?:(?<![\w$])getValue\s*\()|(?:(?<![\w$])setValue\s*\()|(?:(?<![\w$])translateVariables\s*\()|(?:(?<![\w$])translateVariablesCollection\s*\()|(?:(?<![\w$])shallBeIncluded\s*\()|(?:(?<![\w$])commaDelimitedStringToSet\s*\()|(?:(?<![\w$])callMethod\s*\()|(?:(?<![\w$])isTrue\s*\()|(?:(?<![\w$])findString\s*\()|(?:(?<![\w$])findValue\s*\()|(?:(?<![\w$])getText\s*\()|(?:(?<![\w$])makeSelectList\s*\()|(?:(?<![\w$])setParameter\s*\()', require_source=True, sg_src='java/lang/security/audit/ognl-injection.yaml#ognl-injection')
    # src: java/lang/security/audit/ognl-injection.yaml#ognl-injection
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), 여러 문장 패턴(마지막 호출만)
    rule('sg-java-code-13', 'CODE', 'medium', 'java', ['setValue'], recv=r'(^|\.)ValueStack$', kind='call', args=(0,), noctx=r'(?:(?<![\w$])getGetMethod\s*\()|(?:(?<![\w$])getSetMethod\s*\()|(?:(?<![\w$])getField\s*\()|(?:(?<![\w$])setProperties\s*\()|(?:(?<![\w$])setProperty\s*\()|(?:(?<![\w$])getValue\s*\()|(?:(?<![\w$])translateVariables\s*\()|(?:(?<![\w$])translateVariablesCollection\s*\()|(?:(?<![\w$])shallBeIncluded\s*\()|(?:(?<![\w$])commaDelimitedStringToSet\s*\()|(?:(?<![\w$])evaluate\s*\()|(?:(?<![\w$])callMethod\s*\()|(?:(?<![\w$])isTrue\s*\()|(?:(?<![\w$])findString\s*\()|(?:(?<![\w$])findValue\s*\()|(?:(?<![\w$])getText\s*\()|(?:(?<![\w$])makeSelectList\s*\()|(?:(?<![\w$])setParameter\s*\()', require_source=True, sg_src='java/lang/security/audit/ognl-injection.yaml#ognl-injection')
    # src: kotlin/lang/security/defaulthttpclient-is-deprecated.yaml#defaulthttpclient-is-deprecated
    # src: kotlin/lang/security/gcm-detection.yaml#gcm-detection
    # src: kotlin/lang/security/no-null-cipher.yaml#no-null-cipher
    rule('sg-kt-config-1', 'CONFIG', 'medium', 'java', ['DefaultHttpClient', 'GCMParameterSpec', 'NullCipher'], recv=r'', kind='call', args='all', always=True, sg_src='kotlin/lang/security/defaulthttpclient-is-deprecated.yaml#defaulthttpclient-is-deprecated')
    # src: kotlin/lang/security/unencrypted-socket.yaml#unencrypted-socket
    rule('sg-kt-config-2', 'CONFIG', 'medium', 'java', ['ServerSocket', 'Socket'], recv=r'', kind='call', args='all', noctx=r'(?<![\w$])close\s*\(', always=True, sg_src='kotlin/lang/security/unencrypted-socket.yaml#unencrypted-socket')
    # src: java/lang/security/audit/crypto/use-of-md5-digest-utils.yaml#use-of-md5-digest-utils
    rule('sg-java-config-1', 'CONFIG', 'medium', 'java', ['digest'], recv='(^|[.\\\\])[\\w$.\\[\\]()\'\\"]+?\\.[\\w$.\\[\\]()\'\\"]+?\\(.*\\)$', kind='call', args='all', always=True, sg_src='java/lang/security/audit/crypto/use-of-md5-digest-utils.yaml#use-of-md5-digest-utils')
    # src: java/lang/security/audit/crypto/use-of-sha1.yaml#use-of-sha1
    # src: kotlin/lang/security/use-of-sha1.yaml#use-of-sha1
    rule('sg-java-config-2', 'CONFIG', 'medium', 'java', ['digest'], recv='(^|[.\\\\])[\\w$.\\[\\]()\'\\"]+?\\.getSha1Digest\\(.*\\)$', kind='call', args='all', always=True, sg_src='java/lang/security/audit/crypto/use-of-sha1.yaml#use-of-sha1')
    # src: java/lang/security/audit/url-rewriting.yaml#url-rewriting
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-java-config-3', 'CONFIG', 'medium', 'java', ['encodeRedirectURL', 'encodeRedirectUrl', 'encodeURL', 'encodeUrl'], recv=r'(^|\.)HttpServletResponse$', kind='call', args='all', always=True, sg_src='java/lang/security/audit/url-rewriting.yaml#url-rewriting')
    # src: java/lang/security/audit/insecure-smtp-connection.yaml#insecure-smtp-connection
    rule('sg-java-config-4', 'CONFIG', 'medium', 'java', ['send'], recv=r'(^|\.)SimpleEmail$', kind='call', args='all', noctx=r'(?<![\w$])setSSLCheckServerIdentity\s*\(', always=True, sg_src='java/lang/security/audit/insecure-smtp-connection.yaml#insecure-smtp-connection')
    # src: java/lang/security/audit/crypto/use-of-sha224.yaml#use-of-sha224
    # src: kotlin/lang/security/use-of-md5.yaml#use-of-md5
    rule('sg-java-config-5', 'CONFIG', 'medium', 'java', ['getMd5Digest', 'getSha3_224Digest', 'getSha512_224Digest', 'sha3_224', 'sha3_224Hex', 'sha512_224', 'sha512_224Hex'], recv=r'^DigestUtils$', kind='call', args='all', always=True, sg_src='java/lang/security/audit/crypto/use-of-sha224.yaml#use-of-sha224')
    # src: java/lang/security/audit/overly-permissive-file-permission.yaml#overly-permissive-file-permission
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-java-config-6', 'CONFIG', 'medium', 'java', ['setPosixFilePermissions'], recv=r'^Files$', kind='call', args=(0,), always=True, sg_src='java/lang/security/audit/overly-permissive-file-permission.yaml#overly-permissive-file-permission')
    # src: java/lang/security/audit/crypto/use-of-sha224.yaml#use-of-sha224
    rule('sg-java-config-7', 'CONFIG', 'medium', 'java', ['DigestUtils'], recv=r'new', kind='new', args='all', ctx=r'(?<![\w$])SHA_224(?![\w$])', always=True, sg_src='java/lang/security/audit/crypto/use-of-sha224.yaml#use-of-sha224')
    # src: java/lang/security/audit/crypto/use-of-sha224.yaml#use-of-sha224
    rule('sg-java-config-8', 'CONFIG', 'medium', 'java', ['DigestUtils'], recv=r'new', kind='new', args='all', ctx=r'(?<![\w$])SHA_512_224(?![\w$])', always=True, sg_src='java/lang/security/audit/crypto/use-of-sha224.yaml#use-of-sha224')
    # src: java/lang/security/audit/crypto/use-of-sha224.yaml#use-of-sha224
    rule('sg-java-config-9', 'CONFIG', 'medium', 'java', ['DigestUtils'], recv=r'new', kind='new', args='all', ctx=r'(?<![\w$])SHA3_224(?![\w$])', always=True, sg_src='java/lang/security/audit/crypto/use-of-sha224.yaml#use-of-sha224')
    # src: java/lang/security/audit/crypto/no-null-cipher.yaml#no-null-cipher
    # src: java/lang/security/audit/crypto/unencrypted-socket.yaml#unencrypted-socket
    rule('sg-java-config-10', 'CONFIG', 'medium', 'java', ['NullCipher', 'ServerSocket'], recv=r'new', kind='new', args='all', always=True, sg_src='java/lang/security/audit/crypto/no-null-cipher.yaml#no-null-cipher')
    # src: java/jax-rs/security/insecure-resteasy.yaml#insecure-resteasy-deserialization
    rule('sg-java-deser-1', 'DESER', 'medium', 'java', ['Consumes'], recv=r'', kind='call', args='all', require_source=True, sg_src='java/jax-rs/security/insecure-resteasy.yaml#insecure-resteasy-deserialization')
    # src: java/lang/security/jackson-unsafe-deserialization.yaml#jackson-unsafe-deserialization
    rule('sg-java-deser-2', 'DESER', 'medium', 'java', ['readValue'], recv=r'(^|\.)ObjectMapper$', kind='call', args=(0,), require_source=True, sg_src='java/lang/security/jackson-unsafe-deserialization.yaml#jackson-unsafe-deserialization')
    # src: java/lang/security/jackson-unsafe-deserialization.yaml#jackson-unsafe-deserialization
    rule('sg-java-deser-3', 'DESER', 'medium', 'java', ['readValue'], recv=None, kind='call', args=(0,), ctx=r'[\w$.]+\.class', require_source=True, sg_src='java/lang/security/jackson-unsafe-deserialization.yaml#jackson-unsafe-deserialization')
    # src: kotlin/lang/security/anonymous-ldap-bind.yaml#anonymous-ldap-bind
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-kt-ldap-1', 'LDAP', 'medium', 'java', ['InitialDirContext'], recv=r'', kind='call', args=(0,), require_source=True, sg_src='kotlin/lang/security/anonymous-ldap-bind.yaml#anonymous-ldap-bind')
    # src: java/lang/security/audit/anonymous-ldap-bind.yaml#anonymous-ldap-bind
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-java-ldap-1', 'LDAP', 'medium', 'java', ['InitialDirContext'], recv=r'new', kind='new', args=(0,), require_source=True, sg_src='java/lang/security/audit/anonymous-ldap-bind.yaml#anonymous-ldap-bind')
    # src: java/lang/security/audit/ldap-entry-poisoning.yaml#ldap-entry-poisoning
    rule('sg-java-ldap-2', 'LDAP', 'medium', 'java', ['SearchControls'], recv=r'new', kind='new', args=(0,), ctx=r'(?<![\w$])true(?![\w$])', require_source=True, sg_src='java/lang/security/audit/ldap-entry-poisoning.yaml#ldap-entry-poisoning')
    # src: java/mongodb/security/injection/audit/mongodb-nosqli.yaml#mongodb-nosqli
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-java-nosqli-1', 'NOSQLI', 'medium', 'java', ['putAll'], recv=r'(^|\.)BasicDBObject$|(?i:^\w*BasicDBObject$)', kind='call', args=(0,), require_source=True, sg_src='java/mongodb/security/injection/audit/mongodb-nosqli.yaml#mongodb-nosqli')
    # src: java/mongodb/security/injection/audit/mongodb-nosqli.yaml#mongodb-nosqli
    rule('sg-java-nosqli-2', 'NOSQLI', 'medium', 'java', ['start'], recv=r'^BasicDBObjectBuilder$', kind='call', args=(0,), require_source=True, sg_src='java/mongodb/security/injection/audit/mongodb-nosqli.yaml#mongodb-nosqli')
    # src: java/spring/security/injection/tainted-file-path.yaml#tainted-file-path
    rule('sg-java-path-1', 'PATH', 'high', 'java', ['getFile'], recv=r'^ResourceUtils$', kind='call', args=(0,), sg_src='java/spring/security/injection/tainted-file-path.yaml#tainted-file-path')
    # src: java/lang/security/audit/formatted-sql-string.yaml#formatted-sql-string
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가)
    rule('sg-java-sqli-1', 'SQLI', 'critical', 'java', ['create', 'nativeSQL', 'prepare', 'query'], recv='(^|[.\\\\])[\\w$.\\[\\]()\'\\"]+?\\.createStatement\\(.*\\)$', kind='call', args='all', require_source=True, sg_src='java/lang/security/audit/formatted-sql-string.yaml#formatted-sql-string')
    # src: java/lang/security/audit/formatted-sql-string.yaml#formatted-sql-string
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가)
    rule('sg-java-sqli-2', 'SQLI', 'critical', 'java', ['create', 'nativeSQL', 'prepare', 'query'], recv='(^|[.\\\\])[\\w$.\\[\\]()\'\\"]+?\\.prepareStatement\\(.*\\)$', kind='call', args='all', require_source=True, sg_src='java/lang/security/audit/formatted-sql-string.yaml#formatted-sql-string')
    # src: java/lang/security/audit/formatted-sql-string.yaml#formatted-sql-string
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가)
    rule('sg-java-sqli-3', 'SQLI', 'critical', 'java', ['create', 'nativeSQL', 'prepare', 'query'], recv=r'(^|\.)EntityManager$|(?i:^\w*EntityManager$)', kind='call', args='all', sg_src='java/lang/security/audit/formatted-sql-string.yaml#formatted-sql-string')
    # src: java/lang/security/audit/formatted-sql-string.yaml#formatted-sql-string
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가)
    rule('sg-java-sqli-4', 'SQLI', 'critical', 'java', ['create', 'nativeSQL', 'prepare', 'query'], recv=r'(^|\.)PreparedStatement$|(?i:^\w*PreparedStatement$)', kind='call', args='all', sg_src='java/lang/security/audit/formatted-sql-string.yaml#formatted-sql-string')
    # src: java/lang/security/audit/sqli/jdbc-sqli.yaml#jdbc-sqli
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), pattern-not-inside
    rule('sg-java-sqli-5', 'SQLI', 'medium', 'java', ['nativeSQL'], recv=r'(^|\.)Statement$', kind='call', args=(0,), require_source=True, sg_src='java/lang/security/audit/sqli/jdbc-sqli.yaml#jdbc-sqli')
    # src: java/lang/security/audit/sqli/jdbc-sqli.yaml#jdbc-sqli
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가)
    rule('sg-java-sqli-6', 'SQLI', 'medium', 'java', ['nativeSQL'], recv=r'(^|\.)Statement$', kind='call', args='all', ctx=r'String\.format\(\s*[\s\S]*?\s*\)', require_source=True, sg_src='java/lang/security/audit/sqli/jdbc-sqli.yaml#jdbc-sqli')
    # src: java/lang/security/audit/formatted-sql-string.yaml#formatted-sql-string
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가)
    rule('sg-java-sqli-7', 'SQLI', 'critical', 'java', ['create', 'nativeSQL', 'prepare', 'query'], recv=r'(^|\.)Statement$|(?i:^\w*Statement$)', kind='call', args='all', sg_src='java/lang/security/audit/formatted-sql-string.yaml#formatted-sql-string')
    # src: java/aws-lambda/security/tainted-sql-string.yaml#tainted-sql-string
    # src: java/spring/security/injection/tainted-sql-string.yaml#tainted-sql-string
    # 근사 변환 (표현 못한 조건): pattern-not-inside
    rule('sg-java-sqli-8', 'SQLI', 'critical', 'java', ['concat'], recv='^[rbuf]{0,2}[\'"`][\\s\\S]*?((?i:(select|delete|insert|create|update|alter|drop)\\b))', kind='call', args='all', sg_src='java/aws-lambda/security/tainted-sql-string.yaml#tainted-sql-string')
    # src: java/spring/security/injection/tainted-url-host.yaml#tainted-url-host
    rule('sg-java-ssrf-1', 'SSRF', 'high', 'java', ['concat'], recv='^[rbuf]{0,2}[\'"`][\\s\\S]*?((?:http(s?)://%(v|s|q).*))', kind='call', args='all', sg_src='java/spring/security/injection/tainted-url-host.yaml#tainted-url-host')
    # src: java/lang/security/audit/tainted-xpath-from-http-request.yaml#tainted-xpath-from-http-request
    rule('sg-java-xpath-1', 'XPATH', 'medium', 'java', ['evaluate'], recv='(^|[.\\\\])[\\w$.\\[\\]()\'\\"]+?\\.compile\\(.*\\)$', kind='call', args='all', sg_src='java/lang/security/audit/tainted-xpath-from-http-request.yaml#tainted-xpath-from-http-request')
    # src: java/lang/security/xmlinputfactory-possible-xxe.yaml#xmlinputfactory-possible-xxe
    rule('sg-java-xxe-1', 'XXE', 'medium', 'java', ['newFactory'], recv=r'^XMLInputFactory$', kind='call', args='all', noctx=r'(?<![\w$])setProperty\s*\(', require_source=True, sg_src='java/lang/security/xmlinputfactory-possible-xxe.yaml#xmlinputfactory-possible-xxe')
    # src: java/lang/security/xmlinputfactory-possible-xxe.yaml#xmlinputfactory-possible-xxe
    rule('sg-java-xxe-2', 'XXE', 'medium', 'java', ['XMLInputFactory'], recv=r'new', kind='new', args='all', noctx=r'(?<![\w$])setProperty\s*\(', require_source=True, sg_src='java/lang/security/xmlinputfactory-possible-xxe.yaml#xmlinputfactory-possible-xxe')
    # ====================================================================== js
    # src: javascript/intercom/security/audit/intercom-settings-user-identifier-without-user-hash.yaml#intercom-settings-user-identifier-without-user-hash
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가)
    rule('sg-js-auth-1', 'AUTH', 'medium', 'js', ['Intercom'], recv=r'', kind='call', args='all', ctx='[\'"`]boot[\'"`]', noctx=r'(?<![\w$])=intercomSettings\s*\(', always=True, sg_src='javascript/intercom/security/audit/intercom-settings-user-identifier-without-user-hash.yaml#intercom-settings-user-identifier-without-user-hash')
    # src: javascript/intercom/security/audit/intercom-settings-user-identifier-without-user-hash.yaml#intercom-settings-user-identifier-without-user-hash
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), 여러 문장 패턴(마지막 호출만)
    rule('sg-js-auth-2', 'AUTH', 'medium', 'js', ['Intercom'], recv=r'', kind='call', args=(1,), ctx='[\'"`]boot[\'"`]', noctx=r'(?<![\w$])=intercomSettings\s*\(', always=True, sg_src='javascript/intercom/security/audit/intercom-settings-user-identifier-without-user-hash.yaml#intercom-settings-user-identifier-without-user-hash')
    # src: javascript/jose/security/audit/jose-exposed-data.yaml#jose-exposed-data
    rule('sg-js-auth-3', 'AUTH', 'medium', 'js', ['sign'], recv='(^|[.\\\\])[\\w$.\\[\\]()\'\\"]+?\\.JWT$', kind='call', args=(0,), always=True, sg_src='javascript/jose/security/audit/jose-exposed-data.yaml#jose-exposed-data')
    # src: typescript/aws-cdk/security/awscdk-bucket-grantpublicaccessmethod.yml#awscdk-bucket-grantpublicaccessmethod
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-ts-auth-1', 'AUTH', 'medium', 'js', ['grantPublicAccess'], recv=r'(^|\.)Bucket$', kind='call', args='all', always=True, sg_src='typescript/aws-cdk/security/awscdk-bucket-grantpublicaccessmethod.yml#awscdk-bucket-grantpublicaccessmethod')
    # src: typescript/aws-cdk/security/awscdk-bucket-grantpublicaccessmethod.yml#awscdk-bucket-grantpublicaccessmethod
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-ts-auth-2', 'AUTH', 'medium', 'js', ['grantPublicAccess'], recv=None, kind='call', args='all', if_file='(require\\(\\s*|from\\s+|import\\s+)[\'"](@aws\\-cdk/aws\\-s3)[\'"]', always=True, sg_src='typescript/aws-cdk/security/awscdk-bucket-grantpublicaccessmethod.yml#awscdk-bucket-grantpublicaccessmethod')
    # src: javascript/browser/security/insufficient-postmessage-origin-validation.yaml#insufficient-postmessage-origin-validation
    rule('sg-js-auth-4', 'AUTH', 'medium', 'js', ['addEventListener'], recv=r'^window$', kind='call', args=(1,), ctx='[\'"`]message[\'"`]', always=True, sg_src='javascript/browser/security/insufficient-postmessage-origin-validation.yaml#insufficient-postmessage-origin-validation')
    # src: typescript/aws-cdk/security/awscdk-codebuild-project-public.yml#awscdk-codebuild-project-public
    rule('sg-ts-auth-3', 'AUTH', 'medium', 'js', ['Project'], recv=r'new', kind='new', args='all', ctx='(?<![\\w$-])[\'\\"]?badge[\'\\"]?\\s*:\\s*(?<![\\w$])true(?![\\w$])', always=True, sg_src='typescript/aws-cdk/security/awscdk-codebuild-project-public.yml#awscdk-codebuild-project-public')
    # src: javascript/aws-lambda/security/tainted-eval.yaml#tainted-eval
    rule('sg-js-code-1', 'CODE', 'medium', 'js', ['Function'], recv=r'', kind='call', args='all', sg_src='javascript/aws-lambda/security/tainted-eval.yaml#tainted-eval')
    # src: javascript/bluebird/security/audit/tofastproperties-code-execution.yaml#tofastproperties-code-execution
    rule('sg-js-code-2', 'CODE', 'medium', 'js', ['toFastProperties'], recv=None, kind='call', args=(0,), if_file='(require\\(\\s*|from\\s+|import\\s+)[\'"](bluebird)[\'"]', require_source=True, sg_src='javascript/bluebird/security/audit/tofastproperties-code-execution.yaml#tofastproperties-code-execution')
    # src: javascript/bluebird/security/audit/tofastproperties-code-execution.yaml#tofastproperties-code-execution
    rule('sg-js-code-3', 'CODE', 'medium', 'js', ['toFastProperties'], recv=r'^bluebird$', kind='call', args=(0,), sg_src='javascript/bluebird/security/audit/tofastproperties-code-execution.yaml#tofastproperties-code-execution')
    # src: javascript/lang/security/detect-eval-with-expression.yaml#detect-eval-with-expression
    rule('sg-js-code-4', 'CODE', 'medium', 'js', ['eval'], recv=r'^window$', kind='call', args=(0,), require_source=True, sg_src='javascript/lang/security/detect-eval-with-expression.yaml#detect-eval-with-expression')
    # src: javascript/express/security/express-vm2-injection.yaml#express-vm2-injection
    # src: javascript/express/security/express-sandbox-injection.yaml#express-sandbox-code-injection
    # src: javascript/vm2/security/audit/vm2-context-injection.yaml#vm2-context-injection
    # src: javascript/sandbox/security/audit/sandbox-code-injection.yaml#sandbox-code-injection
    # src: javascript/vm2/security/audit/vm2-code-injection.yaml#vm2-code-injection
    rule('sg-js-code-5', 'CODE', 'medium', 'js', ['NodeVM', 'VM'], recv=r'new', kind='new', args='all', sg_src='javascript/express/security/express-vm2-injection.yaml#express-vm2-injection')
    # src: javascript/express/security/express-sandbox-injection.yaml#express-sandbox-code-injection
    # src: javascript/express/security/express-vm2-injection.yaml#express-vm2-injection
    # src: javascript/vm2/security/audit/vm2-context-injection.yaml#vm2-context-injection
    # src: javascript/sandbox/security/audit/sandbox-code-injection.yaml#sandbox-code-injection
    # src: javascript/vm2/security/audit/vm2-code-injection.yaml#vm2-code-injection
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-js-code-6', 'CODE', 'critical', 'js', ['run'], recv=r'new', kind='new', args='all', require_source=True, sg_src='javascript/express/security/express-sandbox-injection.yaml#express-sandbox-code-injection')
    # src: typescript/nestjs/security/audit/nestjs-header-cors-any.yaml#nestjs-header-cors-any
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-ts-config-1', 'CONFIG', 'medium', 'js', ['Header'], recv=r'', kind='call', args='all', ctx='^(?=[\\s\\S]*?(?:[\'"`][^\'"`\\n]*?(?:[Aa][Cc][Cc][Ee][Ss][Ss]-[Cc][Oo][Nn][Tt][Rr][Oo][Ll]-[Aa][Ll][Ll][Oo][Ww]-[Oo][Rr][Ii][Gg][Ii][Nn])))(?=[\\s\\S]*?(?:[\'"`]\\*[\'"`]))', always=True, sg_src='typescript/nestjs/security/audit/nestjs-header-cors-any.yaml#nestjs-header-cors-any')
    # src: typescript/nestjs/security/audit/nestjs-header-cors-any.yaml#nestjs-header-cors-any
    rule('sg-ts-config-2', 'CONFIG', 'medium', 'js', ['enableCors'], recv=None, kind='call', args='all', ctx='(?<![\\w$-])[\'\\"]?origin[\'\\"]?\\s*:\\s*[\'"`]\\*[\'"`]', always=True, sg_src='typescript/nestjs/security/audit/nestjs-header-cors-any.yaml#nestjs-header-cors-any')
    # src: javascript/argon2/security/unsafe-argon2-config.yaml#unsafe-argon2-config
    rule('sg-js-config-1', 'CONFIG', 'medium', 'js', ['hash'], recv=r'(?i)argon2', kind='call', args='all', require_source=True, sg_src='javascript/argon2/security/unsafe-argon2-config.yaml#unsafe-argon2-config')
    # src: typescript/nestjs/security/audit/nestjs-header-cors-any.yaml#nestjs-header-cors-any
    rule('sg-ts-config-3', 'CONFIG', 'medium', 'js', ['create'], recv=r'^NestFactory$', kind='call', args=(0,), always=True, sg_src='typescript/nestjs/security/audit/nestjs-header-cors-any.yaml#nestjs-header-cors-any')
    # src: typescript/aws-cdk/security/audit/awscdk-bucket-encryption.yml#awscdk-bucket-encryption
    # src: typescript/aws-cdk/security/audit/awscdk-sqs-unencryptedqueue.yml#awscdk-sqs-unencryptedqueue
    # src: typescript/aws-cdk/security/audit/awscdk-bucket-enforcessl.yml#aws-cdk-bucket-enforcessl
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가)
    rule('sg-ts-config-4', 'CONFIG', 'high', 'js', ['Bucket', 'Queue'], recv=r'new', kind='new', args='all', always=True, sg_src='typescript/aws-cdk/security/audit/awscdk-bucket-encryption.yml#awscdk-bucket-encryption')
    # src: javascript/lang/security/audit/detect-non-literal-regexp.yaml#detect-non-literal-regexp
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가)
    rule('sg-js-dos-1', 'DOS', 'medium', 'js', ['RegExp'], recv=r'', kind='call', args=(0,), sg_src='javascript/lang/security/audit/detect-non-literal-regexp.yaml#detect-non-literal-regexp')
    # src: javascript/lang/security/audit/detect-redos.yaml#detect-redos
    # 근사 변환 (표현 못한 조건): metavariable-analysis
    rule('sg-js-dos-2', 'DOS', 'medium', 'js', ['test'], recv='(^|[.\\\\])/[\\w$.\\[\\]()\'\\"]+?/$', kind='call', args='all', require_source=True, sg_src='javascript/lang/security/audit/detect-redos.yaml#detect-redos')
    # src: javascript/ajv/security/audit/ajv-allerrors-true.yaml#ajv-allerrors-true
    rule('sg-js-dos-3', 'DOS', 'medium', 'js', ['Ajv'], recv=r'new', kind='new', args='all', ctx='(?<![\\w$-])[\'\\"]?allErrors[\'\\"]?\\s*:\\s*(?<![\\w$])true(?![\\w$])', require_source=True, sg_src='javascript/ajv/security/audit/ajv-allerrors-true.yaml#ajv-allerrors-true')
    # src: javascript/ajv/security/audit/ajv-allerrors-true.yaml#ajv-allerrors-true
    rule('sg-js-dos-4', 'DOS', 'medium', 'js', ['Ajv'], recv=r'new', kind='new', args=(0,), require_source=True, sg_src='javascript/ajv/security/audit/ajv-allerrors-true.yaml#ajv-allerrors-true')
    # src: javascript/aws-lambda/security/dynamodb-request-object.yaml#dynamodb-request-object
    rule('sg-js-nosqli-1', 'NOSQLI', 'critical', 'js', ['batchExecuteStatement', 'executeStatement', 'executeTransaction', 'scan', 'send', 'transactWrite', 'transactWriteItems'], recv=r'(^|\.)DynamoDBClient$', kind='call', args=(0,), sg_src='javascript/aws-lambda/security/dynamodb-request-object.yaml#dynamodb-request-object')
    # src: javascript/express/security/audit/express-res-sendfile.yaml#express-res-sendfile
    # 근사 변환 (표현 못한 조건): pattern-not-inside
    rule('sg-js-path-1', 'PATH', 'medium', 'js', ['sendfile'], recv=None, kind='call', args=(0,), require_source=True, sg_src='javascript/express/security/audit/express-res-sendfile.yaml#express-res-sendfile')
    # src: javascript/lang/security/audit/detect-non-literal-fs-filename.yaml#detect-non-literal-fs-filename
    rule('sg-js-path-2', 'PATH', 'medium', 'js', ['close', 'closeSync', 'exists', 'fchmod', 'fchmodSync', 'fchown', 'fchownSync', 'fdatasync', 'fdatasyncSync', 'fstat', 'fstatSync', 'fsync', 'fsyncSync', 'ftruncate', 'ftruncateSync', 'futimes', 'futimesSync', 'lchmodSync', 'lchownSync', 'lutimes', 'lutimesSync', 'native', 'readSync', 'readv', 'readvSync', 'realpath', 'realpathync', 'unwatchFile', 'writeSync', 'writev', 'writevSync'], recv=r'^fs$', kind='call', args=(0,), sg_src='javascript/lang/security/audit/detect-non-literal-fs-filename.yaml#detect-non-literal-fs-filename')
    # src: javascript/lang/security/audit/detect-non-literal-fs-filename.yaml#detect-non-literal-fs-filename
    rule('sg-js-path-3', 'PATH', 'medium', 'js', ['read', 'write'], recv=r'^fs$', kind='call', args=(0,), require_source=True, sg_src='javascript/lang/security/audit/detect-non-literal-fs-filename.yaml#detect-non-literal-fs-filename')
    # src: javascript/express/security/audit/express-path-join-resolve-traversal.yaml#express-path-join-resolve-traversal
    # src: javascript/lang/security/audit/path-traversal/path-join-resolve-traversal.yaml#path-join-resolve-traversal
    rule('sg-js-path-4', 'PATH', 'medium', 'js', ['resolve'], recv=r'^path$', kind='call', args='all', sg_src='javascript/express/security/audit/express-path-join-resolve-traversal.yaml#express-path-join-resolve-traversal')
    # src: javascript/lang/security/audit/detect-non-literal-fs-filename.yaml#detect-non-literal-fs-filename
    rule('sg-js-path-5', 'PATH', 'medium', 'js', ['native'], recv=r'^realpath$', kind='call', args=(0,), sg_src='javascript/lang/security/audit/detect-non-literal-fs-filename.yaml#detect-non-literal-fs-filename')
    # src: javascript/lang/security/audit/detect-non-literal-fs-filename.yaml#detect-non-literal-fs-filename
    rule('sg-js-path-6', 'PATH', 'medium', 'js', ['native'], recv=r'^realpathSync$', kind='call', args=(0,), sg_src='javascript/lang/security/audit/detect-non-literal-fs-filename.yaml#detect-non-literal-fs-filename')
    # src: javascript/express/security/injection/tainted-sql-string.yaml#tainted-sql-string
    rule('sg-js-sqli-1', 'SQLI', 'critical', 'js', ['concat'], recv='^[rbuf]{0,2}[\'"`][\\s\\S]*?((?i:.*\\b(select|delete|insert|create|update\\s+.+\\sset|alter|drop)\\b.*))', kind='call', args=(0,), sg_src='javascript/express/security/injection/tainted-sql-string.yaml#tainted-sql-string')
    # src: javascript/aws-lambda/security/tainted-sql-string.yaml#tainted-sql-string
    # 근사 변환 (표현 못한 조건): pattern-not-inside
    rule('sg-js-sqli-2', 'SQLI', 'critical', 'js', ['concat'], recv='^[rbuf]{0,2}[\'"`][\\s\\S]*?((?i:.*\\b(select|delete|insert|create|update|alter|drop)\\b.*))', kind='call', args='all', sg_src='javascript/aws-lambda/security/tainted-sql-string.yaml#tainted-sql-string')
    # src: javascript/aws-lambda/security/tainted-sql-string.yaml#tainted-sql-string
    # 근사 변환 (표현 못한 조건): pattern-not-inside
    rule('sg-js-sqli-3', 'SQLI', 'critical', 'js', ['format'], recv=r'^util$', kind='call', args=(0,), ctx=r'(?i:.*\b(select|delete|insert|create|update|alter|drop)\b.*)', require_source=True, sg_src='javascript/aws-lambda/security/tainted-sql-string.yaml#tainted-sql-string')
    # src: javascript/express/security/injection/tainted-sql-string.yaml#tainted-sql-string
    rule('sg-js-sqli-4', 'SQLI', 'critical', 'js', ['format'], recv=r'^util$', kind='call', args=(1,), ctx=r'(?i:.*\b(select|delete|insert|create|update\s+.+\sset|alter|drop)\b.*)', require_source=True, sg_src='javascript/express/security/injection/tainted-sql-string.yaml#tainted-sql-string')
    # src: javascript/chrome-remote-interface/security/audit/chrome-remote-interface-compilescript-injection.yaml#chrome-remote-interface-compilescript-injection
    rule('sg-js-ssrf-1', 'SSRF', 'medium', 'js', ['compileScript', 'navigate', 'printToPDF', 'setDocumentContent'], recv=None, kind='call', args=(0,), if_file='(require\\(\\s*|from\\s+|import\\s+)[\'"](chrome\\-remote\\-interface)[\'"]', require_source=True, sg_src='javascript/chrome-remote-interface/security/audit/chrome-remote-interface-compilescript-injection.yaml#chrome-remote-interface-compilescript-injection')
    # src: javascript/express/security/express-phantom-injection.yaml#express-phantom-injection
    rule('sg-js-ssrf-2', 'SSRF', 'high', 'js', ['evaluateJavaScript', 'openUrl'], recv=None, kind='call', args=(0,), if_file='(require\\(\\s*|from\\s+|import\\s+)[\'"](phantom)[\'"]', require_source=True, sg_src='javascript/express/security/express-phantom-injection.yaml#express-phantom-injection')
    # src: javascript/phantom/security/audit/phantom-injection.yaml#phantom-injection
    rule('sg-js-ssrf-3', 'SSRF', 'medium', 'js', ['evaluateJavaScript'], recv=None, kind='call', args=(0,), noctx=r'(?:(?<![\w$])property\s*\()|(?:(?<![\w$])setContent\s*\()|(?:(?<![\w$])openUrl\s*\()', if_file='(require\\(\\s*|from\\s+|import\\s+)[\'"](phantom)[\'"]', require_source=True, sg_src='javascript/phantom/security/audit/phantom-injection.yaml#phantom-injection')
    # src: javascript/express/security/express-wkhtml-injection.yaml#express-wkhtmltoimage-injection
    rule('sg-js-ssrf-4', 'SSRF', 'high', 'js', ['generate'], recv=None, kind='call', args=(0,), require_source=True, sg_src='javascript/express/security/express-wkhtml-injection.yaml#express-wkhtmltoimage-injection')
    # src: javascript/phantom/security/audit/phantom-injection.yaml#phantom-injection
    rule('sg-js-ssrf-5', 'SSRF', 'medium', 'js', ['openUrl'], recv=None, kind='call', args=(0,), noctx=r'(?:(?<![\w$])property\s*\()|(?:(?<![\w$])setContent\s*\()|(?:(?<![\w$])evaluateJavaScript\s*\()', if_file='(require\\(\\s*|from\\s+|import\\s+)[\'"](phantom)[\'"]', require_source=True, sg_src='javascript/phantom/security/audit/phantom-injection.yaml#phantom-injection')
    # src: javascript/express/security/express-phantom-injection.yaml#express-phantom-injection
    rule('sg-js-ssrf-6', 'SSRF', 'high', 'js', ['property'], recv=None, kind='call', args=(1,), ctx='[\'"`]content[\'"`]', if_file='(require\\(\\s*|from\\s+|import\\s+)[\'"](phantom)[\'"]', require_source=True, sg_src='javascript/express/security/express-phantom-injection.yaml#express-phantom-injection')
    # src: javascript/phantom/security/audit/phantom-injection.yaml#phantom-injection
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가)
    rule('sg-js-ssrf-7', 'SSRF', 'medium', 'js', ['property'], recv=None, kind='call', args=(1,), ctx='[\'"`]content[\'"`]', noctx=r'(?:(?<![\w$])setContent\s*\()|(?:(?<![\w$])openUrl\s*\()|(?:(?<![\w$])evaluateJavaScript\s*\()', if_file='(require\\(\\s*|from\\s+|import\\s+)[\'"](phantom)[\'"]', require_source=True, sg_src='javascript/phantom/security/audit/phantom-injection.yaml#phantom-injection')
    # src: javascript/express/security/audit/express-ssrf.yaml#express-ssrf
    rule('sg-js-ssrf-8', 'SSRF', 'medium', 'js', ['del'], recv=r'^request$', kind='call', args=(0,), sg_src='javascript/express/security/audit/express-ssrf.yaml#express-ssrf')
    # src: javascript/wkhtmltoimage/security/audit/wkhtmltoimage-injection.yaml#wkhtmltoimage-injection
    # 근사 변환 (표현 못한 조건): pattern-not-inside
    rule('sg-js-ssrf-9', 'SSRF', 'medium', 'js', ['generate'], recv=r'^wkhtmltoimage$', kind='call', args=(0,), require_source=True, sg_src='javascript/wkhtmltoimage/security/audit/wkhtmltoimage-injection.yaml#wkhtmltoimage-injection')
    # src: javascript/express/security/express-insecure-template-usage.yaml#express-insecure-template-usage
    rule('sg-js-ssti-1', 'SSTI', 'medium', 'js', ['compileClientWithDependenciesTracked'], recv=r'^pug$', kind='call', args='all', sg_src='javascript/express/security/express-insecure-template-usage.yaml#express-insecure-template-usage')
    # src: javascript/fbjs/security/audit/insecure-createnodesfrommarkup.yaml#insecure-createnodesfrommarkup
    rule('sg-js-xss-1', 'XSS', 'medium', 'js', ['createNodesFromMarkup'], recv=r'', kind='call', args='all', require_source=True, sg_src='javascript/fbjs/security/audit/insecure-createnodesfrommarkup.yaml#insecure-createnodesfrommarkup')
    # src: javascript/jquery/security/audit/jquery-insecure-method.yaml#jquery-insecure-method
    rule('sg-js-xss-2', 'XSS', 'medium', 'js', ['getScript'], recv=r'(^|[.\\])\$$', kind='call', args=(0,), require_source=True, sg_src='javascript/jquery/security/audit/jquery-insecure-method.yaml#jquery-insecure-method')
    # src: javascript/jquery/security/audit/jquery-insecure-method.yaml#jquery-insecure-method
    rule('sg-js-xss-3', 'XSS', 'medium', 'js', ['getScript', 'globalEval'], recv=r'(^|[.\\])\$\(.*\)$', kind='call', args=(0,), require_source=True, sg_src='javascript/jquery/security/audit/jquery-insecure-method.yaml#jquery-insecure-method')
    # src: javascript/jquery/security/audit/jquery-insecure-method.yaml#jquery-insecure-method
    rule('sg-js-xss-4', 'XSS', 'medium', 'js', ['getScript', 'globalEval'], recv=r'(^|[.\\])jQuery\(.*\)$', kind='call', args=(0,), require_source=True, sg_src='javascript/jquery/security/audit/jquery-insecure-method.yaml#jquery-insecure-method')
    # src: typescript/react/security/audit/react-unsanitized-method.yaml#react-unsanitized-method
    rule('sg-js-xss-5', 'XSS', 'medium', 'js', ['write', 'writeln'], recv=r'(^|[.\\])this\.window\.document$', kind='call', args=(1,), require_source=True, sg_src='typescript/react/security/audit/react-unsanitized-method.yaml#react-unsanitized-method')
    # src: typescript/react/security/audit/react-unsanitized-method.yaml#react-unsanitized-method
    rule('sg-js-xss-6', 'XSS', 'medium', 'js', ['write', 'writeln'], recv=r'(^|[.\\])window\.document$', kind='call', args=(1,), require_source=True, sg_src='typescript/react/security/audit/react-unsanitized-method.yaml#react-unsanitized-method')
    # src: javascript/angular/security/detect-third-party-angular-translate.yaml#detect-angular-translateprovider-translations-method
    # src: javascript/fbjs/security/audit/insecure-createnodesfrommarkup.yaml#insecure-createnodesfrommarkup
    rule('sg-js-xss-7', 'XSS', 'medium', 'js', ['createNodesFromMarkup', 'translations'], recv=None, kind='call', args='all', require_source=True, sg_src='javascript/angular/security/detect-third-party-angular-translate.yaml#detect-angular-translateprovider-translations-method')
    # src: javascript/angular/security/detect-angular-resource-loading.yaml#detect-angular-resource-loading
    rule('sg-js-xss-8', 'XSS', 'medium', 'js', ['resourceUrlWhitelist'], recv=None, kind='call', args='all', ctx='[\'"`]\\*\\*[\'"`]', require_source=True, sg_src='javascript/angular/security/detect-angular-resource-loading.yaml#detect-angular-resource-loading')
    # src: javascript/angular/security/detect-angular-resource-loading.yaml#detect-angular-resource-loading
    rule('sg-js-xss-9', 'XSS', 'medium', 'js', ['resourceUrlWhitelist'], recv=None, kind='call', args='all', ctx=r"(?:(?<![\w$])'.*\*\*.+'(?![\w$]))", require_source=True, sg_src='javascript/angular/security/detect-angular-resource-loading.yaml#detect-angular-resource-loading')
    # src: typescript/react/security/audit/react-href-var.yaml#react-href-var
    rule('sg-js-xss-10', 'XSS', 'medium', 'js', ['createElement'], recv=r'^React$', kind='call', args=(1,), code=r'href *:', sg_src='typescript/react/security/audit/react-href-var.yaml#react-href-var')
    # src: typescript/react/security/audit/react-href-var.yaml#react-href-var
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-js-xss-11', 'XSS', 'medium', 'js', ['createElement'], recv=r'^React$', kind='call', args=(0,), code=r'href *:', require_source=True, sg_src='typescript/react/security/audit/react-href-var.yaml#react-href-var')
    # src: javascript/jquery/security/audit/jquery-insecure-method.yaml#jquery-insecure-method
    rule('sg-js-xss-12', 'XSS', 'medium', 'js', ['after', 'before', 'getScript', 'html', 'prepend', 'wrap', 'wrapAll', 'wrapInner'], recv=r'^jQuery$', kind='call', args=(0,), require_source=True, sg_src='javascript/jquery/security/audit/jquery-insecure-method.yaml#jquery-insecure-method')
    # src: javascript/express/security/audit/express-xml2json-xxe-event.yaml#express-xml2json-xxe-event
    rule('sg-js-xxe-1', 'XXE', 'medium', 'js', ['on'], recv=None, kind='call', args=(1,), if_file='(require\\(\\s*|from\\s+|import\\s+)[\'"](xml2json)[\'"]', require_source=True, sg_src='javascript/express/security/audit/express-xml2json-xxe-event.yaml#express-xml2json-xxe-event')
    # ====================================================================== php
    # src: php/wordpress-plugins/security/audit/wp-authorisation-checks-audit.yaml#wp-authorisation-checks-audit
    # 뺌: current_user_can()/is_admin() 을 쓴 줄마다 '점검' 후보를 냈다 — 권한 확인을 한 올바른 코드에 붙는 노이즈. 빠진 경우는 wp-ajax-missing-capability 가 잡는다
    # rule('sg-php-auth-1', 'AUTH', 'medium', 'php', ['current_user_can', 'is_admin', 'is_user_admin', 'is_user_logged_in'], recv=r'', kind='call', args='all', always=True, sg_src='php/wordpress-plugins/security/audit/wp-authorisation-checks-audit.yaml#wp-authorisation-checks-audit')
    # src: php/lang/security/exec-use.yaml#exec-use
    rule('sg-php-cmdi-1', 'CMDI', 'critical', 'php', [], recv=r'', kind='call', args='all', name_re=r'(?i:^(?:exec|passthru|proc_open|popen|shell_exec|system|pcntl_exec))', require_source=True, sg_src='php/lang/security/exec-use.yaml#exec-use')
    # src: php/lang/security/injection/tainted-exec.yaml#tainted-exec
    rule('sg-php-cmdi-2', 'CMDI', 'medium', 'php', ['expect_popen'], recv=r'', kind='call', args='all', sg_src='php/lang/security/injection/tainted-exec.yaml#tainted-exec')
    # src: php/lang/security/mb-ereg-replace-eval.yaml#mb-ereg-replace-eval
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가)
    rule('sg-php-code-1', 'CODE', 'critical', 'php', ['mb_ereg_replace'], recv=r'', kind='call', args=(0,), require_source=True, sg_src='php/lang/security/mb-ereg-replace-eval.yaml#mb-ereg-replace-eval')
    # src: php/lang/security/injection/tainted-callable.yaml#tainted-callable
    rule('sg-php-code-2', 'CODE', 'medium', 'php', ['loop'], recv=r'^Yar_Concurrent_Client$', kind='call', args=(0,), sg_src='php/lang/security/injection/tainted-callable.yaml#tainted-callable')
    # src: php/lang/security/ftp-use.yaml#ftp-use
    rule('sg-php-config-1', 'CONFIG', 'high', 'php', [], recv=r'', kind='call', args='all', name_re=r'(?:^(?:ftp_.+))', always=True, sg_src='php/lang/security/ftp-use.yaml#ftp-use')
    # src: php/lang/security/mcrypt-use.yaml#mcrypt-use
    rule('sg-php-config-2', 'CONFIG', 'high', 'php', [], recv=r'', kind='call', args='all', name_re=r'(?:^(?:(mcrypt_|mdecrypt_).+))', always=True, sg_src='php/lang/security/mcrypt-use.yaml#mcrypt-use')
    # src: php/wordpress-plugins/security/audit/wp-csrf-audit.yaml#wp-csrf-audit
    rule('sg-php-config-3', 'CONFIG', 'medium', 'php', ['check_ajax_referer'], recv=r'', kind='call', args='all', ctx=r'(?m)(^|[(,])\s*false\s*($|[,)])', always=True, sg_src='php/wordpress-plugins/security/audit/wp-csrf-audit.yaml#wp-csrf-audit')
    # src: php/laravel/security/laravel-active-debug-code.yaml#laravel-active-debug-code
    rule('sg-php-config-4', 'CONFIG', 'high', 'php', ['config'], recv=r'', kind='call', args='all', ctx='app\\.debug[\'\\"]?\\s*=>\\s*[\'"`]true[\'"`]', always=True, sg_src='php/laravel/security/laravel-active-debug-code.yaml#laravel-active-debug-code')
    # src: php/lang/security/weak-crypto.yaml#weak-crypto
    rule('sg-php-config-5', 'CONFIG', 'high', 'php', ['crypt', 'sha1_file', 'str_rot13'], recv=r'', kind='call', args='all', always=True, sg_src='php/lang/security/weak-crypto.yaml#weak-crypto')
    # src: php/lang/security/audit/sha224-hash.yaml#sha224-hash
    rule('sg-php-config-6', 'CONFIG', 'medium', 'php', ['hash', 'hash_hmac'], recv=r'', kind='call', args='all', ctx='[\'"`]sha224[\'"`]', always=True, sg_src='php/lang/security/audit/sha224-hash.yaml#sha224-hash')
    # src: php/lang/security/audit/sha224-hash.yaml#sha224-hash
    rule('sg-php-config-7', 'CONFIG', 'medium', 'php', ['hash', 'hash_hmac'], recv=r'', kind='call', args='all', ctx='[\'"`]sha512/224[\'"`]', always=True, sg_src='php/lang/security/audit/sha224-hash.yaml#sha224-hash')
    # src: php/lang/security/audit/sha224-hash.yaml#sha224-hash
    rule('sg-php-config-8', 'CONFIG', 'medium', 'php', ['hash', 'hash_hmac'], recv=r'', kind='call', args='all', ctx='[\'"`]sha3\\-224[\'"`]', always=True, sg_src='php/lang/security/audit/sha224-hash.yaml#sha224-hash')
    # src: php/lang/security/weak-crypto.yaml#weak-crypto
    rule('sg-php-config-9', 'CONFIG', 'high', 'php', ['hash'], recv=r'', kind='call', args='all', ctx='[\'"`]md5[\'"`]', always=True, sg_src='php/lang/security/weak-crypto.yaml#weak-crypto')
    # src: php/lang/security/weak-crypto.yaml#weak-crypto
    rule('sg-php-config-10', 'CONFIG', 'high', 'php', ['hash'], recv=r'', kind='call', args='all', ctx='[\'"`]sha1[\'"`]', always=True, sg_src='php/lang/security/weak-crypto.yaml#weak-crypto')
    # src: php/laravel/security/laravel-active-debug-code.yaml#laravel-active-debug-code
    rule('sg-php-config-11', 'CONFIG', 'high', 'php', ['putenv'], recv=r'', kind='call', args='all', ctx='[\'"`]APP_DEBUG=true[\'"`]', always=True, sg_src='php/laravel/security/laravel-active-debug-code.yaml#laravel-active-debug-code')
    # src: php/symfony/security/audit/symfony-permissive-cors.yaml#symfony-permissive-cors
    rule('sg-php-config-12', 'CONFIG', 'medium', 'php', ['set'], recv='(^|[.\\\\])\\$?[\\w\\[\\]()\'\\"\\->]+?\\->headers$', kind='call', args=(0,), ctx='^(?=[\\s\\S]*?(?:(?:(\\\'|\\")\\s*(Access-Control-Allow-Origin|access-control-allow-origin)\\s*(\\\'|\\"))))(?=[\\s\\S]*?(?:(?:(\\\'|\\")\\s*(\\*)\\s*(\\\'|\\"))))', always=True, sg_src='php/symfony/security/audit/symfony-permissive-cors.yaml#symfony-permissive-cors')
    # src: php/symfony/security/audit/symfony-csrf-protection-disabled.yaml#symfony-csrf-protection-disabled
    rule('sg-php-config-13', 'CONFIG', 'medium', 'php', ['createForm'], recv=None, kind='call', args=(0,), ctx='csrf_protection[\'\\"]?\\s*=>\\s*(?<![\\w$])false(?![\\w$])', always=True, sg_src='php/symfony/security/audit/symfony-csrf-protection-disabled.yaml#symfony-csrf-protection-disabled')
    # src: php/symfony/security/audit/symfony-csrf-protection-disabled.yaml#symfony-csrf-protection-disabled
    rule('sg-php-config-14', 'CONFIG', 'medium', 'php', ['loadFromExtension', 'prependExtensionConfig'], recv=None, kind='call', args='all', ctx='^(?=[\\s\\S]*?(?:[\'"`]framework[\'"`]))(?=[\\s\\S]*?(?:csrf_protection[\'\\"]?\\s*=>\\s*(?<![\\w$])false(?![\\w$])))', always=True, sg_src='php/symfony/security/audit/symfony-csrf-protection-disabled.yaml#symfony-csrf-protection-disabled')
    # src: php/symfony/security/audit/symfony-csrf-protection-disabled.yaml#symfony-csrf-protection-disabled
    rule('sg-php-config-15', 'CONFIG', 'medium', 'php', ['loadFromExtension', 'prependExtensionConfig'], recv=None, kind='call', args='all', ctx='[\'"`]framework[\'"`]', always=True, sg_src='php/symfony/security/audit/symfony-csrf-protection-disabled.yaml#symfony-csrf-protection-disabled')
    # src: php/symfony/security/audit/symfony-csrf-protection-disabled.yaml#symfony-csrf-protection-disabled
    rule('sg-php-config-16', 'CONFIG', 'medium', 'php', ['setDefaults'], recv=None, kind='call', args='all', ctx='csrf_protection[\'\\"]?\\s*=>\\s*(?<![\\w$])false(?![\\w$])', always=True, sg_src='php/symfony/security/audit/symfony-csrf-protection-disabled.yaml#symfony-csrf-protection-disabled')
    # src: php/lang/security/deserialization.yaml#extract-user-data
    rule('sg-php-deser-1', 'DESER', 'critical', 'php', ['extract'], recv=r'', kind='call', args='all', sg_src='php/lang/security/deserialization.yaml#extract-user-data')
    # src: php/wordpress-plugins/security/audit/wp-php-object-injection-audit.yaml#wp-php-object-injection-audit
    rule('sg-php-deser-2', 'DESER', 'medium', 'php', ['maybe_unserialize'], recv=r'', kind='call', args='all', require_source=True, sg_src='php/wordpress-plugins/security/audit/wp-php-object-injection-audit.yaml#wp-php-object-injection-audit')
    # src: php/lang/security/ldap-bind-without-password.yaml#ldap-bind-without-password
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가)
    rule('sg-php-ldap-1', 'LDAP', 'medium', 'php', ['ldap_bind'], recv=r'', kind='call', args='all', require_source=True, sg_src='php/lang/security/ldap-bind-without-password.yaml#ldap-bind-without-password')
    # src: php/wordpress-plugins/security/audit/wp-file-inclusion-audit.yaml#wp-file-inclusion-audit
    # src: php/wordpress-plugins/security/audit/wp-file-manipulation-audit.yaml#wp-file-manipulation-audit
    rule('sg-php-path-1', 'PATH', 'medium', 'php', ['fread', 'wp_delete_file'], recv=r'', kind='call', args='all', require_source=True, sg_src='php/wordpress-plugins/security/audit/wp-file-inclusion-audit.yaml#wp-file-inclusion-audit')
    # src: php/wordpress-plugins/security/audit/wp-open-redirect-audit.yaml#wp-open-redirect-audit
    rule('sg-php-redirect-1', 'REDIRECT', 'medium', 'php', ['wp_redirect'], recv=r'', kind='call', args='all', require_source=True, sg_src='php/wordpress-plugins/security/audit/wp-open-redirect-audit.yaml#wp-open-redirect-audit')
    # src: php/lang/security/injection/tainted-sql-string.yaml#tainted-sql-string
    rule('sg-php-sqli-1', 'SQLI', 'critical', 'php', ['sprintf'], recv=r'', kind='call', args='all', ctx=r'(?is:.*\b(select|delete|insert|create|update|alter|drop)\b.*)', sg_src='php/lang/security/injection/tainted-sql-string.yaml#tainted-sql-string')
    # src: php/laravel/security/laravel-sql-injection.yaml#laravel-sql-injection
    rule('sg-php-sqli-2', 'SQLI', 'medium', 'php', ['addSelect', 'count'], recv=r'(^|[.\\])DB::table\(.*\)$', kind='call', args=(0,), sg_src='php/laravel/security/laravel-sql-injection.yaml#laravel-sql-injection')
    # src: php/laravel/security/laravel-unsafe-validator.yaml#laravel-unsafe-validator
    rule('sg-php-sqli-3', 'SQLI', 'critical', 'php', ['ignore'], recv=r'(^|[.\\])Rule::unique\(.*\)$', kind='call', args='all', sg_src='php/laravel/security/laravel-unsafe-validator.yaml#laravel-unsafe-validator')
    # src: php/wordpress-plugins/security/audit/wp-ssrf-audit.yaml#wp-ssrf-audit
    rule('sg-php-ssrf-1', 'SSRF', 'medium', 'php', ['vip_safe_wp_remote_get', 'wp_oembed_get', 'wp_remote_get', 'wp_safe_remote_get', 'wp_safe_remote_head', 'wp_safe_remote_post', 'wp_safe_remote_request'], recv=r'', kind='call', args=(0,), sg_src='php/wordpress-plugins/security/audit/wp-ssrf-audit.yaml#wp-ssrf-audit')
    # src: php/lang/security/injection/trigger-error.yaml#trigger-error
    rule('sg-php-xss-1', 'XSS', 'medium', 'php', ['trigger_error'], recv=r'', kind='call', args='all', noctx=r'(?<![\w$])ini_set\s*\(', sg_src='php/lang/security/injection/trigger-error.yaml#trigger-error')
    # ====================================================================== python
    # src: python/jwt/security/jwt-exposed-credentials.yaml#jwt-python-exposed-credentials
    # src: python/jwt/security/audit/jwt-exposed-data.yaml#jwt-python-exposed-data
    # src: python/jwt/security/jwt-hardcode.yaml#jwt-python-hardcoded-secret
    # src: python/jwt/security/jwt-none-alg.yaml#jwt-python-none-alg
    rule('sg-py-auth-1', 'AUTH', 'high', 'python', ['encode'], recv=r'^jwt$', kind='call', args='all', always=True, sg_src='python/jwt/security/jwt-exposed-credentials.yaml#jwt-python-exposed-credentials')
    # src: python/lang/security/dangerous-system-call.yaml#dangerous-system-call
    # src: python/lang/security/audit/dangerous-system-call-audit.yaml#dangerous-system-call-audit
    rule('sg-py-cmdi-1', 'CMDI', 'critical', 'python', ['system'], recv=r'(^|[.\\])__import__\("os"\)$', kind='call', args='all', sg_src='python/lang/security/dangerous-system-call.yaml#dangerous-system-call')
    # src: python/lang/security/audit/dangerous-asyncio-create-exec-tainted-env-args.yaml#dangerous-asyncio-create-exec-tainted-env-args
    # src: python/aws-lambda/security/dangerous-asyncio-create-exec.yaml#dangerous-asyncio-create-exec
    # src: python/lang/security/audit/dangerous-asyncio-create-exec-audit.yaml#dangerous-asyncio-create-exec-audit
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가)
    rule('sg-py-cmdi-2', 'CMDI', 'critical', 'python', ['create_subprocess_exec'], recv=r'(^|[.\\])asyncio\.subprocess$', kind='call', args='all', sg_src='python/lang/security/audit/dangerous-asyncio-create-exec-tainted-env-args.yaml#dangerous-asyncio-create-exec-tainted-env-args')
    # src: python/aws-lambda/security/dangerous-asyncio-shell.yaml#dangerous-asyncio-shell
    # src: python/lang/security/audit/dangerous-asyncio-shell-audit.yaml#dangerous-asyncio-shell-audit
    rule('sg-py-cmdi-3', 'CMDI', 'critical', 'python', ['create_subprocess_shell'], recv=r'(^|[.\\])asyncio\.subprocess$', kind='call', args=(0,), sg_src='python/aws-lambda/security/dangerous-asyncio-shell.yaml#dangerous-asyncio-shell')
    # src: python/lang/security/audit/dangerous-asyncio-exec-audit.yaml#dangerous-asyncio-exec-audit
    # src: python/lang/security/audit/dangerous-asyncio-exec-tainted-env-args.yaml#dangerous-asyncio-exec-tainted-env-args
    # src: python/aws-lambda/security/dangerous-asyncio-exec.yaml#dangerous-asyncio-exec
    # src: python/aws-lambda/security/dangerous-asyncio-shell.yaml#dangerous-asyncio-shell
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가)
    rule('sg-py-cmdi-4', 'CMDI', 'critical', 'python', ['subprocess_exec'], recv=None, kind='call', args='all', require_source=True, sg_src='python/lang/security/audit/dangerous-asyncio-exec-audit.yaml#dangerous-asyncio-exec-audit')
    # src: python/aws-lambda/security/dangerous-asyncio-exec.yaml#dangerous-asyncio-exec
    # src: python/aws-lambda/security/dangerous-asyncio-shell.yaml#dangerous-asyncio-shell
    rule('sg-py-cmdi-5', 'CMDI', 'critical', 'python', ['subprocess_shell'], recv=None, kind='call', args=(1,), require_source=True, sg_src='python/aws-lambda/security/dangerous-asyncio-exec.yaml#dangerous-asyncio-exec')
    # src: python/lang/security/audit/dangerous-asyncio-shell-audit.yaml#dangerous-asyncio-shell-audit
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), pattern-not-inside
    rule('sg-py-cmdi-6', 'CMDI', 'critical', 'python', ['subprocess_shell'], recv=None, kind='call', args=(0,), noctx=r'(?<![\w$])create_subprocess_shell\s*\(', require_source=True, sg_src='python/lang/security/audit/dangerous-asyncio-shell-audit.yaml#dangerous-asyncio-shell-audit')
    # src: python/django/security/globals-as-template-context.yaml#globals-as-template-context
    # src: python/django/security/locals-as-template-context.yaml#locals-as-template-context
    rule('sg-py-code-1', 'CODE', 'critical', 'python', ['render'], recv=r'(^|[.\\])django\.shortcuts$', kind='call', args='all', require_source=True, sg_src='python/django/security/globals-as-template-context.yaml#globals-as-template-context')
    # src: python/django/security/globals-as-template-context.yaml#globals-as-template-context
    # src: python/django/security/locals-as-template-context.yaml#locals-as-template-context
    rule('sg-py-code-2', 'CODE', 'critical', 'python', ['render'], recv=r'(^|[.\\])django\.template\.Template$', kind='call', args='all', require_source=True, sg_src='python/django/security/globals-as-template-context.yaml#globals-as-template-context')
    # src: python/lang/security/audit/logging/listeneval.yaml#listen-eval
    rule('sg-py-code-3', 'CODE', 'medium', 'python', ['listen'], recv=r'(^|[.\\])logging\.config$', kind='call', args='all', require_source=True, sg_src='python/lang/security/audit/logging/listeneval.yaml#listen-eval')
    # src: python/lang/security/audit/dangerous-testcapi-run-in-subinterp-tainted-env-args.yaml#dangerous-testcapi-run-in-subinterp-tainted-env-args
    # src: python/lang/security/dangerous-testcapi-run-in-subinterp.yaml#dangerous-testcapi-run-in-subinterp
    # src: python/lang/security/audit/dangerous-testcapi-run-in-subinterp-audit.yaml#dangerous-testcapi-run-in-subinterp-audit
    rule('sg-py-code-4', 'CODE', 'medium', 'python', ['run_in_subinterp'], recv=r'(^|[.\\])test\.support$', kind='call', args=(0,), sg_src='python/lang/security/audit/dangerous-testcapi-run-in-subinterp-tainted-env-args.yaml#dangerous-testcapi-run-in-subinterp-tainted-env-args')
    # src: python/django/security/injection/csv-writer-injection.yaml#csv-writer-injection
    # src: python/flask/security/injection/csv-writer-injection.yaml#csv-writer-injection
    rule('sg-py-code-5', 'CODE', 'critical', 'python', ['writeheader', 'writerow', 'writerows'], recv=None, kind='call', args='all', require_source=True, sg_src='python/django/security/injection/csv-writer-injection.yaml#csv-writer-injection')
    # src: python/lang/security/use-defusedcsv.yaml#use-defusedcsv
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가)
    rule('sg-py-code-6', 'CODE', 'low', 'python', ['writer'], recv=r'^csv$', kind='call', args='all', require_source=True, sg_src='python/lang/security/use-defusedcsv.yaml#use-defusedcsv')
    # src: python/django/security/injection/code/user-exec.yaml#user-exec
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-py-code-7', 'CODE', 'medium', 'python', ['run_in_executor'], recv=r'^loop$', kind='call', args=(2,), ctx=r'^(?=[\s\S]*?(?:(?<![\w$])None(?![\w$])))(?=[\s\S]*?(?:request\.[\w$.]+\[[\s\S]*?\]))', require_source=True, sg_src='python/django/security/injection/code/user-exec.yaml#user-exec')
    # src: python/django/security/injection/code/user-exec.yaml#user-exec
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-py-code-8', 'CODE', 'medium', 'python', ['run_in_executor'], recv=r'^loop$', kind='call', args=(2,), ctx=r'(?<![\w$])None(?![\w$])', require_source=True, sg_src='python/django/security/injection/code/user-exec.yaml#user-exec')
    # src: python/django/security/injection/code/user-exec.yaml#user-exec
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-py-code-9', 'CODE', 'medium', 'python', ['run_in_executor'], recv=r'^loop$', kind='call', args=(2,), ctx=r'^(?=[\s\S]*?(?:(?<![\w$])None(?![\w$])))(?=[\s\S]*?(?:request\.[\w$.]+\.get\(\s*[\s\S]*?\s*\)))', require_source=True, sg_src='python/django/security/injection/code/user-exec.yaml#user-exec')
    # src: python/cryptography/security/mode-without-authentication.yaml#crypto-mode-without-authentication
    rule('sg-py-config-1', 'CONFIG', 'high', 'python', ['Cipher'], recv=r'', kind='call', args='all', noctx=r'(?<![\w$])HMAC\s*\(', always=True, sg_src='python/cryptography/security/mode-without-authentication.yaml#crypto-mode-without-authentication')
    # src: python/flask/security/audit/flask-cors-misconfiguration.yaml#flask-cors-misconfiguration
    rule('sg-py-config-2', 'CONFIG', 'medium', 'python', ['cross_origin'], recv=r'', kind='call', args='all', ctx='^(?=[\\s\\S]*?(?:(?<![\\w$])origins[\'\\"]?\\s*[=:]\\s*[\'"`]\\*[\'"`]))(?=[\\s\\S]*?(?:(?<![\\w$])supports_credentials[\'\\"]?\\s*[=:]\\s*(?<![\\w$])True(?![\\w$])))', always=True, sg_src='python/flask/security/audit/flask-cors-misconfiguration.yaml#flask-cors-misconfiguration')
    # src: python/pyramid/audit/csrf-check-disabled.yaml#pyramid-csrf-check-disabled
    # src: python/pyramid/audit/csrf-origin-check-disabled.yaml#pyramid-csrf-origin-check-disabled
    # 근사 변환 (표현 못한 조건): metavariable-comparison, 여러 문장 패턴(마지막 호출만)
    rule('sg-py-config-3', 'CONFIG', 'medium', 'python', ['view_config'], recv=r'', kind='call', args='all', always=True, sg_src='python/pyramid/audit/csrf-check-disabled.yaml#pyramid-csrf-check-disabled')
    # src: python/lang/security/audit/logging/logger-credential-leak.yaml#python-logger-credential-disclosure
    rule('sg-py-config-4', 'CONFIG', 'medium', 'python', ['critical', 'debug', 'error', 'exception', 'info', 'warn', 'warning'], recv=r'(?i:^(?:(_logger|logger|self.logger|log)))', kind='call', args=(0,), ctx=r'(?i:.*(api.key|secret|credential|token|password).*\%s.*)', always=True, sg_src='python/lang/security/audit/logging/logger-credential-leak.yaml#python-logger-credential-disclosure')
    # src: python/pycryptodome/security/insecure-hash-algorithm-md2.yaml#insecure-hash-algorithm-md2
    rule('sg-py-config-5', 'CONFIG', 'medium', 'python', ['new'], recv=r'(^|[.\\])Crypto\.Hash\.MD2$', kind='call', args='all', always=True, sg_src='python/pycryptodome/security/insecure-hash-algorithm-md2.yaml#insecure-hash-algorithm-md2')
    # src: python/pycryptodome/security/insecure-hash-algorithm-md4.yaml#insecure-hash-algorithm-md4
    rule('sg-py-config-6', 'CONFIG', 'medium', 'python', ['new'], recv=r'(^|[.\\])Crypto\.Hash\.MD4$', kind='call', args='all', always=True, sg_src='python/pycryptodome/security/insecure-hash-algorithm-md4.yaml#insecure-hash-algorithm-md4')
    # src: python/pycryptodome/security/insecure-hash-algorithm-md2.yaml#insecure-hash-algorithm-md2
    rule('sg-py-config-7', 'CONFIG', 'medium', 'python', ['new'], recv=r'(^|[.\\])Cryptodome\.Hash\.MD2$', kind='call', args='all', always=True, sg_src='python/pycryptodome/security/insecure-hash-algorithm-md2.yaml#insecure-hash-algorithm-md2')
    # src: python/pycryptodome/security/insecure-hash-algorithm-md4.yaml#insecure-hash-algorithm-md4
    rule('sg-py-config-8', 'CONFIG', 'medium', 'python', ['new'], recv=r'(^|[.\\])Cryptodome\.Hash\.MD4$', kind='call', args='all', always=True, sg_src='python/pycryptodome/security/insecure-hash-algorithm-md4.yaml#insecure-hash-algorithm-md4')
    # src: python/pycryptodome/security/insecure-hash-algorithm-md5.yaml#insecure-hash-algorithm-md5
    rule('sg-py-config-9', 'CONFIG', 'medium', 'python', ['new'], recv=r'(^|[.\\])Cryptodome\.Hash\.MD5$', kind='call', args='all', always=True, sg_src='python/pycryptodome/security/insecure-hash-algorithm-md5.yaml#insecure-hash-algorithm-md5')
    # src: python/pycryptodome/security/insecure-hash-algorithm.yaml#insecure-hash-algorithm-sha1
    rule('sg-py-config-10', 'CONFIG', 'medium', 'python', ['new'], recv=r'(^|[.\\])Cryptodome\.Hash\.SHA$', kind='call', args='all', always=True, sg_src='python/pycryptodome/security/insecure-hash-algorithm.yaml#insecure-hash-algorithm-sha1')
    # src: python/flask/security/audit/wtf-csrf-disabled.yaml#flask-wtf-csrf-disabled
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-py-config-11', 'CONFIG', 'medium', 'python', ['from_object'], recv='(^|[.\\\\])[\\w$.\\[\\]()\'\\"]+?\\.config$', kind='call', args='all', always=True, sg_src='python/flask/security/audit/wtf-csrf-disabled.yaml#flask-wtf-csrf-disabled')
    # src: python/docker/security/audit/docker-arbitrary-container-run.yaml#docker-arbitrary-container-run
    rule('sg-py-config-12', 'CONFIG', 'medium', 'python', ['create', 'run'], recv='(^|[.\\\\])[\\w$.\\[\\]()\'\\"]+?\\.containers$', kind='call', args='all', nocode='^[^(]*\\(\\s*[rbuf]?[\'"`]', always=True, sg_src='python/docker/security/audit/docker-arbitrary-container-run.yaml#docker-arbitrary-container-run')
    # src: python/cryptography/security/insecure-cipher-algorithms-arc4.yaml#insecure-cipher-algorithm-arc4
    # src: python/cryptography/security/insecure-cipher-algorithms-blowfish.yaml#insecure-cipher-algorithm-blowfish
    # src: python/cryptography/security/insecure-cipher-algorithms.yaml#insecure-cipher-algorithm-idea
    rule('sg-py-config-13', 'CONFIG', 'medium', 'python', ['ARC4', 'Blowfish', 'IDEA'], recv=r'(^|[.\\])cryptography\.hazmat\.primitives\.ciphers\.algorithms$', kind='call', args=(0,), always=True, sg_src='python/cryptography/security/insecure-cipher-algorithms-arc4.yaml#insecure-cipher-algorithm-arc4')
    # src: python/cryptography/security/insecure-cipher-mode-ecb.yaml#insecure-cipher-mode-ecb
    rule('sg-py-config-14', 'CONFIG', 'medium', 'python', ['ECB'], recv=r'(^|[.\\])cryptography\.hazmat\.primitives\.ciphers\.modes$', kind='call', args=(0,), always=True, sg_src='python/cryptography/security/insecure-cipher-mode-ecb.yaml#insecure-cipher-mode-ecb')
    # src: python/cryptography/security/insecure-hash-algorithms-md5.yaml#insecure-hash-algorithm-md5
    # src: python/cryptography/security/insecure-hash-algorithms.yaml#insecure-hash-algorithm-sha1
    rule('sg-py-config-15', 'CONFIG', 'medium', 'python', ['MD5', 'SHA1'], recv=r'(^|[.\\])cryptography\.hazmat\.primitives\.hashes$', kind='call', args='all', always=True, sg_src='python/cryptography/security/insecure-hash-algorithms-md5.yaml#insecure-hash-algorithm-md5')
    # src: python/distributed/security.yaml#require-encryption
    rule('sg-py-config-16', 'CONFIG', 'medium', 'python', ['Security'], recv=r'(^|[.\\])distributed\.security$', kind='call', args='all', ctx='(?<![\\w$])require_encryption[\'\\"]?\\s*[=:]\\s*((?<![\\w$])False(?![\\w$]))', always=True, sg_src='python/distributed/security.yaml#require-encryption')
    # src: python/pyramid/audit/authtkt-cookie-secure-unsafe-default.yaml#pyramid-authtkt-cookie-secure-unsafe-default
    # src: python/pyramid/audit/authtkt-cookie-httponly-unsafe-default.yaml#pyramid-authtkt-cookie-httponly-unsafe-default
    # src: python/pyramid/audit/authtkt-cookie-httponly-unsafe-value.yaml#pyramid-authtkt-cookie-httponly-unsafe-value
    # src: python/pyramid/audit/authtkt-cookie-samesite.yaml#pyramid-authtkt-cookie-samesite
    # src: python/pyramid/audit/authtkt-cookie-secure-unsafe-value.yaml#pyramid-authtkt-cookie-secure-unsafe-value
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가)
    rule('sg-py-config-17', 'CONFIG', 'medium', 'python', ['AuthTktAuthenticationPolicy', 'AuthTktCookieHelper'], recv=r'(^|[.\\])pyramid\.authentication$', kind='call', args='all', always=True, sg_src='python/pyramid/audit/authtkt-cookie-secure-unsafe-default.yaml#pyramid-authtkt-cookie-secure-unsafe-default')
    # src: python/lang/security/audit/httpsconnection-detected.yaml#httpsconnection-detected
    rule('sg-py-config-18', 'CONFIG', 'medium', 'python', ['HTTPSConnection'], recv=r'(^|[.\\])six\.moves\.http_client$', kind='call', args='all', always=True, sg_src='python/lang/security/audit/httpsconnection-detected.yaml#httpsconnection-detected')
    # src: python/lang/security/audit/network/http-not-https-connection.yaml#http-not-https-connection
    rule('sg-py-config-19', 'CONFIG', 'high', 'python', ['HTTPConnectionPool'], recv=r'(^|[.\\])urllib3\.connectionpool$', kind='call', args='all', always=True, sg_src='python/lang/security/audit/network/http-not-https-connection.yaml#http-not-https-connection')
    # src: python/lang/security/audit/network/disabled-cert-validation.yaml#disabled-cert-validation
    rule('sg-py-config-20', 'CONFIG', 'high', 'python', ['HTTPSConnectionPool'], recv=r'(^|[.\\])urllib3\.connectionpool$', kind='call', args='all', ctx='(?<![\\w$])cert_reqs[\'\\"]?\\s*[=:]\\s*((?:(NONE|CERT_NONE|CERT_OPTIONAL|ssl\\.CERT_NONE|ssl\\.CERT_OPTIONAL|\\\'NONE\\\'|\\"NONE\\"|\\\'OPTIONAL\\\'|\\"OPTIONAL\\")))', always=True, sg_src='python/lang/security/audit/network/disabled-cert-validation.yaml#disabled-cert-validation')
    # src: python/lang/security/audit/insecure-transport/urllib/insecure-openerdirector-open-ftp.yaml#insecure-openerdirector-open-ftp
    rule('sg-py-config-21', 'CONFIG', 'medium', 'python', ['open'], recv=r'(^|[.\\])urllib\.request\.OpenerDirector\(.*\)$', kind='call', args='all', ctx='[\'"`][^\'"`\\n]*?(?:[Ff][Tt][Pp]://.*)', always=True, sg_src='python/lang/security/audit/insecure-transport/urllib/insecure-openerdirector-open-ftp.yaml#insecure-openerdirector-open-ftp')
    # src: python/lang/security/audit/insecure-transport/urllib/insecure-openerdirector-open-ftp.yaml#insecure-openerdirector-open-ftp
    # src: python/lang/security/audit/insecure-transport/urllib/insecure-openerdirector-open.yaml#insecure-openerdirector-open
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-py-config-22', 'CONFIG', 'medium', 'python', ['open'], recv=r'(^|[.\\])urllib\.request\.OpenerDirector\(.*\)$', kind='call', args=(0,), always=True, sg_src='python/lang/security/audit/insecure-transport/urllib/insecure-openerdirector-open-ftp.yaml#insecure-openerdirector-open-ftp')
    # src: python/lang/security/audit/insecure-transport/urllib/insecure-openerdirector-open.yaml#insecure-openerdirector-open
    rule('sg-py-config-23', 'CONFIG', 'medium', 'python', ['open'], recv=r'(^|[.\\])urllib\.request\.OpenerDirector\(.*\)$', kind='call', args='all', ctx='[\'"`][^\'"`\\n]*?(?:[Hh][Tt][Tt][Pp]://.*)', always=True, sg_src='python/lang/security/audit/insecure-transport/urllib/insecure-openerdirector-open.yaml#insecure-openerdirector-open')
    # src: python/lang/security/audit/insecure-transport/urllib/insecure-urlopener-open-ftp.yaml#insecure-urlopener-open-ftp
    # src: python/lang/security/audit/insecure-transport/urllib/insecure-urlopener-retrieve-ftp.yaml#insecure-urlopener-retrieve-ftp
    rule('sg-py-config-24', 'CONFIG', 'medium', 'python', ['open', 'retrieve'], recv=r'(^|[.\\])urllib\.request\.URLopener\(.*\)$', kind='call', args='all', ctx='[\'"`][^\'"`\\n]*?(?:[Ff][Tt][Pp]://.*)', always=True, sg_src='python/lang/security/audit/insecure-transport/urllib/insecure-urlopener-open-ftp.yaml#insecure-urlopener-open-ftp')
    # src: python/lang/security/audit/insecure-transport/urllib/insecure-urlopener-open-ftp.yaml#insecure-urlopener-open-ftp
    # src: python/lang/security/audit/insecure-transport/urllib/insecure-urlopener-open.yaml#insecure-urlopener-open
    # src: python/lang/security/audit/insecure-transport/urllib/insecure-urlopener-retrieve-ftp.yaml#insecure-urlopener-retrieve-ftp
    # src: python/lang/security/audit/insecure-transport/urllib/insecure-urlopener-retrieve.yaml#insecure-urlopener-retrieve
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-py-config-25', 'CONFIG', 'medium', 'python', ['open', 'retrieve'], recv=r'(^|[.\\])urllib\.request\.URLopener\(.*\)$', kind='call', args=(0,), always=True, sg_src='python/lang/security/audit/insecure-transport/urllib/insecure-urlopener-open-ftp.yaml#insecure-urlopener-open-ftp')
    # src: python/lang/security/audit/insecure-transport/urllib/insecure-urlopener-open.yaml#insecure-urlopener-open
    # src: python/lang/security/audit/insecure-transport/urllib/insecure-urlopener-retrieve.yaml#insecure-urlopener-retrieve
    rule('sg-py-config-26', 'CONFIG', 'medium', 'python', ['open', 'retrieve'], recv=r'(^|[.\\])urllib\.request\.URLopener\(.*\)$', kind='call', args='all', ctx='[\'"`][^\'"`\\n]*?(?:[Hh][Tt][Tt][Pp]://.*)', always=True, sg_src='python/lang/security/audit/insecure-transport/urllib/insecure-urlopener-open.yaml#insecure-urlopener-open')
    # src: python/lang/security/audit/network/bind.yaml#avoid-bind-to-all-interfaces
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-py-config-27', 'CONFIG', 'low', 'python', ['bind'], recv=None, kind='call', args='all', ctx='[\'"`]0\\.0\\.0\\.0[\'"`]', always=True, sg_src='python/lang/security/audit/network/bind.yaml#avoid-bind-to-all-interfaces')
    # src: python/lang/security/audit/network/bind.yaml#avoid-bind-to-all-interfaces
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-py-config-28', 'CONFIG', 'low', 'python', ['bind'], recv=None, kind='call', args='all', ctx='[\'"`]::[\'"`]', always=True, sg_src='python/lang/security/audit/network/bind.yaml#avoid-bind-to-all-interfaces')
    # src: python/lang/security/audit/network/bind.yaml#avoid-bind-to-all-interfaces
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-py-config-29', 'CONFIG', 'low', 'python', ['bind'], recv=None, kind='call', args='all', ctx='(?:\'\'|""|``)', always=True, sg_src='python/lang/security/audit/network/bind.yaml#avoid-bind-to-all-interfaces')
    # src: python/lang/security/audit/insecure-transport/urllib/insecure-urlopener-retrieve-ftp.yaml#insecure-urlopener-retrieve-ftp
    rule('sg-py-config-30', 'CONFIG', 'medium', 'python', ['retrieve'], recv=None, kind='call', args='all', ctx='[\'"`][^\'"`\\n]*?(?:[Ff][Tt][Pp]://.*)', always=True, sg_src='python/lang/security/audit/insecure-transport/urllib/insecure-urlopener-retrieve-ftp.yaml#insecure-urlopener-retrieve-ftp')
    # src: python/lang/security/audit/insecure-transport/urllib/insecure-urlopener-retrieve.yaml#insecure-urlopener-retrieve
    rule('sg-py-config-31', 'CONFIG', 'medium', 'python', ['retrieve'], recv=None, kind='call', args='all', ctx='[\'"`][^\'"`\\n]*?(?:[Hh][Tt][Tt][Pp]://.*)', always=True, sg_src='python/lang/security/audit/insecure-transport/urllib/insecure-urlopener-retrieve.yaml#insecure-urlopener-retrieve')
    # src: python/pycryptodome/security/mode-without-authentication.yaml#crypto-mode-without-authentication
    # src: python/cryptography/security/empty-aes-key.yaml#empty-aes-key
    # 근사 변환 (표현 못한 조건): pattern-not-inside
    rule('sg-py-config-32', 'CONFIG', 'high', 'python', ['new'], recv=r'^AES$', kind='call', args='all', always=True, sg_src='python/pycryptodome/security/mode-without-authentication.yaml#crypto-mode-without-authentication')
    # src: python/django/security/hashids-with-django-secret.yaml#hashids-with-django-secret
    # src: python/flask/security/hashids-with-flask-secret.yaml#hashids-with-flask-secret
    rule('sg-py-config-33', 'CONFIG', 'high', 'python', ['Hashids'], recv=r'^hashids$', kind='call', args='all', always=True, sg_src='python/django/security/hashids-with-django-secret.yaml#hashids-with-django-secret')
    # src: python/lang/security/audit/sha224-hash.yaml#sha224-hash
    rule('sg-py-config-34', 'CONFIG', 'medium', 'python', ['sha224', 'sha3_224'], recv=r'^hashlib$', kind='call', args='all', always=True, sg_src='python/lang/security/audit/sha224-hash.yaml#sha224-hash')
    # src: python/lang/security/audit/insecure-file-permissions.yaml#insecure-file-permissions
    # 근사 변환 (표현 못한 조건): metavariable-comparison
    rule('sg-py-config-35', 'CONFIG', 'medium', 'python', ['fchmod', 'lchmod'], recv=r'^os$', kind='call', args=(0,), always=True, sg_src='python/lang/security/audit/insecure-file-permissions.yaml#insecure-file-permissions')
    # src: python/lang/security/audit/network/http-not-https-connection.yaml#http-not-https-connection
    rule('sg-py-config-36', 'CONFIG', 'high', 'python', ['HTTPConnectionPool'], recv=r'^urllib3$', kind='call', args='all', always=True, sg_src='python/lang/security/audit/network/http-not-https-connection.yaml#http-not-https-connection')
    # src: python/lang/security/audit/network/disabled-cert-validation.yaml#disabled-cert-validation
    rule('sg-py-config-37', 'CONFIG', 'high', 'python', ['HTTPSConnectionPool', 'PoolManager', 'ProxyManager', 'connection_from_url', 'proxy_from_url'], recv=r'^urllib3$', kind='call', args='all', ctx='(?<![\\w$])cert_reqs[\'\\"]?\\s*[=:]\\s*((?:(NONE|CERT_NONE|CERT_OPTIONAL|ssl\\.CERT_NONE|ssl\\.CERT_OPTIONAL|\\\'NONE\\\'|\\"NONE\\"|\\\'OPTIONAL\\\'|\\"OPTIONAL\\")))', always=True, sg_src='python/lang/security/audit/network/disabled-cert-validation.yaml#disabled-cert-validation')
    # src: python/lang/security/insecure-uuid-version.yaml#insecure-uuid-version
    rule('sg-py-config-38', 'CONFIG', 'medium', 'python', ['uuid1'], recv=r'^uuid$', kind='call', args='all', always=True, sg_src='python/lang/security/insecure-uuid-version.yaml#insecure-uuid-version')
    # src: python/lang/security/audit/conn_recv.yaml#multiprocessing-recv
    rule('sg-py-deser-1', 'DESER', 'medium', 'python', ['recv'], recv=r'(^|[.\\])multiprocessing\.connection\.Client$', kind='call', args='all', require_source=True, sg_src='python/lang/security/audit/conn_recv.yaml#multiprocessing-recv')
    # src: python/lang/security/audit/conn_recv.yaml#multiprocessing-recv
    rule('sg-py-deser-2', 'DESER', 'medium', 'python', ['recv'], recv=r'(^|[.\\])multiprocessing\.connection\.Connection$', kind='call', args='all', require_source=True, sg_src='python/lang/security/audit/conn_recv.yaml#multiprocessing-recv')
    # src: python/lang/security/deserialization/avoid-unsafe-ruamel.yaml#avoid-unsafe-ruamel
    rule('sg-py-deser-3', 'DESER', 'critical', 'python', ['YAML'], recv=r'(^|[.\\])ruamel\.yaml$', kind='call', args='all', ctx='(?<![\\w$])typ[\'\\"]?\\s*[=:]\\s*[\'"`]unsafe[\'"`]', require_source=True, sg_src='python/lang/security/deserialization/avoid-unsafe-ruamel.yaml#avoid-unsafe-ruamel')
    # src: python/lang/security/deserialization/avoid-unsafe-ruamel.yaml#avoid-unsafe-ruamel
    rule('sg-py-deser-4', 'DESER', 'critical', 'python', ['YAML'], recv=r'(^|[.\\])ruamel\.yaml$', kind='call', args='all', ctx='(?<![\\w$])typ[\'\\"]?\\s*[=:]\\s*[\'"`]base[\'"`]', require_source=True, sg_src='python/lang/security/deserialization/avoid-unsafe-ruamel.yaml#avoid-unsafe-ruamel')
    # src: python/lang/security/audit/conn_recv.yaml#multiprocessing-recv
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-py-deser-5', 'DESER', 'medium', 'python', ['recv'], recv=None, kind='call', args='all', require_source=True, sg_src='python/lang/security/audit/conn_recv.yaml#multiprocessing-recv')
    # src: python/django/security/audit/avoid-insecure-deserialization.yaml#avoid-insecure-deserialization
    rule('sg-py-deser-6', 'DESER', 'critical', 'python', ['load_session'], recv=r'^dill$', kind='call', args='all', sg_src='python/django/security/audit/avoid-insecure-deserialization.yaml#avoid-insecure-deserialization')
    # src: python/aws-lambda/security/dynamodb-filter-injection.yaml#dynamodb-filter-injection
    rule('sg-py-nosqli-1', 'NOSQLI', 'critical', 'python', ['scan'], recv=None, kind='call', args='all', require_source=True, sg_src='python/aws-lambda/security/dynamodb-filter-injection.yaml#dynamodb-filter-injection')
    # src: python/pyramid/security/sqlalchemy-sql-injection.yaml#pyramid-sqlalchemy-sql-injection
    rule('sg-py-sqli-1', 'SQLI', 'critical', 'python', ['distinct'], recv='(^|[.\\\\])[\\w$.\\[\\]()\'\\"]+?\\.join\\(.*\\)$', kind='call', args=(0,), concat=True, sg_src='python/pyramid/security/sqlalchemy-sql-injection.yaml#pyramid-sqlalchemy-sql-injection')
    # src: python/sqlalchemy/security/sqlalchemy-sql-injection.yaml#sqlalchemy-sql-injection
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-py-sqli-2', 'SQLI', 'medium', 'python', ['distinct'], recv='(^|[.\\\\])[\\w$.\\[\\]()\'\\"]+?\\.query$', kind='call', args=(0,), concat=True, require_source=True, sg_src='python/sqlalchemy/security/sqlalchemy-sql-injection.yaml#sqlalchemy-sql-injection')
    # src: python/sqlalchemy/security/sqlalchemy-sql-injection.yaml#sqlalchemy-sql-injection
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-py-sqli-3', 'SQLI', 'medium', 'python', ['distinct'], recv='(^|[.\\\\])[\\w$.\\[\\]()\'\\"]+?\\.query\\(.*\\)$', kind='call', args=(0,), concat=True, require_source=True, sg_src='python/sqlalchemy/security/sqlalchemy-sql-injection.yaml#sqlalchemy-sql-injection')
    # src: python/sqlalchemy/security/sqlalchemy-sql-injection.yaml#sqlalchemy-sql-injection
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-py-sqli-4', 'SQLI', 'medium', 'python', ['distinct'], recv='(^|[.\\\\])[\\w$.\\[\\]()\'\\"]+?\\.query\\.join\\(.*\\)$', kind='call', args=(0,), concat=True, require_source=True, sg_src='python/sqlalchemy/security/sqlalchemy-sql-injection.yaml#sqlalchemy-sql-injection')
    # src: python/django/security/audit/custom-expression-as-sql.yaml#custom-expression-as-sql
    rule('sg-py-sqli-5', 'SQLI', 'medium', 'python', ['as_sql'], recv=None, kind='call', args='all', require_source=True, sg_src='python/django/security/audit/custom-expression-as-sql.yaml#custom-expression-as-sql')
    # src: python/lang/security/audit/sqli/asyncpg-sqli.yaml#asyncpg-sqli
    # src: python/lang/security/audit/sqli/pg8000-sqli.yaml#pg8000-sqli
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가), pattern-not-inside
    rule('sg-py-sqli-6', 'SQLI', 'medium', 'python', ['copyfromquery', 'cursor', 'prepare'], recv=None, kind='call', args='all', noctx='^(?=[\\s\\S]*?(?:[\'"][\\s\\S]*?[\'"]\\.format\\(\\s*\\s*\\)))', require_source=True, sg_src='python/lang/security/audit/sqli/asyncpg-sqli.yaml#asyncpg-sqli')
    # src: python/lang/security/audit/sqli/asyncpg-sqli.yaml#asyncpg-sqli
    # src: python/lang/security/audit/sqli/pg8000-sqli.yaml#pg8000-sqli
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가)
    rule('sg-py-sqli-7', 'SQLI', 'medium', 'python', ['copyfromquery', 'cursor', 'prepare'], recv=None, kind='call', args='all', noctx='^(?=[\\s\\S]*?(?:[\'"][\\s\\S]*?[\'"]\\.format\\(\\s*\\s*\\)))', concat=True, require_source=True, sg_src='python/lang/security/audit/sqli/asyncpg-sqli.yaml#asyncpg-sqli')
    # src: python/lang/security/audit/sqli/asyncpg-sqli.yaml#asyncpg-sqli
    # src: python/lang/security/audit/sqli/pg8000-sqli.yaml#pg8000-sqli
    # 근사 변환 (표현 못한 조건): pattern-not(구분 불가)
    rule('sg-py-sqli-8', 'SQLI', 'medium', 'python', ['copyfromquery', 'cursor', 'prepare'], recv=None, kind='call', args='all', ctx='[\'"][\\s\\S]*?[\'"]\\.format\\(\\s*[\\s\\S]*?\\s*\\)', noctx='^(?=[\\s\\S]*?(?:[\'"][\\s\\S]*?[\'"]\\.format\\(\\s*\\s*\\)))', require_source=True, sg_src='python/lang/security/audit/sqli/asyncpg-sqli.yaml#asyncpg-sqli')
    # src: python/pyramid/security/sqlalchemy-sql-injection.yaml#pyramid-sqlalchemy-sql-injection
    rule('sg-py-sqli-9', 'SQLI', 'critical', 'python', ['distinct'], recv=None, kind='call', args=(0,), concat=True, require_source=True, sg_src='python/pyramid/security/sqlalchemy-sql-injection.yaml#pyramid-sqlalchemy-sql-injection')
    # src: python/django/security/injection/tainted-sql-string.yaml#tainted-sql-string
    # src: python/flask/security/injection/tainted-sql-string.yaml#tainted-sql-string
    rule('sg-py-sqli-10', 'SQLI', 'critical', 'python', ['format'], recv='^[rbuf]{0,2}[\'"`][\\s\\S]*?((?i:\\s*(select|delete|insert|create|update|alter|drop)\\b.*))', kind='call', args='all', require_source=True, sg_src='python/django/security/injection/tainted-sql-string.yaml#tainted-sql-string')
    # src: python/aws-lambda/security/tainted-sql-string.yaml#tainted-sql-string
    rule('sg-py-sqli-11', 'SQLI', 'critical', 'python', ['format'], recv='^[rbuf]{0,2}[\'"`][\\s\\S]*?((?i:\\s*(select|delete|insert|create|update|alter|drop)\\b.*=))', kind='call', args='all', noctx=r'(?<![\w$])print\s*\(', require_source=True, sg_src='python/aws-lambda/security/tainted-sql-string.yaml#tainted-sql-string')
    # src: python/sqlalchemy/security/sqlalchemy-sql-injection.yaml#sqlalchemy-sql-injection
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-py-sqli-12', 'SQLI', 'medium', 'python', ['distinct'], recv=r'^query$', kind='call', args=(0,), concat=True, require_source=True, sg_src='python/sqlalchemy/security/sqlalchemy-sql-injection.yaml#sqlalchemy-sql-injection')
    # src: python/django/security/injection/email/xss-html-email-body.yaml#xss-html-email-body
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-py-xss-1', 'XSS', 'medium', 'python', ['EmailMessage'], recv=r'(^|[.\\])django\.core\.mail$', kind='call', args=(0,), require_source=True, sg_src='python/django/security/injection/email/xss-html-email-body.yaml#xss-html-email-body')
    # src: python/django/security/audit/xss/html-safe.yaml#html-safe
    rule('sg-py-xss-2', 'XSS', 'medium', 'python', ['html_safe'], recv=r'(^|[.\\])django\.utils\.html$', kind='call', args='all', require_source=True, sg_src='python/django/security/audit/xss/html-safe.yaml#html-safe')
    # src: python/flask/security/xss/audit/explicit-unescape-with-markup.yaml#explicit-unescape-with-markup
    rule('sg-py-xss-3', 'XSS', 'medium', 'python', ['unescape'], recv=r'(^|[.\\])flask\.Markup$', kind='call', args='all', require_source=True, sg_src='python/flask/security/xss/audit/explicit-unescape-with-markup.yaml#explicit-unescape-with-markup')
    # src: python/flask/security/xss/audit/direct-use-of-jinja2.yaml#direct-use-of-jinja2
    rule('sg-py-xss-4', 'XSS', 'medium', 'python', ['render'], recv=r'(^|[.\\])jinja2\.Template$', kind='call', args='all', require_source=True, sg_src='python/flask/security/xss/audit/direct-use-of-jinja2.yaml#direct-use-of-jinja2')
    # src: python/pyramid/security/direct-use-of-response.yaml#pyramid-direct-use-of-response
    rule('sg-py-xss-5', 'XSS', 'high', 'python', ['text'], recv=r'(^|[.\\])pyramid\.request\.Response$', kind='call', args=(0,), sg_src='python/pyramid/security/direct-use-of-response.yaml#pyramid-direct-use-of-response')
    # src: python/flask/security/xss/audit/explicit-unescape-with-markup.yaml#explicit-unescape-with-markup
    rule('sg-py-xss-6', 'XSS', 'medium', 'python', ['unescape'], recv=None, kind='call', args='all', require_source=True, sg_src='python/flask/security/xss/audit/explicit-unescape-with-markup.yaml#explicit-unescape-with-markup')
    # src: python/django/security/audit/xss/filter-with-is-safe.yaml#filter-with-is-safe
    # 근사 변환 (표현 못한 조건): 여러 문장 패턴(마지막 호출만)
    rule('sg-py-xss-7', 'XSS', 'medium', 'python', ['filter'], recv=r'^register$', kind='call', args='all', ctx='(?<![\\w$])is_safe[\'\\"]?\\s*[=:]\\s*(?<![\\w$])True(?![\\w$])', require_source=True, sg_src='python/django/security/audit/xss/filter-with-is-safe.yaml#filter-with-is-safe')
    # ====================================================================== swift
    # src: swift/lang/crypto/insecure-random.yaml#insecure-random
    rule('sg-swift-config-1', 'CONFIG', 'medium', 'swift', ['arc4random', 'arc4random_buf', 'arc4random_uniform', 'rand', 'random'], recv=r'', kind='call', args='all', always=True, sg_src='swift/lang/crypto/insecure-random.yaml#insecure-random')
    # src: swift/lang/crypto/insecure-random.yaml#insecure-random
    rule('sg-swift-config-2', 'CONFIG', 'medium', 'swift', ['random'], recv=r'^Bool$', kind='call', args='all', always=True, sg_src='swift/lang/crypto/insecure-random.yaml#insecure-random')
    # src: swift/lang/crypto/insecure-random.yaml#insecure-random
    rule('sg-swift-config-3', 'CONFIG', 'medium', 'swift', ['random'], recv=r'^Double$', kind='call', args='all', always=True, sg_src='swift/lang/crypto/insecure-random.yaml#insecure-random')
    # src: swift/lang/crypto/insecure-random.yaml#insecure-random
    rule('sg-swift-config-4', 'CONFIG', 'medium', 'swift', ['random'], recv=r'^Float$', kind='call', args='all', always=True, sg_src='swift/lang/crypto/insecure-random.yaml#insecure-random')
    # src: swift/lang/crypto/insecure-random.yaml#insecure-random
    rule('sg-swift-config-5', 'CONFIG', 'medium', 'swift', ['random'], recv=r'^Int$', kind='call', args='all', always=True, sg_src='swift/lang/crypto/insecure-random.yaml#insecure-random')

    # ====================================================================== sanitizer
    # src: csharp/dotnet/security/audit/ldap-injection.yaml#ldap-injection
    sanitizer('sg-san-cs-1', 'csharp', ['LdapDistinguishedNameEncode', 'LdapFilterEncode'], ['LDAP'], recv=None)
    # src: csharp/lang/security/filesystem/unsafe-path-combine.yaml#unsafe-path-combine
    sanitizer('sg-san-cs-2', 'csharp', ['GetFileName'], ['PATH'], recv=r'^Path$')
    # src: go/lang/security/injection/raw-html-format.yaml#raw-html-format
    sanitizer('sg-san-go-1', 'go', ['EscapeString'], ['XSS'], recv=r'^html$')
    # src: go/aws-lambda/security/tainted-sql-string.yaml#tainted-sql-string
    # src: go/gorm/security/audit/gorm-dangerous-methods-usage.yaml#gorm-dangerous-method-usage
    # src: go/lang/security/injection/tainted-sql-string.yaml#tainted-sql-string
    sanitizer('sg-san-go-2', 'go', ['Atoi'], ['SQLI'], recv=r'^strconv$')
    # src: java/lang/security/audit/xss/no-direct-response-writer.yaml#no-direct-response-writer
    # src: java/spring/security/injection/tainted-html-string.yaml#tainted-html-string
    sanitizer('sg-san-java-1', 'java', ['scan'], ['XSS'], recv=r'(^|\.)AntiSamy$|(?i:^\w*AntiSamy$)')
    # src: java/lang/security/audit/xss/no-direct-response-writer.yaml#no-direct-response-writer
    # src: java/spring/security/injection/tainted-html-string.yaml#tainted-html-string
    sanitizer('sg-san-java-2', 'java', ['sanitize'], ['XSS'], recv=r'(^|\.)PolicyFactory$|(?i:^\w*PolicyFactory$)')
    # src: java/lang/security/audit/xss/no-direct-response-writer.yaml#no-direct-response-writer
    # src: java/spring/security/injection/tainted-html-string.yaml#tainted-html-string
    sanitizer('sg-san-java-3', 'java', ['clean'], ['XSS'], recv=r'^JSoup$')
    # src: javascript/express/security/audit/express-path-join-resolve-traversal.yaml#express-path-join-resolve-traversal
    # src: javascript/lang/security/audit/path-traversal/path-join-resolve-traversal.yaml#path-join-resolve-traversal
    sanitizer('sg-san-js-1', 'js', ['sanitize'], ['PATH'], recv=r'')
    # src: javascript/angular/security/detect-angular-element-methods.yaml#detect-angular-element-methods
    # src: javascript/angular/security/detect-angular-element-taint.yaml#detect-angular-element-taint
    sanitizer('sg-san-js-2', 'js', ['sanitize'], ['XSS'], recv=r'^DOMPurify$')
    # src: javascript/browser/security/raw-html-concat.yaml#raw-html-concat
    # src: javascript/express/security/audit/xss/direct-response-write.yaml#direct-response-write
    # src: typescript/angular/security/audit/angular-domsanitizer.yaml#angular-bypasssecuritytrust
    # src: typescript/react/security/audit/react-dangerouslysetinnerhtml.yaml#react-dangerouslysetinnerhtml
    sanitizer('sg-san-js-3', 'js', ['sanitize'], ['XSS'], recv=r'^dompurify$')
    # src: typescript/angular/security/audit/angular-domsanitizer.yaml#angular-bypasssecuritytrust
    sanitizer('sg-san-js-4', 'js', ['sanitize'], ['XSS'], recv=r'^sanitizer$')
    # src: typescript/mcp/security/mcp-command-injection-typescript.yaml#mcp-command-injection-typescript
    sanitizer('sg-san-js-5', 'js', ['parse'], ['CMDI'], recv=r'^z$')
    # src: typescript/mcp/security/mcp-ssrf-typescript.yaml#mcp-ssrf-typescript
    sanitizer('sg-san-js-6', 'js', ['parse'], ['SSRF'], recv=r'^z$')
    # src: typescript/mcp/security/mcp-command-injection-typescript.yaml#mcp-command-injection-typescript
    sanitizer('sg-san-js-7', 'js', ['parse'], ['CMDI'], recv=r'^zod$')
    # src: typescript/mcp/security/mcp-ssrf-typescript.yaml#mcp-ssrf-typescript
    sanitizer('sg-san-js-8', 'js', ['parse'], ['SSRF'], recv=r'^zod$')
    # src: php/lang/security/tainted-exec.yaml#tainted-exec
    sanitizer('sg-san-php-1', 'php', ['escapeshellarg'], ['CODE'], recv=r'')
    # src: php/lang/security/injection/tainted-session.yaml#tainted-session
    sanitizer('sg-san-php-2', 'php', ['filter_input', 'filter_var'], ['CONFIG'], recv=r'')
    # src: php/lang/security/injection/echoed-request.yaml#echoed-request
    # src: php/lang/security/injection/printed-request.yaml#printed-request
    # src: php/lang/security/injection/trigger-error.yaml#trigger-error
    sanitizer('sg-san-php-3', 'php', ['escapeHtml', 'escapeHtmlAttr', 'twig_escape_filter'], ['XSS'], recv=r'')
    # src: php/lang/security/injection/echoed-request.yaml#echoed-request
    # src: php/lang/security/injection/printed-request.yaml#printed-request
    # src: php/lang/security/injection/trigger-error.yaml#trigger-error
    sanitizer('sg-san-php-4', 'php', ['escape'], ['XSS'], recv=r'^Html$')
    # src: php/lang/security/injection/echoed-request.yaml#echoed-request
    # src: php/lang/security/injection/printed-request.yaml#printed-request
    # src: php/lang/security/injection/trigger-error.yaml#trigger-error
    sanitizer('sg-san-php-5', 'php', ['filter'], ['XSS'], recv=r'^Xss$')
    # src: python/django/security/injection/raw-html-format.yaml#raw-html-format
    sanitizer('sg-san-py-1', 'python', ['escape'], ['XSS'], recv=r'(^|[.\\])django\.utils\.html$')
    # src: python/flask/security/injection/raw-html-concat.yaml#raw-html-format
    sanitizer('sg-san-py-2', 'python', ['escape'], ['XSS'], recv=r'^flask$')
    # src: python/flask/security/injection/raw-html-concat.yaml#raw-html-format
    sanitizer('sg-san-py-3', 'python', ['escape'], ['XSS'], recv=r'^jinja2$')
    # src: python/aws-lambda/security/dangerous-subprocess-use.yaml#dangerous-subprocess-use
    sanitizer('sg-san-py-4', 'python', ['quote'], ['CMDI'], recv=r'^pipes$')
    # src: python/aws-lambda/security/dangerous-subprocess-use.yaml#dangerous-subprocess-use
    # src: python/lang/security/audit/dangerous-subprocess-use-tainted-env-args.yaml#dangerous-subprocess-use-tainted-env-args
    sanitizer('sg-san-py-5', 'python', ['quote'], ['CMDI'], recv=r'^shlex$')
