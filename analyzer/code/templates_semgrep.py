"""Semgrep 공개 룰셋에서 변환한 라인 정규식 규칙 (templates.py SRC_RULES 와 같은 튜플 모양).

원본: https://github.com/semgrep/semgrep-rules @ a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2
생성: scratchpad/scripts/semgrep_import.py
SRC_RULES_EXTRA: .js/.ts/.py/.json/.yml/.rb 줄 단위 (Ruby sink, 비밀값 정규식, YAML(k8s/compose) 설정 키)
TEMPLATE_RULES_EXTRA: 템플릿 파일(.html/.pug/.ejs/.mustache/.vue/.jsp/.j2 ...) 줄 단위 (TEMPLATE_RULES 와 같은 모양, 선택)
주의: Ruby 'sink' 규칙은 파서가 없어 '같은 줄에 params/request/cookies 가 있음' 으로 근사.
"""
import re

SRC_RULES_EXTRA = [
    # src: javascript/lang/security/detect-insecure-websocket.yaml#detect-insecure-websocket
    ({'.cjs', '.js', '.mjs', '.ts'}, 'CONFIG', 'sg-js-config-1', re.compile(r'\bws:\/\/'),
     '[semgrep] Insecure WebSocket Detected. WebSocket Secure (wss) should be used for all WebSocket connections.'),
    # src: javascript/playwright/security/audit/playwright-exposed-chrome-devtools.yaml#playwright-exposed-chrome-devtools
    ({'.cjs', '.js', '.mjs', '.ts'}, 'CODE', 'sg-js-code-1', re.compile(r'--remote-debugging-address'),
     '[semgrep] Remote debugging protocol does not perform any authentication, so exposing it too widely can be a security risk.'),
    # src: javascript/playwright/security/audit/playwright-exposed-chrome-devtools.yaml#playwright-exposed-chrome-devtools
    ({'.cjs', '.js', '.mjs', '.ts'}, 'CODE', 'sg-js-code-2', re.compile(r'--remote-debugging-port'),
     '[semgrep] Remote debugging protocol does not perform any authentication, so exposing it too widely can be a security risk.'),
    # src: javascript/playwright/security/audit/playwright-exposed-chrome-devtools.yaml#playwright-exposed-chrome-devtools
    ({'.cjs', '.js', '.mjs', '.ts'}, 'CODE', 'sg-js-code-3', re.compile(r'--remote-debugging-socket-name'),
     '[semgrep] Remote debugging protocol does not perform any authentication, so exposing it too widely can be a security risk.'),
    # src: javascript/playwright/security/audit/playwright-exposed-chrome-devtools.yaml#playwright-exposed-chrome-devtools
    ({'.cjs', '.js', '.mjs', '.ts'}, 'CODE', 'sg-js-code-4', re.compile(r'--remote-debugging-targets'),
     '[semgrep] Remote debugging protocol does not perform any authentication, so exposing it too widely can be a security risk.'),
    # src: python/lang/security/audit/system-wildcard-detected.yaml#system-wildcard-detected
    ({'.py'}, 'CONFIG', 'sg-py-config-1', re.compile(r"(?:os\.system|os\.popen|subprocess\.(?:run|call|Popen|check_output|check_call))\(\s?f?['\"]"
                                                           r"(?:tar|chmod|chown|rsync)(?: [^\s*]{1,40}){0,4} [^\s*]{0,40}\*"),
     '[semgrep] Detected use of the wildcard character in a system call that spawns a shell. This subjects the wildcard to normal shell expansion, which can'),
    # src: ruby/aws-lambda/security/activerecord-sqli.yaml#activerecord-sqli
    ({'.rb'}, 'SQLI', 'sg-rb-sqli-1', re.compile(r'ActiveRecord::Base\.connection\s*(\.|::)\s*execute(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Detected SQL statement that is tainted by `event` object. This could lead to SQL injection if the variable is user-controlled and not proper (같은 줄 요청 값)'),
    # src: ruby/aws-lambda/security/activerecord-sqli.yaml#activerecord-sqli
    ({'.rb'}, 'SQLI', 'sg-rb-sqli-2', re.compile(r'\.(?<=[\w@$:\])]\.)\s*find_by_sql(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Detected SQL statement that is tainted by `event` object. This could lead to SQL injection if the variable is user-controlled and not proper (같은 줄 요청 값)'),
    # src: ruby/aws-lambda/security/activerecord-sqli.yaml#activerecord-sqli
    ({'.rb'}, 'SQLI', 'sg-rb-sqli-3', re.compile(r'\.(?<=[\w@$:\])]\.)\s*select_all(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Detected SQL statement that is tainted by `event` object. This could lead to SQL injection if the variable is user-controlled and not proper (같은 줄 요청 값)'),
    # src: ruby/aws-lambda/security/mysql2-sqli.yaml#mysql2-sqli
    ({'.rb'}, 'SQLI', 'sg-rb-sqli-4', re.compile(r'\.(?<=[\w@$:\])]\.)\s*query(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Detected SQL statement that is tainted by `event` object. This could lead to SQL injection if the variable is user-controlled and not proper (같은 줄 요청 값)'),
    # src: ruby/aws-lambda/security/mysql2-sqli.yaml#mysql2-sqli
    ({'.rb'}, 'SQLI', 'sg-rb-sqli-5', re.compile(r'\.(?<=[\w@$:\])]\.)\s*prepare(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Detected SQL statement that is tainted by `event` object. This could lead to SQL injection if the variable is user-controlled and not proper (같은 줄 요청 값)'),
    # src: ruby/aws-lambda/security/pg-sqli.yaml#pg-sqli
    ({'.rb'}, 'SQLI', 'sg-rb-sqli-6', re.compile(r'\.(?<=[\w@$:\])]\.)\s*exec(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Detected SQL statement that is tainted by `event` object. This could lead to SQL injection if the variable is user-controlled and not proper (같은 줄 요청 값)'),
    # src: ruby/aws-lambda/security/pg-sqli.yaml#pg-sqli
    ({'.rb'}, 'SQLI', 'sg-rb-sqli-7', re.compile(r'\.(?<=[\w@$:\])]\.)\s*exec_params(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Detected SQL statement that is tainted by `event` object. This could lead to SQL injection if the variable is user-controlled and not proper (같은 줄 요청 값)'),
    # src: ruby/aws-lambda/security/pg-sqli.yaml#pg-sqli
    ({'.rb'}, 'SQLI', 'sg-rb-sqli-8', re.compile(r'\.(?<=[\w@$:\])]\.)\s*exec_prepared(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Detected SQL statement that is tainted by `event` object. This could lead to SQL injection if the variable is user-controlled and not proper (같은 줄 요청 값)'),
    # src: ruby/aws-lambda/security/pg-sqli.yaml#pg-sqli
    ({'.rb'}, 'SQLI', 'sg-rb-sqli-9', re.compile(r'\.(?<=[\w@$:\])]\.)\s*async_exec(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Detected SQL statement that is tainted by `event` object. This could lead to SQL injection if the variable is user-controlled and not proper (같은 줄 요청 값)'),
    # src: ruby/aws-lambda/security/pg-sqli.yaml#pg-sqli
    ({'.rb'}, 'SQLI', 'sg-rb-sqli-10', re.compile(r'\.(?<=[\w@$:\])]\.)\s*async_exec_params(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Detected SQL statement that is tainted by `event` object. This could lead to SQL injection if the variable is user-controlled and not proper (같은 줄 요청 값)'),
    # src: ruby/aws-lambda/security/pg-sqli.yaml#pg-sqli
    ({'.rb'}, 'SQLI', 'sg-rb-sqli-11', re.compile(r'\.(?<=[\w@$:\])]\.)\s*async_exec_prepared(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Detected SQL statement that is tainted by `event` object. This could lead to SQL injection if the variable is user-controlled and not proper (같은 줄 요청 값)'),
    # src: ruby/aws-lambda/security/sequel-sqli.yaml#sequel-sqli
    ({'.rb'}, 'SQLI', 'sg-rb-sqli-12', re.compile(r'DB\s*(\.|::)\s*run(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Detected SQL statement that is tainted by `event` object. This could lead to SQL injection if the variable is user-controlled and not proper (같은 줄 요청 값)'),
    # src: ruby/aws-lambda/security/tainted-deserialization.yaml#tainted-deserialization
    ({'.rb'}, 'DESER', 'sg-rb-deser-1', re.compile(r'Marshal\s*(\.|::)\s*restore(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Deserialization of a string tainted by `event` object found. Objects in Ruby can be serialized into strings, then later loaded from strings. (같은 줄 요청 값)'),
    # src: ruby/aws-lambda/security/tainted-sql-string.yaml#tainted-sql-string
    ({'.rb'}, 'SQLI', 'sg-rb-sqli-13', re.compile(r'Kernel\s*(\.|::)\s*sprintf(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Detected user input used to manually construct a SQL string. This is usually bad practice because manual construction could accidentally res (같은 줄 요청 값)'),
    # src: ruby/jwt/security/audit/jwt-decode-without-verify.yaml#ruby-jwt-decode-without-verify
    ({'.rb'}, 'AUTH', 'sg-rb-auth-1', re.compile(r'JWT\s*(\.|::)\s*decode(?![\w?!])\s*\(?(?=.*?(?:(?<![\w$])false(?![\w$])))'),
     "[semgrep] Detected the decoding of a JWT token without a verify step. JWT tokens must be verified before use, otherwise the token's integrity is unkno"),
    # src: ruby/jwt/security/audit/jwt-exposed-data.yaml#ruby-jwt-exposed-data
    ({'.rb'}, 'AUTH', 'sg-rb-auth-2', re.compile(r'JWT\s*(\.|::)\s*encode(?![\w?!])\s*\(?'),
     '[semgrep] The object is passed strictly to jsonwebtoken.sign(...) Make sure that sensitive information is not exposed through JWT token payload.'),
    # src: ruby/jwt/security/jwt-hardcode.yaml#ruby-jwt-hardcoded-secret
    ({'.rb'}, 'AUTH', 'sg-rb-auth-3', re.compile(r'JWT\s*(\.|::)\s*decode(?![\w?!])\s*\(?'),
     '[semgrep] Hardcoded JWT secret or private key is used. This is a Insufficiently Protected Credentials weakness: https://cwe.mitre.org/data/definitions'),
    # src: ruby/jwt/security/jwt-hardcode.yaml#ruby-jwt-hardcoded-secret
    ({'.rb'}, 'AUTH', 'sg-rb-auth-4', re.compile(r'JWT\s*(\.|::)\s*encode(?![\w?!])\s*\(?(?=.*?(?:(?<![\w$])nil(?![\w$])))'),
     '[semgrep] Hardcoded JWT secret or private key is used. This is a Insufficiently Protected Credentials weakness: https://cwe.mitre.org/data/definitions'),
    # src: ruby/jwt/security/jwt-hardcode.yaml#ruby-jwt-hardcoded-secret
    ({'.rb'}, 'AUTH', 'sg-rb-auth-5', re.compile(r'JWT\s*(\.|::)\s*decode(?![\w?!])\s*\(?(?=.*?(?:(?<![\w$])nil(?![\w$])))'),
     '[semgrep] Hardcoded JWT secret or private key is used. This is a Insufficiently Protected Credentials weakness: https://cwe.mitre.org/data/definitions'),
    # src: ruby/jwt/security/jwt-none-alg.yaml#ruby-jwt-none-alg
    ({'.rb'}, 'AUTH', 'sg-rb-auth-6', re.compile('JWT\\s*(\\.|::)\\s*encode(?![\\w?!])\\s*\\(?(?=.*?(?:[\'"`]none[\'"`]))'),
     "[semgrep] Detected use of the 'none' algorithm in a JWT token. The 'none' algorithm assumes the integrity of the token has already been verified. This"),
    # src: ruby/lang/security/audit/sha224-hash.yaml#sha224-hash
    ({'.rb'}, 'CONFIG', 'sg-rb-config-1', re.compile(r'SHA3::Digest\s*(\.|::)\s*SHA224(?![\w?!])\s*\(?'),
     '[semgrep] This code uses a 224-bit hash function, which is deprecated or disallowed in some security policies. Consider updating to a stronger hash fu'),
    # src: ruby/lang/security/audit/sha224-hash.yaml#sha224-hash
    ({'.rb'}, 'CONFIG', 'sg-rb-config-2', re.compile('OpenSSL::HMAC\\s*(\\.|::)\\s*hexdigest(?![\\w?!])\\s*\\(?(?=.*?(?:[\'"`][^\'"`\\n]*?((?:.*224))))'),
     '[semgrep] This code uses a 224-bit hash function, which is deprecated or disallowed in some security policies. Consider updating to a stronger hash fu'),
    # src: ruby/lang/security/audit/sha224-hash.yaml#sha224-hash
    ({'.rb'}, 'CONFIG', 'sg-rb-config-3', re.compile('OpenSSL::HMAC\\s*(\\.|::)\\s*digest(?![\\w?!])\\s*\\(?(?=.*?(?:[\'"`][^\'"`\\n]*?((?:.*224))))'),
     '[semgrep] This code uses a 224-bit hash function, which is deprecated or disallowed in some security policies. Consider updating to a stronger hash fu'),
    # src: ruby/lang/security/audit/sha224-hash.yaml#sha224-hash
    ({'.rb'}, 'CONFIG', 'sg-rb-config-4', re.compile('OpenSSL::HMAC\\s*(\\.|::)\\s*new(?![\\w?!])\\s*\\(?(?=.*?(?:[\'"`][^\'"`\\n]*?((?:.*224))))'),
     '[semgrep] This code uses a 224-bit hash function, which is deprecated or disallowed in some security policies. Consider updating to a stronger hash fu'),
    # src: ruby/lang/security/audit/sha224-hash.yaml#sha224-hash
    ({'.rb'}, 'CONFIG', 'sg-rb-config-5', re.compile('OpenSSL::Digest\\s*(\\.|::)\\s*digest(?![\\w?!])\\s*\\(?(?=.*?(?:[\'"`][^\'"`\\n]*?((?:.*224))))'),
     '[semgrep] This code uses a 224-bit hash function, which is deprecated or disallowed in some security policies. Consider updating to a stronger hash fu'),
    # src: ruby/lang/security/audit/sha224-hash.yaml#sha224-hash
    ({'.rb'}, 'CONFIG', 'sg-rb-config-6', re.compile('OpenSSL::Digest\\s*(\\.|::)\\s*new(?![\\w?!])\\s*\\(?(?=.*?(?:[\'"`][^\'"`\\n]*?((?:.*224))))'),
     '[semgrep] This code uses a 224-bit hash function, which is deprecated or disallowed in some security policies. Consider updating to a stronger hash fu'),
    # src: ruby/lang/security/bad-deserialization-env.yaml#bad-deserialization-env
    ({'.rb'}, 'DESER', 'sg-rb-deser-2', re.compile(r'CSV\s*(\.|::)\s*load(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Checks for unsafe deserialization. Objects in Ruby can be serialized into strings, then later loaded from strings. However, uses of load and (같은 줄 요청 값)'),
    # src: ruby/lang/security/bad-deserialization-env.yaml#bad-deserialization-env
    ({'.rb'}, 'DESER', 'sg-rb-deser-3', re.compile(r'Marshal\s*(\.|::)\s*load(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Checks for unsafe deserialization. Objects in Ruby can be serialized into strings, then later loaded from strings. However, uses of load and (같은 줄 요청 값)'),
    # src: ruby/lang/security/bad-deserialization-env.yaml#bad-deserialization-env
    ({'.rb'}, 'DESER', 'sg-rb-deser-4', re.compile(r'Oj\s*(\.|::)\s*object_load(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Checks for unsafe deserialization. Objects in Ruby can be serialized into strings, then later loaded from strings. However, uses of load and (같은 줄 요청 값)'),
    # src: ruby/lang/security/bad-deserialization-env.yaml#bad-deserialization-env
    ({'.rb'}, 'DESER', 'sg-rb-deser-5', re.compile(r'Oj\s*(\.|::)\s*load(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Checks for unsafe deserialization. Objects in Ruby can be serialized into strings, then later loaded from strings. However, uses of load and (같은 줄 요청 값)'),
    # src: ruby/lang/security/bad-deserialization-yaml.yaml#bad-deserialization-yaml
    ({'.rb'}, 'DESER', 'sg-rb-deser-6', re.compile(r'YAML\s*(\.|::)\s*load(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Unsafe deserialization from YAML. Objects in Ruby can be serialized into strings, then later loaded from strings. However, uses of load and  (같은 줄 요청 값)'),
    # src: ruby/lang/security/cookie-serialization.yaml#cookie-serialization
    ({'.rb'}, 'CODE', 'sg-rb-code-1', re.compile(r'Rails\.application\.config\.action_dispatch\s*(\.|::)\s*=cookies_serializer(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Checks if code allows cookies to be deserialized using Marshal. If the attacker can craft a valid cookie, this could lead to remote code exe (같은 줄 요청 값)'),
    # src: ruby/lang/security/dangerous-open.yaml#dangerous-open
    ({'.rb'}, 'CODE', 'sg-rb-code-2', re.compile(r'(?<![\w.:@$])open(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     "[semgrep] Detected non-static command inside 'open'. Audit the input to 'open'. If unverified user data can reach this call site, this is a code injec (같은 줄 요청 값)"),
    # src: ruby/lang/security/dangerous-open3-pipeline.yaml#dangerous-open3-pipeline
    ({'.rb'}, 'CODE', 'sg-rb-code-3', re.compile(r'Open3\s*(\.|::)\s*(?:pipeline|pipeline_r|pipeline_rw|pipeline_start|pipeline_w)(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     "[semgrep] Detected non-static command inside $PIPE. Audit the input to '$PIPE'. If unverified user data can reach this call site, this is a code injec (같은 줄 요청 값)"),
    # src: ruby/lang/security/file-disclosure.yaml#file-disclosure
    ({'.rb'}, 'PATH', 'sg-rb-path-1', re.compile(r'config\s*(\.|::)\s*=serve_static_assets(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     "[semgrep] Special requests can determine whether a file exists on a filesystem that's outside the Rails app's root directory. To fix this, set config. (같은 줄 요청 값)"),
    # src: ruby/lang/security/force-ssl-false.yaml#force-ssl-false
    ({'.rb'}, 'CONFIG', 'sg-rb-config-7', re.compile(r'config\s*(\.|::)\s*=force_ssl(?![\w?!])\s*\(?(?=.*?(?:(^|[(,])\s*false\s*($|[,)])))'),
     '[semgrep] Checks for configuration setting of force_ssl to false. Force_ssl forces usage of HTTPS, which could lead to network interception of unencry'),
    # src: ruby/lang/security/hardcoded-secret-rsa-passphrase.yaml#hardcoded-secret-rsa-passphrase
    ({'.rb'}, 'CONFIG', 'sg-rb-config-8', re.compile(r'OpenSSL::PKey::RSA\s*(\.|::)\s*new(?![\w?!])\s*\(?'),
     '[semgrep] Found the use of an hardcoded passphrase for RSA. The passphrase can be easily discovered, and therefore should not be stored in source-code'),
    # src: ruby/lang/security/hardcoded-secret-rsa-passphrase.yaml#hardcoded-secret-rsa-passphrase
    ({'.rb'}, 'CONFIG', 'sg-rb-config-9', re.compile(r'\.(?<=[\w@$:\])]\.)\s*to_pem(?![\w?!])\s*\(?'),
     '[semgrep] Found the use of an hardcoded passphrase for RSA. The passphrase can be easily discovered, and therefore should not be stored in source-code'),
    # src: ruby/lang/security/hardcoded-secret-rsa-passphrase.yaml#hardcoded-secret-rsa-passphrase
    ({'.rb'}, 'CONFIG', 'sg-rb-config-10', re.compile(r'\.(?<=[\w@$:\])]\.)\s*export(?![\w?!])\s*\(?'),
     '[semgrep] Found the use of an hardcoded passphrase for RSA. The passphrase can be easily discovered, and therefore should not be stored in source-code'),
    # src: ruby/lang/security/insufficient-rsa-key-size.yaml#insufficient-rsa-key-size
    ({'.rb'}, 'CONFIG', 'sg-rb-config-11', re.compile(r'OpenSSL::PKey::RSA\s*(\.|::)\s*generate(?![\w?!])\s*\(?'),
     '[semgrep] The RSA key size $SIZE is insufficent by NIST standards. It is recommended to use a key length of 2048 or higher.'),
    # src: ruby/lang/security/json-entity-escape.yaml#json-entity-escape
    ({'.rb'}, 'XSS', 'sg-rb-xss-1', re.compile(r'ActiveSupport\s*(\.|::)\s*=escape_html_entities_in_json(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Checks if HTML escaping is globally disabled for JSON output. This could lead to XSS. (같은 줄 요청 값)'),
    # src: ruby/lang/security/json-entity-escape.yaml#json-entity-escape
    ({'.rb'}, 'XSS', 'sg-rb-xss-2', re.compile(r'config\.active_support\s*(\.|::)\s*=escape_html_entities_in_json(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Checks if HTML escaping is globally disabled for JSON output. This could lead to XSS. (같은 줄 요청 값)'),
    # src: ruby/lang/security/no-eval.yaml#ruby-eval
    ({'.rb'}, 'CODE', 'sg-rb-code-4', re.compile(r'\.(?<=[\w@$:\])]\.)\s*eval(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Use of eval with user-controllable input detected. This can lead to attackers running arbitrary code. Ensure external data does not reach he (같은 줄 요청 값)'),
    # src: ruby/lang/security/no-eval.yaml#ruby-eval
    ({'.rb'}, 'CODE', 'sg-rb-code-5', re.compile(r'\.(?<=[\w@$:\])]\.)\s*class_eval(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Use of eval with user-controllable input detected. This can lead to attackers running arbitrary code. Ensure external data does not reach he (같은 줄 요청 값)'),
    # src: ruby/lang/security/no-eval.yaml#ruby-eval
    ({'.rb'}, 'CODE', 'sg-rb-code-6', re.compile(r'\.(?<=[\w@$:\])]\.)\s*instance_eval(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Use of eval with user-controllable input detected. This can lead to attackers running arbitrary code. Ensure external data does not reach he (같은 줄 요청 값)'),
    # src: ruby/lang/security/no-eval.yaml#ruby-eval
    ({'.rb'}, 'CODE', 'sg-rb-code-7', re.compile(r'\.(?<=[\w@$:\])]\.)\s*module_eval(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Use of eval with user-controllable input detected. This can lead to attackers running arbitrary code. Ensure external data does not reach he (같은 줄 요청 값)'),
    # src: ruby/lang/security/no-eval.yaml#ruby-eval
    ({'.rb'}, 'CODE', 'sg-rb-code-8', re.compile(r'(?<![\w.:@$])eval(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Use of eval with user-controllable input detected. This can lead to attackers running arbitrary code. Ensure external data does not reach he (같은 줄 요청 값)'),
    # src: ruby/lang/security/no-eval.yaml#ruby-eval
    ({'.rb'}, 'CODE', 'sg-rb-code-9', re.compile(r'(?<![\w.:@$])class_eval(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Use of eval with user-controllable input detected. This can lead to attackers running arbitrary code. Ensure external data does not reach he (같은 줄 요청 값)'),
    # src: ruby/lang/security/no-eval.yaml#ruby-eval
    ({'.rb'}, 'CODE', 'sg-rb-code-10', re.compile(r'(?<![\w.:@$])module_eval(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Use of eval with user-controllable input detected. This can lead to attackers running arbitrary code. Ensure external data does not reach he (같은 줄 요청 값)'),
    # src: ruby/lang/security/no-eval.yaml#ruby-eval
    ({'.rb'}, 'CODE', 'sg-rb-code-11', re.compile(r'(?<![\w.:@$])instance_eval(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Use of eval with user-controllable input detected. This can lead to attackers running arbitrary code. Ensure external data does not reach he (같은 줄 요청 값)'),
    # src: ruby/lang/security/no-send.yaml#bad-send
    ({'.rb'}, 'CODE', 'sg-rb-code-12', re.compile(r'\.(?<=[\w@$:\])]\.)\s*send(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Checks for unsafe use of Object#send, try, __send__, and public_send. These only account for unsafe use of a method, not target. This can le (같은 줄 요청 값)'),
    # src: ruby/lang/security/no-send.yaml#bad-send
    ({'.rb'}, 'CODE', 'sg-rb-code-13', re.compile(r'\.(?<=[\w@$:\])]\.)\s*try(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Checks for unsafe use of Object#send, try, __send__, and public_send. These only account for unsafe use of a method, not target. This can le (같은 줄 요청 값)'),
    # src: ruby/lang/security/no-send.yaml#bad-send
    ({'.rb'}, 'CODE', 'sg-rb-code-14', re.compile(r'\.(?<=[\w@$:\])]\.)\s*__send__(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Checks for unsafe use of Object#send, try, __send__, and public_send. These only account for unsafe use of a method, not target. This can le (같은 줄 요청 값)'),
    # src: ruby/lang/security/no-send.yaml#bad-send
    ({'.rb'}, 'CODE', 'sg-rb-code-15', re.compile(r'\.(?<=[\w@$:\])]\.)\s*public_send(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Checks for unsafe use of Object#send, try, __send__, and public_send. These only account for unsafe use of a method, not target. This can le (같은 줄 요청 값)'),
    # src: ruby/rails/security/audit/avoid-logging-everything.yaml#avoid-logging-everything
    ({'.rb'}, 'CONFIG', 'sg-rb-config-12', re.compile(r'Rails\.logger\s*(\.|::)\s*(?:error|fatal|info|unknown|warn)(?![\w?!])\s*\(?'),
     '[semgrep] Avoid logging `params` and `params.inspect` as this bypasses Rails filter_parameters and may inadvertently log sensitive data. Instead, refe'),
    # src: ruby/rails/security/audit/avoid-logging-everything.yaml#avoid-logging-everything
    ({'.rb'}, 'CONFIG', 'sg-rb-config-13', re.compile('Rails\\.logger\\s*(\\.|::)\\s*(?:error|fatal|info|unknown|warn)(?![\\w?!])\\s*\\(?(?=.*?(?:[\'"`][^\'\\"`]*\\#\\{params\\}[^\'\\"`]*[\'"`]))'),
     '[semgrep] Avoid logging `params` and `params.inspect` as this bypasses Rails filter_parameters and may inadvertently log sensitive data. Instead, refe'),
    # src: ruby/rails/security/audit/avoid-logging-everything.yaml#avoid-logging-everything
    ({'.rb'}, 'CONFIG', 'sg-rb-config-14', re.compile(r'Rails\.logger\s*(\.|::)\s*(?:error|fatal|info|unknown|warn)(?![\w?!])\s*\(?(?=.*?(?:params\.inspect))'),
     '[semgrep] Avoid logging `params` and `params.inspect` as this bypasses Rails filter_parameters and may inadvertently log sensitive data. Instead, refe'),
    # src: ruby/rails/security/audit/avoid-logging-everything.yaml#avoid-logging-everything
    ({'.rb'}, 'CONFIG', 'sg-rb-config-15', re.compile('Rails\\.logger\\s*(\\.|::)\\s*(?:error|fatal|info|unknown|warn)(?![\\w?!])\\s*\\(?(?=.*?(?:[\'"`][^\'\\"`]*\\#\\{params\\.inspect\\}[^\'\\"`]*[\'"`]))'),
     '[semgrep] Avoid logging `params` and `params.inspect` as this bypasses Rails filter_parameters and may inadvertently log sensitive data. Instead, refe'),
    # src: ruby/rails/security/audit/avoid-tainted-http-request.yaml#avoid-tainted-http-request
    ({'.rb'}, 'SSRF', 'sg-rb-ssrf-1', re.compile(r'\.(?<=[\w@$:\])]\.)\s*new(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Using user input when accessing files is potentially dangerous. A malicious actor could use this to modify or access files they have no righ (같은 줄 요청 값)'),
    # src: ruby/rails/security/audit/detailed-exceptions.yaml#detailed-exceptions
    ({'.rb'}, 'CONFIG', 'sg-rb-config-16', re.compile(r'config\s*(\.|::)\s*=consider_all_requests_local(?![\w?!])\s*\(?(?=.*?(?:(^|[(,])\s*true\s*($|[,)])))'),
     '[semgrep] Found that the setting for providing detailed exception reports in Rails is set to true. This can lead to information exposure, where sensit'),
    # src: ruby/rails/security/audit/sqli/ruby-pg-sqli.yaml#ruby-pg-sqli
    ({'.rb'}, 'SQLI', 'sg-rb-sqli-14', re.compile(r'\.(?<=[\w@$:\])]\.)\s*(?:exec|exec_params)(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Detected string concatenation with a non-literal variable in a pg Ruby SQL statement. This could lead to SQL injection if the variable is us (같은 줄 요청 값)'),
    # src: ruby/rails/security/audit/xss/avoid-content-tag.yaml#avoid-content-tag
    ({'.rb'}, 'XSS', 'sg-rb-xss-3', re.compile(r'(?<![\w.:@$])content_tag(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     "[semgrep] 'content_tag()' bypasses HTML escaping for some portion of the content. If external data can reach here, this exposes your application to cr (같은 줄 요청 값)"),
    # src: ruby/rails/security/audit/xss/avoid-link-to.yaml#avoid-link-to
    ({'.rb'}, 'XSS', 'sg-rb-xss-4', re.compile(r'(?<![\w.:@$])link_to(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] This code includes user input in `link_to`. In Rails 2.x, the body of `link_to` is not escaped. This means that user input which reaches the (같은 줄 요청 값)'),
    # src: ruby/rails/security/audit/xss/avoid-raw.yaml#avoid-raw
    ({'.rb'}, 'XSS', 'sg-rb-xss-5', re.compile(r'(?<![\w.:@$])raw(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     "[semgrep] 'raw()' bypasses HTML escaping. If external data can reach here, this exposes your application to cross-site scripting (XSS) attacks. If you (같은 줄 요청 값)"),
    # src: ruby/rails/security/audit/xss/avoid-redirect.yaml#avoid-redirect
    ({'.rb'}, 'REDIRECT', 'sg-rb-redirect-1', re.compile(r'(?<![\w.:@$])redirect_to(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] When a redirect uses user input, a malicious user can spoof a website under a trusted URL or access restricted parts of a site. When using u (같은 줄 요청 값)'),
    # src: ruby/rails/security/audit/xss/avoid-render-dynamic-path.yaml#avoid-render-dynamic-path
    ({'.rb'}, 'PATH', 'sg-rb-path-2', re.compile(r'(?<![\w.:@$])render(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     "[semgrep] Avoid rendering user input. It may be possible for a malicious user to input a path that lets them access a template they shouldn't. To prev (같은 줄 요청 값)"),
    # src: ruby/rails/security/audit/xss/manual-template-creation.yaml#manual-template-creation
    ({'.rb'}, 'XSS', 'sg-rb-xss-6', re.compile(r'ERB\s*(\.|::)\s*new(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Detected manual creation of an ERB template. Manual creation of templates may expose your application to server-side template injection (SST (같은 줄 요청 값)'),
    # src: ruby/rails/security/audit/xxe/xml-external-entities-enabled.yaml#xml-external-entities-enabled
    ({'.rb'}, 'XXE', 'sg-rb-xxe-1', re.compile(r'XML\s*(\.|::)\s*=default_substitute_entities(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] This application is explicitly enabling external entities enabling an attacker to inject malicious XML to exploit an XML External Entities ( (같은 줄 요청 값)'),
    # src: ruby/rails/security/brakeman/check-unsafe-reflection-methods.yaml#check-unsafe-reflection-methods
    ({'.rb'}, 'CODE', 'sg-rb-code-16', re.compile(r'\.(?<=[\w@$:\])]\.)\s*method(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Found user-controllable input to a reflection method. This may allow a user to alter program behavior and potentially execute arbitrary inst (같은 줄 요청 값)'),
    # src: ruby/rails/security/brakeman/check-unsafe-reflection-methods.yaml#check-unsafe-reflection-methods
    ({'.rb'}, 'CODE', 'sg-rb-code-17', re.compile(r'\.(?<=[\w@$:\])]\.)\s*tap(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Found user-controllable input to a reflection method. This may allow a user to alter program behavior and potentially execute arbitrary inst (같은 줄 요청 값)'),
    # src: ruby/rails/security/brakeman/check-unscoped-find.yaml#check-unscoped-find
    ({'.rb'}, 'AUTH', 'sg-rb-auth-7', re.compile(r'^(?!.*\bcurrent_(?:user|account|tenant|org\w*)\b).*?(?:\.(?<=[\w@$:\])]\.)\s*find(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[)))'),
     '[semgrep] Found an unscoped `find(...)` with user-controllable input. If the ActiveRecord model being searched against is sensitive, this may lead to  (같은 줄 요청 값)'),
    # src: ruby/rails/security/brakeman/check-unscoped-find.yaml#check-unscoped-find
    ({'.rb'}, 'AUTH', 'sg-rb-auth-8', re.compile(r'\.(?<=[\w@$:\])]\.)\s*find_by_id(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Found an unscoped `find(...)` with user-controllable input. If the ActiveRecord model being searched against is sensitive, this may lead to  (같은 줄 요청 값)'),
    # src: ruby/rails/security/injection/tainted-sql-string.yaml#tainted-sql-string
    ({'.rb'}, 'SQLI', 'sg-rb-sqli-15', re.compile(r'\.(?<=[\w@$:\])]\.)\s*where(?![\w?!])\s*\(?(?=.*?(?:\bparams\b|\brequest\.(?:params|body|query_string|headers|cookies|env|path|url|fullpath|raw_post_data)\b|\bcookies\[))'),
     '[semgrep] Detected user input used to manually construct a SQL string. This is usually bad practice because manual construction could accidentally res (같은 줄 요청 값)'),
    # src: generic/secrets/gitleaks/adafruit-api-key.yaml#adafruit-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-1', re.compile('(?i)(?:adafruit)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9_-]{32})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks adafruit-api-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in so'),
    # src: generic/secrets/gitleaks/adobe-client-id.yaml#adobe-client-id
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-2', re.compile('(?i)(?:adobe)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-f0-9]{32})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks adobe-client-id was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in sou'),
    # src: generic/secrets/gitleaks/adobe-client-secret.yaml#adobe-client-secret
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-3', re.compile('(?i)\\b((p8e-)[a-z0-9]{32})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks adobe-client-secret was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in'),
    # src: generic/secrets/gitleaks/age-secret-key.yaml#age-secret-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-4', re.compile(r'AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}'),
     '[semgrep] A gitleaks age-secret-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in sour'),
    # src: generic/secrets/gitleaks/airtable-api-key.yaml#airtable-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-5', re.compile('(?i)(?:airtable)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{17})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks airtable-api-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in so'),
    # src: generic/secrets/gitleaks/algolia-api-key.yaml#algolia-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-6', re.compile('(?i)(?:algolia)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{32})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks algolia-api-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in sou'),
    # src: generic/secrets/gitleaks/alibaba-access-key-id.yaml#alibaba-access-key-id
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-7', re.compile('(?i)\\b((LTAI)[a-z0-9]{20})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks alibaba-access-key-id was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials '),
    # src: generic/secrets/gitleaks/alibaba-secret-key.yaml#alibaba-secret-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-8', re.compile('(?i)(?:alibaba)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{30})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks alibaba-secret-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in '),
    # src: generic/secrets/gitleaks/asana-client-id.yaml#asana-client-id
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-9', re.compile('(?i)(?:asana)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([0-9]{16})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks asana-client-id was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in sou'),
    # src: generic/secrets/gitleaks/asana-client-secret.yaml#asana-client-secret
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-10', re.compile('(?i)(?:asana)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{32})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks asana-client-secret was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in'),
    # src: generic/secrets/gitleaks/atlassian-api-token.yaml#atlassian-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-11', re.compile('(?i)(?:atlassian|confluence|jira)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{24})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks atlassian-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in'),
    # src: generic/secrets/gitleaks/authress-service-client-access-key.yaml#authress-service-client-access-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-12', re.compile('(?i)\\b((?:sc|ext|scauth|authress)_[a-z0-9]{5,30}\\.[a-z0-9]{4,6}\\.acc[_-][a-z0-9-]{10,32}\\.[a-z0-9+/_=-]{30,120})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks authress-service-client-access-key was detected which attempts to identify hard-coded credentials. It is not recommended to store'),
    # src: generic/secrets/gitleaks/aws-access-token.yaml#aws-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-13', re.compile(r'(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}'),
     '[semgrep] A gitleaks aws-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in so'),
    # src: generic/secrets/gitleaks/beamer-api-token.yaml#beamer-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-14', re.compile('(?i)(?:beamer)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}(b_[a-z0-9=_\\-]{44})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks beamer-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in so'),
    # src: generic/secrets/gitleaks/bitbucket-client-id.yaml#bitbucket-client-id
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-15', re.compile('(?i)(?:bitbucket)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{32})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks bitbucket-client-id was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in'),
    # src: generic/secrets/gitleaks/bitbucket-client-secret.yaml#bitbucket-client-secret
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-16', re.compile('(?i)(?:bitbucket)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9=_\\-]{64})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks bitbucket-client-secret was detected which attempts to identify hard-coded credentials. It is not recommended to store credential'),
    # src: generic/secrets/gitleaks/bittrex-access-key.yaml#bittrex-access-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-17', re.compile('(?i)(?:bittrex)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{32})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks bittrex-access-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in '),
    # src: generic/secrets/gitleaks/clojars-api-token.yaml#clojars-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-18', re.compile(r'(?i)(CLOJARS_)[a-z0-9]{60}'),
     '[semgrep] A gitleaks clojars-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in s'),
    # src: generic/secrets/gitleaks/cloudflare-api-key.yaml#cloudflare-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-19', re.compile('(?i)(?:cloudflare)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9_-]{40})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks cloudflare-api-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in '),
    # src: generic/secrets/gitleaks/cloudflare-global-api-key.yaml#cloudflare-global-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-20', re.compile('(?i)(?:cloudflare)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-f0-9]{37})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks cloudflare-global-api-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credenti'),
    # src: generic/secrets/gitleaks/cloudflare-origin-ca-key.yaml#cloudflare-origin-ca-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-21', re.compile('\\b(v1\\.0-[a-f0-9]{24}-[a-f0-9]{146})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks cloudflare-origin-ca-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentia'),
    # src: generic/secrets/gitleaks/codecov-access-token.yaml#codecov-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-22', re.compile('(?i)(?:codecov)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{32})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks codecov-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials i'),
    # src: generic/secrets/gitleaks/coinbase-access-token.yaml#coinbase-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-23', re.compile('(?i)(?:coinbase)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9_-]{64})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks coinbase-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials '),
    # src: generic/secrets/gitleaks/confluent-access-token.yaml#confluent-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-24', re.compile('(?i)(?:confluent)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{16})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks confluent-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials'),
    # src: generic/secrets/gitleaks/confluent-secret-key.yaml#confluent-secret-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-25', re.compile('(?i)(?:confluent)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{64})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks confluent-secret-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials i'),
    # src: generic/secrets/gitleaks/contentful-delivery-api-token.yaml#contentful-delivery-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-26', re.compile('(?i)(?:contentful)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9=_\\-]{43})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks contentful-delivery-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store cred'),
    # src: generic/secrets/gitleaks/databricks-api-token.yaml#databricks-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-27', re.compile('(?i)\\b(dapi[a-h0-9]{32})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks databricks-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials i'),
    # src: generic/secrets/gitleaks/datadog-access-token.yaml#datadog-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-28', re.compile('(?i)(?:datadog)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{40})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks datadog-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials i'),
    # src: generic/secrets/gitleaks/defined-networking-api-token.yaml#defined-networking-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-29', re.compile('(?i)(?:dnkey)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}(dnkey-[a-z0-9=_\\-]{26}-[a-z0-9=_\\-]{52})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks defined-networking-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store crede'),
    # src: generic/secrets/gitleaks/digitalocean-access-token.yaml#digitalocean-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-30', re.compile('(?i)\\b(doo_v1_[a-f0-9]{64})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks digitalocean-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credenti'),
    # src: generic/secrets/gitleaks/digitalocean-pat.yaml#digitalocean-pat
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-31', re.compile('(?i)\\b(dop_v1_[a-f0-9]{64})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks digitalocean-pat was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in so'),
    # src: generic/secrets/gitleaks/digitalocean-refresh-token.yaml#digitalocean-refresh-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-32', re.compile('(?i)\\b(dor_v1_[a-f0-9]{64})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks digitalocean-refresh-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credent'),
    # src: generic/secrets/gitleaks/discord-api-token.yaml#discord-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-33', re.compile('(?i)(?:discord)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-f0-9]{64})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks discord-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in s'),
    # src: generic/secrets/gitleaks/discord-client-id.yaml#discord-client-id
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-34', re.compile('(?i)(?:discord)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([0-9]{18})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks discord-client-id was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in s'),
    # src: generic/secrets/gitleaks/discord-client-secret.yaml#discord-client-secret
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-35', re.compile('(?i)(?:discord)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9=_\\-]{32})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks discord-client-secret was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials '),
    # src: generic/secrets/gitleaks/doppler-api-token.yaml#doppler-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-36', re.compile(r'(?i)(dp\.pt\.)[a-z0-9]{43}'),
     '[semgrep] A gitleaks doppler-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in s'),
    # src: generic/secrets/gitleaks/droneci-access-token.yaml#droneci-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-37', re.compile('(?i)(?:droneci)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{32})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks droneci-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials i'),
    # src: generic/secrets/gitleaks/dropbox-api-token.yaml#dropbox-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-38', re.compile('(?i)(?:dropbox)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{15})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks dropbox-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in s'),
    # src: generic/secrets/gitleaks/dropbox-long-lived-api-token.yaml#dropbox-long-lived-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-39', re.compile('(?i)(?:dropbox)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{11}(AAAAAAAAAA)[a-z0-9\\-_=]{43})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks dropbox-long-lived-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store crede'),
    # src: generic/secrets/gitleaks/dropbox-short-lived-api-token.yaml#dropbox-short-lived-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-40', re.compile('(?i)(?:dropbox)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}(sl\\.[a-z0-9\\-=_]{135})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks dropbox-short-lived-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store cred'),
    # src: generic/secrets/gitleaks/duffel-api-token.yaml#duffel-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-41', re.compile(r'(?i)duffel_(test|live)_[a-z0-9_\-=]{43}'),
     '[semgrep] A gitleaks duffel-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in so'),
    # src: generic/secrets/gitleaks/dynatrace-api-token.yaml#dynatrace-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-42', re.compile(r'(?i)dt0c01\.[a-z0-9]{24}\.[a-z0-9]{64}'),
     '[semgrep] A gitleaks dynatrace-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in'),
    # src: generic/secrets/gitleaks/easypost-api-token.yaml#easypost-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-43', re.compile(r'(?i)\bEZAK[a-z0-9]{54}'),
     '[semgrep] A gitleaks easypost-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in '),
    # src: generic/secrets/gitleaks/easypost-test-api-token.yaml#easypost-test-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-44', re.compile(r'(?i)\bEZTK[a-z0-9]{54}'),
     '[semgrep] A gitleaks easypost-test-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credential'),
    # src: generic/secrets/gitleaks/etsy-access-token.yaml#etsy-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-45', re.compile('(?i)(?:etsy)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{24})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks etsy-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in s'),
    # src: generic/secrets/gitleaks/facebook-access-token.yaml#facebook-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-46', re.compile('(?i)\\b(\\d{15,16}(\\||%)[0-9a-z\\-_]{27,40})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks facebook-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials '),
    # src: generic/secrets/gitleaks/facebook-page-access-token.yaml#facebook-page-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-47', re.compile('(?i)\\b(EAA[MC][a-z0-9]{20,})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks facebook-page-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credent'),
    # src: generic/secrets/gitleaks/facebook-secret.yaml#facebook-secret
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-48', re.compile('(?i)(?:facebook)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-f0-9]{32})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks facebook-secret was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in sou'),
    # src: generic/secrets/gitleaks/fastly-api-token.yaml#fastly-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-49', re.compile('(?i)(?:fastly)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9=_\\-]{32})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks fastly-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in so'),
    # src: generic/secrets/gitleaks/finicity-api-token.yaml#finicity-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-50', re.compile('(?i)(?:finicity)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-f0-9]{32})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks finicity-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in '),
    # src: generic/secrets/gitleaks/finicity-client-secret.yaml#finicity-client-secret
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-51', re.compile('(?i)(?:finicity)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{20})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks finicity-client-secret was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials'),
    # src: generic/secrets/gitleaks/finnhub-access-token.yaml#finnhub-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-52', re.compile('(?i)(?:finnhub)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{20})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks finnhub-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials i'),
    # src: generic/secrets/gitleaks/flickr-access-token.yaml#flickr-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-53', re.compile('(?i)(?:flickr)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{32})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks flickr-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in'),
    # src: generic/secrets/gitleaks/flutterwave-encryption-key.yaml#flutterwave-encryption-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-54', re.compile(r'(?i)FLWSECK_TEST-[a-h0-9]{12}'),
     '[semgrep] A gitleaks flutterwave-encryption-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credent'),
    # src: generic/secrets/gitleaks/flutterwave-public-key.yaml#flutterwave-public-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-55', re.compile(r'(?i)FLWPUBK_TEST-[a-h0-9]{32}-X'),
     '[semgrep] A gitleaks flutterwave-public-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials'),
    # src: generic/secrets/gitleaks/flutterwave-secret-key.yaml#flutterwave-secret-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-56', re.compile(r'(?i)FLWSECK_TEST-[a-h0-9]{32}-X'),
     '[semgrep] A gitleaks flutterwave-secret-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials'),
    # src: generic/secrets/gitleaks/frameio-api-token.yaml#frameio-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-57', re.compile(r'(?i)fio-u-[a-z0-9\-_=]{64}'),
     '[semgrep] A gitleaks frameio-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in s'),
    # src: generic/secrets/gitleaks/freshbooks-access-token.yaml#freshbooks-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-58', re.compile('(?i)(?:freshbooks)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{64})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks freshbooks-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credential'),
    # src: generic/secrets/gitleaks/gcp-api-key.yaml#gcp-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-59', re.compile('(?i)\\b(AIza[0-9A-Za-z\\\\-_]{35})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks gcp-api-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in source-'),
    # src: generic/secrets/gitleaks/generic-api-key.yaml#generic-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-60', re.compile(
        r"(?i)(?:key|token|secret|passwd|password)[a-z0-9_]{0,20}['\"]?\s{0,3}[:=]\s{0,3}['\"]"
        r"(?!(?:your|example|changeme|change_me|placeholder|dummy|sample|xxxx|test|none|null|true|false|<|\$|\{))"
        r"(?=[^'\"\n]{0,150}\d)(?=[^'\"\n]{0,150}[a-z])[0-9a-z\-_.=~@+/]{20,150}['\"]"),
     '[semgrep] A gitleaks generic-api-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in sou'),
    # src: generic/secrets/gitleaks/github-app-token.yaml#github-app-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-61', re.compile(r'(ghu|ghs)_[0-9a-zA-Z]{36}'),
     '[semgrep] A gitleaks github-app-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in so'),
    # src: generic/secrets/gitleaks/github-fine-grained-pat.yaml#github-fine-grained-pat
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-62', re.compile(r'github_pat_[0-9a-zA-Z_]{82}'),
     '[semgrep] A gitleaks github-fine-grained-pat was detected which attempts to identify hard-coded credentials. It is not recommended to store credential'),
    # src: generic/secrets/gitleaks/github-oauth.yaml#github-oauth
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-63', re.compile(r'gho_[0-9a-zA-Z]{36}'),
     '[semgrep] A gitleaks github-oauth was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in source'),
    # src: generic/secrets/gitleaks/github-pat.yaml#github-pat
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-64', re.compile(r'ghp_[0-9a-zA-Z]{36}'),
     '[semgrep] A gitleaks github-pat was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in source-c'),
    # src: generic/secrets/gitleaks/github-refresh-token.yaml#github-refresh-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-65', re.compile(r'ghr_[0-9a-zA-Z]{36}'),
     '[semgrep] A gitleaks github-refresh-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials i'),
    # src: generic/secrets/gitleaks/gitlab-pat.yaml#gitlab-pat
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-66', re.compile(r'glpat-[0-9a-zA-Z\-\_]{20}'),
     '[semgrep] A gitleaks gitlab-pat was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in source-c'),
    # src: generic/secrets/gitleaks/gitlab-ptt.yaml#gitlab-ptt
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-67', re.compile(r'glptt-[0-9a-f]{40}'),
     '[semgrep] A gitleaks gitlab-ptt was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in source-c'),
    # src: generic/secrets/gitleaks/gitlab-rrt.yaml#gitlab-rrt
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-68', re.compile(r'GR1348941[0-9a-zA-Z\-\_]{20}'),
     '[semgrep] A gitleaks gitlab-rrt was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in source-c'),
    # src: generic/secrets/gitleaks/gitter-access-token.yaml#gitter-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-69', re.compile('(?i)(?:gitter)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9_-]{40})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks gitter-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in'),
    # src: generic/secrets/gitleaks/gocardless-api-token.yaml#gocardless-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-70', re.compile('(?i)(?:gocardless)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}(live_[a-z0-9\\-_=]{40})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks gocardless-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials i'),
    # src: generic/secrets/gitleaks/grafana-api-key.yaml#grafana-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-71', re.compile('(?i)\\b(eyJrIjoi[A-Za-z0-9]{70,400}={0,2})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks grafana-api-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in sou'),
    # src: generic/secrets/gitleaks/grafana-cloud-api-token.yaml#grafana-cloud-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-72', re.compile('(?i)\\b(glc_[A-Za-z0-9+/]{32,400}={0,2})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks grafana-cloud-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credential'),
    # src: generic/secrets/gitleaks/grafana-service-account-token.yaml#grafana-service-account-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-73', re.compile('(?i)\\b(glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks grafana-service-account-token was detected which attempts to identify hard-coded credentials. It is not recommended to store cred'),
    # src: generic/secrets/gitleaks/harness-api-key.yaml#harness-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-74', re.compile(r'((?:pat|sat)\.[a-zA-Z0-9]{22}\.[a-zA-Z0-9]{24}\.[a-zA-Z0-9]{20})'),
     '[semgrep] A gitleaks harness-api-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in sou'),
    # src: generic/secrets/gitleaks/hashicorp-tf-api-token.yaml#hashicorp-tf-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-75', re.compile(r'(?i)[a-z0-9]{14}\.atlasv1\.[a-z0-9\-_=]{60,70}'),
     '[semgrep] A gitleaks hashicorp-tf-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials'),
    # src: generic/secrets/gitleaks/hashicorp-tf-password.yaml#hashicorp-tf-password
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-76', re.compile(r'''(?i)(?:administrator_login_password|password)(?!\w*?(?:field|name|label|key|placeholder|param|input|prompt|hint|column|selector|policy|reset|confirm|regex|pattern|length|type))(?![0-9a-z\-_\t .]{0,20}[\s'"]{0,3}[=:]{1,3}\s*['"]password['"])(?:[0-9a-z\-_\t .]{0,20})(?:[\s|']|[\s|"]){0,3}(?:=|>|:{1,3}=|\|\|:|<=|=>|:|\?=)(?:'|"|\s|=|\x60){0,5}("[a-z0-9=_\-]{8,20}")(?:['|"|\n|\r|\s|\x60|;]|$)'''),
     '[semgrep] A gitleaks hashicorp-tf-password was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials '),
    # src: generic/secrets/gitleaks/heroku-api-key.yaml#heroku-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-77', re.compile('(?i)(?:heroku)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks heroku-api-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in sour'),
    # src: generic/secrets/gitleaks/hubspot-api-key.yaml#hubspot-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-78', re.compile('(?i)(?:hubspot)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks hubspot-api-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in sou'),
    # src: generic/secrets/gitleaks/huggingface-access-token.yaml#huggingface-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-79', re.compile('(?:^|[\\\\\'"` >=:])(hf_[a-zA-Z]{34})(?:$|[\\\\\'"` <])'),
     '[semgrep] A gitleaks huggingface-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentia'),
    # src: generic/secrets/gitleaks/huggingface-organization-api-token.yaml#huggingface-organization-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-80', re.compile('(?:^|[\\\\\'"` >=:\\(,)])(api_org_[a-zA-Z]{34})(?:$|[\\\\\'"` <\\),])'),
     '[semgrep] A gitleaks huggingface-organization-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store'),
    # src: generic/secrets/gitleaks/infracost-api-token.yaml#infracost-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-81', re.compile('(?i)\\b(ico-[a-zA-Z0-9]{32})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks infracost-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in'),
    # src: generic/secrets/gitleaks/intercom-api-key.yaml#intercom-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-82', re.compile('(?i)(?:intercom)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9=_\\-]{60})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks intercom-api-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in so'),
    # src: generic/secrets/gitleaks/intra42-client-secret.yaml#intra42-client-secret
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-83', re.compile('(?i)\\b(s-s4t2(?:ud|af)-[abcdef0123456789]{64})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks intra42-client-secret was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials '),
    # src: generic/secrets/gitleaks/jfrog-api-key.yaml#jfrog-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-84', re.compile('(?i)(?:jfrog|artifactory|bintray|xray)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{73})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks jfrog-api-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in sourc'),
    # src: generic/secrets/gitleaks/jfrog-identity-token.yaml#jfrog-identity-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-85', re.compile('(?i)(?:jfrog|artifactory|bintray|xray)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{64})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks jfrog-identity-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials i'),
    # src: generic/secrets/gitleaks/jwt-base64.yaml#jwt-base64
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'AUTH', 'sg-secret-86', re.compile(r'\bZXlK(?:(?P<alg>aGJHY2lPaU)|(?P<apu>aGNIVWlPaU)|(?P<apv>aGNIWWlPaU)|(?P<aud>aGRXUWlPaU)|(?P<b64>aU5qUWlP)|(?P<crit>amNtbDBJanBi)|(?P<cty>amRIa2lPaU)|(?P<epk>bGNHc2lPbn)|(?P<enc>bGJtTWlPaU)|(?P<jku>cWEzVWlPaU)|(?P<jwk>cWQyc2lPb)|(?P<iss>cGMzTWlPaU)|(?P<iv>cGRpSTZJ)|(?P<kid>cmFXUWlP)|(?P<key_ops>clpYbGZiM0J6SWpwY)|(?P<kty>cmRIa2lPaUp)|(?P<nonce>dWIyNWpaU0k2)|(?P<p2c>d01tTWlP)|(?P<p2s>d01uTWlPaU)|(?P<ppt>d2NIUWlPaU)|(?P<sub>emRXSWlPaU)|(?P<svt>emRuUWlP)|(?P<tag>MFlXY2lPaU)|(?P<typ>MGVYQWlPaUp)|(?P<url>MWNtd2l)|(?P<use>MWMyVWlPaUp)|(?P<ver>MlpYSWlPaU)|(?P<version>MlpYSnphVzl1SWpv)|(?P<x>NElqb2)|(?P<x5c>NE5XTWlP)|(?P<x5t>NE5YUWlPaU)|(?P<x5ts256>NE5YUWpVekkxTmlJNkl)|(?P<x5u>NE5YVWlPaU)|(?P<zip>NmFYQWlPaU))[a-zA-Z0-9\/\\_+\-\r\n]{40,}={0,2}'),
     '[semgrep] A gitleaks jwt-base64 was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in source-c'),
    # src: generic/secrets/gitleaks/jwt.yaml#jwt
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'AUTH', 'sg-secret-87', re.compile('\\b(ey[a-zA-Z0-9]{17,}\\.ey[a-zA-Z0-9\\/\\\\_-]{17,}\\.(?:[a-zA-Z0-9\\/\\\\_-]{10,}={0,2})?)(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks jwt was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in source-code, as'),
    # src: generic/secrets/gitleaks/kraken-access-token.yaml#kraken-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-88', re.compile('(?i)(?:kraken)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9\\/=_\\+\\-]{80,90})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks kraken-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in'),
    # src: generic/secrets/gitleaks/kucoin-access-token.yaml#kucoin-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-89', re.compile('(?i)(?:kucoin)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-f0-9]{24})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks kucoin-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in'),
    # src: generic/secrets/gitleaks/kucoin-secret-key.yaml#kucoin-secret-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-90', re.compile('(?i)(?:kucoin)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks kucoin-secret-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in s'),
    # src: generic/secrets/gitleaks/launchdarkly-access-token.yaml#launchdarkly-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-91', re.compile('(?i)(?:launchdarkly)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9=_\\-]{40})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks launchdarkly-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credenti'),
    # src: generic/secrets/gitleaks/linear-api-key.yaml#linear-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-92', re.compile(r'(?i)lin_api_[a-z0-9]{40}'),
     '[semgrep] A gitleaks linear-api-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in sour'),
    # src: generic/secrets/gitleaks/linear-client-secret.yaml#linear-client-secret
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-93', re.compile('(?i)(?:linear)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-f0-9]{32})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks linear-client-secret was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials i'),
    # src: generic/secrets/gitleaks/linkedin-client-id.yaml#linkedin-client-id
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-94', re.compile('(?i)(?:linkedin|linked-in)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{14})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks linkedin-client-id was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in '),
    # src: generic/secrets/gitleaks/linkedin-client-secret.yaml#linkedin-client-secret
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-95', re.compile('(?i)(?:linkedin|linked-in)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{16})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks linkedin-client-secret was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials'),
    # src: generic/secrets/gitleaks/lob-api-key.yaml#lob-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-96', re.compile('(?i)(?:lob)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}((live|test)_[a-f0-9]{35})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks lob-api-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in source-'),
    # src: generic/secrets/gitleaks/lob-pub-api-key.yaml#lob-pub-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-97', re.compile('(?i)(?:lob)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}((test|live)_pub_[a-f0-9]{31})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks lob-pub-api-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in sou'),
    # src: generic/secrets/gitleaks/mailchimp-api-key.yaml#mailchimp-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-98', re.compile('(?i)(?:MailchimpSDK.initialize|mailchimp)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-f0-9]{32}-us\\d\\d)(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks mailchimp-api-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in s'),
    # src: generic/secrets/gitleaks/mailgun-private-api-token.yaml#mailgun-private-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-99', re.compile('(?i)(?:mailgun)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}(key-[a-f0-9]{32})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks mailgun-private-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credenti'),
    # src: generic/secrets/gitleaks/mailgun-pub-key.yaml#mailgun-pub-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-100', re.compile('(?i)(?:mailgun)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}(pubkey-[a-f0-9]{32})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks mailgun-pub-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in sou'),
    # src: generic/secrets/gitleaks/mailgun-signing-key.yaml#mailgun-signing-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-101', re.compile('(?i)(?:mailgun)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-h0-9]{32}-[a-h0-9]{8}-[a-h0-9]{8})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks mailgun-signing-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in'),
    # src: generic/secrets/gitleaks/mapbox-api-token.yaml#mapbox-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-102', re.compile('(?i)(?:mapbox)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}(pk\\.[a-z0-9]{60}\\.[a-z0-9]{22})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks mapbox-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in so'),
    # src: generic/secrets/gitleaks/mattermost-access-token.yaml#mattermost-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-103', re.compile('(?i)(?:mattermost)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{26})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks mattermost-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credential'),
    # src: generic/secrets/gitleaks/messagebird-api-token.yaml#messagebird-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-104', re.compile('(?i)(?:messagebird|message-bird|message_bird)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{25})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks messagebird-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials '),
    # src: generic/secrets/gitleaks/messagebird-client-id.yaml#messagebird-client-id
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-105', re.compile('(?i)(?:messagebird|message-bird|message_bird)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks messagebird-client-id was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials '),
    # src: generic/secrets/gitleaks/microsoft-teams-webhook.yaml#microsoft-teams-webhook
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-106', re.compile(r'https:\/\/[a-z0-9]+\.webhook\.office\.com\/webhookb2\/[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}@[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}\/IncomingWebhook\/[a-z0-9]{32}\/[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}'),
     '[semgrep] A gitleaks microsoft-teams-webhook was detected which attempts to identify hard-coded credentials. It is not recommended to store credential'),
    # src: generic/secrets/gitleaks/netlify-access-token.yaml#netlify-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-107', re.compile('(?i)(?:netlify)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9=_\\-]{40,46})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks netlify-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials i'),
    # src: generic/secrets/gitleaks/new-relic-browser-api-token.yaml#new-relic-browser-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-108', re.compile('(?i)(?:new-relic|newrelic|new_relic)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}(NRJS-[a-f0-9]{19})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks new-relic-browser-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store creden'),
    # src: generic/secrets/gitleaks/new-relic-insert-key.yaml#new-relic-insert-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-109', re.compile('(?i)(?:new-relic|newrelic|new_relic)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}(NRII-[a-z0-9-]{32})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks new-relic-insert-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials i'),
    # src: generic/secrets/gitleaks/new-relic-user-api-id.yaml#new-relic-user-api-id
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-110', re.compile('(?i)(?:new-relic|newrelic|new_relic)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{64})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks new-relic-user-api-id was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials '),
    # src: generic/secrets/gitleaks/new-relic-user-api-key.yaml#new-relic-user-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-111', re.compile('(?i)(?:new-relic|newrelic|new_relic)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}(NRAK-[a-z0-9]{27})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks new-relic-user-api-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials'),
    # src: generic/secrets/gitleaks/npm-access-token.yaml#npm-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-112', re.compile('(?i)\\b(npm_[a-z0-9]{36})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks npm-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in so'),
    # src: generic/secrets/gitleaks/nytimes-access-token.yaml#nytimes-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-113', re.compile('(?i)(?:nytimes|new-york-times,|newyorktimes)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9=_\\-]{32})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks nytimes-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials i'),
    # src: generic/secrets/gitleaks/okta-access-token.yaml#okta-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-114', re.compile('(?i)(?:okta)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9=_\\-]{42})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks okta-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in s'),
    # src: generic/secrets/gitleaks/openai-api-key.yaml#openai-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-115', re.compile('(?i)\\b(sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks openai-api-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in sour'),
    # src: generic/secrets/gitleaks/plaid-api-token.yaml#plaid-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-116', re.compile('(?i)(?:plaid)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}(access-(?:sandbox|development|production)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks plaid-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in sou'),
    # src: generic/secrets/gitleaks/plaid-client-id.yaml#plaid-client-id
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-117', re.compile('(?i)(?:plaid)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{24})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks plaid-client-id was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in sou'),
    # src: generic/secrets/gitleaks/plaid-secret-key.yaml#plaid-secret-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-118', re.compile('(?i)(?:plaid)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{30})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks plaid-secret-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in so'),
    # src: generic/secrets/gitleaks/planetscale-api-token.yaml#planetscale-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-119', re.compile('(?i)\\b(pscale_tkn_[a-z0-9=\\-_\\.]{32,64})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks planetscale-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials '),
    # src: generic/secrets/gitleaks/planetscale-oauth-token.yaml#planetscale-oauth-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-120', re.compile('(?i)\\b(pscale_oauth_[a-z0-9=\\-_\\.]{32,64})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks planetscale-oauth-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credential'),
    # src: generic/secrets/gitleaks/planetscale-password.yaml#planetscale-password
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-121', re.compile('(?i)\\b(pscale_pw_[a-z0-9=\\-_\\.]{32,64})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks planetscale-password was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials i'),
    # src: generic/secrets/gitleaks/postman-api-token.yaml#postman-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-122', re.compile('(?i)\\b(PMAK-[a-f0-9]{24}\\-[a-f0-9]{34})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks postman-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in s'),
    # src: generic/secrets/gitleaks/prefect-api-token.yaml#prefect-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-123', re.compile('(?i)\\b(pnu_[a-z0-9]{36})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks prefect-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in s'),
    # src: generic/secrets/gitleaks/private-key.yaml#private-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-124', re.compile(r'(?i)-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY( BLOCK)?-----[\s\S-]*KEY( BLOCK)?----'),
     '[semgrep] A gitleaks private-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in source-'),
    # src: generic/secrets/gitleaks/pulumi-api-token.yaml#pulumi-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-125', re.compile('(?i)\\b(pul-[a-f0-9]{40})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks pulumi-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in so'),
    # src: generic/secrets/gitleaks/pypi-upload-token.yaml#pypi-upload-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-126', re.compile(r'pypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{50,1000}'),
     '[semgrep] A gitleaks pypi-upload-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in s'),
    # src: generic/secrets/gitleaks/rapidapi-access-token.yaml#rapidapi-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-127', re.compile('(?i)(?:rapidapi)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9_-]{50})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks rapidapi-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials '),
    # src: generic/secrets/gitleaks/readme-api-token.yaml#readme-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-128', re.compile('(?i)\\b(rdme_[a-z0-9]{70})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks readme-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in so'),
    # src: generic/secrets/gitleaks/rubygems-api-token.yaml#rubygems-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-129', re.compile('(?i)\\b(rubygems_[a-f0-9]{48})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks rubygems-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in '),
    # src: generic/secrets/gitleaks/scalingo-api-token.yaml#scalingo-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-130', re.compile('\\b(tk-us-[a-zA-Z0-9-_]{48})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks scalingo-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in '),
    # src: generic/secrets/gitleaks/sendbird-access-id.yaml#sendbird-access-id
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-131', re.compile('(?i)(?:sendbird)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks sendbird-access-id was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in '),
    # src: generic/secrets/gitleaks/sendbird-access-token.yaml#sendbird-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-132', re.compile('(?i)(?:sendbird)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-f0-9]{40})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks sendbird-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials '),
    # src: generic/secrets/gitleaks/sendgrid-api-token.yaml#sendgrid-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-133', re.compile('(?i)\\b(SG\\.[a-z0-9=_\\-\\.]{66})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks sendgrid-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in '),
    # src: generic/secrets/gitleaks/sendinblue-api-token.yaml#sendinblue-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-134', re.compile('(?i)\\b(xkeysib-[a-f0-9]{64}\\-[a-z0-9]{16})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks sendinblue-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials i'),
    # src: generic/secrets/gitleaks/sentry-access-token.yaml#sentry-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-135', re.compile('(?i)(?:sentry)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-f0-9]{64})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks sentry-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in'),
    # src: generic/secrets/gitleaks/shippo-api-token.yaml#shippo-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-136', re.compile('(?i)\\b(shippo_(live|test)_[a-f0-9]{40})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks shippo-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in so'),
    # src: generic/secrets/gitleaks/shopify-access-token.yaml#shopify-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-137', re.compile(r'shpat_[a-fA-F0-9]{32}'),
     '[semgrep] A gitleaks shopify-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials i'),
    # src: generic/secrets/gitleaks/shopify-custom-access-token.yaml#shopify-custom-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-138', re.compile(r'shpca_[a-fA-F0-9]{32}'),
     '[semgrep] A gitleaks shopify-custom-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store creden'),
    # src: generic/secrets/gitleaks/shopify-private-app-access-token.yaml#shopify-private-app-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-139', re.compile(r'shppa_[a-fA-F0-9]{32}'),
     '[semgrep] A gitleaks shopify-private-app-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store c'),
    # src: generic/secrets/gitleaks/shopify-shared-secret.yaml#shopify-shared-secret
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-140', re.compile(r'shpss_[a-fA-F0-9]{32}'),
     '[semgrep] A gitleaks shopify-shared-secret was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials '),
    # src: generic/secrets/gitleaks/sidekiq-secret.yaml#sidekiq-secret
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-141', re.compile('(?i)(?:BUNDLE_ENTERPRISE__CONTRIBSYS__COM|BUNDLE_GEMS__CONTRIBSYS__COM)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-f0-9]{8}:[a-f0-9]{8})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks sidekiq-secret was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in sour'),
    # src: generic/secrets/gitleaks/sidekiq-sensitive-url.yaml#sidekiq-sensitive-url
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-142', re.compile(r'(?i)\b(http(?:s??):\/\/)([a-f0-9]{8}:[a-f0-9]{8})@(?:gems.contribsys.com|enterprise.contribsys.com)(?:[\/|\#|\?|:]|$)'),
     '[semgrep] A gitleaks sidekiq-sensitive-url was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials '),
    # src: generic/secrets/gitleaks/slack-app-token.yaml#slack-app-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-143', re.compile(r'(?i)(xapp-\d-[A-Z0-9]+-\d+-[a-z0-9]+)'),
     '[semgrep] A gitleaks slack-app-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in sou'),
    # src: generic/secrets/gitleaks/slack-bot-token.yaml#slack-bot-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-144', re.compile(r'(xoxb-[0-9]{10,13}\-[0-9]{10,13}[a-zA-Z0-9-]*)'),
     '[semgrep] A gitleaks slack-bot-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in sou'),
    # src: generic/secrets/gitleaks/slack-config-access-token.yaml#slack-config-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-145', re.compile(r'(?i)(xoxe.xox[bp]-\d-[A-Z0-9]{163,166})'),
     '[semgrep] A gitleaks slack-config-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credenti'),
    # src: generic/secrets/gitleaks/slack-config-refresh-token.yaml#slack-config-refresh-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-146', re.compile(r'(?i)(xoxe-\d-[A-Z0-9]{146})'),
     '[semgrep] A gitleaks slack-config-refresh-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credent'),
    # src: generic/secrets/gitleaks/slack-legacy-bot-token.yaml#slack-legacy-bot-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-147', re.compile(r'(xoxb-[0-9]{8,14}\-[a-zA-Z0-9]{18,26})'),
     '[semgrep] A gitleaks slack-legacy-bot-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials'),
    # src: generic/secrets/gitleaks/slack-legacy-token.yaml#slack-legacy-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-148', re.compile(r'(xox[os]-\d+-\d+-\d+-[a-fA-F\d]+)'),
     '[semgrep] A gitleaks slack-legacy-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in '),
    # src: generic/secrets/gitleaks/slack-legacy-workspace-token.yaml#slack-legacy-workspace-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-149', re.compile(r'(xox[ar]-(?:\d-)?[0-9a-zA-Z]{8,48})'),
     '[semgrep] A gitleaks slack-legacy-workspace-token was detected which attempts to identify hard-coded credentials. It is not recommended to store crede'),
    # src: generic/secrets/gitleaks/slack-user-token.yaml#slack-user-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-150', re.compile(r'(xox[pe](?:-[0-9]{10,13}){3}-[a-zA-Z0-9-]{28,34})'),
     '[semgrep] A gitleaks slack-user-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in so'),
    # src: generic/secrets/gitleaks/slack-webhook-url.yaml#slack-webhook-url
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-151', re.compile(r'(https?:\/\/)?hooks.slack.com\/(services|workflows)\/[A-Za-z0-9+\/]{43,46}'),
     '[semgrep] A gitleaks slack-webhook-url was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in s'),
    # src: generic/secrets/gitleaks/snyk-api-token.yaml#snyk-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-152', re.compile('(?i)(?:snyk_token|snyk_key|snyk_api_token|snyk_api_key|snyk_oauth_token)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks snyk-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in sour'),
    # src: generic/secrets/gitleaks/square-access-token.yaml#square-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-153', re.compile('(?i)\\b((EAAA|sq0atp-)[0-9A-Za-z\\-_]{22,60})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks square-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in'),
    # src: generic/secrets/gitleaks/squarespace-access-token.yaml#squarespace-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-154', re.compile('(?i)(?:squarespace)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks squarespace-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentia'),
    # src: generic/secrets/gitleaks/stripe-access-token.yaml#stripe-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-155', re.compile('(?i)\\b((sk|rk)_(test|live|prod)_[0-9a-z]{10,99})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks stripe-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in'),
    # src: generic/secrets/gitleaks/sumologic-access-id.yaml#sumologic-access-id
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-156', re.compile('(?i:(?:sumo)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3})(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}(su[a-zA-Z0-9]{12})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks sumologic-access-id was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in'),
    # src: generic/secrets/gitleaks/sumologic-access-token.yaml#sumologic-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-157', re.compile('(?i)(?:sumo)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{64})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks sumologic-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials'),
    # src: generic/secrets/gitleaks/telegram-bot-api-token.yaml#telegram-bot-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-158', re.compile('(?i:(?:telegr)(?:[0-9a-z\\(-_\\t .\\\\]{0,40})(?:[\\s|\']|[\\s|"]){0,3})(?:=|\\|\\|:|<=|=>|:|\\?=|\\()(?:\'|\\"|\\s|=|\\x60){0,5}([0-9]{5,16}:A[a-z0-9_\\-]{34})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;|\\\\]|$)'),
     '[semgrep] A gitleaks telegram-bot-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials'),
    # src: generic/secrets/gitleaks/travisci-access-token.yaml#travisci-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-159', re.compile('(?i)(?:travis)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{22})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks travisci-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials '),
    # src: generic/secrets/gitleaks/twilio-api-key.yaml#twilio-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-160', re.compile(r'SK[0-9a-fA-F]{32}'),
     '[semgrep] A gitleaks twilio-api-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in sour'),
    # src: generic/secrets/gitleaks/twitch-api-token.yaml#twitch-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-161', re.compile('(?i)(?:twitch)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{30})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks twitch-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in so'),
    # src: generic/secrets/gitleaks/twitter-access-secret.yaml#twitter-access-secret
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-162', re.compile('(?i)(?:twitter)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{45})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks twitter-access-secret was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials '),
    # src: generic/secrets/gitleaks/twitter-access-token.yaml#twitter-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-163', re.compile('(?i)(?:twitter)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([0-9]{15,25}-[a-zA-Z0-9]{20,40})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks twitter-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials i'),
    # src: generic/secrets/gitleaks/twitter-api-key.yaml#twitter-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-164', re.compile('(?i)(?:twitter)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{25})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks twitter-api-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in sou'),
    # src: generic/secrets/gitleaks/twitter-api-secret.yaml#twitter-api-secret
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-165', re.compile('(?i)(?:twitter)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{50})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks twitter-api-secret was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in '),
    # src: generic/secrets/gitleaks/twitter-bearer-token.yaml#twitter-bearer-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-166', re.compile('(?i)(?:twitter)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}(A{22}[a-zA-Z0-9%]{80,100})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks twitter-bearer-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials i'),
    # src: generic/secrets/gitleaks/typeform-api-token.yaml#typeform-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-167', re.compile('(?i)(?:typeform)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}(tfp_[a-z0-9\\-_\\.=]{59})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks typeform-api-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in '),
    # src: generic/secrets/gitleaks/vault-batch-token.yaml#vault-batch-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-168', re.compile('(?i)\\b(hvb\\.[a-z0-9_-]{138,212})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks vault-batch-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in s'),
    # src: generic/secrets/gitleaks/vault-service-token.yaml#vault-service-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-169', re.compile('(?i)\\b(hvs\\.[a-z0-9_-]{90,100})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks vault-service-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in'),
    # src: generic/secrets/gitleaks/yandex-access-token.yaml#yandex-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-170', re.compile('(?i)(?:yandex)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}(t1\\.[A-Z0-9a-z_-]+[=]{0,2}\\.[A-Z0-9a-z_-]{86}[=]{0,2})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks yandex-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in'),
    # src: generic/secrets/gitleaks/yandex-api-key.yaml#yandex-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-171', re.compile('(?i)(?:yandex)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}(AQVN[A-Za-z0-9_\\-]{35,38})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks yandex-api-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in sour'),
    # src: generic/secrets/gitleaks/yandex-aws-access-token.yaml#yandex-aws-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-172', re.compile('(?i)(?:yandex)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}(YC[a-zA-Z0-9_\\-]{38})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks yandex-aws-access-token was detected which attempts to identify hard-coded credentials. It is not recommended to store credential'),
    # src: generic/secrets/gitleaks/zendesk-secret-key.yaml#zendesk-secret-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-173', re.compile('(?i)(?:zendesk)(?:[0-9a-z\\-_\\t .]{0,20})(?:[\\s|\']|[\\s|"]){0,3}(?:=|>|:{1,3}=|\\|\\|:|<=|=>|:|\\?=)(?:\'|\\"|\\s|=|\\x60){0,5}([a-z0-9]{40})(?:[\'|\\"|\\n|\\r|\\s|\\x60|;]|$)'),
     '[semgrep] A gitleaks zendesk-secret-key was detected which attempts to identify hard-coded credentials. It is not recommended to store credentials in '),
    # src: generic/secrets/security/detected-amazon-mws-auth-token.yaml#detected-amazon-mws-auth-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-174', re.compile(r'amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'),
     '[semgrep] Amazon MWS Auth Token detected'),
    # src: generic/secrets/security/detected-artifactory-token.yaml#detected-artifactory-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-175', re.compile(r'^(?=.*?(?:\bAKC[a-zA-Z0-9]{10,}))(?!.*(?:(?:sha(128|256|512).*)|(?s:---BEGIN.*---\Z)))'),
     '[semgrep] Artifactory token detected'),
    # src: generic/secrets/security/detected-aws-access-key-id-value.yaml#detected-aws-access-key-id-value
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-176', re.compile(r'^(?=.*?(?:\b(A3T[A-Z0-9]|AKIA|AGPA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b))(?!.*(?:(?i:example|sample|test|fake)))'),
     '[semgrep] AWS Access Key ID Value detected. This is a sensitive credential and should not be hardcoded here. Instead, read this value from an environm'),
    # src: generic/secrets/security/detected-aws-appsync-graphql-key.yaml#detected-aws-appsync-graphql-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-177', re.compile(r'da2-[a-z0-9]{26}'),
     '[semgrep] AWS AppSync GraphQL Key detected'),
    # src: generic/secrets/security/detected-aws-secret-access-key.yaml#detected-aws-secret-access-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-178', re.compile('^(?=.*?(?i:(("|\'|`)?(aws)_?\\w*(secret)_?\\w*("|\'|`)?\\s{0,50}(:|=>|=)\\s{0,50}("|\'|`)?[A-Za-z0-9/+=]{40}("|\'|`)?)))(?!.*(?:(?i:example|sample|test|fake|xxxxxx)))'),
     '[semgrep] AWS Secret Access Key detected'),
    # src: generic/secrets/security/detected-aws-session-token.yaml#detected-aws-session-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-179', re.compile(r'^(?=.*?(?i:(AWS_SESSION_TOKEN)\s*(:|=>|=)\s*(?P<TOKEN>[A-Za-z0-9/+=]{16,})))(?!.*(?:(?i:example|sample|test|fake)))'),
     '[semgrep] AWS Session Token detected'),
    # src: generic/secrets/security/detected-bcrypt-hash.yaml#detected-bcrypt-hash
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-180', re.compile(r'\$2[aby]?\$[\d]+\$[./A-Za-z0-9]{53}'),
     '[semgrep] bcrypt hash detected'),
    # src: generic/secrets/security/detected-codeclimate.yaml#detected-codeclimate
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-181', re.compile('(?i)codeclima.{0,50}["|\'|`]?[0-9a-f]{64}["|\'|`]?'),
     '[semgrep] CodeClimate detected'),
    # src: generic/secrets/security/detected-etc-shadow.yaml#detected-etc-shadow
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-182', re.compile(r'^(\s*)(?P<ROOT>root:[x!*]*:[0-9]*:[0-9]*)'),
     '[semgrep] linux shadow file detected'),
    # src: generic/secrets/security/detected-facebook-access-token.yaml#detected-facebook-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-183', re.compile(r'EAACEdEose0cBA[0-9A-Za-z]+'),
     '[semgrep] Facebook Access Token detected'),
    # src: generic/secrets/security/detected-facebook-access-token.yaml#detected-facebook-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-184', re.compile(r'EAAAACZAVC6ygB[0-9A-Za-z]+'),
     '[semgrep] Facebook Access Token detected'),
    # src: generic/secrets/security/detected-facebook-access-token.yaml#detected-facebook-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-185', re.compile(r'EAAAAZAw4[0-9A-Za-z]+'),
     '[semgrep] Facebook Access Token detected'),
    # src: generic/secrets/security/detected-facebook-oauth.yaml#detected-facebook-oauth
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-186', re.compile('[fF][aA][cC][eE][bB][oO][oO][kK].*[tT][oO][kK][eE][nN].*[\'|"]?[0-9a-f]{32}[\'|"]?'),
     '[semgrep] Facebook OAuth detected'),
    # src: generic/secrets/security/detected-generic-api-key.yaml#detected-generic-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-187', re.compile('[aA][pP][iI]_?[kK][eE][yY][=_:\\s-]+[\'|"]?(?P<SECRET>[0-9a-zA-Z]{32,45})[\'|"]?'),
     '[semgrep] Generic API Key detected'),
    # src: generic/secrets/security/detected-generic-secret.yaml#detected-generic-secret
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-188', re.compile('[sS][eE][cC][rR][eE][tT][:= \\t]*[\'|\\"]?(?P<SECRET>[0-9a-zA-Z]{32,45})[\'|\\"]?'),
     '[semgrep] Generic Secret detected'),
    # src: generic/secrets/security/detected-google-api-key.yaml#detected-google-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-189', re.compile(r'^(?=.*?(?:\bAIzaSy[0-9A-Za-z-_]{33}\b))(?!.*(?:(?:\bAIzaSy[0-9A-Za-z-_]{33}\b[=])))'),
     '[semgrep] Google API Key Detected'),
    # src: generic/secrets/security/detected-google-cloud-api-key.yaml#detected-google-cloud-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-190', re.compile(r'AIza[0-9A-Za-z\\-_]{35}'),
     '[semgrep] Google Cloud API Key detected'),
    # src: generic/secrets/security/detected-google-gcm-service-account.yaml#detected-google-gcm-service-account
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-191', re.compile('(("|\'|`)?type("|\'|`)?\\s{0,50}(:|=>|=)\\s{0,50}("|\'|`)?service_account("|\'|`)?,?)'),
     '[semgrep] Google (GCM) Service account detected'),
    # src: generic/secrets/security/detected-google-oauth-access-token.yaml#detected-google-oauth-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-192', re.compile(r'ya29\.[0-9A-Za-z\-_]+'),
     '[semgrep] Google OAuth Access Token detected'),
    # src: generic/secrets/security/detected-google-oauth.yaml#detected-google-oauth-url
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-193', re.compile(r'[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com'),
     '[semgrep] Google OAuth url detected'),
    # src: generic/secrets/security/detected-heroku-api-key.yaml#detected-heroku-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-194', re.compile(r'[hH][eE][rR][oO][kK][uU].*[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}'),
     '[semgrep] Heroku API Key detected'),
    # src: generic/secrets/security/detected-hockeyapp.yaml#detected-hockeyapp
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-195', re.compile('(?i)hockey.{0,50}(\\\\\\"|\'|`)?[0-9a-f]{32}(\\\\\\"|\'|`)?'),
     '[semgrep] HockeyApp detected'),
    # src: generic/secrets/security/detected-jwt-token.yaml#detected-jwt-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'AUTH', 'sg-secret-196', re.compile(r'eyJ[A-Za-z0-9-_=]{14,}\.[A-Za-z0-9-_=]{13,}\.?[A-Za-z0-9-_.+/=]*?'),
     '[semgrep] JWT token detected'),
    # src: generic/secrets/security/detected-kolide-api-key.yaml#detected-kolide-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-197', re.compile(r'k2sk_v[0-9]_[0-9a-zA-Z]{24}'),
     '[semgrep] Kolide API Key detected'),
    # src: generic/secrets/security/detected-mailchimp-api-key.yaml#detected-mailchimp-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-198', re.compile(r'[0-9a-f]{32}-us[0-9]{1,2}'),
     '[semgrep] MailChimp API Key detected'),
    # src: generic/secrets/security/detected-mailgun-api-key.yaml#detected-mailgun-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-199', re.compile(r'key-[0-9a-zA-Z]{32}'),
     '[semgrep] Mailgun API Key detected'),
    # src: generic/secrets/security/detected-onfido-live-api-token.yaml#detected-onfido-live-api-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-200', re.compile(r'(?:api_live(?:_[a-zA-Z]{2})?\.[a-zA-Z0-9-_]{11}\.[-_a-zA-Z0-9]{32})'),
     '[semgrep] Onfido live API Token detected'),
    # src: generic/secrets/security/detected-outlook-team.yaml#detected-outlook-team
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-201', re.compile(r'https://outlook\.office\.com/webhook/[0-9a-f-]{36}'),
     '[semgrep] Outlook Team detected'),
    # src: generic/secrets/security/detected-paypal-braintree-access-token.yaml#detected-paypal-braintree-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-202', re.compile(r'access_token\$production\$[0-9a-z]{16}\$[0-9a-z]{32}'),
     '[semgrep] PayPal Braintree Access Token detected'),
    # src: generic/secrets/security/detected-pgp-private-key-block.yaml#detected-pgp-private-key-block
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-203', re.compile(r'-----BEGIN PGP PRIVATE KEY BLOCK-----'),
     '[semgrep] Something that looks like a PGP private key block is detected. This is a potential hardcoded secret that could be leaked if this code is com'),
    # src: generic/secrets/security/detected-picatic-api-key.yaml#detected-picatic-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-204', re.compile(r'sk_live_[0-9a-z]{32}'),
     '[semgrep] Picatic API Key detected'),
    # src: generic/secrets/security/detected-sauce-token.yaml#detected-sauce-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-205', re.compile('(?i)sauce.{0,50}(\\\\\\"|\'|`)?[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}(\\\\\\"|\'|`)?'),
     '[semgrep] Sauce Token detected'),
    # src: generic/secrets/security/detected-sendgrid-api-key.yaml#detected-sendgrid-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-206', re.compile(r'SG\.[a-zA-Z0-9]{22}\.[a-zA-Z0-9-]{43}\b'),
     '[semgrep] SendGrid API Key detected'),
    # src: generic/secrets/security/detected-slack-token.yaml#detected-slack-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-207', re.compile(r'(xox[pboa]-[0-9]{12}-[0-9]{12}-[0-9]{12}-[a-z0-9]{32})'),
     '[semgrep] Slack Token detected'),
    # src: generic/secrets/security/detected-slack-token.yaml#detected-slack-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-208', re.compile(r'xox.-[0-9]{12}-[0-9]{12}-[0-9a-zA-Z]{24}'),
     '[semgrep] Slack Token detected'),
    # src: generic/secrets/security/detected-slack-webhook.yaml#detected-slack-webhook
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-209', re.compile(r'https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8,10}/B[a-zA-Z0-9_]{8,10}/[a-zA-Z0-9_]{24}'),
     '[semgrep] Slack Webhook detected'),
    # src: generic/secrets/security/detected-snyk-api-key.yaml#detected-snyk-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-210', re.compile('(?i)snyk.{0,50}[\'|"|`]?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}[\'"\\s]?'),
     '[semgrep] Snyk API Key detected'),
    # src: generic/secrets/security/detected-softlayer-api-key.yaml#detected-softlayer-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-211', re.compile('(?i)softlayer.{0,50}["|\'|`]?[a-z0-9]{64}["|\'|`]?'),
     '[semgrep] SoftLayer API Key detected'),
    # src: generic/secrets/security/detected-sonarqube-docs-api-key.yaml#detected-sonarqube-docs-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-212', re.compile('(?i)sonar[a-z0-9_.-]{0,30}(token|key|login|password|pass|secret|auth)?\\s*[:=]\\s*(\\\\?["\'`])?[0-9a-f]{40}\\b'),
     '[semgrep] SonarQube Docs API Key detected'),
    # src: generic/secrets/security/detected-square-access-token.yaml#detected-square-access-token
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-213', re.compile(r'sq0atp-[0-9A-Za-z\-_]{22}'),
     '[semgrep] Square Access Token detected'),
    # src: generic/secrets/security/detected-square-oauth-secret.yaml#detected-square-oauth-secret
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-214', re.compile(r'sq0csp-[0-9A-Za-z\\\-_]{43}'),
     '[semgrep] Square OAuth Secret detected'),
    # src: generic/secrets/security/detected-ssh-password.yaml#detected-ssh-password
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-215', re.compile('sshpass -p\\s*[\'|\\\\\\"][^%]'),
     '[semgrep] SSH Password detected'),
    # src: generic/secrets/security/detected-stripe-api-key.yaml#detected-stripe-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-216', re.compile(r'sk_live_[0-9a-zA-Z]{24}'),
     '[semgrep] Stripe API Key detected'),
    # src: generic/secrets/security/detected-stripe-restricted-api-key.yaml#detected-stripe-restricted-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-217', re.compile(r'rk_live_[0-9a-zA-Z]{24}'),
     '[semgrep] Stripe Restricted API Key detected'),
    # src: generic/secrets/security/detected-telegram-bot-api-key.yaml#detected-telegram-bot-api-key
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-218', re.compile(r'^(?=.*?(?:[0-9]+:AA[0-9A-Za-z\-_]{33}))(?!.*(?:(?:go\.mod.*)|(?:v[\d]+\.[\d]+\.[\d]+.*)))'),
     '[semgrep] Telegram Bot API Key detected'),
    # src: generic/secrets/security/google-maps-apikeyleak.yaml#google-maps-apikeyleak
    ({'.cjs', '.js', '.json', '.mjs', '.py', '.rb', '.ts', '.yaml', '.yml'}, 'CONFIG', 'sg-secret-219', re.compile(r'^(AIza[0-9A-Za-z_-]{35}(?!\S))$'),
     '[semgrep] Detects potential Google Maps API keys in code'),
    # src: yaml/kubernetes/security/skip-tls-verify-cluster.yaml#skip-tls-verify-cluster
    ({'.yaml', '.yml'}, 'CONFIG', 'sg-yml-1', re.compile('^\\s*-?\\s*[\\"\']?insecure\\-skip\\-tls\\-verify[\\"\']?\\s*:\\s*[\\"\']?true[\\"\']?\\s*(#.*)?$'),
     '[semgrep] Cluster is disabling TLS certificate verification when communicating with the server. This makes your HTTPS connections insecure. Remove the'),
    # src: yaml/kubernetes/security/skip-tls-verify-service.yaml#skip-tls-verify-service
    ({'.yaml', '.yml'}, 'CONFIG', 'sg-yml-2', re.compile('^\\s*-?\\s*[\\"\']?insecureSkipTLSVerify[\\"\']?\\s*:\\s*[\\"\']?true[\\"\']?\\s*(#.*)?$'),
     '[semgrep] Service is disabling TLS certificate verification when communicating with the server. This makes your HTTPS connections insecure. Remove the'),
]

TEMPLATE_RULES_EXTRA = [
    # src: javascript/express/security/audit/xss/ejs/explicit-unescape.yaml#template-explicit-unescape
    ({'.ejs'}, 'XSS', 'sg-tpl-js-1', re.compile(r'<%-((?!include).)*?%>'),
     "[semgrep] Detected an explicit unescape in an EJS template, using '<%- ... %>' If external data can reach these locations, your application is exposed"),
    # src: javascript/express/security/audit/xss/ejs/var-in-href.yaml#var-in-href
    ({'.ejs'}, 'XSS', 'sg-tpl-js-2', re.compile(r'<a.*href\s*=[^>]*?[^\/&=]<%.*?%>.*?>'),
     "[semgrep] Detected a template variable used in an anchor tag with the 'href' attribute. This allows a malicious actor to input the 'javascript:' URI a"),
    # src: javascript/express/security/audit/xss/mustache/explicit-unescape.yaml#template-explicit-unescape
    ({'.handlebars', '.hbs', '.mustache'}, 'XSS', 'sg-tpl-js-3', re.compile(r'{{{((?!include).)*?}}}'),
     "[semgrep] Detected an explicit unescape in a Mustache template, using triple braces '{{{...}}}' or ampersand '&'. If external data can reach these loc"),
    # src: javascript/express/security/audit/xss/mustache/explicit-unescape.yaml#template-explicit-unescape
    ({'.handlebars', '.hbs', '.mustache'}, 'XSS', 'sg-tpl-js-4', re.compile(r'{{[\\s]*&.*}}'),
     "[semgrep] Detected an explicit unescape in a Mustache template, using triple braces '{{{...}}}' or ampersand '&'. If external data can reach these loc"),
    # src: javascript/express/security/audit/xss/pug/and-attributes.yaml#template-and-attributes
    ({'.jade', '.pug'}, 'XSS', 'sg-tpl-js-5', re.compile(r'.*&attributes.*'),
     "[semgrep] Detected a unescaped variables using '&attributes'. If external data can reach these locations, your application is exposed to a cross-site "),
    # src: javascript/express/security/audit/xss/pug/explicit-unescape.yaml#template-explicit-unescape
    ({'.jade', '.pug'}, 'XSS', 'sg-tpl-js-6', re.compile(r'\w.*(!=)[^=].*'),
     "[semgrep] Detected an explicit unescape in a Pug template, using either '!=' or '!{...}'. If external data can reach these locations, your application"),
    # src: javascript/express/security/audit/xss/pug/explicit-unescape.yaml#template-explicit-unescape
    ({'.jade', '.pug'}, 'XSS', 'sg-tpl-js-7', re.compile(r'!{.*?}'),
     "[semgrep] Detected an explicit unescape in a Pug template, using either '!=' or '!{...}'. If external data can reach these locations, your application"),
    # src: javascript/express/security/audit/xss/pug/var-in-href.yaml#var-in-href
    ({'.jade', '.pug'}, 'XSS', 'sg-tpl-js-8', re.compile('a\\(.*href=[^\'"].*\\)'),
     "[semgrep] Detected a template variable used in an anchor tag with the 'href' attribute. This allows a malicious actor to input the 'javascript:' URI a"),
    # src: javascript/express/security/audit/xss/pug/var-in-script-tag.yaml#var-in-script-tag
    ({'.jade', '.pug'}, 'XSS', 'sg-tpl-js-9', re.compile(r'script\s*=[A-Za-z0-9]+'),
     '[semgrep] Detected a template variable used in a script tag. Although template variables are HTML escaped, HTML escaping does not always prevent cross'),
    # src: javascript/express/security/audit/xss/pug/var-in-script-tag.yaml#var-in-script-tag
    ({'.jade', '.pug'}, 'XSS', 'sg-tpl-js-10', re.compile('script\\s*=.*["\']\\s*\\+.*'),
     '[semgrep] Detected a template variable used in a script tag. Although template variables are HTML escaped, HTML escaping does not always prevent cross'),
    # src: javascript/express/security/audit/xss/pug/var-in-script-tag.yaml#var-in-script-tag
    ({'.jade', '.pug'}, 'XSS', 'sg-tpl-js-11', re.compile('script\\s*=[^\'"]+\\+.*'),
     '[semgrep] Detected a template variable used in a script tag. Although template variables are HTML escaped, HTML escaping does not always prevent cross'),
    # src: javascript/express/security/audit/xss/pug/var-in-script-tag.yaml#var-in-script-tag
    ({'.jade', '.pug'}, 'XSS', 'sg-tpl-js-12', re.compile(r'script\(.*?\)\s*=\s*[A-Za-z0-9]+'),
     '[semgrep] Detected a template variable used in a script tag. Although template variables are HTML escaped, HTML escaping does not always prevent cross'),
    # src: javascript/express/security/audit/xss/pug/var-in-script-tag.yaml#var-in-script-tag
    ({'.jade', '.pug'}, 'XSS', 'sg-tpl-js-13', re.compile('script\\(.*?\\)\\s*=\\s*.*["\']\\s*\\+.*'),
     '[semgrep] Detected a template variable used in a script tag. Although template variables are HTML escaped, HTML escaping does not always prevent cross'),
    # src: javascript/express/security/audit/xss/pug/var-in-script-tag.yaml#var-in-script-tag
    ({'.jade', '.pug'}, 'XSS', 'sg-tpl-js-14', re.compile('script\\(.*?\\)\\s*=\\s*[^\'"]+\\+.*'),
     '[semgrep] Detected a template variable used in a script tag. Although template variables are HTML escaped, HTML escaping does not always prevent cross'),
    # src: javascript/vue/security/audit/xss/templates/avoid-v-html.yaml#avoid-v-html
    ({'.vue'}, 'XSS', 'sg-tpl-js-15', re.compile(r'<[^<>]*v-html='),
     '[semgrep] Dynamically rendering arbitrary HTML on your website can be very dangerous because it can easily lead to XSS vulnerabilities. Only use HTML '),
    # src: python/django/security/audit/templates/debug-template-tag.yaml#debug-template-tag
    ({'.htm', '.html', '.j2', '.jinja', '.jinja2'}, 'CONFIG', 'sg-tpl-py-1', re.compile(r'({% debug %})'),
     '[semgrep] Detected a debug template tag in a Django template. This dumps debugging information to the page when debug mode is enabled. Showing debug i'),
    # src: python/django/security/audit/xss/template-autoescape-off.yaml#template-autoescape-off
    ({'.htm', '.html', '.j2', '.jinja', '.jinja2'}, 'XSS', 'sg-tpl-py-2', re.compile(r'{%\s+autoescape\s+off\s+%}'),
     "[semgrep] Detected a template block where autoescaping is explicitly disabled with '{% autoescape off %}'. This allows rendering of raw HTML in this s"),
    # src: python/django/security/audit/xss/template-var-unescaped-with-safeseq.yaml#template-var-unescaped-with-safeseq
    ({'.htm', '.html', '.j2', '.jinja', '.jinja2'}, 'XSS', 'sg-tpl-py-3', re.compile(r'{{.*?\|\s+safeseq(\s+}})?'),
     "[semgrep] Detected a template variable where autoescaping is explicitly disabled with '| safeseq' filter. This allows rendering of raw HTML in this se"),
    # src: python/flask/security/xss/audit/template-autoescape-off.yaml#template-autoescape-off
    ({'.htm', '.html', '.j2', '.jinja', '.jinja2'}, 'XSS', 'sg-tpl-py-4', re.compile(r'{%\s*autoescape\s+false\s*%}'),
     "[semgrep] Detected a segment of a Flask template where autoescaping is explicitly disabled with '{% autoescape off %}'. This allows rendering of raw H"),
    # src: python/flask/security/xss/audit/template-unescaped-with-safe.yaml#template-unescaped-with-safe
    ({'.htm', '.html', '.j2', '.jinja', '.jinja2'}, 'XSS', 'sg-tpl-py-5', re.compile(r'{{.*?\|\s*safe(\s*}})?'),
     "[semgrep] Detected a segment of a Flask template where autoescaping is explicitly disabled with '| safe' filter. This allows rendering of raw HTML in "),
    # src: java/lang/security/audit/xss/jsp/no-scriptlets.yaml#no-scriptlets
    ({'.jsp', '.jspf', '.jspx', '.tag'}, 'XSS', 'sg-tpl-java-1', re.compile(r'\<\%[^\@].*'),
     '[semgrep] JSP scriptlet detected. Scriptlets are difficult to use securely and are considered bad practice. See https://stackoverflow.com/a/3180202. I'),
    # src: java/lang/security/audit/xss/jsp/use-escapexml.yaml#use-escapexml
    ({'.jsp', '.jspf', '.jspx', '.tag'}, 'XSS', 'sg-tpl-java-2', re.compile(r'\$\{(?!.*escapeXml).*\}'),
     '[semgrep] Detected an Expression Language segment that does not escape output. This is dangerous because if any data in this expression can be control'),
    # src: java/lang/security/audit/xss/jsp/use-jstl-escaping.yaml#use-jstl-escaping
    ({'.jsp', '.jspf', '.jspx', '.tag'}, 'XSS', 'sg-tpl-java-3', re.compile(r'<(?![A-Za-z0-9]+:out).*?\$\{.*?\}.*>'),
     '[semgrep] Detected an Expression Language segment in a tag that does not escape output. This is dangerous because if any data in this expression can b'),
]
