# XML 외부 엔티티 (XXE)
> 분류: XXE · CWE: 611, 776, 827 · 요약: XML 파서가 문서 안의 외부 엔티티·DTD 를 읽는다. 파서마다 꺼야 할 옵션이 다르고, 기본값이 안전하지 않은 언어가 많다.
> 방어 아님: DTD 를 막지 않고 엔티티 확장만 끔(파서마다 옵션이 다름); 검증기·변환기는 다른 파서를 씀(XSLT, 스키마, XInclude); 입력에서 `<!DOCTYPE` 문자열 찾기
> 방어: DOCTYPE 자체를 금지; 외부 일반·매개변수 엔티티와 외부 DTD 를 모두 끔; 그 설정을 한 **같은 파서 객체**로 파싱

## xxe.default-parser — 기본 설정 파서로 외부 XML 을 읽는다
> 키워드: DocumentBuilderFactory, SAXParser, XMLReader, XMLInputFactory, SAXBuilder, lxml, simplexml, libxml, 엔티티, DOCTYPE · 규칙: java-xxe-dom, java-xxe-stax, java-xxe-dom4j, java-xxe-jdom, java-xxe-, php-xxe, py-lxml, py-xxe-sax
- **이슈**: 보호 설정 없이 만든 파서로 외부에서 온 XML 을 읽어 파일 내용 유출·SSRF·서비스 거부에 이른다. 문서 서식(docx, odt, svg, xlsx) 안의 XML 도 해당한다.
- **정적 탐지**: 가능. 파서 생성·파싱 호출이 있고 같은 파일에 보호 설정이 없는 경우. 라이브러리의 공개 메서드가 매개변수로 받은 스트림을 파싱하면 호출 경로가 없어도 후보로 남긴다.
- **볼 것**: 파서 종류별 설정: DOM/SAX 는 `disallow-doctype-decl` 또는 외부 엔티티 두 기능 끔 + `setExpandEntityReferences(false)`, StAX 는 `SUPPORT_DTD=false`/`IS_SUPPORTING_EXTERNAL_ENTITIES=false`, Transformer/Schema 는 `ACCESS_EXTERNAL_DTD`·`ACCESS_EXTERNAL_STYLESHEET` 빈 값. PHP 는 `LIBXML_NOENT` 를 **넣으면** 위험. Python `lxml` 은 `resolve_entities=False`.
- **AI 지시**: "이 XML 이 어디서 오는지 밝히고(요청, 업로드 파일, 문서 서식 안의 항목, 다른 서버 응답), 파서 객체가 만들어지는 곳부터 파싱 호출까지 적용되는 보안 설정을 전부 나열하라. 파서 종류에 필요한 설정 중 빠진 것이 있는지 판정하라."
- **오탐 구분**: XML 이 프로그램에 내장된 자원이면 제외. 파서를 만드는 공용 팩토리가 다른 파일에서 보호 설정을 하면 정상 — 팩토리를 따라가 확인.
- **사례**: XDocReport CVE-2025-65482 (문서 서식 전처리), PHPOffice Math CVE-2025-48882.

## xxe.partial-hardening — 보호 설정이 일부만 됐다
> 키워드: 불완전 설정, setFeature 실패 무시, 일부 기능만, secure processing, 예외 삼킴, 파서 구현 차이, XInclude · CWE: 611, 636 · 신호: securefactory, createsecure, newsafe, hardenparser, configureparser, securefeatures, disabledtd
- **이슈**: 보호하려 했지만 (1) `FEATURE_SECURE_PROCESSING` 만 켜고 외부 엔티티는 그대로이거나, (2) 설정 실패 예외를 삼켜 미지원 파서에서 무방비가 되거나, (3) 외부 일반 엔티티만 끄고 매개변수 엔티티·외부 DTD 는 두거나, (4) XInclude·XSLT 확장을 열어 둔다.
- **정적 탐지**: 불가. 파일에 보호 설정 문자열이 하나라도 있으면 분석기 규칙은 물러난다(미탐 지점). `find_validators.py` 로 팩토리 함수를 찾는다.
- **볼 것**: 켜고 끈 기능의 전체 목록과 파서 구현(Xerces, JDK 내장, 다른 구현)에서의 효과. `try { setFeature } catch { 무시 }`. 같은 팩토리를 쓰지 않는 다른 파싱 경로.
- **AI 지시**: "이 팩토리가 설정하는 기능·속성을 모두 나열하고 각각이 막는 공격(외부 일반 엔티티, 외부 매개변수 엔티티, 외부 DTD 로딩, 엔티티 확장 폭탄, XInclude)을 표로 대응시켜라. 막히지 않는 칸이 있는지, 설정 실패 시 예외를 무시해 보호 없이 진행되는지 답하라."
- **오탐 구분**: `disallow-doctype-decl=true` 가 예외 없이 적용되면 나머지 설정이 없어도 DTD 기반 공격은 모두 막힌다.
- **사례**: AssertJ CVE-2026-24400 (보안 기능 일부만 적용).

## xxe.indirect — XML 을 직접 파싱하지 않는 것처럼 보이는 경로
> 키워드: SVG, docx, xlsx, SOAP, SAML, RSS, XSLT, 스키마 검증, JAXB, 서식 변환, 이미지 메타데이터 · CWE: 611 · 규칙: java-xxe-jaxb, java-xxe-transform, java-xxe-schema, java-xxe-poi, java-batik-input · 신호: validateschema
- **이슈**: 이미지·문서·피드·인증 메시지 처리 라이브러리가 내부에서 XML 을 파싱한다. 호출 코드에는 XML 파서가 보이지 않는다.
- **정적 탐지**: 부분만. 알려진 라이브러리 호출(JAXB, POI, Batik, Transformer)은 규칙으로 잡는다.
- **볼 것**: 라이브러리 버전의 기본 동작, 파서 팩토리를 주입할 수 있는지, 업로드 허용 형식에 XML 기반 형식이 있는지.
- **AI 지시**: "외부에서 받은 파일·메시지 중 XML 기반 형식(SVG, OOXML, ODF, SOAP, SAML, RSS/Atom, XMP 메타데이터)을 처리하는 호출을 찾아라. 각 라이브러리가 내부에서 쓰는 파서의 외부 엔티티 기본값과, 호출 코드가 그 설정을 바꾸는지 답하라."
- **오탐 구분**: 해당 라이브러리 버전이 기본으로 외부 엔티티를 끄면 제외(버전을 확인해 근거를 댈 것).
- **사례**: 문서 변환·미리보기 기능의 XXE 다수.
