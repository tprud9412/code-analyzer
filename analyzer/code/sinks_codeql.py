"""CodeQL models-as-data 에서 자동 변환한 sink / sanitizer 룰. 직접 수정하지 말 것.

원본: https://github.com/github/codeql @ 117209c03510a6197ad0ada8bbce32d402211f32 (MIT License)
생성기: scratchpad/scripts/codeql_import.py (재실행하면 덮어씀)
연결: sinks.py 끝(sanitizer() 정의 뒤)에서
    from .sinks_codeql import register as _register_codeql
    _register_codeql(rule, sanitizer)
모든 sink 룰은 require_source=True (외부 입력 추적이 닿을 때만 보고).
"""
from __future__ import annotations

N_RULES = 383
N_SANITIZERS = 5


def register(rule, sanitizer):
    # ============================================================ java
    # hudson.ProcStarter | java/ql/lib/ext/hudson.model.json
    rule("cq-java-command-injection-1", "CMDI", "critical", "java", ['cmdAsSingleString', 'cmds'], recv=r'^(ProcStarter)$', args=[0], require_source=True)
    # hudson.Launcher (+subtypes) | java/ql/lib/ext/hudson.model.json
    rule("cq-java-command-injection-2", "CMDI", "critical", "java", ['launch', 'launchChannel'], recv=r'^(Launcher)$', args=[0], require_source=True)
    # java.lang.ProcessBuilder | java/ql/lib/ext/java.lang.model.json
    rule("cq-java-command-injection-3", "CMDI", "critical", "java", ['directory'], recv=r'^(ProcessBuilder)$', args=[0], require_source=True)
    # groovy.util.Eval | java/ql/lib/ext/groovy.util.model.json
    rule("cq-java-groovy-injection-1", "CODE", "critical", "java", ['me'], recv=r'^(Eval)$', args=[0, 2], require_source=True)
    # groovy.util.Eval | java/ql/lib/ext/groovy.util.model.json
    rule("cq-java-groovy-injection-2", "CODE", "critical", "java", ['x'], recv=r'^(Eval)$', args=[1], require_source=True)
    # groovy.util.Eval | java/ql/lib/ext/groovy.util.model.json
    rule("cq-java-groovy-injection-3", "CODE", "critical", "java", ['xy'], recv=r'^(Eval)$', args=[2], require_source=True)
    # groovy.util.Eval | java/ql/lib/ext/groovy.util.model.json
    rule("cq-java-groovy-injection-4", "CODE", "critical", "java", ['xyz'], recv=r'^(Eval)$', args=[3], require_source=True)
    # org.apache.commons.jexl2.JexlEngine | java/ql/lib/ext/org.apache.commons.jexl2.model.json
    rule("cq-java-jexl-injection-1", "CODE", "critical", "java", ['getProperty', 'setProperty'], recv=r'^(JexlEngine)$', args=[1, 2], require_source=True)
    # org.apache.commons.jexl3.JexlEngine | java/ql/lib/ext/org.apache.commons.jexl3.model.json
    rule("cq-java-jexl-injection-2", "CODE", "critical", "java", ['getProperty', 'setProperty'], recv=r'^(JexlEngine)$', args=[1, 2], require_source=True)
    # org.mvel2.jsr223.MvelScriptEngine | java/ql/lib/ext/org.mvel2.jsr223.model.json
    rule("cq-java-mvel-injection-1", "CODE", "critical", "java", ['evaluate'], recv=r'^(MvelScriptEngine)$', args=[0], require_source=True)
    # org.mvel2.MVEL | java/ql/lib/ext/org.mvel2.model.json
    rule("cq-java-mvel-injection-2", "CODE", "critical", "java", ['evalToBoolean', 'evalToString', 'executeAllExpression', 'executeSetExpression'], recv=r'^(MVEL)$', args=[0], require_source=True)
    # com.opensymphony.xwork2.ognl.OgnlValueStack | java/ql/lib/ext/struts2.model.json
    rule("cq-java-ognl-injection-1", "CODE", "critical", "java", ['tryFindValueWhenExpressionIsNotNull', 'trySetValue'], recv=r'^(OgnlValueStack)$', args=[0], require_source=True)
    # com.opensymphony.xwork2.ognl.OgnlReflectionProvider | java/ql/lib/ext/struts2.model.json
    rule("cq-java-ognl-injection-2", "CODE", "critical", "java", ['setProperty'], recv=r'^(OgnlReflectionProvider)$', args=[0], require_source=True)
    # com.opensymphony.xwork2.ognl.OgnlUtil (+subtypes) | java/ql/lib/ext/struts2.model.json
    rule("cq-java-ognl-injection-3", "CODE", "critical", "java", ['setProperty'], recv=r'^(\w*OgnlUtil(Impl)?)$', args=[0], require_source=True)
    # com.opensymphony.xwork2.util.LocalizedTextUtil | java/ql/lib/ext/struts2.model.json
    rule("cq-java-ognl-injection-4", "CODE", "critical", "java", ['findText'], recv=r'^(LocalizedTextUtil)$', args=[1, 3], require_source=True)
    # com.opensymphony.xwork2.util.OgnlTextParser | java/ql/lib/ext/struts2.model.json
    rule("cq-java-ognl-injection-5", "CODE", "critical", "java", ['evaluate'], recv=r'^(OgnlTextParser)$', args=[1], require_source=True)
    # com.opensymphony.xwork2.util.TextParseUtil (+subtypes) | java/ql/lib/ext/struts2.model.json
    rule("cq-java-ognl-injection-6", "CODE", "critical", "java", ['translateVariables', 'translateVariablesCollection'], recv=r'^(\w*TextParseUtil(Impl)?)$', args=[0, 1], require_source=True)
    # com.opensymphony.xwork2.ActionSupport (+subtypes) | java/ql/lib/ext/struts2.model.json
    rule("cq-java-ognl-injection-7", "CODE", "critical", "java", ['getFormatted'], recv=r'^(\w*ActionSupport(Impl)?)$', args=[0, 1], require_source=True)
    # com.opensymphony.xwork2.TextProvider (+subtypes) | java/ql/lib/ext/struts2.model.json
    rule("cq-java-ognl-injection-8", "CODE", "critical", "java", ['getText'], recv=r'^(\w*TextProvider(Impl)?)$', args=[0, 1], require_source=True)
    # com.opensymphony.xwork2.TextProvider (+subtypes) | java/ql/lib/ext/struts2.model.json
    rule("cq-java-ognl-injection-9", "CODE", "critical", "java", ['hasKey'], recv=r'^(\w*TextProvider(Impl)?)$', args=[0], require_source=True)
    # org.apache.struts2.util.StrutsUtil (+subtypes) | java/ql/lib/ext/struts2.model.json
    rule("cq-java-ognl-injection-10", "CODE", "critical", "java", ['makeSelectList'], recv=r'^(\w*StrutsUtil(Impl)?)$', args=[0, 1, 2, 3], require_source=True)
    # org.apache.struts2.views.jsp.StrutsBodyTagSupport | java/ql/lib/ext/struts2.model.json
    rule("cq-java-ognl-injection-11", "CODE", "critical", "java", ['findPattern', 'findString'], recv=r'^(StrutsBodyTagSupport)$', args=[1], require_source=True)
    # com.opensymphony.xwork2.validator.validators.ValidatorSupport | java/ql/lib/ext/struts2.model.json
    rule("cq-java-ognl-injection-12", "CODE", "critical", "java", ['getFieldValue', 'parse'], recv=r'^(ValidatorSupport)$', args=[0], require_source=True)
    # org.exolab.castor.xml.Unmarshaller (+subtypes) | java/ql/lib/ext/org.exolab.castor.xml.model.json
    rule("cq-java-unsafe-deserialization-1", "DESER", "critical", "java", ['unmarshal'], recv=r'^(Unmarshaller)$', args=[0, 1], require_source=True)
    # io.micronaut.http.MutableHttpResponse (+subtypes) | java/ql/lib/ext/io.micronaut.http.model.json
    rule("cq-java-response-splitting-1", "HEADER", "medium", "java", ['header'], recv=r'^(\w*MutableHttpResponse(Impl)?)$', args=[1], require_source=True)
    # io.micronaut.http.MutableHttpResponse (+subtypes) | java/ql/lib/ext/io.micronaut.http.model.json
    rule("cq-java-response-splitting-2", "HEADER", "medium", "java", ['headers'], recv=r'^(\w*MutableHttpResponse(Impl)?)$', args=[0], require_source=True)
    # javax.servlet.http.HttpServletResponse | java/ql/lib/ext/javax.servlet.http.model.json
    rule("cq-java-response-splitting-3", "HEADER", "medium", "java", ['addCookie'], recv=r'^(HttpServletResponse)$', args=[0], require_source=True)
    # javax.servlet.http.HttpServletResponse | java/ql/lib/ext/javax.servlet.http.model.json
    rule("cq-java-response-splitting-4", "HEADER", "medium", "java", ['addHeader', 'setHeader'], recv=r'^(HttpServletResponse)$', args=[0, 1], require_source=True)
    # javax.ws.rs.core.ResponseBuilder | java/ql/lib/ext/javax.ws.rs.core.model.json
    rule("cq-java-response-splitting-5", "HEADER", "medium", "java", ['header'], recv=r'^(ResponseBuilder)$', args=[1], require_source=True)
    # javax.management.remote.JMXConnectorFactory | java/ql/lib/ext/javax.management.remote.model.json
    rule("cq-java-jndi-injection-1", "JNDI", "critical", "java", ['connect'], recv=r'^(JMXConnectorFactory)$', args=[0], require_source=True)
    # org.springframework.ldap.core.LdapOperations (+subtypes) | java/ql/lib/ext/org.springframework.ldap.core.model.json
    rule("cq-java-jndi-injection-2", "JNDI", "critical", "java", ['lookup', 'search', 'searchForObject'], recv=r'^(\w*LdapOperations(Impl)?)$', args=[0], require_source=True)
    # org.springframework.ldap.LdapOperations (+subtypes) | java/ql/lib/ext/org.springframework.ldap.model.json
    rule("cq-java-jndi-injection-3", "JNDI", "critical", "java", ['lookup', 'search', 'searchForObject'], recv=r'^(\w*LdapOperations(Impl)?)$', args=[0], require_source=True)
    # android.os.ParcelFileDescriptor | java/ql/lib/ext/android.os.model.json
    rule("cq-java-path-injection-1", "PATH", "high", "java", ['open'], recv=r'^(ParcelFileDescriptor)$', args=[0], require_source=True)
    # com.fasterxml.jackson.databind.ObjectMapper (+subtypes) | java/ql/lib/ext/com.fasterxml.jackson.databind.model.json
    rule("cq-java-path-injection-2", "PATH", "high", "java", ['writeValue'], recv=r'^(\w*ObjectMapper(Impl)?)$', args=[0], require_source=True)
    # com.google.common.io.Files | java/ql/lib/ext/com.google.common.io.model.json
    rule("cq-java-path-injection-3", "PATH", "high", "java", ['asByteSink', 'asCharSink', 'newWriter'], recv=r'^(Files)$', args=[0], require_source=True)
    # org.apache.avro.file.DataFileReader (+subtypes) | java/ql/lib/ext/generated/llmgenerator/org.apache.avro.file.model.json
    rule("cq-java-path-injection-4", "PATH", "high", "java", ['openReader'], recv=r'^(\w*DataFileReader(Impl)?)$', args=[0], require_source=True)
    # org.apache.avro.file.DataFileWriter (+subtypes) | java/ql/lib/ext/generated/llmgenerator/org.apache.avro.file.model.json
    rule("cq-java-path-injection-5", "PATH", "high", "java", ['appendTo'], recv=r'^(\w*DataFileWriter(Impl)?)$', args=[0], require_source=True)
    # org.apache.avro.file.DataFileWriter (+subtypes) | java/ql/lib/ext/generated/llmgenerator/org.apache.avro.file.model.json
    rule("cq-java-path-injection-6", "PATH", "high", "java", ['create'], recv=r'^(\w*DataFileWriter(Impl)?)$', args=[1], require_source=True)
    # org.apache.avro.file.SeekableFileInput | java/ql/lib/ext/generated/llmgenerator/org.apache.avro.file.model.json
    rule("cq-java-path-injection-7", "PATH", "high", "java", ['SeekableFileInput'], recv="new", kind="new", args=[0], require_source=True)
    # org.apache.avro.file.SyncableFileOutputStream | java/ql/lib/ext/generated/llmgenerator/org.apache.avro.file.model.json
    rule("cq-java-path-injection-8", "PATH", "high", "java", ['SyncableFileOutputStream'], recv="new", kind="new", args=[0], require_source=True)
    # org.apache.avro.Protocol (+subtypes) | java/ql/lib/ext/generated/llmgenerator/org.apache.avro.model.json
    rule("cq-java-path-injection-9", "PATH", "high", "java", ['parse'], recv=r'^(Protocol)$', args=[0], require_source=True)
    # org.apache.avro.Schema (+subtypes) | java/ql/lib/ext/generated/llmgenerator/org.apache.avro.model.json
    rule("cq-java-path-injection-10", "PATH", "high", "java", ['parse'], recv=r'^(Schema)$', args=[0], require_source=True)
    # org.apache.avro.Parser (+subtypes) | java/ql/lib/ext/generated/llmgenerator/org.apache.avro.model.json
    rule("cq-java-path-injection-11", "PATH", "high", "java", ['parse'], recv=r'^(Parser)$', args=[0], require_source=True)
    # org.apache.avro.SchemaParser (+subtypes) | java/ql/lib/ext/generated/llmgenerator/org.apache.avro.model.json
    rule("cq-java-path-injection-12", "PATH", "high", "java", ['parse', 'parseSingle'], recv=r'^(\w*SchemaParser(Impl)?)$', args=[0], require_source=True)
    # org.apache.poi.hpsf.HPSFPropertiesOnlyDocument (+subtypes) | java/ql/lib/ext/generated/llmgenerator/org.apache.poi.hpsf.model.json
    rule("cq-java-path-injection-13", "PATH", "high", "java", ['write'], recv=r'^(\w*HPSFPropertiesOnlyDocument(Impl)?)$', args=[0], require_source=True)
    # org.apache.poi.hssf.usermodel.HSSFWorkbook (+subtypes) | java/ql/lib/ext/generated/llmgenerator/org.apache.poi.hssf.usermodel.model.json
    rule("cq-java-path-injection-14", "PATH", "high", "java", ['write'], recv=r'^(\w*HSSFWorkbook(Impl)?)$', args=[0], require_source=True)
    # org.apache.poi.POIDocument (+subtypes) | java/ql/lib/ext/generated/llmgenerator/org.apache.poi.model.json
    rule("cq-java-path-injection-15", "PATH", "high", "java", ['write'], recv=r'^(\w*POIDocument(Impl)?)$', args=[0], require_source=True)
    # org.apache.poi.poifs.crypt.agile.AgileEncryptor (+subtypes) | java/ql/lib/ext/generated/llmgenerator/org.apache.poi.poifs.crypt.agile.model.json
    rule("cq-java-path-injection-16", "PATH", "high", "java", ['updateIntegrityHMAC'], recv=r'^(\w*AgileEncryptor(Impl)?)$', args=[0], require_source=True)
    # org.apache.poi.poifs.dev.POIFSDump (+subtypes) | java/ql/lib/ext/generated/llmgenerator/org.apache.poi.poifs.dev.model.json
    rule("cq-java-path-injection-17", "PATH", "high", "java", ['dump'], recv=r'^(\w*POIFSDump(Impl)?)$', args=[0, 1, 2, 3], require_source=True)
    # org.apache.poi.poifs.dev.POIFSLister (+subtypes) | java/ql/lib/ext/generated/llmgenerator/org.apache.poi.poifs.dev.model.json
    rule("cq-java-path-injection-18", "PATH", "high", "java", ['viewFile', 'viewFileOld'], recv=r'^(\w*POIFSLister(Impl)?)$', args=[0], require_source=True)
    # org.apache.poi.poifs.eventfilesystem.POIFSReader (+subtypes) | java/ql/lib/ext/generated/llmgenerator/org.apache.poi.poifs.eventfilesystem.model.json
    rule("cq-java-path-injection-19", "PATH", "high", "java", ['read'], recv=r'^(\w*POIFSReader(Impl)?)$', args=[0], require_source=True)
    # org.apache.poi.poifs.filesystem.FileMagic (+subtypes) | java/ql/lib/ext/generated/llmgenerator/org.apache.poi.poifs.filesystem.model.json
    rule("cq-java-path-injection-20", "PATH", "high", "java", ['valueOf'], recv=r'^(\w*FileMagic(Impl)?)$', args=[0], require_source=True)
    # org.apache.poi.poifs.filesystem.POIFSFileSystem (+subtypes) | java/ql/lib/ext/generated/llmgenerator/org.apache.poi.poifs.filesystem.model.json
    rule("cq-java-path-injection-21", "PATH", "high", "java", ['create'], recv=r'^(\w*POIFSFileSystem(Impl)?)$', args=[0], require_source=True)
    # org.apache.poi.poifs.macros.VBAMacroExtractor (+subtypes) | java/ql/lib/ext/generated/llmgenerator/org.apache.poi.poifs.macros.model.json
    rule("cq-java-path-injection-22", "PATH", "high", "java", ['extract'], recv=r'^(\w*VBAMacroExtractor(Impl)?)$', args=[0, 1, 2], require_source=True)
    # org.apache.poi.sl.usermodel.SlideShow (+subtypes) | java/ql/lib/ext/generated/llmgenerator/org.apache.poi.sl.usermodel.model.json
    rule("cq-java-path-injection-23", "PATH", "high", "java", ['addPicture'], recv=r'^(\w*SlideShow(Impl)?)$', args=[0], require_source=True)
    # org.apache.poi.sl.usermodel.SlideShowFactory (+subtypes) | java/ql/lib/ext/generated/llmgenerator/org.apache.poi.sl.usermodel.model.json
    rule("cq-java-path-injection-24", "PATH", "high", "java", ['create'], recv=r'^(\w*SlideShowFactory(Impl)?)$', args=[0], require_source=True)
    # org.apache.poi.util.HexRead (+subtypes) | java/ql/lib/ext/generated/llmgenerator/org.apache.poi.util.model.json
    rule("cq-java-path-injection-25", "PATH", "high", "java", ['readData'], recv=r'^(\w*HexRead(Impl)?)$', args=[0], require_source=True)
    # kotlin.io.FilesKt | java/ql/lib/ext/generated/modelgenerator/kotlinstdlib.model.json, java/ql/lib/ext/kotlin.io.model.json
    rule("cq-java-path-injection-26", "PATH", "high", "java", ['appendBytes', 'appendText', 'bufferedWriter', 'deleteRecursively', 'outputStream', 'printWriter', 'writeBytes', 'writeText', 'writer'], recv=r'^(FilesKt)$', args=[0], require_source=True)
    # kotlin.io.FilesKt | java/ql/lib/ext/generated/modelgenerator/kotlinstdlib.model.json
    rule("cq-java-path-injection-27", "PATH", "high", "java", ['copyRecursively', 'copyTo'], recv=r'^(FilesKt)$', args=[1], require_source=True)
    # org.apache.commons.io.file.PathFilter (+subtypes) | java/ql/lib/ext/generated/modelgenerator/org.apache.commons.io.model.json
    rule("cq-java-path-injection-28", "PATH", "high", "java", ['accept'], recv=r'^(\w*PathFilter(Impl)?)$', args=[0], require_source=True)
    # org.apache.commons.io.file.PathUtils | java/ql/lib/ext/generated/modelgenerator/org.apache.commons.io.model.json
    rule("cq-java-path-injection-29", "PATH", "high", "java", ['copyFile', 'copyFileToDirectory'], recv=r'^(PathUtils)$', args=[1], require_source=True)
    # org.apache.commons.io.file.PathUtils | java/ql/lib/ext/generated/modelgenerator/org.apache.commons.io.model.json
    rule("cq-java-path-injection-30", "PATH", "high", "java", ['newOutputStream', 'writeString'], recv=r'^(PathUtils)$', args=[0], require_source=True)
    # org.apache.commons.io.output.DeferredFileOutputStream (+subtypes) | java/ql/lib/ext/generated/modelgenerator/org.apache.commons.io.model.json
    rule("cq-java-path-injection-31", "PATH", "high", "java", ['writeTo'], recv=r'^(\w*DeferredFileOutputStream(Impl)?)$', args=[0], require_source=True)
    # org.apache.commons.io.output.FileWriterWithEncoding | java/ql/lib/ext/generated/modelgenerator/org.apache.commons.io.model.json
    rule("cq-java-path-injection-32", "PATH", "high", "java", ['FileWriterWithEncoding'], recv="new", kind="new", args=[0], require_source=True)
    # org.apache.commons.io.output.LockableFileWriter | java/ql/lib/ext/generated/modelgenerator/org.apache.commons.io.model.json
    rule("cq-java-path-injection-33", "PATH", "high", "java", ['LockableFileWriter'], recv="new", kind="new", args=[0], require_source=True)
    # org.apache.commons.io.FileUtils (+subtypes) | java/ql/lib/ext/generated/modelgenerator/org.apache.commons.io.model.json, java/ql/lib/ext/org.apache.commons.io.model.json
    rule("cq-java-path-injection-34", "PATH", "high", "java", ['copyDirectoryToDirectory', 'copyToDirectory', 'copyURLToFile', 'moveDirectoryToDirectory', 'moveFileToDirectory'], recv=r'^(\w*FileUtils(Impl)?)$', args=[1], require_source=True)
    # org.apache.commons.io.FileUtils (+subtypes) | java/ql/lib/ext/generated/modelgenerator/org.apache.commons.io.model.json, java/ql/lib/ext/org.apache.commons.io.model.json
    rule("cq-java-path-injection-35", "PATH", "high", "java", ['forceDeleteOnExit', 'forceMkdirParent', 'newOutputStream'], recv=r'^(\w*FileUtils(Impl)?)$', args=[0], require_source=True)
    # org.apache.commons.io.RandomAccessFileMode | java/ql/lib/ext/generated/modelgenerator/org.apache.commons.io.model.json
    rule("cq-java-path-injection-36", "PATH", "high", "java", ['create'], recv=r'^(RandomAccessFileMode)$', args=[0], require_source=True)
    # hudson.lifecycle.Lifecycle (+subtypes) | java/ql/lib/ext/hudson.lifecycle.model.json
    rule("cq-java-path-injection-37", "PATH", "high", "java", ['rewriteHudsonWar'], recv=r'^(Lifecycle)$', args=[0], require_source=True)
    # hudson.FilePath | java/ql/lib/ext/hudson.model.json
    rule("cq-java-path-injection-38", "PATH", "high", "java", ['tar', 'unzipFrom'], recv=r'^(FilePath)$', args=[0], require_source=True)
    # hudson.FilePath (+subtypes) | java/ql/lib/ext/hudson.model.json
    rule("cq-java-path-injection-39", "PATH", "high", "java", ['copyRecursiveTo'], recv=r'^(\w*FilePath(Impl)?)$', args=[1, 2], require_source=True)
    # hudson.FilePath (+subtypes) | java/ql/lib/ext/hudson.model.json
    rule("cq-java-path-injection-40", "PATH", "high", "java", ['copyToWithPermission', 'openInputStream', 'read', 'renameTo'], recv=r'^(\w*FilePath(Impl)?)$', args=[0], require_source=True)
    # hudson.XmlFile | java/ql/lib/ext/hudson.model.json
    rule("cq-java-path-injection-41", "PATH", "high", "java", ['XmlFile'], recv="new", kind="new", args=[1], require_source=True)
    # hudson.model.UpdateCenterConfiguration (+subtypes) | java/ql/lib/ext/hudson.model.model.json
    rule("cq-java-path-injection-42", "PATH", "high", "java", ['install'], recv=r'^(\w*UpdateCenterConfiguration(Impl)?)$', args=[1, 2], require_source=True)
    # hudson.scm.SCM (+subtypes) | java/ql/lib/ext/hudson.scm.model.json
    rule("cq-java-path-injection-43", "PATH", "high", "java", ['checkout'], recv=r'^(SCM)$', args=[2], require_source=True)
    # hudson.util.io.ReopenableFileOutputStream | java/ql/lib/ext/hudson.util.io.model.json
    rule("cq-java-path-injection-44", "PATH", "high", "java", ['ReopenableFileOutputStream'], recv="new", kind="new", args=[0], require_source=True)
    # hudson.util.io.RewindableFileOutputStream | java/ql/lib/ext/hudson.util.io.model.json
    rule("cq-java-path-injection-45", "PATH", "high", "java", ['RewindableFileOutputStream'], recv="new", kind="new", args=[0], require_source=True)
    # hudson.util.jna.Kernel32 (+subtypes) | java/ql/lib/ext/hudson.util.jna.model.json
    rule("cq-java-path-injection-46", "PATH", "high", "java", ['MoveFileExA'], recv=r'^(Kernel32)$', args=[0, 1], require_source=True)
    # hudson.util.AtomicFileWriter | java/ql/lib/ext/hudson.util.model.json
    rule("cq-java-path-injection-47", "PATH", "high", "java", ['AtomicFileWriter'], recv="new", kind="new", args=[0], require_source=True)
    # hudson.util.IOUtils (+subtypes) | java/ql/lib/ext/hudson.util.model.json
    rule("cq-java-path-injection-48", "PATH", "high", "java", ['mkdirs'], recv=r'^(\w*IOUtils(Impl)?)$', args=[0], require_source=True)
    # hudson.util.HttpResponses (+subtypes) | java/ql/lib/ext/hudson.util.model.json
    rule("cq-java-path-injection-49", "PATH", "high", "java", ['staticResource'], recv=r'^(\w*HttpResponses(Impl)?)$', args=[0], require_source=True)
    # io.netty.handler.ssl.SslContextBuilder | java/ql/lib/ext/io.netty.handler.ssl.model.json
    rule("cq-java-path-injection-50", "PATH", "high", "java", ['trustManager'], recv=r'^(SslContextBuilder)$', args=[0], require_source=True)
    # io.netty.util.internal.PlatformDependent | java/ql/lib/ext/io.netty.util.internal.model.json
    rule("cq-java-path-injection-51", "PATH", "high", "java", ['createTempFile'], recv=r'^(PlatformDependent)$', args=[2], require_source=True)
    # io.undertow.server.handlers.resource.PathResourceManager (+subtypes) | java/ql/lib/ext/io.undertow.server.handlers.resource.model.json
    rule("cq-java-path-injection-52", "PATH", "high", "java", ['getResource'], recv=r'^(\w*PathResourceManager(Impl)?)$', args=[0], require_source=True)
    # java.io.File (+subtypes) | java/ql/lib/ext/java.io.model.json
    rule("cq-java-path-injection-53", "PATH", "high", "java", ['createTempFile'], recv=r'^(File)$', args=[2], require_source=True)
    # java.io.File (+subtypes) | java/ql/lib/ext/java.io.model.json
    rule("cq-java-path-injection-54", "PATH", "high", "java", ['renameTo'], recv=r'^(File)$', args=[0], require_source=True)
    # java.io.FileSystem (+subtypes) | java/ql/lib/ext/java.io.model.json
    rule("cq-java-path-injection-55", "PATH", "high", "java", ['createDirectory'], recv=r'^(\w*FileSystem(Impl)?)$', args=[0], require_source=True)
    # java.nio.channels.FileChannel | java/ql/lib/ext/java.nio.channels.model.json
    rule("cq-java-path-injection-56", "PATH", "high", "java", ['open'], recv=r'^(FileChannel)$', args=[0], require_source=True)
    # java.nio.file.Files | java/ql/lib/ext/java.nio.file.model.json
    rule("cq-java-path-injection-57", "PATH", "high", "java", ['createDirectories', 'createDirectory', 'createFile', 'createLink', 'createSymbolicLink', 'createTempDirectory', 'createTempFile', 'newBufferedWriter'], recv=r'^(Files)$', args=[0], require_source=True)
    # java.nio.file.SecureDirectoryStream (+subtypes) | java/ql/lib/ext/java.nio.file.model.json
    rule("cq-java-path-injection-58", "PATH", "high", "java", ['deleteDirectory', 'deleteFile'], recv=r'^(\w*SecureDirectoryStream(Impl)?)$', args=[0], require_source=True)
    # java.nio.file.FileSystems (+subtypes) | java/ql/lib/ext/java.nio.model.json
    rule("cq-java-path-injection-59", "PATH", "high", "java", ['getFileSystem'], recv=r'^(\w*FileSystems(Impl)?)$', args=[0], require_source=True)
    # java.nio.channels.AsynchronousFileChannel (+subtypes) | java/ql/lib/ext/java.nio.model.json
    rule("cq-java-path-injection-60", "PATH", "high", "java", ['open'], recv=r'^(\w*AsynchronousFileChannel(Impl)?)$', args=[0], require_source=True)
    # org.apache.cxf.common.jaxb.JAXBUtils (+subtypes) | java/ql/lib/ext/org.apache.cxf.common.jaxb.model.json
    rule("cq-java-path-injection-61", "PATH", "high", "java", ['createFileCodeWriter'], recv=r'^(\w*JAXBUtils(Impl)?)$', args=[0], require_source=True)
    # org.apache.cxf.configuration.jsse.SSLUtils (+subtypes) | java/ql/lib/ext/org.apache.cxf.configuration.jsse.model.json
    rule("cq-java-path-injection-62", "PATH", "high", "java", ['loadFile'], recv=r'^(\w*SSLUtils(Impl)?)$', args=[0], require_source=True)
    # org.apache.cxf.helpers.FileUtils (+subtypes) | java/ql/lib/ext/org.apache.cxf.helpers.model.json
    rule("cq-java-path-injection-63", "PATH", "high", "java", ['mkdir', 'removeDir'], recv=r'^(\w*FileUtils(Impl)?)$', args=[0], require_source=True)
    # org.apache.cxf.resource.ExtendedURIResolver (+subtypes) | java/ql/lib/ext/org.apache.cxf.resource.model.json
    rule("cq-java-path-injection-64", "PATH", "high", "java", ['resolve'], recv=r'^(\w*ExtendedURIResolver(Impl)?)$', args=[1], require_source=True)
    # org.apache.cxf.resource.URIResolver | java/ql/lib/ext/org.apache.cxf.resource.model.json
    rule("cq-java-path-injection-65", "PATH", "high", "java", ['URIResolver'], recv="new", kind="new", args=[0], require_source=True)
    # org.apache.cxf.resource.URIResolver (+subtypes) | java/ql/lib/ext/org.apache.cxf.resource.model.json
    rule("cq-java-path-injection-66", "PATH", "high", "java", ['resolve'], recv=r'^(\w*URIResolver(Impl)?)$', args=[0], require_source=True)
    # org.apache.cxf.staxutils.StaxUtils (+subtypes) | java/ql/lib/ext/org.apache.cxf.staxutils.model.json
    rule("cq-java-path-injection-67", "PATH", "high", "java", ['read'], recv=r'^(\w*StaxUtils(Impl)?)$', args=[0], require_source=True)
    # org.apache.cxf.tools.corba.utils.FileOutputStreamFactory | java/ql/lib/ext/org.apache.cxf.tools.corba.utils.model.json
    rule("cq-java-path-injection-68", "PATH", "high", "java", ['FileOutputStreamFactory'], recv="new", kind="new", args=[0], require_source=True)
    # org.apache.cxf.tools.corba.utils.OutputStreamFactory (+subtypes) | java/ql/lib/ext/org.apache.cxf.tools.corba.utils.model.json
    rule("cq-java-path-injection-69", "PATH", "high", "java", ['createOutputStream'], recv=r'^(\w*OutputStreamFactory(Impl)?)$', args=[0, 1], require_source=True)
    # org.apache.cxf.tools.util.FileWriterUtil | java/ql/lib/ext/org.apache.cxf.tools.util.model.json
    rule("cq-java-path-injection-70", "PATH", "high", "java", ['FileWriterUtil'], recv="new", kind="new", args=[0], require_source=True)
    # org.apache.cxf.tools.util.FileWriterUtil (+subtypes) | java/ql/lib/ext/org.apache.cxf.tools.util.model.json
    rule("cq-java-path-injection-71", "PATH", "high", "java", ['buildDir'], recv=r'^(\w*FileWriterUtil(Impl)?)$', args=[0], require_source=True)
    # org.apache.cxf.tools.util.FileWriterUtil (+subtypes) | java/ql/lib/ext/org.apache.cxf.tools.util.model.json
    rule("cq-java-path-injection-72", "PATH", "high", "java", ['getFileToWrite', 'getWriter'], recv=r'^(\w*FileWriterUtil(Impl)?)$', args=[0, 1], require_source=True)
    # org.apache.cxf.tools.util.OutputStreamCreator (+subtypes) | java/ql/lib/ext/org.apache.cxf.tools.util.model.json
    rule("cq-java-path-injection-73", "PATH", "high", "java", ['createOutputStream'], recv=r'^(\w*OutputStreamCreator(Impl)?)$', args=[0], require_source=True)
    # org.apache.hadoop.fs.FileSystem (+subtypes) | java/ql/lib/ext/org.apache.hadoop.fs.model.json
    rule("cq-java-path-injection-74", "PATH", "high", "java", ['rename'], recv=r'^(\w*FileSystem(Impl)?)$', args=[0, 1], require_source=True)
    # org.apache.hadoop.fs.s3a.WriteOperationHelper (+subtypes) | java/ql/lib/ext/org.apache.hadoop.fs.s3a.model.json
    rule("cq-java-path-injection-75", "PATH", "high", "java", ['createPutObjectRequest'], recv=r'^(\w*WriteOperationHelper(Impl)?)$', args=[1], require_source=True)
    # org.apache.hadoop.hive.ql.exec.Utilities | java/ql/lib/ext/org.apache.hadoop.hive.ql.exec.model.json
    rule("cq-java-path-injection-76", "PATH", "high", "java", ['renameOrMoveFilesInParallel'], recv=r'^(Utilities)$', args=[2], require_source=True)
    # org.apache.hadoop.hive.ql.metadata.Hive | java/ql/lib/ext/org.apache.hadoop.hive.ql.metadata.model.json
    rule("cq-java-path-injection-77", "PATH", "high", "java", ['copyFiles'], recv=r'^(Hive)$', args=[2], require_source=True)
    # org.apache.tools.ant.taskdefs.Copy (+subtypes) | java/ql/lib/ext/org.apache.tools.ant.taskdefs.model.json
    rule("cq-java-path-injection-78", "PATH", "high", "java", ['setTodir', 'setTofile'], recv=r'^(Copy)$', args=[0], require_source=True)
    # org.apache.tools.ant.taskdefs.Expand (+subtypes) | java/ql/lib/ext/org.apache.tools.ant.taskdefs.model.json
    rule("cq-java-path-injection-79", "PATH", "high", "java", ['setDest'], recv=r'^(Expand)$', args=[0], require_source=True)
    # org.apache.tools.ant.taskdefs.Property (+subtypes) | java/ql/lib/ext/org.apache.tools.ant.taskdefs.model.json
    rule("cq-java-path-injection-80", "PATH", "high", "java", ['setFile', 'setResource'], recv=r'^(Property)$', args=[0], require_source=True)
    # org.codehaus.cargo.container.installer.ZipURLInstaller | java/ql/lib/ext/org.codehaus.cargo.container.installer.model.json
    rule("cq-java-path-injection-81", "PATH", "high", "java", ['ZipURLInstaller'], recv="new", kind="new", args=[1, 2], require_source=True)
    # org.fusesource.leveldbjni.JniDBFactory (+subtypes) | java/ql/lib/ext/org.fusesource.leveldbjni.model.json
    rule("cq-java-path-injection-82", "PATH", "high", "java", ['open'], recv=r'^(\w*JniDBFactory(Impl)?)$', args=[0], require_source=True)
    # org.jboss.vfs.VirtualFile (+subtypes) | java/ql/lib/ext/org.jboss.vfs.model.json
    rule("cq-java-path-injection-83", "PATH", "high", "java", ['getChild'], recv=r'^(\w*VirtualFile(Impl)?)$', args=[0], require_source=True)
    # org.kohsuke.stapler.StaplerResponse (+subtypes) | java/ql/lib/ext/org.kohsuke.stapler.model.json
    rule("cq-java-path-injection-84", "PATH", "high", "java", ['serveFile', 'serveLocalizedFile'], recv=r'^(\w*StaplerResponse(Impl)?)$', args=[1], require_source=True)
    # org.openjdk.jmh.runner.options.ChainedOptionsBuilder (+subtypes) | java/ql/lib/ext/org.openjdk.jmh.runner.options.model.json
    rule("cq-java-path-injection-85", "PATH", "high", "java", ['result'], recv=r'^(\w*ChainedOptionsBuilder(Impl)?)$', args=[0], require_source=True)
    # org.springframework.core.io.Resource (+subtypes) | java/ql/lib/ext/org.springframework.core.io.model.json
    rule("cq-java-path-injection-86", "PATH", "high", "java", ['createRelative'], recv=r'^(Resource)$', args=[0], require_source=True)
    # org.springframework.util.FileSystemUtils (+subtypes) | java/ql/lib/ext/org.springframework.core.io.model.json
    rule("cq-java-path-injection-87", "PATH", "high", "java", ['copyRecursively', 'deleteRecursively'], recv=r'^(\w*FileSystemUtils(Impl)?)$', args=[0], require_source=True)
    # org.springframework.util.ResourceUtils (+subtypes) | java/ql/lib/ext/org.springframework.core.io.model.json
    rule("cq-java-path-injection-88", "PATH", "high", "java", ['getFile'], recv=r'^(\w*ResourceUtils(Impl)?)$', args=[0], require_source=True)
    # org.springframework.util.FileCopyUtils (+subtypes) | java/ql/lib/ext/org.springframework.core.io.model.json
    rule("cq-java-path-injection-89", "PATH", "high", "java", ['copyToByteArray'], recv=r'^(\w*FileCopyUtils(Impl)?)$', args=[0], require_source=True)
    # software.amazon.awssdk.transfer.s3.model.ResumableFileUpload (+subtypes) | java/ql/lib/ext/software.amazon.awssdk.transfer.s3.model.model.json
    rule("cq-java-path-injection-90", "PATH", "high", "java", ['fromFile', 'serializeToFile'], recv=r'^(\w*ResumableFileUpload(Impl)?)$', args=[0], require_source=True)
    # software.amazon.awssdk.transfer.s3.model.Builder (+subtypes) | java/ql/lib/ext/software.amazon.awssdk.transfer.s3.model.model.json
    rule("cq-java-path-injection-91", "PATH", "high", "java", ['destination', 'source'], recv=r'^(Builder)$', args=[0], require_source=True)
    # software.amazon.awssdk.transfer.s3.model.ResumableFileDownload (+subtypes) | java/ql/lib/ext/software.amazon.awssdk.transfer.s3.model.model.json
    rule("cq-java-path-injection-92", "PATH", "high", "java", ['fromFile', 'serializeToFile'], recv=r'^(\w*ResumableFileDownload(Impl)?)$', args=[0], require_source=True)
    # com.google.common.io.Files | java/ql/lib/ext/com.google.common.io.model.json
    rule("cq-java-path-injection-read-1", "PATH", "high", "java", ['asCharSource', 'readLines', 'toByteArray', 'toString'], recv=r'^(Files)$', args=[0], require_source=True)
    # com.thoughtworks.xstream.XStream (+subtypes) | java/ql/lib/ext/com.thoughtworks.xstream.model.json
    rule("cq-java-path-injection-read-2", "PATH", "high", "java", ['fromXML'], recv=r'^(\w*XStream(Impl)?)$', args=[0], require_source=True)
    # hudson.FilePath (+subtypes) | java/ql/lib/ext/hudson.model.json
    rule("cq-java-path-injection-read-3", "PATH", "high", "java", ['newInputStreamDenyingSymlinkAsNeeded'], recv=r'^(\w*FilePath(Impl)?)$', args=[0], require_source=True)
    # hudson.model.Items (+subtypes) | java/ql/lib/ext/hudson.model.model.json
    rule("cq-java-path-injection-read-4", "PATH", "high", "java", ['load'], recv=r'^(Items)$', args=[1], require_source=True)
    # hudson.scm.ChangeLogParser (+subtypes) | java/ql/lib/ext/hudson.scm.model.json
    rule("cq-java-path-injection-read-5", "PATH", "high", "java", ['parse'], recv=r'^(\w*ChangeLogParser(Impl)?)$', args=[1, 2], require_source=True)
    # hudson.scm.SCM (+subtypes) | java/ql/lib/ext/hudson.scm.model.json
    rule("cq-java-path-injection-read-6", "PATH", "high", "java", ['compareRemoteRevisionWith'], recv=r'^(SCM)$', args=[2], require_source=True)
    # hudson.util.jna.GNUCLibrary (+subtypes) | java/ql/lib/ext/hudson.util.jna.model.json
    rule("cq-java-path-injection-read-7", "PATH", "high", "java", ['open'], recv=r'^(\w*GNUCLibrary(Impl)?)$', args=[0], require_source=True)
    # io.netty.handler.codec.http.multipart.HttpPostRequestEncoder (+subtypes) | java/ql/lib/ext/io.netty.handler.codec.http.multipart.model.json
    rule("cq-java-path-injection-read-8", "PATH", "high", "java", ['addBodyFileUpload'], recv=r'^(\w*HttpPostRequestEncoder(Impl)?)$', args=[1], require_source=True)
    # io.netty.handler.ssl.OpenSslServerContext | java/ql/lib/ext/io.netty.handler.ssl.model.json
    rule("cq-java-path-injection-read-9", "PATH", "high", "java", ['OpenSslServerContext'], recv="new", kind="new", args=[0], require_source=True)
    # io.netty.handler.ssl.SslContextBuilder | java/ql/lib/ext/io.netty.handler.ssl.model.json
    rule("cq-java-path-injection-read-10", "PATH", "high", "java", ['forServer'], recv=r'^(SslContextBuilder)$', args=[0], require_source=True)
    # io.netty.handler.stream.ChunkedFile | java/ql/lib/ext/io.netty.handler.stream.model.json
    rule("cq-java-path-injection-read-11", "PATH", "high", "java", ['ChunkedFile'], recv="new", kind="new", args=[0], require_source=True)
    # java.lang.Class | java/ql/lib/ext/java.lang.model.json
    rule("cq-java-path-injection-read-12", "PATH", "high", "java", ['getResource', 'getResourceAsStream'], recv=r'^(Class)$', args=[0], require_source=True)
    # java.lang.ClassLoader | java/ql/lib/ext/java.lang.model.json
    rule("cq-java-path-injection-read-13", "PATH", "high", "java", ['getSystemResources'], recv=r'^(ClassLoader)$', args=[0], require_source=True)
    # java.lang.ClassLoader (+subtypes) | java/ql/lib/ext/java.lang.model.json
    rule("cq-java-path-injection-read-14", "PATH", "high", "java", ['getResources', 'getSystemResource', 'getSystemResourceAsStream'], recv=r'^(\w*ClassLoader(Impl)?)$', args=[0], require_source=True)
    # java.lang.Module (+subtypes) | java/ql/lib/ext/java.lang.model.json
    rule("cq-java-path-injection-read-15", "PATH", "high", "java", ['getResourceAsStream'], recv=r'^(Module)$', args=[0], require_source=True)
    # java.nio.file.Files | java/ql/lib/ext/java.nio.file.model.json
    rule("cq-java-path-injection-read-16", "PATH", "high", "java", ['exists', 'getFileStore', 'notExists', 'probeContentType'], recv=r'^(Files)$', args=[0], require_source=True)
    # kotlin.io.FilesKt | java/ql/lib/ext/kotlin.io.model.json
    rule("cq-java-path-injection-read-17", "PATH", "high", "java", ['inputStream', 'readBytes', 'readText'], recv=r'^(FilesKt)$', args=[0], require_source=True)
    # org.apache.commons.io.IOUtils | java/ql/lib/ext/org.apache.commons.io.model.json
    rule("cq-java-path-injection-read-18", "PATH", "high", "java", ['resourceToString'], recv=r'^(IOUtils)$', args=[0], require_source=True)
    # org.apache.commons.net.util.KeyManagerUtils | java/ql/lib/ext/org.apache.commons.net.model.json
    rule("cq-java-path-injection-read-19", "PATH", "high", "java", ['createClientKeyManager'], recv=r'^(KeyManagerUtils)$', args=[0, 1], require_source=True)
    # org.apache.tools.ant.AntClassLoader (+subtypes) | java/ql/lib/ext/org.apache.tools.ant.model.json
    rule("cq-java-path-injection-read-20", "PATH", "high", "java", ['addPathComponent'], recv=r'^(\w*AntClassLoader(Impl)?)$', args=[0], require_source=True)
    # org.apache.tools.ant.AntClassLoader | java/ql/lib/ext/org.apache.tools.ant.model.json
    rule("cq-java-path-injection-read-21", "PATH", "high", "java", ['AntClassLoader'], recv="new", kind="new", args=[1, 2], require_source=True)
    # org.apache.tools.ant.DirectoryScanner (+subtypes) | java/ql/lib/ext/org.apache.tools.ant.model.json
    rule("cq-java-path-injection-read-22", "PATH", "high", "java", ['setBasedir'], recv=r'^(\w*DirectoryScanner(Impl)?)$', args=[0], require_source=True)
    # org.apache.tools.ant.taskdefs.Copy (+subtypes) | java/ql/lib/ext/org.apache.tools.ant.taskdefs.model.json
    rule("cq-java-path-injection-read-23", "PATH", "high", "java", ['addFileset', 'setFile'], recv=r'^(Copy)$', args=[0], require_source=True)
    # org.apache.tools.ant.taskdefs.Expand (+subtypes) | java/ql/lib/ext/org.apache.tools.ant.taskdefs.model.json
    rule("cq-java-path-injection-read-24", "PATH", "high", "java", ['setSrc'], recv=r'^(Expand)$', args=[0], require_source=True)
    # org.kohsuke.stapler.StaplerResponse (+subtypes) | java/ql/lib/ext/org.kohsuke.stapler.model.json
    rule("cq-java-url-forward-1", "REDIRECT", "medium", "java", ['forward'], recv=r'^(\w*StaplerResponse(Impl)?)$', args=[1], require_source=True)
    # org.springframework.web.portlet.ModelAndView | java/ql/lib/ext/org.springframework.web.portlet.model.json
    rule("cq-java-url-forward-2", "REDIRECT", "medium", "java", ['ModelAndView'], recv="new", kind="new", args=[0], require_source=True)
    # org.springframework.web.portlet.ModelAndView | java/ql/lib/ext/org.springframework.web.portlet.model.json
    rule("cq-java-url-forward-3", "REDIRECT", "medium", "java", ['setViewName'], recv=r'^(ModelAndView)$', args=[0], require_source=True)
    # org.springframework.web.servlet.ModelAndView | java/ql/lib/ext/org.springframework.web.servlet.model.json
    rule("cq-java-url-forward-4", "REDIRECT", "medium", "java", ['ModelAndView'], recv="new", kind="new", args=[0], require_source=True)
    # org.springframework.web.servlet.ModelAndView | java/ql/lib/ext/org.springframework.web.servlet.model.json
    rule("cq-java-url-forward-5", "REDIRECT", "medium", "java", ['setViewName'], recv=r'^(ModelAndView)$', args=[0], require_source=True)
    # java.awt.Desktop (+subtypes) | java/ql/lib/ext/java.awt.model.json
    rule("cq-java-url-redirection-1", "REDIRECT", "medium", "java", ['browse'], recv=r'^(Desktop)$', args=[0], require_source=True)
    # org.geogebra.web.full.main.FileManager (+subtypes) | java/ql/lib/ext/org.geogebra.web.full.main.model.json
    rule("cq-java-url-redirection-2", "REDIRECT", "medium", "java", ['open'], recv=r'^(\w*FileManager(Impl)?)$', args=[0], require_source=True)
    # org.kohsuke.stapler.HttpResponses (+subtypes) | java/ql/lib/ext/org.kohsuke.stapler.model.json
    rule("cq-java-url-redirection-3", "REDIRECT", "medium", "java", ['redirectTo'], recv=r'^(\w*HttpResponses(Impl)?)$', args=[0, 1], require_source=True)
    # org.kohsuke.stapler.StaplerResponse (+subtypes) | java/ql/lib/ext/org.kohsuke.stapler.model.json
    rule("cq-java-url-redirection-4", "REDIRECT", "medium", "java", ['sendRedirect2'], recv=r'^(\w*StaplerResponse(Impl)?)$', args=[0], require_source=True)
    # org.kohsuke.stapler.StaplerResponse (+subtypes) | java/ql/lib/ext/org.kohsuke.stapler.model.json
    rule("cq-java-url-redirection-5", "REDIRECT", "medium", "java", ['sendRedirect'], recv=r'^(\w*StaplerResponse(Impl)?)$', args=[0, 1], require_source=True)
    # android.content.ContentResolver (+subtypes) | java/ql/lib/ext/android.content.model.json
    rule("cq-java-sql-injection-1", "SQLI", "critical", "java", ['delete'], recv=r'^(\w*ContentResolver(Impl)?)$', args=[1], require_source=True)
    # android.database.DatabaseUtils | java/ql/lib/ext/android.database.model.json
    rule("cq-java-sql-injection-2", "SQLI", "critical", "java", ['blobFileDescriptorForQuery', 'longForQuery', 'stringForQuery'], recv=r'^(DatabaseUtils)$', args=[1], require_source=True)
    # android.database.DatabaseUtils | java/ql/lib/ext/android.database.model.json
    rule("cq-java-sql-injection-3", "SQLI", "critical", "java", ['createDbFromSqlStatements'], recv=r'^(DatabaseUtils)$', args=[3], require_source=True)
    # android.database.DatabaseUtils | java/ql/lib/ext/android.database.model.json
    rule("cq-java-sql-injection-4", "SQLI", "critical", "java", ['queryNumEntries'], recv=r'^(DatabaseUtils)$', args=[1, 2], require_source=True)
    # android.database.sqlite.SQLiteDatabase | java/ql/lib/ext/android.database.sqlite.model.json
    rule("cq-java-sql-injection-5", "SQLI", "critical", "java", ['compileStatement', 'execPerConnectionSQL', 'execSQL', 'rawQuery'], recv=r'^(SQLiteDatabase)$', args=[0], require_source=True)
    # android.database.sqlite.SQLiteDatabase | java/ql/lib/ext/android.database.sqlite.model.json
    rule("cq-java-sql-injection-6", "SQLI", "critical", "java", ['delete'], recv=r'^(SQLiteDatabase)$', args=[0, 1], require_source=True)
    # android.database.sqlite.SQLiteDatabase | java/ql/lib/ext/android.database.sqlite.model.json
    rule("cq-java-sql-injection-7", "SQLI", "critical", "java", ['query'], recv=r'^(SQLiteDatabase)$', args=[0, 1, 2, 3, 4, 5, 6, 7, 8], require_source=True)
    # android.database.sqlite.SQLiteDatabase | java/ql/lib/ext/android.database.sqlite.model.json
    rule("cq-java-sql-injection-8", "SQLI", "critical", "java", ['queryWithFactory'], recv=r'^(SQLiteDatabase)$', args=[2, 3, 4, 6, 7, 8, 9], require_source=True)
    # android.database.sqlite.SQLiteDatabase | java/ql/lib/ext/android.database.sqlite.model.json
    rule("cq-java-sql-injection-9", "SQLI", "critical", "java", ['rawQueryWithFactory'], recv=r'^(SQLiteDatabase)$', args=[1], require_source=True)
    # android.database.sqlite.SQLiteDatabase | java/ql/lib/ext/android.database.sqlite.model.json
    rule("cq-java-sql-injection-10", "SQLI", "critical", "java", ['update', 'updateWithOnConflict'], recv=r'^(SQLiteDatabase)$', args=[0, 2], require_source=True)
    # android.database.sqlite.SQLiteQueryBuilder (+subtypes) | java/ql/lib/ext/android.database.sqlite.model.json
    rule("cq-java-sql-injection-11", "SQLI", "critical", "java", ['delete'], recv=r'^(\w*SQLiteQueryBuilder(Impl)?)$', args=[1], require_source=True)
    # android.database.sqlite.SQLiteQueryBuilder (+subtypes) | java/ql/lib/ext/android.database.sqlite.model.json
    rule("cq-java-sql-injection-12", "SQLI", "critical", "java", ['query'], recv=r'^(\w*SQLiteQueryBuilder(Impl)?)$', args=[1, 2, 4, 5, 6, 7], require_source=True)
    # com.alibaba.druid.sql.repository.SchemaRepository (+subtypes) | java/ql/lib/ext/com.alibaba.druid.sql.repository.model.json
    rule("cq-java-sql-injection-13", "SQLI", "critical", "java", ['console'], recv=r'^(\w*SchemaRepository(Impl)?)$', args=[0], require_source=True)
    # com.couchbase.client.java.Cluster (+subtypes) | java/ql/lib/ext/com.couchbase.client.java.model.json
    rule("cq-java-sql-injection-14", "SQLI", "critical", "java", ['analyticsQuery', 'query', 'queryStreaming'], recv=r'^(Cluster)$', args=[0], require_source=True)
    # io.r2dbc.spi.Batch (+subtypes) | java/ql/lib/ext/io.r2dbc.spi.model.json
    rule("cq-java-sql-injection-15", "SQLI", "critical", "java", ['add'], recv=r'^(Batch)$', args=[0], require_source=True)
    # io.r2dbc.spi.Connection (+subtypes) | java/ql/lib/ext/io.r2dbc.spi.model.json
    rule("cq-java-sql-injection-16", "SQLI", "critical", "java", ['createSavepoint', 'createStatement', 'releaseSavepoint', 'rollbackTransactionToSavepoint'], recv=r'^(Connection)$', args=[0], require_source=True)
    # io.r2dbc.spi.Statement (+subtypes) | java/ql/lib/ext/io.r2dbc.spi.model.json
    rule("cq-java-sql-injection-17", "SQLI", "critical", "java", ['returnGeneratedValues'], recv=r'^(Statement)$', args=[0], require_source=True)
    # java.sql.DatabaseMetaData (+subtypes) | java/ql/lib/ext/java.sql.model.json
    rule("cq-java-sql-injection-18", "SQLI", "critical", "java", ['getColumns', 'getPrimaryKeys'], recv=r'^(\w*DatabaseMetaData(Impl)?)$', args=[2], require_source=True)
    # liquibase.statement.core.RawSqlStatement | java/ql/lib/ext/liquibase.statement.core.model.json
    rule("cq-java-sql-injection-19", "SQLI", "critical", "java", ['RawSqlStatement'], recv="new", kind="new", args=[0], require_source=True)
    # org.apache.hadoop.hive.metastore.api.DefaultConstraintsRequest | java/ql/lib/ext/org.apache.hadoop.hive.metastore.api.model.json
    rule("cq-java-sql-injection-20", "SQLI", "critical", "java", ['DefaultConstraintsRequest'], recv="new", kind="new", args=[1], require_source=True)
    # org.apache.hadoop.hive.metastore.ObjectStore (+subtypes) | java/ql/lib/ext/org.apache.hadoop.hive.metastore.model.json
    rule("cq-java-sql-injection-21", "SQLI", "critical", "java", ['updatePartitionColumnStatistics'], recv=r'^(\w*ObjectStore(Impl)?)$', args=[0], require_source=True)
    # org.apache.hive.hcatalog.templeton.HcatDelegator (+subtypes) | java/ql/lib/ext/org.apache.hive.hcatalog.templeton.model.json
    rule("cq-java-sql-injection-22", "SQLI", "critical", "java", ['addOneColumn'], recv=r'^(\w*HcatDelegator(Impl)?)$', args=[3], require_source=True)
    # org.apache.ibatis.jdbc.SqlRunner | java/ql/lib/ext/org.apache.ibatis.jdbc.model.json
    rule("cq-java-sql-injection-23", "SQLI", "critical", "java", ['delete', 'insert', 'run', 'selectAll', 'selectOne', 'update'], recv=r'^(SqlRunner)$', args=[0], require_source=True)
    # org.hibernate.query.QueryProducer (+subtypes) | java/ql/lib/ext/org.hibernate.query.model.json
    rule("cq-java-sql-injection-24", "SQLI", "critical", "java", ['createMutationQuery', 'createNativeMutationQuery', 'createSelectionQuery'], recv=r'^(\w*QueryProducer(Impl)?)$', args=[0], require_source=True)
    # org.keycloak.models.map.storage.MapStorage (+subtypes) | java/ql/lib/ext/org.keycloak.models.map.storage.model.json
    rule("cq-java-sql-injection-25", "SQLI", "critical", "java", ['delete'], recv=r'^(\w*MapStorage(Impl)?)$', args=[0], require_source=True)
    # org.springframework.jdbc.object.BatchSqlUpdate | java/ql/lib/ext/org.springframework.jdbc.object.model.json
    rule("cq-java-sql-injection-26", "SQLI", "critical", "java", ['BatchSqlUpdate'], recv="new", kind="new", args=[1], require_source=True)
    # org.springframework.jdbc.object.MappingSqlQuery | java/ql/lib/ext/org.springframework.jdbc.object.model.json
    rule("cq-java-sql-injection-27", "SQLI", "critical", "java", ['MappingSqlQuery'], recv="new", kind="new", args=[1], require_source=True)
    # org.springframework.jdbc.object.MappingSqlQueryWithParameters | java/ql/lib/ext/org.springframework.jdbc.object.model.json
    rule("cq-java-sql-injection-28", "SQLI", "critical", "java", ['MappingSqlQueryWithParameters'], recv="new", kind="new", args=[1], require_source=True)
    # org.springframework.jdbc.object.RdbmsOperation (+subtypes) | java/ql/lib/ext/org.springframework.jdbc.object.model.json
    rule("cq-java-sql-injection-29", "SQLI", "critical", "java", ['setSql'], recv=r'^(\w*RdbmsOperation(Impl)?)$', args=[0], require_source=True)
    # org.springframework.jdbc.object.SqlCall | java/ql/lib/ext/org.springframework.jdbc.object.model.json
    rule("cq-java-sql-injection-30", "SQLI", "critical", "java", ['SqlCall'], recv="new", kind="new", args=[1], require_source=True)
    # org.springframework.jdbc.object.SqlFunction | java/ql/lib/ext/org.springframework.jdbc.object.model.json
    rule("cq-java-sql-injection-31", "SQLI", "critical", "java", ['SqlFunction'], recv="new", kind="new", args=[1], require_source=True)
    # org.springframework.jdbc.object.SqlQuery | java/ql/lib/ext/org.springframework.jdbc.object.model.json
    rule("cq-java-sql-injection-32", "SQLI", "critical", "java", ['SqlQuery'], recv="new", kind="new", args=[1], require_source=True)
    # org.springframework.jdbc.object.SqlUpdate | java/ql/lib/ext/org.springframework.jdbc.object.model.json
    rule("cq-java-sql-injection-33", "SQLI", "critical", "java", ['SqlUpdate'], recv="new", kind="new", args=[1], require_source=True)
    # org.springframework.jdbc.object.UpdatableSqlQuery | java/ql/lib/ext/org.springframework.jdbc.object.model.json
    rule("cq-java-sql-injection-34", "SQLI", "critical", "java", ['UpdatableSqlQuery'], recv="new", kind="new", args=[1], require_source=True)
    # com.jcraft.jsch.JSch (+subtypes) | java/ql/lib/ext/com.jcraft.jsch.model.json
    rule("cq-java-request-forgery-1", "SSRF", "high", "java", ['getSession'], recv=r'^(\w*JSch(Impl)?)$', args=[1], require_source=True)
    # com.zaxxer.hikari.HikariConfig | java/ql/lib/ext/com.zaxxer.hikari.model.json
    rule("cq-java-request-forgery-2", "SSRF", "high", "java", ['HikariConfig'], recv="new", kind="new", args=[0], require_source=True)
    # kotlin.io.TextStreamsKt | java/ql/lib/ext/generated/modelgenerator/kotlinstdlib.model.json
    rule("cq-java-request-forgery-3", "SSRF", "high", "java", ['readBytes'], recv=r'^(TextStreamsKt)$', args=[0], require_source=True)
    # org.apache.commons.io.file.PathUtils | java/ql/lib/ext/generated/modelgenerator/org.apache.commons.io.model.json
    rule("cq-java-request-forgery-4", "SSRF", "high", "java", ['copyFile'], recv=r'^(PathUtils)$', args=[0], require_source=True)
    # org.apache.commons.io.FileUtils (+subtypes) | java/ql/lib/ext/generated/modelgenerator/org.apache.commons.io.model.json
    rule("cq-java-request-forgery-5", "SSRF", "high", "java", ['copyURLToFile'], recv=r'^(\w*FileUtils(Impl)?)$', args=[0], require_source=True)
    # hudson.cli.FullDuplexHttpStream | java/ql/lib/ext/hudson.cli.model.json
    rule("cq-java-request-forgery-6", "SSRF", "high", "java", ['FullDuplexHttpStream'], recv="new", kind="new", args=[0, 1], require_source=True)
    # hudson.FilePath (+subtypes) | java/ql/lib/ext/hudson.model.json
    rule("cq-java-request-forgery-7", "SSRF", "high", "java", ['installIfNecessaryFrom'], recv=r'^(\w*FilePath(Impl)?)$', args=[0], require_source=True)
    # hudson.model.DownloadService (+subtypes) | java/ql/lib/ext/hudson.model.model.json
    rule("cq-java-request-forgery-8", "SSRF", "high", "java", ['loadJSON', 'loadJSONHTML'], recv=r'^(\w*DownloadService(Impl)?)$', args=[0], require_source=True)
    # hudson.model.UpdateCenterConfiguration (+subtypes) | java/ql/lib/ext/hudson.model.model.json
    rule("cq-java-request-forgery-9", "SSRF", "high", "java", ['download'], recv=r'^(\w*UpdateCenterConfiguration(Impl)?)$', args=[1], require_source=True)
    # io.micronaut.http.client.BlockingHttpClient (+subtypes) | java/ql/lib/ext/io.micronaut.http.client.model.json
    rule("cq-java-request-forgery-10", "SSRF", "high", "java", ['exchange', 'retrieve'], recv=r'^(\w*BlockingHttpClient(Impl)?)$', args=[0], require_source=True)
    # io.micronaut.http.client.HttpClient (+subtypes) | java/ql/lib/ext/io.micronaut.http.client.model.json
    rule("cq-java-request-forgery-11", "SSRF", "high", "java", ['exchange', 'retrieve'], recv=r'^(\w*HttpClient(Impl)?)$', args=[0], require_source=True)
    # io.netty.bootstrap.Bootstrap (+subtypes) | java/ql/lib/ext/io.netty.bootstrap.model.json
    rule("cq-java-request-forgery-12", "SSRF", "high", "java", ['connect'], recv=r'^(Bootstrap)$', args=[0], require_source=True)
    # io.netty.channel.Unsafe (+subtypes) | java/ql/lib/ext/io.netty.channel.model.json
    rule("cq-java-request-forgery-13", "SSRF", "high", "java", ['connect'], recv=r'^(Unsafe)$', args=[0], require_source=True)
    # io.netty.channel.ChannelDuplexHandler (+subtypes) | java/ql/lib/ext/io.netty.channel.model.json
    rule("cq-java-request-forgery-14", "SSRF", "high", "java", ['connect'], recv=r'^(\w*ChannelDuplexHandler(Impl)?)$', args=[1], require_source=True)
    # io.netty.channel.ChannelOutboundHandlerAdapter (+subtypes) | java/ql/lib/ext/io.netty.channel.model.json
    rule("cq-java-request-forgery-15", "SSRF", "high", "java", ['connect'], recv=r'^(\w*ChannelOutboundHandlerAdapter(Impl)?)$', args=[1], require_source=True)
    # io.netty.channel.ChannelOutboundInvoker (+subtypes) | java/ql/lib/ext/io.netty.channel.model.json
    rule("cq-java-request-forgery-16", "SSRF", "high", "java", ['connect'], recv=r'^(\w*ChannelOutboundInvoker(Impl)?)$', args=[0], require_source=True)
    # io.netty.channel.DefaultChannelPipeline | java/ql/lib/ext/io.netty.channel.model.json
    rule("cq-java-request-forgery-17", "SSRF", "high", "java", ['connect'], recv=r'^(DefaultChannelPipeline)$', args=[0], require_source=True)
    # io.netty.handler.codec.http.DefaultFullHttpRequest | java/ql/lib/ext/io.netty.handler.codec.http.model.json
    rule("cq-java-request-forgery-18", "SSRF", "high", "java", ['DefaultFullHttpRequest'], recv="new", kind="new", args=[2], require_source=True)
    # io.netty.handler.codec.http.DefaultHttpRequest | java/ql/lib/ext/io.netty.handler.codec.http.model.json
    rule("cq-java-request-forgery-19", "SSRF", "high", "java", ['DefaultHttpRequest'], recv="new", kind="new", args=[2], require_source=True)
    # io.netty.util.internal.SocketUtils | java/ql/lib/ext/io.netty.util.internal.model.json
    rule("cq-java-request-forgery-20", "SSRF", "high", "java", ['connect'], recv=r'^(SocketUtils)$', args=[1], require_source=True)
    # jakarta.activation.URLDataSource | java/ql/lib/ext/jakarta.activation.model.json
    rule("cq-java-request-forgery-21", "SSRF", "high", "java", ['URLDataSource'], recv="new", kind="new", args=[0], require_source=True)
    # java.net.http.HttpClient (+subtypes) | java/ql/lib/ext/java.net.http.model.json
    rule("cq-java-request-forgery-22", "SSRF", "high", "java", ['send'], recv=r'^(\w*HttpClient(Impl)?)$', args=[0], require_source=True)
    # java.net.http.HttpRequest | java/ql/lib/ext/java.net.http.model.json
    rule("cq-java-request-forgery-23", "SSRF", "high", "java", ['newBuilder'], recv=r'^(HttpRequest)$', args=[0], require_source=True)
    # java.net.http.Builder | java/ql/lib/ext/java.net.http.model.json
    rule("cq-java-request-forgery-24", "SSRF", "high", "java", ['uri'], recv=r'^(Builder)$', args=[0], require_source=True)
    # java.net.DatagramPacket | java/ql/lib/ext/java.net.model.json
    rule("cq-java-request-forgery-25", "SSRF", "high", "java", ['DatagramPacket'], recv="new", kind="new", args=[3], require_source=True)
    # java.net.DatagramPacket (+subtypes) | java/ql/lib/ext/java.net.model.json
    rule("cq-java-request-forgery-26", "SSRF", "high", "java", ['setAddress', 'setSocketAddress'], recv=r'^(\w*DatagramPacket(Impl)?)$', args=[0], require_source=True)
    # java.net.URL | java/ql/lib/ext/java.net.model.json
    rule("cq-java-request-forgery-27", "SSRF", "high", "java", ['openConnection'], recv=r'^(URL)$', args=[0], require_source=True)
    # java.net.URLClassLoader | java/ql/lib/ext/java.net.model.json
    rule("cq-java-request-forgery-28", "SSRF", "high", "java", ['URLClassLoader'], recv="new", kind="new", args=[0, 1], require_source=True)
    # java.net.URLClassLoader | java/ql/lib/ext/java.net.model.json
    rule("cq-java-request-forgery-29", "SSRF", "high", "java", ['newInstance'], recv=r'^(URLClassLoader)$', args=[0], require_source=True)
    # java.sql.Driver | java/ql/lib/ext/java.sql.model.json
    rule("cq-java-request-forgery-30", "SSRF", "high", "java", ['connect'], recv=r'^(Driver)$', args=[0], require_source=True)
    # javafx.scene.web.WebEngine | java/ql/lib/ext/javafx.scene.web.model.json
    rule("cq-java-request-forgery-31", "SSRF", "high", "java", ['load'], recv=r'^(WebEngine)$', args=[0], require_source=True)
    # javax.activation.URLDataSource | java/ql/lib/ext/javax.activation.model.json
    rule("cq-java-request-forgery-32", "SSRF", "high", "java", ['URLDataSource'], recv="new", kind="new", args=[0], require_source=True)
    # okhttp3.OkHttpClient (+subtypes) | java/ql/lib/ext/okhttp3.model.json
    rule("cq-java-request-forgery-33", "SSRF", "high", "java", ['newCall'], recv=r'^(\w*OkHttpClient(Impl)?)$', args=[0], require_source=True)
    # okhttp3.Request | java/ql/lib/ext/okhttp3.model.json
    rule("cq-java-request-forgery-34", "SSRF", "high", "java", ['Request'], recv="new", kind="new", args=[0], require_source=True)
    # org.apache.commons.jelly.JellyContext | java/ql/lib/ext/org.apache.commons.jelly.model.json
    rule("cq-java-request-forgery-35", "SSRF", "high", "java", ['JellyContext'], recv="new", kind="new", args=[0, 1, 2], require_source=True)
    # org.apache.commons.net.SocketClient (+subtypes) | java/ql/lib/ext/org.apache.commons.net.model.json
    rule("cq-java-request-forgery-36", "SSRF", "high", "java", ['connect'], recv=r'^(\w*SocketClient(Impl)?)$', args=[0], require_source=True)
    # org.apache.cxf.catalog.OASISCatalogManager (+subtypes) | java/ql/lib/ext/org.apache.cxf.catalog.model.json
    rule("cq-java-request-forgery-37", "SSRF", "high", "java", ['loadCatalog'], recv=r'^(\w*OASISCatalogManager(Impl)?)$', args=[0], require_source=True)
    # org.apache.cxf.common.classloader.ClassLoaderUtils (+subtypes) | java/ql/lib/ext/org.apache.cxf.common.classloader.model.json
    rule("cq-java-request-forgery-38", "SSRF", "high", "java", ['getURLClassLoader'], recv=r'^(\w*ClassLoaderUtils(Impl)?)$', args=[0], require_source=True)
    # org.apache.cxf.resource.ExtendedURIResolver (+subtypes) | java/ql/lib/ext/org.apache.cxf.resource.model.json
    rule("cq-java-request-forgery-39", "SSRF", "high", "java", ['resolve'], recv=r'^(\w*ExtendedURIResolver(Impl)?)$', args=[0], require_source=True)
    # org.apache.cxf.resource.URIResolver | java/ql/lib/ext/org.apache.cxf.resource.model.json
    rule("cq-java-request-forgery-40", "SSRF", "high", "java", ['URIResolver'], recv="new", kind="new", args=[0, 1], require_source=True)
    # org.apache.cxf.resource.URIResolver (+subtypes) | java/ql/lib/ext/org.apache.cxf.resource.model.json
    rule("cq-java-request-forgery-41", "SSRF", "high", "java", ['resolve'], recv=r'^(\w*URIResolver(Impl)?)$', args=[1], require_source=True)
    # org.apache.hc.client5.http.async.methods.BasicHttpRequests (+subtypes) | java/ql/lib/ext/org.apache.hc.client5.http.async.methods.model.json
    rule("cq-java-request-forgery-42", "SSRF", "high", "java", ['create'], recv=r'^(\w*BasicHttpRequests(Impl)?)$', args=[1], require_source=True)
    # org.apache.hc.client5.http.async.methods.BasicHttpRequests (+subtypes) | java/ql/lib/ext/org.apache.hc.client5.http.async.methods.model.json
    rule("cq-java-request-forgery-43", "SSRF", "high", "java", ['trace'], recv=r'^(\w*BasicHttpRequests(Impl)?)$', args=[0], require_source=True)
    # org.apache.hc.client5.http.async.methods.ConfigurableHttpRequest | java/ql/lib/ext/org.apache.hc.client5.http.async.methods.model.json
    rule("cq-java-request-forgery-44", "SSRF", "high", "java", ['ConfigurableHttpRequest'], recv="new", kind="new", args=[1], require_source=True)
    # org.apache.hc.client5.http.async.methods.SimpleHttpRequest (+subtypes) | java/ql/lib/ext/org.apache.hc.client5.http.async.methods.model.json
    rule("cq-java-request-forgery-45", "SSRF", "high", "java", ['create'], recv=r'^(\w*SimpleHttpRequest(Impl)?)$', args=[1], require_source=True)
    # org.apache.hc.client5.http.async.methods.SimpleHttpRequests (+subtypes) | java/ql/lib/ext/org.apache.hc.client5.http.async.methods.model.json
    rule("cq-java-request-forgery-46", "SSRF", "high", "java", ['create'], recv=r'^(\w*SimpleHttpRequests(Impl)?)$', args=[1], require_source=True)
    # org.apache.hc.client5.http.async.methods.SimpleHttpRequests (+subtypes) | java/ql/lib/ext/org.apache.hc.client5.http.async.methods.model.json
    rule("cq-java-request-forgery-47", "SSRF", "high", "java", ['delete', 'get', 'head', 'options', 'patch', 'post', 'put', 'trace'], recv=r'^(\w*SimpleHttpRequests(Impl)?)$', args=[0], require_source=True)
    # org.apache.hc.client5.http.async.methods.SimpleRequestBuilder (+subtypes) | java/ql/lib/ext/org.apache.hc.client5.http.async.methods.model.json
    rule("cq-java-request-forgery-48", "SSRF", "high", "java", ['trace'], recv=r'^(\w*SimpleRequestBuilder(Impl)?)$', args=[0], require_source=True)
    # org.apache.hc.client5.http.classic.methods.ClassicHttpRequests (+subtypes) | java/ql/lib/ext/org.apache.hc.client5.http.classic.methods.model.json
    rule("cq-java-request-forgery-49", "SSRF", "high", "java", ['create'], recv=r'^(\w*ClassicHttpRequests(Impl)?)$', args=[1], require_source=True)
    # org.apache.hc.client5.http.classic.methods.ClassicHttpRequests (+subtypes) | java/ql/lib/ext/org.apache.hc.client5.http.classic.methods.model.json
    rule("cq-java-request-forgery-50", "SSRF", "high", "java", ['delete', 'get', 'head', 'options', 'patch', 'post', 'put', 'trace'], recv=r'^(\w*ClassicHttpRequests(Impl)?)$', args=[0], require_source=True)
    # org.apache.hc.client5.http.fluent.Request (+subtypes) | java/ql/lib/ext/org.apache.hc.client5.http.fluent.model.json
    rule("cq-java-request-forgery-51", "SSRF", "high", "java", ['create'], recv=r'^(Request)$', args=[1], require_source=True)
    # org.apache.hc.client5.http.fluent.Request (+subtypes) | java/ql/lib/ext/org.apache.hc.client5.http.fluent.model.json
    rule("cq-java-request-forgery-52", "SSRF", "high", "java", ['trace'], recv=r'^(Request)$', args=[0], require_source=True)
    # org.apache.hc.core5.http.impl.bootstrap.HttpAsyncRequester (+subtypes) | java/ql/lib/ext/org.apache.hc.core5.http.impl.bootstrap.model.json
    rule("cq-java-request-forgery-53", "SSRF", "high", "java", ['connect'], recv=r'^(\w*HttpAsyncRequester(Impl)?)$', args=[0], require_source=True)
    # org.apache.hc.core5.http.io.support.ClassicRequestBuilder (+subtypes) | java/ql/lib/ext/org.apache.hc.core5.http.io.support.model.json
    rule("cq-java-request-forgery-54", "SSRF", "high", "java", ['trace'], recv=r'^(\w*ClassicRequestBuilder(Impl)?)$', args=[0], require_source=True)
    # org.apache.hc.core5.http.HttpRequestFactory (+subtypes) | java/ql/lib/ext/org.apache.hc.core5.http.model.json
    rule("cq-java-request-forgery-55", "SSRF", "high", "java", ['newHttpRequest'], recv=r'^(\w*HttpRequestFactory(Impl)?)$', args=[1], require_source=True)
    # org.apache.hc.core5.http.nio.support.AsyncRequestBuilder (+subtypes) | java/ql/lib/ext/org.apache.hc.core5.http.nio.support.model.json
    rule("cq-java-request-forgery-56", "SSRF", "high", "java", ['trace'], recv=r'^(\w*AsyncRequestBuilder(Impl)?)$', args=[0], require_source=True)
    # org.apache.hc.core5.http.nio.support.BasicRequestProducer | java/ql/lib/ext/org.apache.hc.core5.http.nio.support.model.json
    rule("cq-java-request-forgery-57", "SSRF", "high", "java", ['BasicRequestProducer'], recv="new", kind="new", args=[1], require_source=True)
    # org.apache.hc.core5.http.support.BasicRequestBuilder (+subtypes) | java/ql/lib/ext/org.apache.hc.core5.http.support.model.json
    rule("cq-java-request-forgery-58", "SSRF", "high", "java", ['trace'], recv=r'^(\w*BasicRequestBuilder(Impl)?)$', args=[0], require_source=True)
    # org.apache.http.client.methods.RequestBuilder | java/ql/lib/ext/org.apache.http.client.methods.model.json
    rule("cq-java-request-forgery-59", "SSRF", "high", "java", ['delete', 'get', 'head', 'options', 'patch', 'post', 'put', 'trace'], recv=r'^(RequestBuilder)$', args=[0], require_source=True)
    # org.apache.http.client.HttpClient (+subtypes) | java/ql/lib/ext/org.apache.http.client.model.json
    rule("cq-java-request-forgery-60", "SSRF", "high", "java", ['execute'], recv=r'^(\w*HttpClient(Impl)?)$', args=[0], require_source=True)
    # org.apache.http.HttpRequestFactory (+subtypes) | java/ql/lib/ext/org.apache.http.model.json
    rule("cq-java-request-forgery-61", "SSRF", "high", "java", ['newHttpRequest'], recv=r'^(\w*HttpRequestFactory(Impl)?)$', args=[1], require_source=True)
    # org.codehaus.cargo.container.installer.ZipURLInstaller | java/ql/lib/ext/org.codehaus.cargo.container.installer.model.json
    rule("cq-java-request-forgery-62", "SSRF", "high", "java", ['ZipURLInstaller'], recv="new", kind="new", args=[0], require_source=True)
    # org.eclipse.jetty.client.HttpClient (+subtypes) | java/ql/lib/ext/org.eclipse.jetty.client.model.json
    rule("cq-java-request-forgery-63", "SSRF", "high", "java", ['GET', 'newRequest'], recv=r'^(\w*HttpClient(Impl)?)$', args=[0], require_source=True)
    # org.influxdb.InfluxDBFactory | java/ql/lib/ext/org.influxdb.model.json
    rule("cq-java-request-forgery-64", "SSRF", "high", "java", ['connect'], recv=r'^(InfluxDBFactory)$', args=[0], require_source=True)
    # org.jdbi.v3.core.Jdbi | java/ql/lib/ext/org.jdbi.v3.core.model.json
    rule("cq-java-request-forgery-65", "SSRF", "high", "java", ['create', 'open'], recv=r'^(Jdbi)$', args=[0], require_source=True)
    # org.kohsuke.stapler.HttpResponses (+subtypes) | java/ql/lib/ext/org.kohsuke.stapler.model.json
    rule("cq-java-request-forgery-66", "SSRF", "high", "java", ['staticResource'], recv=r'^(\w*HttpResponses(Impl)?)$', args=[0], require_source=True)
    # org.kohsuke.stapler.StaplerResponse (+subtypes) | java/ql/lib/ext/org.kohsuke.stapler.model.json
    rule("cq-java-request-forgery-67", "SSRF", "high", "java", ['reverseProxyTo'], recv=r'^(\w*StaplerResponse(Impl)?)$', args=[0], require_source=True)
    # org.springframework.core.io.ResourceLoader (+subtypes) | java/ql/lib/ext/org.springframework.core.io.model.json
    rule("cq-java-request-forgery-68", "SSRF", "high", "java", ['getResource'], recv=r'^(\w*ResourceLoader(Impl)?)$', args=[0], require_source=True)
    # org.springframework.http.RequestEntity | java/ql/lib/ext/org.springframework.http.model.json
    rule("cq-java-request-forgery-69", "SSRF", "high", "java", ['RequestEntity'], recv="new", kind="new", args=[1, 2, 3], require_source=True)
    # org.springframework.http.RequestEntity | java/ql/lib/ext/org.springframework.http.model.json
    rule("cq-java-request-forgery-70", "SSRF", "high", "java", ['delete', 'get', 'head', 'options', 'patch', 'post', 'put'], recv=r'^(RequestEntity)$', args=[0], require_source=True)
    # org.springframework.http.RequestEntity | java/ql/lib/ext/org.springframework.http.model.json
    rule("cq-java-request-forgery-71", "SSRF", "high", "java", ['method'], recv=r'^(RequestEntity)$', args=[1], require_source=True)
    # org.springframework.jdbc.datasource.DriverManagerDataSource | java/ql/lib/ext/org.springframework.jdbc.datasource.model.json
    rule("cq-java-request-forgery-72", "SSRF", "high", "java", ['DriverManagerDataSource'], recv="new", kind="new", args=[0], require_source=True)
    # org.springframework.web.client.RestTemplate | java/ql/lib/ext/org.springframework.web.client.model.json
    rule("cq-java-request-forgery-73", "SSRF", "high", "java", ['doExecute', 'execute', 'optionsForAllow'], recv=r'^(RestTemplate)$', args=[0], require_source=True)
    # org.springframework.web.reactive.function.client.UriSpec (+subtypes) | java/ql/lib/ext/org.springframework.web.reactive.function.client.model.json
    rule("cq-java-request-forgery-74", "SSRF", "high", "java", ['uri'], recv=r'^(\w*UriSpec(Impl)?)$', args=[0], require_source=True)
    # play.libs.ws.WSClient (+subtypes) | java/ql/lib/ext/play.libs.ws.model.json
    rule("cq-java-request-forgery-75", "SSRF", "high", "java", ['url'], recv=r'^(\w*WSClient(Impl)?)$', args=[0], require_source=True)
    # play.libs.ws.StandaloneWSClient (+subtypes) | java/ql/lib/ext/play.libs.ws.model.json
    rule("cq-java-request-forgery-76", "SSRF", "high", "java", ['url'], recv=r'^(\w*StandaloneWSClient(Impl)?)$', args=[0], require_source=True)
    # freemarker.template.Template | java/ql/lib/ext/freemarker.template.model.json
    rule("cq-java-template-injection-1", "SSTI", "high", "java", ['Template'], recv="new", kind="new", args=[1, 2], require_source=True)
    # org.apache.velocity.app.Velocity (+subtypes) | java/ql/lib/ext/org.apache.velocity.app.model.json
    rule("cq-java-template-injection-2", "SSTI", "high", "java", ['mergeTemplate'], recv=r'^(Velocity)$', args=[2], require_source=True)
    # org.apache.velocity.app.VelocityEngine (+subtypes) | java/ql/lib/ext/org.apache.velocity.app.model.json
    rule("cq-java-template-injection-3", "SSTI", "high", "java", ['mergeTemplate'], recv=r'^(\w*VelocityEngine(Impl)?)$', args=[2], require_source=True)
    # org.apache.velocity.runtime.resource.util.StringResourceRepository (+subtypes) | java/ql/lib/ext/org.apache.velocity.runtime.resource.util.model.json
    rule("cq-java-template-injection-4", "SSTI", "high", "java", ['putStringResource'], recv=r'^(\w*StringResourceRepository(Impl)?)$', args=[1], require_source=True)
    # org.thymeleaf.ITemplateEngine (+subtypes) | java/ql/lib/ext/org.thymeleaf.model.json
    rule("cq-java-template-injection-5", "SSTI", "high", "java", ['processThrottled'], recv=r'^(\w*ITemplateEngine(Impl)?)$', args=[0], require_source=True)
    # org.apache.struts2.dispatcher.SessionMap | java/ql/lib/ext/org.apache.struts2.dispatcher.model.json
    rule("cq-java-trust-boundary-violation-1", "TRUST", "medium", "java", ['put'], recv=r'^(SessionMap)$', args=[0, 1], require_source=True)
    # org.apache.struts2.interceptor.SessionAware | java/ql/lib/ext/org.apache.struts2.interceptor.model.json
    rule("cq-java-trust-boundary-violation-2", "TRUST", "medium", "java", ['setSession', 'withSession'], recv=r'^(SessionAware)$', args=[0], require_source=True)
    # play.mvc.Result | java/ql/lib/ext/play.mvc.model.json
    rule("cq-java-trust-boundary-violation-3", "TRUST", "medium", "java", ['addingToSession'], recv=r'^(Result)$', args=[1, 2], require_source=True)
    # javax.xml.xpath.XPath (+subtypes) | java/ql/lib/ext/javax.xml.xpath.model.json
    rule("cq-java-xpath-injection-1", "XPATH", "high", "java", ['compile', 'evaluate', 'evaluateExpression'], recv=r'^(\w*XPath(Impl)?)$', args=[0], require_source=True)
    # org.apache.cxf.helpers.XPathUtils (+subtypes) | java/ql/lib/ext/org.apache.cxf.helpers.model.json
    rule("cq-java-xpath-injection-2", "XPATH", "high", "java", ['getValue', 'getValueList', 'getValueNode', 'getValueString', 'isExist'], recv=r'^(\w*XPathUtils(Impl)?)$', args=[0], require_source=True)
    # org.dom4j.DocumentFactory (+subtypes) | java/ql/lib/ext/org.dom4j.model.json
    rule("cq-java-xpath-injection-3", "XPATH", "high", "java", ['createPattern', 'createXPath', 'createXPathFilter'], recv=r'^(\w*DocumentFactory(Impl)?)$', args=[0], require_source=True)
    # org.dom4j.DocumentHelper | java/ql/lib/ext/org.dom4j.model.json
    rule("cq-java-xpath-injection-4", "XPATH", "high", "java", ['createPattern', 'createXPath', 'createXPathFilter', 'selectNodes'], recv=r'^(DocumentHelper)$', args=[0], require_source=True)
    # org.dom4j.DocumentHelper | java/ql/lib/ext/org.dom4j.model.json
    rule("cq-java-xpath-injection-5", "XPATH", "high", "java", ['sort'], recv=r'^(DocumentHelper)$', args=[1], require_source=True)
    # org.dom4j.Node (+subtypes) | java/ql/lib/ext/org.dom4j.model.json
    rule("cq-java-xpath-injection-6", "XPATH", "high", "java", ['createXPath', 'matches', 'numberValueOf', 'selectObject', 'selectSingleNode', 'valueOf'], recv=r'^(Node)$', args=[0], require_source=True)
    # org.dom4j.Node (+subtypes) | java/ql/lib/ext/org.dom4j.model.json
    rule("cq-java-xpath-injection-7", "XPATH", "high", "java", ['selectNodes'], recv=r'^(Node)$', args=[0, 1], require_source=True)
    # org.dom4j.tree.AbstractNode (+subtypes) | java/ql/lib/ext/org.dom4j.tree.model.json
    rule("cq-java-xpath-injection-8", "XPATH", "high", "java", ['createPattern', 'createXPathFilter'], recv=r'^(\w*AbstractNode(Impl)?)$', args=[0], require_source=True)
    # org.dom4j.util.ProxyDocumentFactory (+subtypes) | java/ql/lib/ext/org.dom4j.util.model.json
    rule("cq-java-xpath-injection-9", "XPATH", "high", "java", ['createPattern', 'createXPath', 'createXPathFilter'], recv=r'^(\w*ProxyDocumentFactory(Impl)?)$', args=[0], require_source=True)
    # hudson.util.FormValidation (+subtypes) | java/ql/lib/ext/hudson.util.model.json
    rule("cq-java-html-injection-1", "XSS", "medium", "java", ['errorWithMarkup', 'okWithMarkup', 'warningWithMarkup'], recv=r'^(\w*FormValidation(Impl)?)$', args=[0], require_source=True)
    # hudson.util.FormValidation (+subtypes) | java/ql/lib/ext/hudson.util.model.json
    rule("cq-java-html-injection-2", "XSS", "medium", "java", ['respond'], recv=r'^(\w*FormValidation(Impl)?)$', args=[1], require_source=True)
    # jakarta.faces.context.ResponseStream (+subtypes) | java/ql/lib/ext/jakarta.faces.context.model.json
    rule("cq-java-html-injection-3", "XSS", "medium", "java", ['write'], recv=r'^(\w*ResponseStream(Impl)?)$', args=[0], require_source=True)
    # jakarta.faces.context.ResponseWriter (+subtypes) | java/ql/lib/ext/jakarta.faces.context.model.json
    rule("cq-java-html-injection-4", "XSS", "medium", "java", ['write'], recv=r'^(\w*ResponseWriter(Impl)?)$', args=[0], require_source=True)
    # javax.faces.context.ResponseStream (+subtypes) | java/ql/lib/ext/javax.faces.context.model.json
    rule("cq-java-html-injection-5", "XSS", "medium", "java", ['write'], recv=r'^(\w*ResponseStream(Impl)?)$', args=[0], require_source=True)
    # javax.faces.context.ResponseWriter (+subtypes) | java/ql/lib/ext/javax.faces.context.model.json
    rule("cq-java-html-injection-6", "XSS", "medium", "java", ['write'], recv=r'^(\w*ResponseWriter(Impl)?)$', args=[0], require_source=True)
    # org.apache.hc.core5.http.HttpEntityContainer (+subtypes) | java/ql/lib/ext/org.apache.hc.core5.http.model.json
    rule("cq-java-html-injection-7", "XSS", "medium", "java", ['setEntity'], recv=r'^(\w*HttpEntityContainer(Impl)?)$', args=[0], require_source=True)
    # org.apache.http.HttpResponse (+subtypes) | java/ql/lib/ext/org.apache.http.model.json
    rule("cq-java-html-injection-8", "XSS", "medium", "java", ['setEntity'], recv=r'^(\w*HttpResponse(Impl)?)$', args=[0], require_source=True)
    # org.apache.http.util.EntityUtils (+subtypes) | java/ql/lib/ext/org.apache.http.util.model.json
    rule("cq-java-html-injection-9", "XSS", "medium", "java", ['updateEntity'], recv=r'^(\w*EntityUtils(Impl)?)$', args=[1], require_source=True)
    # org.apache.cxf.transform.XSLTUtils (+subtypes) | java/ql/lib/ext/org.apache.cxf.feature.transform.model.json
    rule("cq-java-xslt-injection-1", "XXE", "high", "java", ['transform'], recv=r'^(\w*XSLTUtils(Impl)?)$', args=[0], require_source=True)
    # org.apache.poi.poifs.crypt.agile.AgileEncryptionInfoBuilder (+subtypes) | java/ql/lib/ext/generated/llmgenerator/org.apache.poi.poifs.crypt.agile.model.json
    rule("cq-java-xxe-1", "XXE", "high", "java", ['parseDescriptor'], recv=r'^(\w*AgileEncryptionInfoBuilder(Impl)?)$', args=[0], require_source=True)
    # ============================================================ python
    # ParamikoProxyCommand extends SystemCommandExecution | python/ql/lib/semmle/python/frameworks/Paramiko.qll
    rule("cq-python-command-injection-1", "CMDI", "critical", "python", ['ProxyCommand'], recv=r'^(paramiko)$', kw=['command_line'], args=[0], require_source=True)
    # PexpectCommandExec extends SystemCommandExecution | python/ql/lib/semmle/python/frameworks/Pexpect.qll
    rule("cq-python-command-injection-2", "CMDI", "critical", "python", ['runu'], recv=r'^(pexpect)$', kw=['command'], args=[0], require_source=True)
    # PexpectPopenSpawn extends SystemCommandExecution | python/ql/lib/semmle/python/frameworks/Pexpect.qll
    rule("cq-python-command-injection-3", "CMDI", "critical", "python", ['PopenSpawn'], recv=r'^(pexpect\.popen_spawn|popen_spawn)$', kw=['cmd'], args=[0], require_source=True)
    # OsSpawnCall extends SystemCommandExecution,FileSystemAccess | python/ql/lib/semmle/python/frameworks/Stdlib.qll
    rule("cq-python-command-injection-4", "CMDI", "critical", "python", ['spawnl'], recv=r'^(os)$', kw=['file'], args=[1], require_source=True)
    # Popen2PopenCall extends SystemCommandExecution | python/ql/lib/semmle/python/frameworks/Stdlib.qll
    rule("cq-python-command-injection-5", "CMDI", "critical", "python", ['Popen3', 'Popen4', 'popen2', 'popen3', 'popen4'], recv=r'^(popen2)$', kw=['cmd'], args=[0], require_source=True)
    # EventLoopSubprocessExec extends SystemCommandExecution,FileSystemAccess | python/ql/lib/semmle/python/frameworks/Stdlib.qll
    rule("cq-python-command-injection-6", "CMDI", "critical", "python", ['subprocess_exec'], recv=r'^(asyncio\.get_running_loop|get_running_loop)$', args=[1], require_source=True)
    # EventLoopSubprocessShell extends SystemCommandExecution,FileSystemAccess | python/ql/lib/semmle/python/frameworks/Stdlib.qll
    rule("cq-python-command-injection-7", "CMDI", "critical", "python", ['subprocess_shell'], recv=r'^(asyncio\.get_running_loop|get_running_loop)$', kw=['cmd'], args=[1], require_source=True)
    # TorchPackageImporter extends Decoding | python/ql/lib/semmle/python/frameworks/Torch.qll
    rule("cq-python-unsafe-deserialization-1", "DESER", "critical", "python", ['PackageImporter'], recv=r'^(package|torch\.package)$', kw=['file_or_buffer'], args=[0], require_source=True)
    # TorchJitLoad extends Decoding | python/ql/lib/semmle/python/frameworks/Torch.qll
    rule("cq-python-unsafe-deserialization-2", "DESER", "critical", "python", ['load'], recv=r'^(jit|torch\.jit)$', kw=['f'], args=[0], require_source=True)
    # LdapQueryExecution extends Ldap::LdapExecution | python/ql/lib/semmle/python/frameworks/Ldap.qll
    rule("cq-python-ldap-injection-1", "LDAP", "high", "python", ['search', 'search_ext', 'search_ext_s', 'search_s', 'search_st'], recv=r'^(initialize)$|(^|\.)(initialize)\(', kw=['base', 'filterstr'], args=[0, 2], require_source=True)
    # LdapQueryExecution extends Ldap::LdapExecution | python/ql/lib/semmle/python/frameworks/Ldap3.qll
    rule("cq-python-ldap-injection-2", "LDAP", "high", "python", ['search'], recv=r'^(Connection)$|(^|\.)(Connection)\(|^\w*Connection$', kw=['search_base', 'search_filter'], args=[0, 1], require_source=True)
    # asyncpg.~Connection Member[copy_from_query,copy_from_table].Argument[output:] | python/ql/lib/semmle/python/frameworks/Asyncpg.model.json
    rule("cq-python-path-injection-1", "PATH", "high", "python", ['copy_from_query', 'copy_from_table'], recv=r'^(acquire|connect|create_pool)$|(^|\.)(acquire|connect|create_pool)\(', kw=['output'], args=[], require_source=True)
    # asyncpg.~Connection Member[copy_to_table].Argument[source:] | python/ql/lib/semmle/python/frameworks/Asyncpg.model.json
    rule("cq-python-path-injection-2", "PATH", "high", "python", ['copy_to_table'], recv=r'^(acquire|connect|create_pool)$|(^|\.)(acquire|connect|create_pool)\(', kw=['source'], args=[], require_source=True)
    # zipfile.ZipFile Member[extractall].Argument[0,path:] | python/ql/lib/semmle/python/frameworks/Stdlib.model.json
    rule("cq-python-path-injection-3", "PATH", "high", "python", ['extractall'], recv=r'^(ZipFile)$|(^|\.)(ZipFile)\(|^\w*ZipFile$', kw=['path'], args=[0], require_source=True)
    # FileResponseCall extends FileSystemAccess | python/ql/lib/semmle/python/frameworks/Aiofile.qll
    rule("cq-python-path-injection-4", "PATH", "high", "python", ['AIOFile', 'async_open'], recv=r'^(aiofile)$', kw=['file_specifier', 'filename'], args=[0], require_source=True)
    # FileStreamCall extends FileSystemAccess | python/ql/lib/semmle/python/frameworks/Anyio.qll
    rule("cq-python-path-injection-5", "PATH", "high", "python", ['from_path'], recv=r'^(FileReadStream|FileWriteStream|anyio\.streams\.file\.FileReadStream|anyio\.streams\.file\.FileWriteStream|file\.FileReadStream|file\.FileWriteStream|streams\.file\.FileReadStream|streams\.file\.FileWriteStream)$', kw=['path'], args=[0], require_source=True)
    # PathCall extends FileSystemAccess | python/ql/lib/semmle/python/frameworks/Anyio.qll
    rule("cq-python-path-injection-6", "PATH", "high", "python", ['Path'], recv=r'^(anyio)$', args=[0], require_source=True)
    # OpenFileCall extends FileSystemAccess | python/ql/lib/semmle/python/frameworks/Anyio.qll
    rule("cq-python-path-injection-7", "PATH", "high", "python", ['open_file'], recv=r'^(anyio)$', kw=['file'], args=[0], require_source=True)
    # FileResponseCall extends FileSystemAccess | python/ql/lib/semmle/python/frameworks/Cherrypy.qll
    rule("cq-python-path-injection-8", "PATH", "high", "python", ['serve_download', 'serve_file', 'staticfile'], recv=r'^(cherrypy\.lib\.static|lib\.static|static)$', kw=['filename', 'path'], args=[0], require_source=True)
    # FlaskSendFromDirectoryCall extends FileSystemAccess | python/ql/lib/semmle/python/frameworks/Flask.qll
    rule("cq-python-path-injection-9", "PATH", "high", "python", ['send_from_directory'], recv=r'^(flask)$', kw=['directory', 'filename'], args=[0, 1], require_source=True)
    # FileResponseCall extends FileSystemAccess | python/ql/lib/semmle/python/frameworks/Sanic.qll
    rule("cq-python-path-injection-10", "PATH", "high", "python", ['file', 'file_stream'], recv=r'^(response|sanic\.response)$', kw=['location'], args=[0], require_source=True)
    # OsOpenCall extends FileSystemAccess; OsAccessCall extends FileSystemAccess; OsChdirCall extends FileSystemAccess; OsChflagsCall extends FileSystemAccess; OsChmo | python/ql/lib/semmle/python/frameworks/Stdlib.qll
    rule("cq-python-path-injection-11", "PATH", "high", "python", ['add_dll_directory', 'chdir', 'chflags', 'chroot', 'getxattr', 'lchflags', 'lchmod', 'listxattr', 'mknod', 'pathconf', 'readlink', 'removexattr', 'rmdir', 'setxattr', 'startfile', 'statvfs'], recv=r'^(os)$', kw=['path'], args=[0], require_source=True)
    # OsLinkCall extends FileSystemAccess; OsRenameCall extends FileSystemAccess; OsReplaceCall extends FileSystemAccess; OsSymlinkCall extends FileSystemAccess | python/ql/lib/semmle/python/frameworks/Stdlib.qll
    rule("cq-python-path-injection-12", "PATH", "high", "python", ['rename'], recv=r'^(os)$', kw=['dst', 'src'], args=[0, 1], require_source=True)
    # OsMakedirsCall extends FileSystemAccess; OsRemovedirsCall extends FileSystemAccess | python/ql/lib/semmle/python/frameworks/Stdlib.qll
    rule("cq-python-path-injection-13", "PATH", "high", "python", ['removedirs'], recv=r'^(os)$', kw=['name'], args=[0], require_source=True)
    # OsRenamesCall extends FileSystemAccess | python/ql/lib/semmle/python/frameworks/Stdlib.qll
    rule("cq-python-path-injection-14", "PATH", "high", "python", ['renames'], recv=r'^(os)$', kw=['new', 'old'], args=[0, 1], require_source=True)
    # OsWalkCall extends FileSystemAccess; OsFwalkCall extends FileSystemAccess | python/ql/lib/semmle/python/frameworks/Stdlib.qll
    rule("cq-python-path-injection-15", "PATH", "high", "python", ['fwalk'], recv=r'^(os)$', kw=['top'], args=[0], require_source=True)
    # OpenCodeCall extends FileSystemAccess | python/ql/lib/semmle/python/frameworks/Stdlib.qll
    rule("cq-python-path-injection-16", "PATH", "high", "python", ['open_code'], recv=r'^(io)$', kw=['path'], args=[0], require_source=True)
    # TempfileMkstempCall extends FileSystemAccess; TempfileMkdtempCall extends FileSystemAccess; TempfileTemporaryDirectoryCall extends FileSystemAccess | python/ql/lib/semmle/python/frameworks/Stdlib.qll
    rule("cq-python-path-injection-17", "PATH", "high", "python", ['TemporaryDirectory', 'mkdtemp', 'mkstemp'], recv=r'^(tempfile)$', kw=['dir', 'prefix', 'suffix'], args=[0, 1, 2], require_source=True)
    # TempfileNamedTemporaryFileCall extends FileSystemAccess; TempfileTemporaryFileCall extends FileSystemAccess | python/ql/lib/semmle/python/frameworks/Stdlib.qll
    rule("cq-python-path-injection-18", "PATH", "high", "python", ['NamedTemporaryFile', 'TemporaryFile'], recv=r'^(tempfile)$', kw=['dir', 'prefix', 'suffix'], args=[4, 5, 6], require_source=True)
    # TempfileSpooledTemporaryFileCall extends FileSystemAccess | python/ql/lib/semmle/python/frameworks/Stdlib.qll
    rule("cq-python-path-injection-19", "PATH", "high", "python", ['SpooledTemporaryFile'], recv=r'^(tempfile)$', kw=['dir', 'prefix', 'suffix'], args=[5, 6, 7], require_source=True)
    # ShutilRmtreeCall extends FileSystemAccess; ShutilDiskUsageCall extends FileSystemAccess | python/ql/lib/semmle/python/frameworks/Stdlib.qll
    rule("cq-python-path-injection-20", "PATH", "high", "python", ['disk_usage'], recv=r'^(shutil)$', kw=['path'], args=[0], require_source=True)
    # ShutilCopyCall extends FileSystemAccess | python/ql/lib/semmle/python/frameworks/Stdlib.qll
    rule("cq-python-path-injection-21", "PATH", "high", "python", ['copy', 'copyfile', 'copymode', 'copystat', 'move'], recv=r'^(shutil)$', kw=['dst', 'src'], args=[0, 1], require_source=True)
    # FileAccessFromXmlEtreeParsing extends FileSystemAccess | python/ql/lib/semmle/python/frameworks/Stdlib.qll
    rule("cq-python-path-injection-22", "PATH", "high", "python", ['iterparse', 'parse'], recv=r'^(ElementTree|etree\.ElementTree|xml\.etree\.ElementTree)$', args=[0], require_source=True)
    # FileAccessFromXmlSaxParsing extends FileSystemAccess; FileAccessFromXmlDomParsing extends FileSystemAccess | python/ql/lib/semmle/python/frameworks/Stdlib.qll
    rule("cq-python-path-injection-23", "PATH", "high", "python", ['parse'], recv=r'^(dom\.minidom|dom\.pulldom|minidom|pulldom|sax|xml\.dom\.minidom|xml\.dom\.pulldom|xml\.sax)$', args=[0], require_source=True)
    # AiohttpRedirectExceptionInstantiation extends Http::Server::HttpRedirectResponse | python/ql/lib/semmle/python/frameworks/Aiohttp.qll
    rule("cq-python-url-redirection-1", "REDIRECT", "medium", "python", ['HTTPFound', 'HTTPMovedPermanently', 'HTTPMultipleChoices', 'HTTPNotModified', 'HTTPPermanentRedirect', 'HTTPSeeOther', 'HTTPTemporaryRedirect', 'HTTPUseProxy'], recv=r'^(aiohttp\.web|web)$', kw=['location'], args=[0], require_source=True)
    # PyramidRedirect extends Http::Server::HttpRedirectResponse | python/ql/lib/semmle/python/frameworks/Pyramid.qll
    rule("cq-python-url-redirection-2", "REDIRECT", "medium", "python", ['Response'], recv=r'^(pyramid\.response|response)$', kw=['location'], args=[0], require_source=True)
    # asyncpg.~Connection Member[copy_from_query,execute,fetch,fetchrow,fetchval].Argument[0,query:] | python/ql/lib/semmle/python/frameworks/Asyncpg.model.json
    rule("cq-python-sql-injection-1", "SQLI", "critical", "python", ['copy_from_query', 'execute'], recv=r'^(acquire|connect|create_pool)$|(^|\.)(acquire|connect|create_pool)\(', kw=['query'], args=[0], require_source=True)
    # asyncpg.~Connection Member[executemany].Argument[0,command:] | python/ql/lib/semmle/python/frameworks/Asyncpg.model.json
    rule("cq-python-sql-injection-2", "SQLI", "critical", "python", ['executemany'], recv=r'^(acquire|connect|create_pool)$|(^|\.)(acquire|connect|create_pool)\(', kw=['command'], args=[0], require_source=True)
    # asyncpg.Connection Member[prepare].Argument[0,query:] | python/ql/lib/semmle/python/frameworks/Asyncpg.model.json
    rule("cq-python-sql-injection-3", "SQLI", "critical", "python", ['prepare'], recv=r'^(acquire|connect)$|(^|\.)(acquire|connect)\(', kw=['query'], args=[0], require_source=True)
    # CassandraSessionExecuteCall extends SqlExecution; CassandraSessionExecuteAsyncCall extends SqlConstruction; CassandraSessionPrepareCall extends SqlConstruction | python/ql/lib/semmle/python/frameworks/CassandraDriver.qll
    rule("cq-python-sql-injection-4", "SQLI", "critical", "python", ['execute', 'execute_async', 'prepare'], recv=r'^(Cluster|cassandra\.cluster\.Cluster|cluster\.Cluster)$', kw=['query'], args=[0], require_source=True)
    # azure.keyvault.certificates.CertificateClient! Call.Argument[0,vault_url:] | python/ql/lib/semmle/python/frameworks/Azure.Keyvault.model.json
    rule("cq-python-request-forgery-1", "SSRF", "high", "python", ['CertificateClient'], recv=r'^(azure\.keyvault\.certificates|certificates|keyvault\.certificates)$', kw=['vault_url'], args=[0], require_source=True)
    # azure.keyvault.certificates.DeletedCertificate! Call.Argument[recovery_id:] | python/ql/lib/semmle/python/frameworks/Azure.Keyvault.model.json
    rule("cq-python-request-forgery-2", "SSRF", "high", "python", ['DeletedCertificate'], recv=r'^(azure\.keyvault\.certificates|certificates|keyvault\.certificates)$', kw=['recovery_id'], args=[], require_source=True)
    # azure.keyvault.keys.KeyClient! Call.Argument[0,vault_url:] | python/ql/lib/semmle/python/frameworks/Azure.Keyvault.model.json
    rule("cq-python-request-forgery-3", "SSRF", "high", "python", ['KeyClient'], recv=r'^(azure\.keyvault\.keys|keys|keyvault\.keys)$', kw=['vault_url'], args=[0], require_source=True)
    # azure.keyvault.secrets.SecretClient! Call.Argument[0,vault_url:] | python/ql/lib/semmle/python/frameworks/Azure.Keyvault.model.json
    rule("cq-python-request-forgery-4", "SSRF", "high", "python", ['SecretClient'], recv=r'^(azure\.keyvault\.secrets|keyvault\.secrets|secrets)$', kw=['vault_url'], args=[0], require_source=True)
    # azure.storage.blob.BlobClient! Call.Argument[0,account_url:]; azure.storage.blob.BlobServiceClient! Call.Argument[0,account_url:]; azure.storage.blob.ContainerC | python/ql/lib/semmle/python/frameworks/Azure.Storage.model.json
    rule("cq-python-request-forgery-5", "SSRF", "high", "python", ['BlobClient', 'BlobServiceClient', 'ContainerClient'], recv=r'^(azure\.storage\.blob|blob|storage\.blob)$', kw=['account_url'], args=[0], require_source=True)
    # azure.storage.blob.BlobClient Member[append_block_from_url].Argument[0,copy_source_url:] | python/ql/lib/semmle/python/frameworks/Azure.Storage.model.json
    rule("cq-python-request-forgery-6", "SSRF", "high", "python", ['append_block_from_url'], recv=r'^(BlobClient)$|(^|\.)(BlobClient)\(|^\w*BlobClient$', kw=['copy_source_url'], args=[0], require_source=True)
    # azure.storage.blob.BlobClient Member[get_page_range_diff_for_managed_disk].Argument[0,previous_snapshot_url:] | python/ql/lib/semmle/python/frameworks/Azure.Storage.model.json
    rule("cq-python-request-forgery-7", "SSRF", "high", "python", ['get_page_range_diff_for_managed_disk'], recv=r'^(BlobClient)$|(^|\.)(BlobClient)\(|^\w*BlobClient$', kw=['previous_snapshot_url'], args=[0], require_source=True)
    # azure.storage.blob.BlobClient Member[stage_block_from_url].Argument[1,source_url:] | python/ql/lib/semmle/python/frameworks/Azure.Storage.model.json
    rule("cq-python-request-forgery-8", "SSRF", "high", "python", ['stage_block_from_url'], recv=r'^(BlobClient)$|(^|\.)(BlobClient)\(|^\w*BlobClient$', kw=['source_url'], args=[1], require_source=True)
    # azure.storage.blob.BlobClient Member[start_copy_from_url].Argument[0,source_url:]; azure.storage.fileshare.ShareFileClient Member[start_copy_from_url].Argument[ | python/ql/lib/semmle/python/frameworks/Azure.Storage.model.json
    rule("cq-python-request-forgery-9", "SSRF", "high", "python", ['start_copy_from_url'], recv=r'^(BlobClient|ShareFileClient)$|(^|\.)(BlobClient|ShareFileClient)\(|^\w*BlobClient$|^\w*ShareFileClient$', kw=['source_url'], args=[0], require_source=True)
    # azure.storage.blob.BlobClient Member[upload_blob_from_url].Argument[0,source_url:]; azure.storage.blob.BlobClient Member[upload_pages_from_url].Argument[0,sourc | python/ql/lib/semmle/python/frameworks/Azure.Storage.model.json
    rule("cq-python-request-forgery-10", "SSRF", "high", "python", ['upload_blob_from_url', 'upload_pages_from_url'], recv=r'^(BlobClient)$|(^|\.)(BlobClient)\(|^\w*BlobClient$', kw=['source_url'], args=[0], require_source=True)
    # azure.storage.blob.BlobClient! Member[from_blob_url].Argument[0,blob_url:] | python/ql/lib/semmle/python/frameworks/Azure.Storage.model.json
    rule("cq-python-request-forgery-11", "SSRF", "high", "python", ['from_blob_url'], recv=r'^(BlobClient|azure\.storage\.blob\.BlobClient|blob\.BlobClient|storage\.blob\.BlobClient)$', kw=['blob_url'], args=[0], require_source=True)
    # azure.storage.blob.ContainerClient! Member[from_container_url].Argument[0,container_url:] | python/ql/lib/semmle/python/frameworks/Azure.Storage.model.json
    rule("cq-python-request-forgery-12", "SSRF", "high", "python", ['from_container_url'], recv=r'^(ContainerClient|azure\.storage\.blob\.ContainerClient|blob\.ContainerClient|storage\.blob\.ContainerClient)$', kw=['container_url'], args=[0], require_source=True)
    # azure Member[storage].Member[blob].Member[download_blob_from_url].Argument[0,blob_url:]; azure Member[storage].Member[blob].Member[upload_blob_to_url].Argument[ | python/ql/lib/semmle/python/frameworks/Azure.Storage.model.json
    rule("cq-python-request-forgery-13", "SSRF", "high", "python", ['download_blob_from_url', 'upload_blob_to_url'], recv=r'^(azure\.storage\.blob|blob|storage\.blob)$', kw=['blob_url'], args=[0], require_source=True)
    # azure.storage.filedatalake.DataLakeDirectoryClient! Call.Argument[0,account_url:]; azure.storage.filedatalake.DataLakeFileClient! Call.Argument[0,account_url:]; | python/ql/lib/semmle/python/frameworks/Azure.Storage.model.json
    rule("cq-python-request-forgery-14", "SSRF", "high", "python", ['DataLakeDirectoryClient', 'DataLakeFileClient', 'DataLakeServiceClient', 'FileSystemClient'], recv=r'^(azure\.storage\.filedatalake|filedatalake|storage\.filedatalake)$', kw=['account_url'], args=[0], require_source=True)
    # azure.storage.fileshare.ShareClient! Call.Argument[0,account_url:]; azure.storage.fileshare.ShareDirectoryClient! Call.Argument[0,account_url:]; azure.storage.f | python/ql/lib/semmle/python/frameworks/Azure.Storage.model.json
    rule("cq-python-request-forgery-15", "SSRF", "high", "python", ['ShareClient', 'ShareDirectoryClient', 'ShareFileClient', 'ShareServiceClient'], recv=r'^(azure\.storage\.fileshare|fileshare|storage\.fileshare)$', kw=['account_url'], args=[0], require_source=True)
    # azure.storage.fileshare.ShareClient! Member[from_share_url].Argument[0,share_url:] | python/ql/lib/semmle/python/frameworks/Azure.Storage.model.json
    rule("cq-python-request-forgery-16", "SSRF", "high", "python", ['from_share_url'], recv=r'^(ShareClient|azure\.storage\.fileshare\.ShareClient|fileshare\.ShareClient|storage\.fileshare\.ShareClient)$', kw=['share_url'], args=[0], require_source=True)
    # azure.storage.fileshare.ShareDirectoryClient! Member[from_directory_url].Argument[0,directory_url:] | python/ql/lib/semmle/python/frameworks/Azure.Storage.model.json
    rule("cq-python-request-forgery-17", "SSRF", "high", "python", ['from_directory_url'], recv=r'^(ShareDirectoryClient|azure\.storage\.fileshare\.ShareDirectoryClient|fileshare\.ShareDirectoryClient|storage\.fileshare\.ShareDirectoryClient)$', kw=['directory_url'], args=[0], require_source=True)
    # azure.storage.fileshare.ShareFileClient! Member[from_file_url].Argument[0,file_url:] | python/ql/lib/semmle/python/frameworks/Azure.Storage.model.json
    rule("cq-python-request-forgery-18", "SSRF", "high", "python", ['from_file_url'], recv=r'^(ShareFileClient|azure\.storage\.fileshare\.ShareFileClient|fileshare\.ShareFileClient|storage\.fileshare\.ShareFileClient)$', kw=['file_url'], args=[0], require_source=True)
    # azure.storage.fileshare.ShareFileClient Member[upload_range_from_url].Argument[0,source_url:] | python/ql/lib/semmle/python/frameworks/Azure.Storage.model.json
    rule("cq-python-request-forgery-19", "SSRF", "high", "python", ['upload_range_from_url'], recv=r'^(ShareFileClient)$|(^|\.)(ShareFileClient)\(|^\w*ShareFileClient$', kw=['source_url'], args=[0], require_source=True)
    # azure.storage.queue.QueueClient! Call.Argument[0,account_url:]; azure.storage.queue.QueueServiceClient! Call.Argument[0,account_url:] | python/ql/lib/semmle/python/frameworks/Azure.Storage.model.json
    rule("cq-python-request-forgery-20", "SSRF", "high", "python", ['QueueClient', 'QueueServiceClient'], recv=r'^(azure\.storage\.queue|queue|storage\.queue)$', kw=['account_url'], args=[0], require_source=True)
    # azure.storage.queue.QueueClient Member[from_queue_url].Argument[0,queue_url:] | python/ql/lib/semmle/python/frameworks/Azure.Storage.model.json
    rule("cq-python-request-forgery-21", "SSRF", "high", "python", ['from_queue_url'], recv=r'^(QueueClient)$|(^|\.)(QueueClient)\(|^\w*QueueClient$', kw=['queue_url'], args=[0], require_source=True)
    # BottleTemplateConstruction extends TemplateConstruction | python/ql/lib/semmle/python/frameworks/Bottle.qll
    rule("cq-python-template-injection-1", "SSTI", "high", "python", ['SimpleTemplate', 'template'], recv=r'^(bottle)$', args=[0], require_source=True)
    # ChevronRenderConstruction extends TemplateConstruction | python/ql/lib/semmle/python/frameworks/Chevron.qll
    rule("cq-python-template-injection-2", "SSTI", "high", "python", ['render'], recv=r'^(chevron)$', args=[0], require_source=True)
    # FlaskTemplateConstruction extends TemplateConstruction | python/ql/lib/semmle/python/frameworks/Flask.qll
    rule("cq-python-template-injection-3", "SSTI", "high", "python", ['stream_template_string'], recv=r'^(flask)$', args=[0], require_source=True)
    # TRenderTemplateConstruction extends TemplateConstruction | python/ql/lib/semmle/python/frameworks/TRender.qll
    rule("cq-python-template-injection-4", "SSTI", "high", "python", ['TRender'], recv=r'^(trender)$', args=[0], require_source=True)
    # XpathEvalCall extends XML::XPathExecution | python/ql/lib/semmle/python/frameworks/Libxml2.qll
    rule("cq-python-xpath-injection-1", "XPATH", "high", "python", ['xpathEval'], recv=r'^(parseFile)$|(^|\.)(parseFile)\(', args=[0], require_source=True)
    # XPathClassCall extends XML::XPathConstruction | python/ql/lib/semmle/python/frameworks/Lxml.qll
    rule("cq-python-xpath-injection-2", "XPATH", "high", "python", ['ETXPath', 'XPath'], recv=r'^(etree|lxml\.etree)$', kw=['path'], args=[0], require_source=True)
    # LxmlParsing extends XML::XmlParsing | python/ql/lib/semmle/python/frameworks/Lxml.qll
    rule("cq-python-xxe-1", "XXE", "high", "python", ['HTML', 'XMLDTDID', 'XMLID', 'fromstringlist', 'parseid'], recv=r'^(etree|lxml\.etree)$', kw=['source', 'strings', 'text'], args=[0], require_source=True)
    # LxmlIterparseCall extends XML::XmlParsing,FileSystemAccess | python/ql/lib/semmle/python/frameworks/Lxml.qll
    rule("cq-python-xxe-2", "XXE", "high", "python", ['iterparse'], recv=r'^(etree|lxml\.etree)$', kw=['source'], args=[0], require_source=True)
    # OpmlParsing extends XML::XmlParsing | python/ql/lib/semmle/python/frameworks/Opml.qll
    # 비활성: minidom/pulldom/sax 기본 설정은 외부 엔티티를 풀지 않음 (3.7.1+), 설정 판정은 py-xxe-sax 가 담당
    # rule("cq-python-xxe-3", "XXE", "high", "python", ['from_string', 'parse'], recv=r'^(opml)$', args=[0], require_source=True)
    # XmlSaxInstanceParsing extends XML::XmlParsing,FileSystemAccess | python/ql/lib/semmle/python/frameworks/Stdlib.qll
    # 비활성: minidom/pulldom/sax 기본 설정은 외부 엔티티를 풀지 않음 (3.7.1+), 설정 판정은 py-xxe-sax 가 담당
    # rule("cq-python-xxe-4", "XXE", "high", "python", ['parse'], recv=r'^(make_parser)$|(^|\.)(make_parser)\(', kw=['source'], args=[0], require_source=True)
    # XmlDomParsing extends XML::XmlParsing | python/ql/lib/semmle/python/frameworks/Stdlib.qll
    # 비활성: minidom/pulldom/sax 기본 설정은 외부 엔티티를 풀지 않음 (3.7.1+), 설정 판정은 py-xxe-sax 가 담당
    # rule("cq-python-xxe-5", "XXE", "high", "python", ['parse', 'parseString'], recv=r'^(dom\.minidom|dom\.pulldom|minidom|pulldom|xml\.dom\.minidom|xml\.dom\.pulldom)$', kw=['file', 'stream_or_string', 'string'], args=[0], require_source=True)
    # ============================================================ javascript
    # make-dir Member[makeDirectory,makeDirectorySync].Argument[0] | javascript/ql/lib/ext/make-dir.model.json
    rule("cq-js-path-injection-1", "PATH", "high", "js", ['makeDirectory', 'makeDirectorySync'], recv='^(make\\-dir)$|require\\(\\s*[\'\\"]make\\-dir[\'\\"]\\s*\\)', args=[0], require_source=True)
    # mkdirp Member[nativeSync,native,manual,manualSync,mkdirpNative,mkdirpManual,mkdirpManualSync,mkdirpNativeSync,mkdirpSync,sync].Argument[0] | javascript/ql/lib/ext/mkdirp.model.json
    rule("cq-js-path-injection-2", "PATH", "high", "js", ['manual', 'manualSync', 'mkdirpManual', 'mkdirpManualSync', 'mkdirpNative', 'mkdirpNativeSync', 'mkdirpSync', 'native', 'nativeSync', 'sync'], recv='^(mkdirp)$|require\\(\\s*[\'\\"]mkdirp[\'\\"]\\s*\\)', args=[0], require_source=True)
    # open Member[openApp].Argument[0] | javascript/ql/lib/ext/open.model.json
    rule("cq-js-path-injection-3", "PATH", "high", "js", ['openApp'], recv='^(open)$|require\\(\\s*[\'\\"]open[\'\\"]\\s*\\)', args=[0], require_source=True)
    # rimraf Member[sync,native,manual,windows,moveRemove,posix].Argument[0]; rimraf Member[rimrafSync,nativeSync,manualSync,windowsSync,moveRemoveSync,posixSync].Arg | javascript/ql/lib/ext/rimraf.model.json
    rule("cq-js-path-injection-4", "PATH", "high", "js", ['manual', 'manualSync', 'moveRemove', 'moveRemoveSync', 'native', 'nativeSync', 'posix', 'posixSync', 'rimrafSync', 'sync', 'windows', 'windowsSync'], recv='^(rimraf)$|require\\(\\s*[\'\\"]rimraf[\'\\"]\\s*\\)', args=[0], require_source=True)
    # rimraf Member[native,manual,windows,moveRemove,posix].Member[sync].Argument[0] | javascript/ql/lib/ext/rimraf.model.json
    rule("cq-js-path-injection-5", "PATH", "high", "js", ['sync'], recv='^(manual|moveRemove|native|posix|rimraf\\.manual|rimraf\\.moveRemove|rimraf\\.native|rimraf\\.posix|rimraf\\.windows|windows)$|require\\(\\s*[\'\\"]rimraf[\'\\"]\\s*\\)', args=[0], require_source=True)
    # @apollo/server Member[gql].Argument[0] | javascript/ql/lib/ext/apollo-server.model.json
    rule("cq-js-sql-injection-1", "SQLI", "critical", "js", ['gql'], recv='^(apollo\\-server|apollo\\-server\\-core|apollo\\-server\\-express|server|standalone)$|require\\(\\s*[\'\\"]@apollo/apollo\\-server\\-core[\'\\"]\\s*\\)|require\\(\\s*[\'\\"]@apollo/apollo\\-server\\-express[\'\\"]\\s*\\)|require\\(\\s*[\'\\"]@apollo/server/standalone[\'\\"]\\s*\\)|require\\(\\s*[\'\\"]@apollo/server[\'\\"]\\s*\\)|require\\(\\s*[\'\\"]apollo\\-server[\'\\"]\\s*\\)|require\\(\\s*[\'\\"]apollo\\-server\\-core[\'\\"]\\s*\\)|require\\(\\s*[\'\\"]apollo\\-server\\-express[\'\\"]\\s*\\)', args=[0], require_source=True)
    # @aws-sdk/client.Client ReturnValue.Member[send].Argument[0] | javascript/ql/lib/ext/aws-sdk.model.json
    rule("cq-js-sql-injection-2", "SQLI", "critical", "js", ['send'], recv=r'^(AthenaClient|DynamoDB|DynamoDBClient|RDSDataClient|S3Client)$|(^|\.)(AthenaClient|DynamoDB|DynamoDBClient|RDSDataClient|S3Client)\(|^\w*AthenaClient$|^\w*DynamoDB$|^\w*DynamoDBClient$|^\w*RDSDataClient$|^\w*S3Client$', args=[0], require_source=True)
    # aws-sdk.Athena ReturnValue.Member[startQueryExecution,createNamedQuery,updateNamedQuery].Argument[0].Member[QueryString] | javascript/ql/lib/ext/aws-sdk.model.json
    rule("cq-js-sql-injection-3", "SQLI", "critical", "js", ['createNamedQuery', 'startQueryExecution', 'updateNamedQuery'], recv=r'^(Athena)$|(^|\.)(Athena)\(|^\w*Athena$', args=[0], require_source=True)
    # aws-sdk.S3 ReturnValue.Member[selectObjectContent].Argument[0].Member[Expression] | javascript/ql/lib/ext/aws-sdk.model.json
    rule("cq-js-sql-injection-4", "SQLI", "critical", "js", ['selectObjectContent'], recv=r'^(S3)$|(^|\.)(S3)\(|^\w*S3$', args=[0], require_source=True)
    # aws-sdk.RDSDataService ReturnValue.Member[executeStatement,batchExecuteStatement].Argument[0].Member[sql] | javascript/ql/lib/ext/aws-sdk.model.json
    rule("cq-js-sql-injection-5", "SQLI", "critical", "js", ['batchExecuteStatement', 'executeStatement'], recv=r'^(RDSDataService)$|(^|\.)(RDSDataService)\(|^\w*RDSDataService$', args=[0], require_source=True)
    # aws-sdk.RDSDataService ReturnValue.Member[batchExecuteStatement].Argument[0].Member[parameterSets].ArrayElement.Member[sql]; aws-sdk.DynamoDB ReturnValue.Member | javascript/ql/lib/ext/aws-sdk.model.json
    rule("cq-js-sql-injection-6", "SQLI", "critical", "js", ['batchExecuteStatement'], recv=r'^(DynamoDB|RDSDataService)$|(^|\.)(DynamoDB|RDSDataService)\(|^\w*DynamoDB$|^\w*RDSDataService$', args=[0], require_source=True)
    # aws-sdk.DynamoDB ReturnValue.Member[executeStatement].Argument[0].Member[Statement] | javascript/ql/lib/ext/aws-sdk.model.json
    rule("cq-js-sql-injection-7", "SQLI", "critical", "js", ['executeStatement'], recv=r'^(DynamoDB)$|(^|\.)(DynamoDB)\(|^\w*DynamoDB$', args=[0], require_source=True)
    # @sap/hana-client Member[createConnection].ReturnValue.Member[exec,prepare].Argument[0] | javascript/ql/lib/ext/hana-db-client.model.json
    rule("cq-js-sql-injection-8", "SQLI", "critical", "js", ['exec', 'prepare'], recv=r'^(createConnection)$|(^|\.)(createConnection)\(', args=[0], require_source=True)
    # @sap/hdbext Member[loadProcedure].Argument[2] | javascript/ql/lib/ext/hana-db-client.model.json
    rule("cq-js-sql-injection-9", "SQLI", "critical", "js", ['loadProcedure'], recv='^(hdbext)$|require\\(\\s*[\'\\"]@sap/hdbext[\'\\"]\\s*\\)', args=[2], require_source=True)
    # @sap/hana-client/extension/Stream Member[createProcStatement].Argument[1] | javascript/ql/lib/ext/hana-db-client.model.json
    rule("cq-js-sql-injection-10", "SQLI", "critical", "js", ['createProcStatement'], recv='^(Stream)$|require\\(\\s*[\'\\"]@sap/hana\\-client/extension/Stream[\'\\"]\\s*\\)', args=[1], require_source=True)
    # ============================================================ sanitizers
    # hudson.Util | java/ql/lib/ext/hudson.model.json
    # org.owasp.esapi.Validator | java/ql/lib/ext/org.owasp.esapi.model.json
    sanitizer("cq-java-san-2", "java", ['getValidCreditCard', 'getValidDate', 'getValidDirectoryPath', 'getValidDouble', 'getValidFileContent', 'getValidFileName', 'getValidInput', 'getValidInteger', 'getValidListItem', 'getValidNumber', 'getValidPrintable', 'getValidRedirectLocation', 'getValidSafeHTML', 'getValidURI'], {'TRUST'}, recv=r'^(Validator)$')
    # LdapEscapeDnCall (Escaping) | python/ql/lib/semmle/python/frameworks/Ldap3.qll
    sanitizer("cq-python-san-3", "python", ['escape_rdn'], {'LDAP'}, recv=r'^(|dn|ldap3\.utils\.dn|utils\.dn)$')
    # MongoSanitizerCall (Escaping) | python/ql/lib/semmle/python/frameworks/PyMongo.qll
    sanitizer("cq-python-san-4", "python", ['sanitize'], {'NOSQLI'}, recv=r'^(|mongosanitizer\.sanitizer|sanitizer)$')
    # ReEscapeCall (Escaping) | python/ql/lib/semmle/python/frameworks/Stdlib.qll
    sanitizer("cq-python-san-5", "python", ['escape'], {'DOS'}, recv=r'^(|re)$')
