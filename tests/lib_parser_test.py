"""라이브러리 공개 메서드가 자기 매개변수를 보호 설정 없는 XML 파서로 파싱 (XXE).
호출자가 내부 값만 넘겨 외부 입력 경로가 없더라도, 공개 메서드의 스트림 매개변수는 그 자체가 입력이다.
비공개 메서드, 내장 자원을 파싱하는 메서드, 보호 설정을 켠 파서는 잡지 않는다.

  python tests/lib_parser_test.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILES = {'src/main/java/demo/Caller.java': 'package demo;\n'
                                   '\n'
                                   'import java.io.ByteArrayInputStream;\n'
                                   'import java.io.InputStream;\n'
                                   '\n'
                                   'public class Caller {\n'
                                   '    private static final byte[] BUNDLED = "<a/>".getBytes();\n'
                                   '\n'
                                   '    static void warmUp() throws Exception {\n'
                                   '        InputStream s = new ByteArrayInputStream(BUNDLED);\n'
                                   '        new Pre().preprocess("x", s);\n'
                                   '        new Safe().preprocess(s);\n'
                                   '    }\n'
                                   '}\n',
 'src/main/java/demo/Pre.java': 'package demo;\n'
                                '\n'
                                'import java.io.InputStream;\n'
                                'import org.xml.sax.InputSource;\n'
                                'import org.xml.sax.XMLReader;\n'
                                'import org.xml.sax.helpers.XMLReaderFactory;\n'
                                '\n'
                                'public class Pre {\n'
                                '    public boolean preprocess(String entryName, InputStream reader) throws Exception {\n'
                                '        XMLReader xmlReader = XMLReaderFactory.createXMLReader();\n'
                                '        xmlReader.parse(new InputSource(reader));\n'
                                '        return true;\n'
                                '    }\n'
                                '\n'
                                '    private void internalOnly(InputStream in2) throws Exception {\n'
                                '        XMLReader xmlReader = XMLReaderFactory.createXMLReader();\n'
                                '        xmlReader.parse(new InputSource(in2));\n'
                                '    }\n'
                                '\n'
                                '    public void callsInternal() throws Exception {\n'
                                '        internalOnly(new java.io.ByteArrayInputStream(new byte[0]));\n'
                                '    }\n'
                                '\n'
                                '    public void fixedResource() throws Exception {\n'
                                '        InputStream bundled = Pre.class.getResourceAsStream("/schema.xml");\n'
                                '        XMLReader xmlReader = XMLReaderFactory.createXMLReader();\n'
                                '        xmlReader.parse(new InputSource(bundled));\n'
                                '    }\n'
                                '}\n',
 'src/main/java/demo/Safe.java': 'package demo;\n'
                                 '\n'
                                 'import java.io.InputStream;\n'
                                 'import org.xml.sax.InputSource;\n'
                                 'import org.xml.sax.XMLReader;\n'
                                 'import org.xml.sax.helpers.XMLReaderFactory;\n'
                                 '\n'
                                 'public class Safe {\n'
                                 '    public boolean preprocess(InputStream reader) throws Exception {\n'
                                 '        XMLReader xmlReader = XMLReaderFactory.createXMLReader();\n'
                                 '        xmlReader.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);\n'
                                 '        xmlReader.parse(new InputSource(reader));\n'
                                 '        return true;\n'
                                 '    }\n'
                                 '}\n'}


def main() -> int:
    with tempfile.TemporaryDirectory() as td:
        for rel, text in FILES.items():
            p = Path(td) / "src" / "grp" / "app" / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        out = Path(td) / "out"
        r = subprocess.run([sys.executable, "-W", "ignore", str(ROOT / "cli.py"), "analyze", str(Path(td) / "src"), "--out", str(out),
                            "--workers", "1"], cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace")
        if not (out / "candidates.json").exists():
            print("FAIL 분석 실패:", r.stdout[-400:], r.stderr[-400:])
            return 1
        cands = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
    got = sorted(c["fn"] for c in cands if c.get("cat") == "XXE")
    want = ["Pre.preprocess"]
    if got != want:
        print(f"FAIL 라이브러리 XML 파서: {want} 이어야 한다 → {got}")
        return 1
    print("OK 라이브러리 공개 메서드의 보호 설정 없는 XML 파싱 (잡을 것 1, 비공개·내장 자원·보호 설정 3은 제외)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
