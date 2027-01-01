"""막는 코드의 여러 모양을 제대로 가리는가. 취약점을 고친 코드에서 후보가 그대로 남던 모양들이다.

  "'" + v.replace("'", "''") + "'"                     안의 따옴표를 바꿔 적고 바로 그 따옴표로 묶었다
  if (!f.getCanonicalPath().startsWith(BASE + "/"))    f 가 가리키는 바로 그 파일을 보고 돌려보낸다
  if (!p.startsWith(root))                             자바의 Path 는 .. 을 풀지 않으니 막지 못한다
  "https://ec2." + region + ".amazonaws.com"           region 에 / : @ 가 들지 못하면 서버는 그 도메인 안이다
  addresses.every((a) => !isPrivate(a.address))        이름을 풀어 나온 주소를 모두 보았다

막는 모양마다 하나를 빠뜨린 쌍둥이를 함께 둔다. 서비스가 넘기는 값이 어디서 왔는지 모르는 함수가 "안전한 값만 온다" 며 빠지지 않는지도 본다.

  python tests/kept_test.py
"""
import json
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
from kept_samples import SRC  # noqa: E402
from marked import check  # noqa: E402

# 알면서 둔 것 → 이유
KNOWN = {
    ("ends", "Ext_java6"): "new File(보낸 이름) 은 만들기만 하고 이름만 꺼내 쓴다",
    ("ends", "Ext_kt2"): "위와 같다 (Kotlin)",
}

# load_model: 저장소 안에서는 시험과 예제만 부른다. 바깥에서 쓰라고 내놓은 함수라, 그 둘이 정해 둔 값을 넘기는 것은 안전하다는 근거가 아니다
# unpack: 서비스가 넘기는 꾸러미가 어디서 왔는지 모른다. 시험 코드만 확인 없이 부르는 것(kept_samples 의 trials)과 달리 서비스의 길에도 확인이 없다
SHELF = {
    "shelf/store.py": """import tarfile

import joblib


def load_model(path, strict=False):
    return joblib.load(path)  # 남는다


def unpack(archive, dest):
    with tarfile.open(archive, "r:*") as tf:
        for member in tf.getmembers():
            tf.extract(member, dest)  # 남는다
""",
    "src/main/java/shelf/Zips.java": """package shelf;

import java.io.File;
import java.io.IOException;
import org.apache.commons.io.FileUtils;

public final class Zips {
    public static void wipe(File dir) throws IOException {
        FileUtils.deleteDirectory(dir); // 남는다
    }

    public static void wipeOld(File dir) throws IOException {
        FileUtils.deleteDirectory(dir);
    }
}
""",
    "src/main/java/shelf/Boxes.java": """package shelf;

import java.io.File;
import java.io.IOException;
import java.util.Set;
import org.apache.commons.io.FileUtils;

public final class Boxes {
    private static final Set<String> KNOWN = Set.of("in", "out");

    private static void put(String name) throws IOException {
        FileUtils.forceMkdir(new File("/srv/box", name)); // 남는다
    }

    public static void open(String name) throws IOException {
        put(name);
    }

    public static void openKnown(String name) throws IOException {
        if (!KNOWN.contains(name)) {
            return;
        }
        put(name);
    }

    private static void keep(String name) throws IOException {
        FileUtils.forceMkdir(new File("/srv/box", name));
    }

    public static void keepKnown(String name) throws IOException {
        if (!KNOWN.contains(name)) {
            return;
        }
        keep(name);
    }
}
""",
    "src/test/java/shelf/BoxesTest.java": """package shelf;

import java.io.File;
import java.io.IOException;
import org.junit.jupiter.params.ParameterizedTest;

public class BoxesTest {
    @ParameterizedTest
    void testOpen(String name) throws IOException {
        Boxes.open(name);
    }
}
""",
    "src/main/java/shelf/Boot.java": """package shelf;

import java.io.File;
import java.io.IOException;

public class Boot {
    public void clean() throws IOException {
        Zips.wipeOld(new File("/opt/shelf/old"));
    }

    public void start(String name) throws IOException {
        Boxes.openKnown(name);
        Boxes.keepKnown(name);
    }
}
""",
    "src/test/java/shelf/ZipsTest.java": """package shelf;

import java.io.File;
import java.io.IOException;
import junit.framework.TestCase;

public class ZipsTest extends TestCase {
    public void testWipe() throws IOException {
        File made = File.createTempFile("tempFile", null);
        File tmpDir = made.getParentFile();
        File dir = new File(tmpDir, made.getName());
        Zips.wipe(dir);
        Zips.wipeOld(dir);
        assertFalse(dir.exists());
    }
}
""",
    "shelf/boot.py": """import json
from pathlib import Path

from shelf.store import unpack

HOME = Path.home() / ".shelf"


def restore():
    newest = sorted(HOME.iterdir())[-1]
    roots = {"bin": Path("/opt/shelf/bin"), "etc": Path("/opt/shelf/etc")}
    for key, info in json.loads((newest / "manifest.json").read_text()).items():
        archive = newest / info["archive"]
        dest = roots.get(key)
        if dest is None:
            continue
        unpack(archive, dest)
""",
    "tests/test_store.py": """import os
import tarfile
import tempfile
import unittest

import joblib

from shelf.store import load_model, unpack


def _write(path, *, model, overrides=None):
    envelope = {"version": 1, "model": model}
    if overrides:
        envelope.update(overrides)
    joblib.dump(envelope, path)
    return path


class StoreTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()

    def _tmp(self, name="a.joblib"):
        return os.path.join(self.dir.name, name)

    def test_model(self):
        path = self._tmp()
        self.assertTrue(load_model(path))

    def test_old_model(self):
        path = _write(self._tmp(), model={"n": 1}, overrides={"version": 0})
        self.assertTrue(load_model(path))



def test_unpack(tmp_path):
    archive = tmp_path / "a.tar"
    with tarfile.open(archive, "w") as tf:
        tf.add(__file__, arcname="a/b.py")
    unpack(archive, tmp_path / "out")
    assert (tmp_path / "out/a/b.py").exists()
""",
    "examples/demo.py": """from shelf.store import load_model

if __name__ == "__main__":
    path = "clf.joblib"
    model = load_model(path)
    print(model)
""",
}


def offered(out: Path) -> list:
    rows, bad = json.loads((out / "candidates.json").read_text(encoding="utf-8")), []
    for file, text in SHELF.items():
        got = {c["line"] for c in rows if c["file"] == file}
        want = {no for no, line in enumerate(text.split("\n"), 1) if "남는다" in line}
        if want != got:
            bad.append(f"{file}: 남아야 할 줄 {sorted(want)}, 남은 줄 {sorted(got)}")
    return bad


def main() -> int:
    bad, want, known = check({**SRC, "shelf": SHELF}, "ca_kept_", KNOWN, offered)
    for x in bad:
        print("틀림", x)
    n = {k: sum(w == k for w, _ in want.values()) for k in ("RUN", "NOT")}
    print(f"막지 못한 줄 {n['RUN']}곳 · 막은 줄 {n['NOT']}곳 (알면서 둔 것 {known}), 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
