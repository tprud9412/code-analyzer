"""공통 유틸: 파일 순회, 안전한 읽기, YAML 로딩."""
from __future__ import annotations

import functools
import os
import re
import sys
import traceback
import unicodedata
from pathlib import Path
from typing import Iterator

import yaml

try:                       # 있으면 빠른 JSON 직렬화 (보고서·AI 내보내기처럼 큰 출력용), 없으면 표준 json
    import orjson as _orjson
except ImportError:        # pragma: no cover
    _orjson = None


def _json_default(o):
    if isinstance(o, (set, frozenset, tuple)):
        return list(o)
    return str(o)


def dumps_bytes(obj) -> bytes:
    """큰 JSON 출력용 (UTF-8 bytes). orjson 이 있으면 수 배 빠름; 의미는 json.dumps(ensure_ascii=False) 와 같음"""
    if _orjson is not None:
        try:
            return _orjson.dumps(obj, default=_json_default, option=_orjson.OPT_NON_STR_KEYS)
        except TypeError:
            pass               # 64bit 넘는 정수 등 orjson 이 못 다루는 값 → 표준 json
    import json
    return json.dumps(obj, ensure_ascii=False, default=_json_default).encode("utf-8")


def write_json(path, obj) -> None:
    """큰 JSON 파일 저장 (들여쓰기 포함). orjson 이 있으면 수 배 빠름"""
    if _orjson is not None:
        try:
            Path(path).write_bytes(_orjson.dumps(obj, default=_json_default,
                                                 option=_orjson.OPT_NON_STR_KEYS | _orjson.OPT_INDENT_2))
            return
        except TypeError:
            pass
    import json
    Path(path).write_text(json.dumps(obj, ensure_ascii=False, indent=1, default=_json_default), encoding="utf-8")


def dumps_line(obj) -> str:
    """JSONL 한 줄용 문자열"""
    return dumps_bytes(obj).decode("utf-8")

# 어디서든 제외 (의존성/도구 폴더)
SKIP_DIRS = {
    ".git", "node_modules", "vendor", ".gradle", ".idea", ".vscode", "__pycache__", ".venv", "venv", ".next", ".nuxt",
    "bower_components", "jspm_packages", ".terraform", ".tox", ".mypy_cache", ".pytest_cache", "site-packages",
    "__MACOSX",          # 맥에서 만든 zip 에 딸려 오는 찌꺼기
}
MAC = sys.platform == "darwin"


def pool(workers: int):
    """레포를 나눠 읽는 일꾼 프로세스들.
    - 리눅스의 기본 방식(fork)은 대시보드처럼 스레드가 도는 프로그램을 통째로 베끼다가 잠긴 채로 굳을 수 있다 → 맥·윈도우와 같은 spawn.
    - Windows 는 61개를 넘기면 시작도 못 한다 (코어가 많은 서버에서 기본값으로 돌려도 걸린다)."""
    import multiprocessing
    from concurrent.futures import ProcessPoolExecutor
    return ProcessPoolExecutor(max_workers=max(1, min(workers, 60)), mp_context=multiprocessing.get_context("spawn"))
# 빌드 산출물 이름: 소스 패키지 안(src/main/java/.../build)에서는 제외하지 않는다
BUILD_DIRS = {"target", "build", "dist", "out", "coverage", "bin", "obj", ".output", "storybook-static"}
_SRC_MARK = re.compile(r"(^|/)(src/(main|test)/(java|kotlin|resources|webapp)|app/|lib/|pkg/)")
MAX_FILE_BYTES = 2 * 1024 * 1024


_TEST_FILE = ("_test.go", "_test.py", "_test.rb", "_spec.rb", "test.java", "tests.java", "test.kt", "test.php", "tests.cs", "test.cs", ".test.ts", ".test.js", ".spec.ts",
             ".spec.js", ".test.mjs", ".cy.ts", ".cy.js")


@functools.lru_cache(maxsize=65536)
def is_test_file(f: str) -> bool:
    """파일 이름으로 본 테스트 코드"""
    n = f.replace("\\", "/").rsplit("/", 1)[-1]
    low = n.lower()
    return low.startswith(("test_", "conftest.")) or low.endswith(_TEST_FILE) and not n.endswith(("atest.php", "atest.java", "atest.cs", "atest.kt", "ntest.php"))


@functools.lru_cache(maxsize=65536)
def is_test_code(f: str) -> bool:
    """테스트할 때만 도는 코드인가: 파일 이름, 또는 테스트를 모아 두는 폴더 (시험 기능일 수도 있는 test/ 하나만으로는 보지 않는다)"""
    p = "/" + f.replace("\\", "/")
    return is_test_file(f) or any(d in p for d in ("/src/test/", "/src/it/", "/src/androidTest/", "/src/testFixtures/", "/__tests__/", "/__mocks__/", "/tests/", "/e2e/", "/cypress/", "/playwright/"))


CHANGING = ("POST", "PUT", "PATCH", "DELETE")


def main_verb(method: str) -> str:
    """여러 요청 방식을 함께 받는 주소는 상태를 바꾸는 쪽으로 본다: GET,DELETE → DELETE · GET,HEAD → GET · ANY → ANY"""
    vs = [v.strip() for v in (method or "").upper().split(",")]
    return next((v for v in CHANGING if v in vs), vs[0])


FAULTS: list = []


def fault(what: str, e: Exception, at: dict | str = "", line: int = 0) -> None:
    """실패한 자리를 적어 둔다: 하던 일 · 까닭 (우리 코드의 줄) — 읽던 소스의 자리. 끝에 사각지대로 보인다"""
    if len(FAULTS) < 1000:
        frame = traceback.extract_tb(e.__traceback__)[-1]
        where = f"{at.get('repo', '')}/{at.get('file', '')}:{line or at.get('line', '')}" if isinstance(at, dict) else at
        FAULTS.append(f"{what}: {type(e).__name__} {e} ({Path(frame.filename).name}:{frame.lineno})" + (f" — {where}" if where else ""))


class spared:
    """반복문의 한 바퀴를 감싼다: 예상 못 한 코드를 만나 실패하면 그 자리만 건너뛰고 적어 둔 뒤 나머지를 계속한다"""
    __slots__ = ("what", "at", "line")

    def __init__(self, what: str, at: dict | str = "", line: int = 0):
        self.what, self.at, self.line = what, at, line

    def __enter__(self) -> "spared":
        return self

    def __exit__(self, _kind, e, _tb) -> bool:
        if not isinstance(e, Exception):
            return False
        fault(self.what, e, self.at, self.line)
        return True


def guarded(default):
    """판정을 돕는 함수가 예상 못 한 코드를 만나 실패해도 분석 전체가 멈추지 않게 한다: 답은 default(모름)로 두고 FAULTS 에 적어 끝에 알린다"""
    def wrap(f):
        @functools.wraps(f)
        def run(*a, **k):
            try:
                return f(*a, **k)
            except Exception as e:  # noqa: BLE001
                fault(f.__qualname__, e)
                return default(*a, **k) if callable(default) else default
        return run
    return wrap


def nfc(name: str) -> str:
    """맥은 한글 이름을 풀어쓴 꼴(ㅈㅜㅁㅜㄴ)로 돌려줄 때가 있다. 화면에는 같아 보여도 입력한 글자와 달라 검색·필터·비교가 어긋난다 → 합친 꼴로.
    맥의 파일 시스템은 두 꼴을 같은 이름으로 열어 준다. 다른 운영체제에서는 서로 다른 파일이라 건드리지 않는다"""
    return unicodedata.normalize("NFC", name) if MAC and not name.isascii() else name


def walk(root):
    """os.walk 와 같다. 이름은 nfc 로 맞추고, 맥이 남기는 ._이름 파일(원래 파일이 아니다)은 뺀다.
    폴더를 읽는 차례는 운영체제마다 다르다 → 이름 차례로 맞춰 어느 컴퓨터에서나 결과의 차례가 같게 한다"""
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(map(nfc, dirs), key=by_name)
        yield d, dirs, sorted((nfc(f) for f in files if not f.startswith("._")), key=by_name)


def by_name(name: str) -> tuple:
    return name.upper(), name


def walk_files(root: Path) -> Iterator[Path]:
    root = Path(root)
    for dirpath, dirnames, filenames in walk(root):
        rel = Path(dirpath).relative_to(root).as_posix() if Path(dirpath) != root else ""
        in_src = bool(_SRC_MARK.search(rel + "/")) if rel else False
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and (in_src or d not in BUILD_DIRS)]
        for name in filenames:
            if not name.startswith(("_ide_helper", ".phpstorm.meta")):              # 편집기의 자동 완성용 가짜 함수들: 실행되지 않는다
                yield Path(dirpath) / name


def korean(raw: bytes) -> str | None:
    """UTF-8 이 아니고 EUC-KR(CP949) 로 온전히 읽히면 그 글. 국내 소스에는 EUC-KR 파일이 흔하다"""
    try:
        raw.decode("utf-8")
        return None
    except UnicodeDecodeError:
        pass
    try:
        return raw.decode("cp949")
    except UnicodeDecodeError:
        return None


def decode(raw: bytes) -> str:
    return korean(raw) or raw.decode("utf-8", errors="replace")


def to_utf8(raw: bytes) -> bytes:
    """EUC-KR 소스를 UTF-8 바이트로 바꾼다 (UTF-8 이면 그대로)"""
    t = korean(raw)
    return raw if t is None else t.encode("utf-8")


def read_source(path) -> str:
    """소스 파일의 글. 줄바꿈은 \n 으로 맞춘다"""
    return decode(Path(path).read_bytes()).replace("\r\n", "\n").replace("\r", "\n")


def find_lines(path, low: str) -> list[tuple[int, str]]:
    """파일에서 low(소문자) 가 들어 있는 줄들 [(줄 번호, 줄)]"""
    try:
        t = read_source(path)
    except OSError:
        return []
    return [(n, x) for n, x in enumerate(t.split("\n"), 1) if low in x.lower()] if low in t.lower() else []


def read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        return read_source(path)
    except OSError:
        return None


_HELM_LINE = re.compile(r"^\s*\{\{-?.*-?\}\}\s*$")
_HELM_INLINE = re.compile(r"\{\{-?(.*?)-?\}\}")


def strip_helm(text: str) -> str:
    """Helm 템플릿을 최대한 YAML로 파싱 가능하게 만든다 (best-effort)."""
    out = []
    for line in text.splitlines():
        if _HELM_LINE.match(line):
            continue
        out.append(_HELM_INLINE.sub(lambda m: "HELM:" + m.group(1).strip().replace(" ", "_"), line))
    return "\n".join(out)


class _YamlLoader(yaml.SafeLoader):
    """모르는 태그(!Ref · !GetAtt · !Sub · !vault …)는 값만 꺼낸다 — 태그 하나 때문에 설정 파일 전체를 못 읽지 않게.
    '!' 로 시작하는 파일 안의 태그만이다. 파이썬 객체를 만드는 태그(!!python/…)는 여전히 거부된다"""


def _yaml_tag(loader, _suffix, node):
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    return loader.construct_sequence(node, deep=True) if isinstance(node, yaml.SequenceNode) else loader.construct_mapping(node, deep=True)


_YamlLoader.add_multi_constructor("!", _yaml_tag)


def load_yaml_docs(text: str) -> list:
    if "{{" in text:
        text = strip_helm(text)
    try:
        # 자기 참조(&a [*a]) 나 별칭 폭탄(billion laughs: 펼치면 수십억 노드) 문서는 버린다 — 설정 순회 함수가 재귀로 끝없이 돈다
        return [d for d in yaml.load_all(text, Loader=_YamlLoader) if d is not None and _yaml_safe_shape(d)]
    except (yaml.YAMLError, RecursionError):
        return []


def _yaml_safe_shape(obj, limit: int = 200_000) -> bool:
    """순환이 없고, 공유 참조까지 펼친 노드 수가 limit 이하인가 (메모이즈 DFS — 공유 노드는 한 번만 계산)"""
    size: dict = {}
    on_path: set = set()
    stack = [(obj, False)]
    while stack:
        o, done = stack.pop()
        if not isinstance(o, (dict, list)):
            continue
        k = id(o)
        if done:
            on_path.discard(k)
            kids = o.values() if isinstance(o, dict) else o
            size[k] = 1 + sum(size.get(id(c), 1) for c in kids)
            if size[k] > limit:
                return False
            continue
        if k in size:
            continue
        if k in on_path:
            return False                  # 순환
        on_path.add(k)
        stack.append((o, True))
        for c in (o.values() if isinstance(o, dict) else o):
            if isinstance(c, (dict, list)):
                if id(c) in on_path:
                    return False
                stack.append((c, False))
    return True


def expand_dotted(obj):
    """{'a.b[0].c': 1} 형태의 키를 중첩 구조로 펼친다 (Spring yml/properties 대응)."""
    if isinstance(obj, list):
        return [expand_dotted(x) for x in obj]
    if not isinstance(obj, dict):
        return obj
    result: dict = {}
    for key, value in obj.items():
        value = expand_dotted(value)
        parts = _split_key(str(key))
        _assign(result, parts, value)
    return _lists_from_index_dicts(result)


_KEY_TOKEN = re.compile(r"([^.\[\]]+)|\[(\d+)\]")


def _split_key(key: str) -> list:
    parts = []
    for name, idx in _KEY_TOKEN.findall(key):
        parts.append(int(idx) if idx else name)
    return parts or [key]


def _assign(target: dict, parts: list, value) -> None:
    cur = target
    for p in parts[:-1]:
        nxt = cur.get(p)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[p] = nxt
        cur = nxt
    last = parts[-1]
    if isinstance(cur.get(last), dict) and isinstance(value, dict):
        _deep_merge(cur[last], value)
    else:
        cur[last] = value


def _deep_merge(a: dict, b: dict) -> None:
    for k, v in b.items():
        if isinstance(a.get(k), dict) and isinstance(v, dict):
            _deep_merge(a[k], v)
        else:
            a[k] = v


def _lists_from_index_dicts(obj):
    if isinstance(obj, list):
        return [_lists_from_index_dicts(x) for x in obj]
    if not isinstance(obj, dict):
        return obj
    obj = {k: _lists_from_index_dicts(v) for k, v in obj.items()}
    if obj and all(isinstance(k, int) for k in obj):
        return [obj[k] for k in sorted(obj)]
    return obj


def parse_properties(text: str) -> dict:
    flat, held = {}, ""
    for line in text.splitlines():
        line = held + line.strip()
        held = ""
        if not line or line.startswith(("#", "!")):
            continue
        if line.endswith("\\") and not line.endswith("\\\\"):     # 줄 끝의 \ 는 다음 줄로 이어진다
            held = line[:-1]
            continue
        m = re.match(r"([^=:\s]+)\s*[=:]\s*(.*)", line)
        if m:
            flat[m.group(1)] = m.group(2)
    return expand_dotted(flat)
