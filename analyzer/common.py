"""공통 유틸: 파일 순회, 안전한 읽기, YAML 로딩."""
from __future__ import annotations

import contextlib
import ctypes
import functools
import os
import re
import sys
import threading
import time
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
# 여기 안쪽의 폴더는 자바 패키지나 화면 묶음이다: vendor(판매자) · target(대상) · coverage(보장)도 업무 이름이다
_PACKAGE = re.compile(r"(^|/)src/(main|test)/(java|kotlin|scala|groovy)/|(^|/)(src|sources?|JavaSource)/(com|org|net|kr|co|io|egovframework)/|/WEB-INF/")
_CODE = (".ts", ".js", ".py", ".java", ".kt", ".go", ".rb", ".php", ".cs")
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


_TEST_FILE = ("_test.go", "_test.py", "_tests.py", "_test.rb", "_spec.rb", ".test.ts", ".test.js", ".spec.ts", ".spec.js", ".test.mjs", ".cy.ts", ".cy.js")
_TEST_CLASS = ("Test.java", "Tests.java", "Test.kt", "Tests.kt", "Test.cs", "Tests.cs")          # 클래스 이름이라 대문자다: Contest.java · Latest.java 는 아니다
_PAGE = (".jsp", ".jspx", ".php", ".asp", ".aspx", ".ashx")                                       # 파일 자리가 곧 주소인 것
_WEB_ROOT = ("/webcontent/", "/webroot/", "/webapp/", "/webapps/", "/htdocs/", "/public_html/", "/wwwroot/")
_TRIAL = frozenset(("test", "tests", "__tests__", "spec", "specs", "e2e", "cypress", "playwright", "fixture", "fixtures", "__mocks__", "testdata", "test_data"))
_SHOWN = frozenset(("benchmark", "benchmarks", "bench", "perf", "example", "examples", "demo", "demos", "sample", "samples", "doc", "docs", "coverage"))
_ASIDE_NAME = re.compile(r"(?i)(?:^|/)(?:tests?|benchmark|bench|perf|example)\.(?:js|ts|mjs|cjs)$|(?:^|/)conftest\.py$|\.(?:test|spec|e2e|cy|bench)\.(?:js|ts|mjs|cjs|jsx|tsx)$|_test\.py$|(?:^|[/_])tests\.py$")


@functools.lru_cache(maxsize=65536)
def is_test_file(f: str) -> bool:
    """파일 이름으로 본 테스트 코드. 웹 페이지(test_upload.jsp · mailtest.php)는 이름이 그래도 주소로 열린다"""
    n = f.replace("\\", "/").rsplit("/", 1)[-1]
    low = n.lower()
    if low.endswith(_PAGE):
        return n.endswith("Test.php") and n != "Test.php"                  # PHPUnit 의 클래스
    return low.startswith(("test_", "conftest.")) or low.endswith(_TEST_FILE) or n.endswith(_TEST_CLASS) or low == "tests.py"          # Django 는 앱마다 tests.py 를 둔다


@functools.lru_cache(maxsize=65536)
def folders(f: str) -> tuple:
    """(실려 나가는 것이 분명한 자리인가, 그 앞까지의 폴더 이름들). 폴더 이름이 시험 · 예제라는 뜻이 아닌 자리가 둘 있다.
    - 메이븐의 운영 소스(src/main/) 아래는 패키지 이름이다: com/insure/coverage(보장), com/bank/test, com/example/demo
    - 웹 폴더에 든 페이지는 파일 자리가 곧 주소다: WebContent/test/run.jsp 는 함께 올라가 누구나 연다"""
    p = "/" + f.replace("\\", "/").lstrip("/")
    low = p.lower()
    cut = min((i for i in (p.find("/src/main/"), *(low.find(m) for m in (_WEB_ROOT if low.endswith(_PAGE) else ()))) if i >= 0), default=-1)      # PHP 의 src/Main/ 은 모듈 이름이다
    return cut >= 0, tuple((low[:cut] if cut >= 0 else low.rpartition("/")[0]).split("/")[1:])


def in_dirs(f: str, names) -> bool:
    """이런 이름의 폴더에 든 코드인가 (실려 나가는 것이 분명한 자리면 아니다)"""
    sure, ds = folders(f)
    return not sure and not frozenset(names).isdisjoint(ds)


def sample_dir(f: str) -> bool:
    """예제 · 문서 · 측정 코드를 모아 둔 폴더인가: 저장소의 맨 위나 packages/x/ 바로 아래. 예제로 넣어 둔 앱(examples/shop/src/main/java/…)도 그렇다"""
    ds = folders(f)[1]
    return next(iter(ds[2:3] if ds[:1] == ("packages",) else ds[:1]), "") in _SHOWN


@functools.lru_cache(maxsize=65536)
def trial(f: str) -> bool:
    """시험 코드의 자리인가: 시험 폴더(어디에 있든), 시험을 돕는 모듈(order-test/src/main/java/…), 맨 위의 시험 결과 폴더, x.spec.ts 꼴의 이름"""
    sure, ds = folders(f)
    return in_dirs(f, _TRIAL) or any(x in f.lower() for x in (".test.", ".spec.", ".e2e.", ".cy.")) or \
        (bool(ds) and "/src/main/" in "/" + f and re.split(r"[-_.]", ds[-1])[-1] in ("test", "tests") if sure else ds[:1] == ("coverage",))


@functools.lru_cache(maxsize=65536)
def unshipped(f: str) -> bool:
    """운영 코드가 아닌 자리인가 (시험 · 벤치마크 · 예제 · 문서 · 압축본). Semgrep · CodeQL 의 기본 제외 경로와 같은 취지다"""
    low = f.lower()
    return in_dirs(f, _TRIAL) or bool(_ASIDE_NAME.search(f)) or low.rsplit("/", 1)[-1].startswith("test_") and low.endswith(".py") or \
        not folders(f)[0] and (sample_dir(f) or low.endswith((".min.js", "-bundle.js", ".bundle.js")))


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


class TooLong(BaseException):
    """정한 시간을 넘겼다. 중간의 `except Exception` 에 잡히지 않게 BaseException"""

    def __str__(self) -> str:
        return "너무 오래 걸려 그만둠"


_due: dict = {}                                          # 스레드 → [끝낼 때, 알렸는가]. 때는 이 프로세스가 일한 시간이다: 컴퓨터가 잠들었거나 다른 일로 바쁜 것은 세지 않는다
_due_lock = threading.Lock()


def _ring() -> None:
    while True:
        time.sleep(0.5)
        with _due_lock:
            now = time.process_time()
            for me, d in _due.items():
                if d[0] < now:
                    d[:] = now + 10, True                    # 그래도 끝나지 않으면 또 알린다
                    ctypes.pythonapi.PyThreadState_SetAsyncExc(ctypes.c_ulong(me), ctypes.py_object(TooLong))


class within:
    """이 안의 일이 정한 초를 넘기면 그 자리에서 TooLong 을 일으킨다: 끝나지 않는 반복이 하나 있어도 나머지는 이어서 한다.
    signal 의 시계는 윈도우에 없고 대시보드처럼 다른 스레드에서 도는 일에는 쓸 수 없다. 겹쳐 쓰지 않는다. try 안에 둔다"""
    __slots__ = ("sec",)
    clock = None

    def __init__(self, sec: float):
        self.sec = sec

    def __enter__(self) -> "within":
        with _due_lock:
            _due[threading.get_ident()] = [time.process_time() + self.sec, False]
            if within.clock is None or not within.clock.is_alive():
                within.clock = threading.Thread(target=_ring, name="within", daemon=True)
                within.clock.start()
        return self

    def __exit__(self, *_e) -> bool:
        me = threading.get_ident()
        with _due_lock:
            if _due.pop(me, (0, True))[1]:
                ctypes.pythonapi.PyThreadState_SetAsyncExc(ctypes.c_ulong(me), None)          # 막 끝났는데 뒤늦게 온 알림은 버린다
        return False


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


def in_package(rel: str) -> bool:
    return bool(_PACKAGE.search(rel.replace("\\", "/") + "/"))


def left_out(rel: str, d: str, name: str) -> bool:
    """들어가 보지 않을 의존성 · 도구 · 빌드 결과 폴더인가 (rel: 저장소 안에서의 자리, d: 실제 폴더, name: 그 안의 폴더 이름).
    vendor · target · coverage 는 판매자 · 대상 · 보장이라는 기능일 수도 있다: 자바 패키지의 안쪽이거나, 그 이름의 컨트롤러가 바로 들어 있다
    (src/vendor/vendor.controller.ts · shop/coverage/views.py)"""
    if name != "vendor" and name not in BUILD_DIRS:
        return name in SKIP_DIRS
    if in_package(rel) or name != "vendor" and _SRC_MARK.search(rel + "/"):
        return False
    try:
        inside = [n.lower() for n in os.listdir(os.path.join(d, name))]
    except OSError:
        return True
    own = tuple(name + x + w for x in ("", ".", "-", "_", "s", "s.") for w in ("controller", "service", "router", "routes", "resolver"))
    return not any(n in ("views.py", "urls.py") or n.startswith(own) and n.endswith(_CODE) or name == "vendor" and n in ("controller", "controllers", "dto") for n in inside)


def walk_files(root: Path) -> Iterator[Path]:
    root = Path(root)
    for dirpath, dirnames, filenames in walk(root):
        rel = Path(dirpath).relative_to(root).as_posix() if Path(dirpath) != root else ""
        dirnames[:] = [d for d in dirnames if not left_out(rel, dirpath, d)]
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


_held: dict | None = None                                # 분석하는 동안 읽은 파일: 경로 → 바이트
_HOLD = 300_000_000


@contextlib.contextmanager
def holding():
    """분석 한 번 동안 읽은 소스를 들고 있는다. 단계마다 같은 파일을 다시 여는데, 앱처럼 파일이 수만 개면 여는 데만 몇 분이 들었다"""
    global _held
    had = _held
    _held = {} if had is None else had
    try:
        yield
    finally:
        _held = had


def read_raw(path) -> bytes:
    """소스 파일의 바이트. 분석하는 동안에는 한 번만 연다"""
    held, k = _held, str(path)
    raw = held.get(k) if held is not None else None
    if raw is None:
        raw = Path(path).read_bytes()
        if held is not None and len(raw) < 3_000_000 and held.get("", 0) + len(raw) < _HOLD:          # 넘치면 더 담지 않는다: 차례로 훑을 때는 밀어내면 하나도 맞지 않는다
            held[k], held[""] = raw, held.get("", 0) + len(raw)
    return raw


def read_source(path) -> str:
    """소스 파일의 글. 줄바꿈은 \n 으로 맞춘다"""
    return decode(read_raw(path)).replace("\r\n", "\n").replace("\r", "\n")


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
