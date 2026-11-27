"""공통 유틸: 파일 순회, 안전한 읽기, YAML 로딩."""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Iterator

import yaml

SKIP_DIRS = {
    ".git", "node_modules", "vendor", "target", "build", "dist", "out", ".gradle",
    ".idea", ".vscode", "__pycache__", ".venv", "venv", ".next", ".nuxt", "coverage",
    "bin", "obj",
}
MAX_FILE_BYTES = 2 * 1024 * 1024


def walk_files(root: Path) -> Iterator[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            yield Path(dirpath) / name


def read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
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


def load_yaml_docs(text: str) -> list:
    if "{{" in text:
        text = strip_helm(text)
    try:
        return [d for d in yaml.safe_load_all(text) if d is not None]
    except yaml.YAMLError:
        return []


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
    flat = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "!")):
            continue
        m = re.match(r"([^=:\s]+)\s*[=:]\s*(.*)", line)
        if m:
            flat[m.group(1)] = m.group(2)
    return expand_dotted(flat)
