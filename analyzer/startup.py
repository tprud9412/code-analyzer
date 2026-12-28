"""대시보드를 켤 때 쓸 값 (cli.py serve 의 옵션). 설정 화면에서 저장해 두면, 다음에 켤 때 명령줄에 적지 않은 것만 이 값으로 채운다.

~/.code-analyzer/serve.json (CPA_SETTINGS 로 설정 파일 자리를 바꿨으면 그 옆)"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

DEFAULTS = {"port": 8800, "out": "", "workers": max(2, (os.cpu_count() or 4) - 1), "aliases": "", "browser": True, "token": False, "folder": "", "load": ""}


def file() -> Path:
    from .review.llm import ENV_FILE
    return ENV_FILE.parent / "serve.json"


def saved() -> dict:
    try:
        v = json.loads(file().read_text(encoding="utf-8"))
        return {k: v[k] for k in DEFAULTS if isinstance(v.get(k), type(DEFAULTS[k]))} if isinstance(v, dict) else {}
    except (OSError, ValueError):
        return {}


def save(b: dict) -> dict:
    """화면에서 받은 값을 확인하고 저장한다. 잘못된 값이면 ValueError"""
    new = {}
    for k, what, lo, hi in (("port", "포트", 1024, 65535), ("workers", "동시 작업 수", 1, 64)):
        v = str(b.get(k) or DEFAULTS[k]).strip()
        if not v.isdigit() or not lo <= int(v) <= hi:
            raise ValueError(f"{what}: {lo:,} 에서 {hi:,} 사이의 숫자로 입력하세요")
        new[k] = int(v)
    for k, what in (("out", "결과 저장 폴더"), ("folder", "켤 때 분석할 폴더"), ("aliases", "서비스 별칭 파일")):
        v = str(b.get(k) or "").strip().strip('"')
        p = Path(v).expanduser().resolve() if v else None
        if p and not (p.is_file() if k == "aliases" else p.is_dir() or k == "out" and not p.exists()):
            raise ValueError(f"{what}: 없습니다: {p}")
        new[k] = str(p) if p else ""
    new["load"] = str(b.get("load") or "") if not new["folder"] else ""
    if new["load"] and not re.fullmatch(r"[\w\-]+", new["load"]):
        raise ValueError("켤 때 열 분석을 목록에서 고르세요")
    new["browser"], new["token"] = b.get("browser") is not False, bool(b.get("token"))
    f = file()
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(json.dumps(new, ensure_ascii=False, indent=1), encoding="utf-8")
    return new


def fill(args, say=print) -> None:
    """명령줄에 적지 않은 것(None)을 저장해 둔 값으로, 그것도 없으면 기본값으로 채운다.
    저장해 둔 폴더·파일이 없어졌으면 알리고 뺀다: 대시보드가 켜져야 설정을 고칠 수 있다"""
    kept = saved()
    if args.folder is not None or args.load is not None:          # 무엇을 열지 명령줄에 적었다
        kept = {k: v for k, v in kept.items() if k not in ("folder", "load")}
    for k, base in DEFAULTS.items():
        if getattr(args, k) is not None:
            continue
        v = kept.get(k, base)
        if k in ("out", "folder", "aliases") and v:
            v = Path(v)
            try:
                if k == "out":
                    v.mkdir(parents=True, exist_ok=True)
                ok = v.is_file() if k == "aliases" else v.is_dir()
            except OSError:
                ok = False
            if not ok:
                say(f"[주의] 설정에 저장해 둔 {k} 을(를) 쓸 수 없어 빼고 켭니다: {v}")
                v = ""
        setattr(args, k, Path("./output") if k == "out" and not v else None if v == "" else v)
