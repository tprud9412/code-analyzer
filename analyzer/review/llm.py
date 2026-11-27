"""LLM 연결 (OpenAI 호환 API: LiteLLM 프록시 등).

설정(API 키 포함)은 도구 폴더가 아니라 사용자 홈의 ~/.code-analyzer/settings.env 에 저장한다.
git 작업 폴더 밖이라 커밋에 섞일 수 없다. (CPA_SETTINGS 환경변수로 위치 변경 가능)
예전 버전이 도구 폴더에 만든 .env 가 있으면 처음 읽을 때 홈으로 옮기고 지운다.
  LLM_BASE_URL   예) http://litellm.internal:4000     (/v1 은 붙여도 되고 안 붙여도 됨)
  LLM_API_KEY    LiteLLM 에서 발급한 키 (sk-...)
  LLM_MODEL      LiteLLM 에 등록된 모델 이름
  LLM_TIMEOUT    초 (기본 120)
  LLM_MAX_STEPS  후보 하나당 도구 호출 최대 횟수 (기본 15)
  LLM_MAX_TOKENS 응답 최대 토큰 (기본 2000)
  LLM_TEMPERATURE 기본 0
  LLM_VERIFY_TLS true/false (사내 인증서 문제 시)
  LLM_CA_BUNDLE  사내 CA 인증서 파일 경로 (선택)
  LLM_TOOL_MODE  auto / native / json  (모델이 function calling 을 지원하지 않으면 json)
  LLM_ENABLED    true 일 때만 AI 작업 실행 (기본 false: 켜기 전에는 코드가 밖으로 나가지 않음)
  LLM_DISCOVER_STEPS 추가 후보 찾기에서 레포 하나당 도구 호출 최대 횟수 (기본 30)
  LLM_MODEL_B    두 번째 검증 에이전트가 쓸 모델 (비우면 LLM_MODEL. 다른 모델이면 독립성이 더 높음)
  LLM_PARALLEL   스페셜리스트/검증 에이전트 동시 실행 수 (기본 3)
  LLM_CONSENSUS  true 면 검증을 두 에이전트가 독립 수행 후 합의로 판정 (기본 true)
  LLM_SPECIALIST_STEPS 스페셜리스트 에이전트 하나당 도구 호출 최대 횟수 (기본 20)
  LLM_CACHE      true 면 같은 요청(모델+메시지+도구)의 응답을 ~/.code-analyzer/llm_cache 에 저장해 재사용 (재실행 시 토큰 0)
  LLM_BUDGET_TOKENS AI 작업 1회당 최대 토큰 (0 = 제한 없음). 넘으면 남은 작업을 멈춘다
설정이 없으면 AI 검증 기능만 꺼지고 코드 분석은 그대로 동작한다.
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

TOOL_ROOT = Path(__file__).resolve().parent.parent.parent
LEGACY_ENV = TOOL_ROOT / ".env"
ENV_FILE = Path(os.environ.get("CPA_SETTINGS") or (Path.home() / ".code-analyzer" / "settings.env"))


def _migrate_legacy() -> None:
    """도구 폴더(.git 작업 폴더)의 .env → 홈으로 이동"""
    try:
        if LEGACY_ENV.exists() and LEGACY_ENV.resolve() != ENV_FILE.resolve():
            if not ENV_FILE.exists():
                ENV_FILE.parent.mkdir(parents=True, exist_ok=True)
                ENV_FILE.write_text(LEGACY_ENV.read_text(encoding="utf-8"), encoding="utf-8")
                _restrict(ENV_FILE)
            LEGACY_ENV.unlink()
    except OSError:
        pass


def _restrict(p: Path) -> None:
    try:
        os.chmod(p, 0o600)
        os.chmod(p.parent, 0o700)
    except OSError:
        pass
KEYS = ["LLM_ENABLED", "LLM_BASE_URL", "LLM_API_KEY", "LLM_MODEL", "LLM_TIMEOUT", "LLM_MAX_STEPS", "LLM_MAX_TOKENS",
        "LLM_TEMPERATURE", "LLM_VERIFY_TLS", "LLM_CA_BUNDLE", "LLM_TOOL_MODE", "LLM_DISCOVER_STEPS",
        "LLM_MODEL_B", "LLM_PARALLEL", "LLM_CONSENSUS", "LLM_SPECIALIST_STEPS", "LLM_CACHE", "LLM_BUDGET_TOKENS"]
DEFAULTS = {"LLM_ENABLED": "false", "LLM_DISCOVER_STEPS": "30", "LLM_TIMEOUT": "120", "LLM_MAX_STEPS": "15", "LLM_MAX_TOKENS": "2000", "LLM_TEMPERATURE": "0",
            "LLM_VERIFY_TLS": "true", "LLM_CA_BUNDLE": "", "LLM_TOOL_MODE": "auto",
            "LLM_MODEL_B": "", "LLM_PARALLEL": "3", "LLM_CONSENSUS": "true", "LLM_SPECIALIST_STEPS": "20",
            "LLM_CACHE": "true", "LLM_BUDGET_TOKENS": "0"}


def _parse_env(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        out[k.strip()] = v
    return out


def load_settings() -> dict:
    s = dict(DEFAULTS)
    for k in KEYS:          # 환경변수가 있으면 기본값으로 사용
        if os.environ.get(k):
            s[k] = os.environ[k]
    _migrate_legacy()
    if ENV_FILE.exists():
        s.update({k: v for k, v in _parse_env(ENV_FILE.read_text(encoding="utf-8")).items() if k in KEYS})
    return s


def save_settings(new: dict) -> dict:
    cur = load_settings()
    for k in KEYS:
        if k not in new:
            continue
        v = str(new[k] if new[k] is not None else "").strip()
        if k == "LLM_API_KEY" and (not v or "****" in v or set(v) <= {"*", "•"}):   # 빈 값/마스킹 값이면 기존 키 유지
            continue
        if re.search(r"[\r\n\"]", v):
            raise ValueError(f"{k}: 줄바꿈과 큰따옴표는 넣을 수 없습니다")
        cur[k] = v
    lines = ["# code-analyzer AI 설정 (대시보드에서 저장됨). API 키가 들어 있으니 공유/커밋하지 마세요."]
    for k in KEYS:
        v = cur.get(k, "")
        lines.append(f'{k}="{v}"')
    ENV_FILE.parent.mkdir(parents=True, exist_ok=True)
    ENV_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    _restrict(ENV_FILE)
    return cur


def masked(s: dict | None = None) -> dict:
    s = s or load_settings()
    key = s.get("LLM_API_KEY", "")
    return {**{k: s.get(k, "") for k in KEYS if k != "LLM_API_KEY"},
            "LLM_API_KEY": (key[:3] + "*" * 8 + key[-4:]) if len(key) > 10 else ("*" * len(key) if key else ""),
            "configured": configured(s), "enabled": enabled(s), "env_file": str(ENV_FILE), "has_key": bool(key),
            "saved_at": ENV_FILE.stat().st_mtime if ENV_FILE.exists() else None}


def configured(s: dict | None = None) -> bool:
    s = s or load_settings()
    return bool(s.get("LLM_BASE_URL") and s.get("LLM_MODEL"))


def enabled(s: dict | None = None) -> bool:
    s = s or load_settings()
    return configured(s) and str(s.get("LLM_ENABLED", "false")).lower() in ("true", "1", "yes", "on")


class LLMError(Exception):
    pass


class Client:
    def __init__(self, s: dict | None = None, require_enabled: bool = True, model: str | None = None):
        self.s = s or load_settings()
        if not configured(self.s):
            raise LLMError("AI 설정이 없습니다 (설정 탭에서 주소와 모델을 입력하세요)")
        if require_enabled and not enabled(self.s):
            raise LLMError("AI 사용이 꺼져 있습니다 ('AI · 검증 관리' 탭에서 'AI 사용'을 켜세요). 지금은 코드 분석 결과만 사용합니다")
        base = self.s["LLM_BASE_URL"].strip().rstrip("/")
        self.root = re.sub(r"/v1$", "", base)
        self.base = self.root + "/v1"
        self.model = (model or self.s["LLM_MODEL"]).strip()
        self.timeout = float(self.s.get("LLM_TIMEOUT") or 120)
        ca = (self.s.get("LLM_CA_BUNDLE") or "").strip()
        self.verify = ca if ca else (str(self.s.get("LLM_VERIFY_TLS", "true")).lower() not in ("false", "0", "no"))
        self.tool_mode = (self.s.get("LLM_TOOL_MODE") or "auto").lower()

    def _headers(self) -> dict:
        h = {"Content-Type": "application/json"}
        if self.s.get("LLM_API_KEY"):
            h["Authorization"] = f"Bearer {self.s['LLM_API_KEY']}"
        return h

    def _post(self, path: str, body: dict, timeout: float | None = None) -> dict:
        import requests
        try:
            r = requests.post(self.base + path, headers=self._headers(), json=body, timeout=timeout or self.timeout,
                              verify=self.verify)
        except requests.exceptions.SSLError as e:
            raise LLMError(f"TLS 오류: {e} (LLM_CA_BUNDLE 지정 또는 LLM_VERIFY_TLS=false)") from e
        except requests.exceptions.RequestException as e:
            raise LLMError(f"연결 실패: {type(e).__name__}: {e}") from e
        if r.status_code >= 400:
            raise LLMError(f"HTTP {r.status_code}: {r.text[:600]}")
        try:
            return r.json()
        except ValueError as e:
            raise LLMError(f"JSON 이 아닌 응답: {r.text[:300]}") from e

    def chat(self, messages: list[dict], tools: list[dict] | None = None, max_tokens: int | None = None) -> dict:
        body = {"model": self.model, "messages": messages,
                "max_tokens": int(max_tokens or self.s.get("LLM_MAX_TOKENS") or 2000),
                "temperature": float(self.s.get("LLM_TEMPERATURE") or 0)}
        if tools:
            body["tools"] = tools
            body["tool_choice"] = "auto"
        cache_on = str(self.s.get("LLM_CACHE", "true")).lower() in ("true", "1", "yes", "on")
        ck = None
        if cache_on:
            import hashlib
            ck = hashlib.sha256(json.dumps({"u": self.base, **body}, ensure_ascii=False, sort_keys=True, default=str).encode()).hexdigest()
            cp = ENV_FILE.parent / "llm_cache" / ck[:2] / (ck + ".json")
            if cp.exists():
                try:
                    data = json.loads(cp.read_text(encoding="utf-8"))
                    msg = data["choices"][0]["message"]
                    return {"message": msg, "usage": {}, "finish": data["choices"][0].get("finish_reason"), "cached": True}
                except (ValueError, KeyError, IndexError, OSError):
                    pass
        data = self._post("/chat/completions", body)
        if ck:
            try:
                cp.parent.mkdir(parents=True, exist_ok=True)
                cp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
                _restrict(cp)
            except OSError:
                pass
        try:
            msg = data["choices"][0]["message"]
        except (KeyError, IndexError, TypeError) as e:
            raise LLMError(f"예상과 다른 응답: {json.dumps(data)[:400]}") from e
        return {"message": msg, "usage": data.get("usage") or {}, "finish": data["choices"][0].get("finish_reason")}

    # ------------------------------------------------------------ 연결 확인
    def health(self) -> dict:
        import requests
        out = {"base": self.base, "model": self.model, "steps": []}

        def step(name, ok, detail, ms=None):
            out["steps"].append({"name": name, "ok": ok, "detail": detail, "ms": ms})
        t = time.time()
        try:
            r = requests.get(self.root + "/health/liveliness", headers=self._headers(), timeout=10, verify=self.verify)
            step("서버 응답 (/health/liveliness)", r.status_code < 400,
                 f"HTTP {r.status_code}" + ("" if r.status_code < 400 else " (LiteLLM 이 아니면 무시해도 됨)"), int((time.time() - t) * 1000))
        except requests.exceptions.RequestException as e:
            step("서버 응답", False, f"연결 실패: {type(e).__name__}: {str(e)[:200]}")
            out["ok"] = False
            return out
        t = time.time()
        try:
            r = requests.get(self.base + "/models", headers=self._headers(), timeout=15, verify=self.verify)
            if r.status_code < 400:
                ids = [m.get("id") for m in (r.json().get("data") or []) if isinstance(m, dict)]
                out["models"] = ids[:200]
                step("API 키 / 모델 목록 (/v1/models)", True, f"모델 {len(ids)}개" +
                     ("" if not ids or self.model in ids else f" — 설정한 모델 '{self.model}' 은 목록에 없음"),
                     int((time.time() - t) * 1000))
            else:
                step("API 키 / 모델 목록 (/v1/models)", False, f"HTTP {r.status_code}: {r.text[:200]}", int((time.time() - t) * 1000))
        except (requests.exceptions.RequestException, ValueError) as e:
            step("모델 목록", False, str(e)[:200])
        t = time.time()
        try:
            res = self.chat([{"role": "user", "content": "Reply with the single word: pong"}], max_tokens=10)
            step("대화 호출 (/v1/chat/completions)", True, f"응답: {(res['message'].get('content') or '').strip()[:40]!r}",
                 int((time.time() - t) * 1000))
        except LLMError as e:
            step("대화 호출 (/v1/chat/completions)", False, str(e)[:400], int((time.time() - t) * 1000))
            out["ok"] = False
            return out
        t = time.time()
        try:
            tool = {"type": "function", "function": {"name": "ping", "description": "Call this tool.",
                                                     "parameters": {"type": "object", "properties": {"x": {"type": "string"}}}}}
            res = self.chat([{"role": "user", "content": "Call the ping tool with x='1'."}], tools=[tool], max_tokens=50)
            tc = res["message"].get("tool_calls")
            out["tool_calling"] = bool(tc)
            step("도구 호출 (function calling)", bool(tc), "지원" if tc else "미지원 → LLM_TOOL_MODE=json 으로 동작",
                 int((time.time() - t) * 1000))
        except LLMError as e:
            out["tool_calling"] = False
            step("도구 호출 (function calling)", False, "미지원/오류 → json 모드로 동작: " + str(e)[:200])
        out["ok"] = all(s["ok"] for s in out["steps"] if not s["name"].startswith(("서버 응답", "도구 호출")))
        return out
