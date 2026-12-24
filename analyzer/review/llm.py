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
  LLM_ROUNDS     두 결론이 갈렸을 때 서로의 근거를 확인하는 횟수 (기본 1). 그래도 갈리면 세 번째 에이전트가 정한다. 0 이면 갈린 채로 남긴다
  LLM_APPEAL     한 번만 검증할 때(LLM_CONSENSUS=false) 어떤 기각을 한 번 더 따로 볼지: p1(1순위 후보만, 기본) / all / off
  LLM_SPECIALIST_STEPS 스페셜리스트 에이전트 하나당 도구 호출 최대 횟수 (기본 20)
  LLM_CACHE      true 면 같은 요청(모델+메시지+도구)의 응답을 ~/.code-analyzer/llm_cache 에 저장해 재사용 (재실행 시 토큰 0)
  LLM_BUDGET_TOKENS AI 작업 1회당 최대 토큰 (0 = 제한 없음). 넘으면 남은 작업을 멈춘다
설정이 없으면 AI 검증 기능만 꺼지고 코드 분석은 그대로 동작한다.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
from pathlib import Path

from .. import net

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
        "LLM_MODEL_B", "LLM_PARALLEL", "LLM_CONSENSUS", "LLM_ROUNDS", "LLM_APPEAL", "LLM_SPECIALIST_STEPS", "LLM_CACHE", "LLM_BUDGET_TOKENS"]
DEFAULTS = {"LLM_ENABLED": "false", "LLM_DISCOVER_STEPS": "30", "LLM_TIMEOUT": "120", "LLM_MAX_STEPS": "15", "LLM_MAX_TOKENS": "2000", "LLM_TEMPERATURE": "0",
            "LLM_VERIFY_TLS": "true", "LLM_CA_BUNDLE": "", "LLM_TOOL_MODE": "auto",
            "LLM_MODEL_B": "", "LLM_PARALLEL": "3", "LLM_CONSENSUS": "true", "LLM_ROUNDS": "1", "LLM_APPEAL": "p1", "LLM_SPECIALIST_STEPS": "20",
            "LLM_CACHE": "true", "LLM_BUDGET_TOKENS": "0"}


NUM = {"LLM_TIMEOUT": ("타임아웃(초)", 5, 3600), "LLM_MAX_STEPS": ("최대 단계", 1, 200), "LLM_MAX_TOKENS": ("최대 토큰", 200, 200_000),
       "LLM_TEMPERATURE": ("temperature", 0, 2), "LLM_DISCOVER_STEPS": ("추가 후보 찾기 단계", 1, 300), "LLM_PARALLEL": ("동시 실행", 1, 8), "LLM_ROUNDS": ("서로 확인하는 횟수", 0, 3),
       "LLM_SPECIALIST_STEPS": ("전문 분석 단계", 1, 200), "LLM_BUDGET_TOKENS": ("작업당 토큰 한도", 0, 10 ** 10)}


def _num(k: str, v: str) -> str:
    """숫자 설정 확인 → 다듬은 값. 잘못됐으면 ValueError"""
    name, lo, hi = NUM[k]
    try:
        x = float(str(v).replace(",", "").strip())
        if k != "LLM_TEMPERATURE" and x != int(x):
            raise ValueError
    except (ValueError, OverflowError) as e:
        raise ValueError(f"{name}: 숫자로 입력하세요 (지금 값: {v})") from e
    if not lo <= x <= hi:
        raise ValueError(f"{name}: {lo:,} 에서 {hi:,} 사이로 입력하세요")
    return str(x) if k == "LLM_TEMPERATURE" and x != int(x) else str(int(x))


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
    for k in NUM:           # 파일을 손으로 고쳐 잘못 적힌 값: 기본값으로
        try:
            s[k] = _num(k, s[k])
        except ValueError:
            s[k] = DEFAULTS[k]
    return s


def merged(new: dict) -> dict:
    """저장된 설정 + 화면에서 받은 값(확인·정리). 비운 칸은 비운 대로 반영한다. API 키만 빈 값·가려진 값이면 저장된 것을 쓴다"""
    cur = load_settings()
    for k in KEYS:
        if k not in new:
            continue
        v = str(new[k] if new[k] is not None else "").strip()
        if k == "LLM_API_KEY" and (not v or "****" in v or set(v) <= {"*", "•"}):
            continue
        if re.search(r"[\r\n\"]", v):
            raise ValueError(f"{k}: 줄바꿈과 큰따옴표는 넣을 수 없습니다")
        if k in NUM:
            v = _num(k, v or DEFAULTS[k])
        elif k == "LLM_BASE_URL" and v:
            v = base_url(v)
        elif k == "LLM_CA_BUNDLE":
            v = net.ca_file(v)
        elif k == "LLM_API_KEY" and not re.fullmatch(r"[\x21-\x7e]+", v):
            raise ValueError("API 키에 쓸 수 없는 글자가 있습니다. 키만 다시 복사해 넣으세요")
        elif k == "LLM_TOOL_MODE" and v not in ("auto", "native", "json"):
            v = "auto"
        elif k == "LLM_APPEAL" and v not in ("p1", "all", "off"):
            v = "p1"
        cur[k] = v
    return cur


def base_url(v: str) -> str:
    """주소 정리: 대화 주소(/v1/chat/completions)를 통째로 붙여 넣어도 된다"""
    v = v.strip().strip('"').rstrip("/")
    if not re.match(r"https?://[^\s/]", v):
        raise ValueError("AI 서버 주소는 http:// 또는 https:// 로 시작해야 합니다 (예: http://litellm.사내:4000)")
    for tail in ("/chat/completions", "/completions", "/models"):
        v = v[:-len(tail)] if v.endswith(tail) else v
    return v.rstrip("/")


def save_settings(new: dict) -> dict:
    cur = merged(new)
    QUIRKS.clear()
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
    """status: 서버가 돌려준 HTTP 코드 (없으면 0). dead: 연결·키·주소 문제라 다음 항목도 똑같이 실패한다"""

    def __init__(self, msg: str, status: int = 0, dead: bool = False):
        super().__init__(msg)
        self.status, self.dead = status, dead or status in (401, 403, 404)

    @property
    def no_tools(self) -> bool:
        """모델·서버가 도구 호출(function calling)을 지원하지 않는다는 답인가. 인증·한도 오류에 tool 이라는 말이 있어도 아니다"""
        return self.status in (400, 404, 405, 422, 500, 501) and bool(re.search(r"(?i)tool|function.?call", str(self)))

    @property
    def too_long(self) -> bool:
        """대화가 모델의 문맥 한도를 넘었다는 답인가"""
        return self.status in (400, 413, 422, 500) and bool(re.search(
            r"(?i)context.?(?:length|window)|maximum context|too many (?:input )?tokens|prompt is too long|input is too long|token limit|request too large", str(self)))


QUIRKS: dict[tuple[str, str], dict] = {}       # (주소, 모델) → 그 모델이 받지 않는 것. 한 번 겪으면 다음부터 처음부터 맞춰 보낸다
TRIES = 4
CA_HINT = "설정 → 고급 설정의 'CA 파일'에 회사 인증서를 지정하세요"


class Client:
    def __init__(self, s: dict | None = None, require_enabled: bool = True, model: str | None = None):
        self.s = s or load_settings()
        if not configured(self.s):
            raise LLMError("AI 설정이 없습니다 (설정 탭에서 주소와 모델을 입력하세요)", dead=True)
        if require_enabled and not enabled(self.s):
            raise LLMError("AI 사용이 꺼져 있습니다 (설정에서 'AI 사용'을 켜고 저장하세요). 지금은 코드 분석 결과만 사용합니다", dead=True)
        try:
            self.root = re.sub(r"/v1$", "", base_url(self.s["LLM_BASE_URL"]))
            verify = str(self.s.get("LLM_VERIFY_TLS", "true")).lower() not in ("false", "0", "no")
            self.http = net.session(self.s.get("LLM_CA_BUNDLE") or "", verify)
        except ValueError as e:
            raise LLMError(str(e), dead=True) from e
        self.base = self.root + "/v1"
        self.model = (model or self.s["LLM_MODEL"]).strip()
        self.timeout = float(self.s.get("LLM_TIMEOUT") or 120)
        self.tool_mode = (self.s.get("LLM_TOOL_MODE") or "auto").lower()
        self.stop = lambda: False           # 기다리는 중에도 중지를 알아챈다
        self.fresh = False                  # True: 저장해 둔 답을 쓰지 않고 새로 묻는다 (사람이 같은 것을 다시 검증하라고 했을 때)
        self.quirks = QUIRKS.setdefault((self.base, self.model), {})

    def _headers(self) -> dict:
        h = {"Content-Type": "application/json"}
        if self.s.get("LLM_API_KEY"):
            h["Authorization"] = f"Bearer {self.s['LLM_API_KEY']}"
        return h

    def _sleep(self, sec: float) -> None:
        end = time.time() + min(sec, 60)
        while time.time() < end:
            if self.stop():
                raise LLMError("중지됨")
            time.sleep(min(0.2, max(0.0, end - time.time())))

    def _send(self, url: str, body: dict):
        """보내고 기다린다. 느린 모델은 몇 분씩 걸리므로, 기다리는 중에 중지를 누르면 답을 버리고 바로 돌아온다"""
        box = {}

        def go():
            try:
                box["r"] = self.http.post(url, headers=self._headers(), json=body, timeout=(15, self.timeout))
            except Exception as e:  # noqa: BLE001 — 부른 쪽에서 다시 던진다
                box["e"] = e
        t = threading.Thread(target=go, daemon=True)
        t.start()
        while t.is_alive():
            t.join(0.2)
            if self.stop():
                raise LLMError("중지됨")
        if "e" in box:
            raise box["e"]
        return box["r"]

    def _post(self, path: str, body: dict) -> dict:
        """보내고 받은 JSON. 잠깐 붐비거나 끊긴 것은 기다렸다 다시 한다"""
        import requests
        url = self.base + path
        for n in range(1, TRIES + 1):
            try:
                r = self._send(url, body)
            except requests.exceptions.ReadTimeout as e:
                raise LLMError(f"모델이 {self.timeout:.0f}초 안에 답하지 않았습니다. 설정에서 타임아웃을 늘리거나 더 빠른 모델을 쓰세요") from e
            except requests.exceptions.RequestException as e:
                if n < TRIES and net.broken(e):
                    self._sleep(2 ** (n - 1))
                    continue
                raise LLMError(net.why(e, url, CA_HINT), dead=True) from e
            if r.status_code < 400:
                break
            e = LLMError(self._why(r), r.status_code)
            again = r.status_code in (408, 429, 500, 502, 503, 504, 529) and not e.no_tools and not e.too_long \
                and not re.search(r"(?i)quota|budget|unsupported|not support", str(e))
            if n == TRIES or not again:
                raise e
            ra = (r.headers.get("Retry-After") or "").strip()
            self._sleep(float(ra) if re.fullmatch(r"\d+(\.\d+)?", ra) else 2 ** (n - 1))
        try:
            return r.json()
        except ValueError as e:
            raise LLMError(f"AI 서버의 응답이 아닙니다. 주소를 확인하세요 (받은 것: {r.text[:120]!r})") from e

    def _why(self, r) -> str:
        """HTTP 오류 → 이유와 할 일. 서버가 준 설명은 뒤에 붙인다"""
        try:
            d = r.json()
            d = d.get("error", d) if isinstance(d, dict) else d
            msg = (d.get("message") or d.get("detail") or json.dumps(d, ensure_ascii=False)) if isinstance(d, dict) else str(d)
        except ValueError:
            msg = " ".join(x.partition(">")[2] if i else x for i, x in enumerate(r.text[:20000].split("<")))          # HTML 오류 화면에서 글만
        msg = re.sub(r"\s+", " ", str(msg)).strip()[:500]
        head = {401: "API 키가 틀렸거나 만료됐습니다", 403: "이 API 키로는 쓸 수 없습니다",
                404: f"주소나 모델 이름({self.model})을 찾지 못했습니다", 429: "AI 서버가 요청이 너무 많거나 사용 한도를 넘었다고 합니다"}.get(r.status_code, "AI 서버 오류")
        return f"{head} (HTTP {r.status_code}): {msg}"

    def _adapt(self, e: LLMError, body: dict) -> bool:
        """모델이 받지 않는 값이라고 하면 그것을 빼거나 바꾸고 True (다시 보낸다)"""
        t, q = str(e).lower(), self.quirks
        if e.status not in (400, 422, 500):
            return False
        m = re.search(r"at most (\d{2,7})", t)
        if m and "token" in t and not e.too_long and int(m.group(1)) < body.get("max_tokens", body.get("max_completion_tokens", 0)):
            q["cap"] = int(m.group(1))
        elif "max_tokens" in body and "max_completion_tokens" in t:
            q["mt"] = "max_completion_tokens"
        elif "temperature" in body and "temperature" in t:
            q["temperature"] = False
        elif "tool_choice" in body and "tool_choice" in t:
            q["tool_choice"] = False
        else:
            return False
        return True

    def _body(self, body: dict) -> dict:
        q, b = self.quirks, dict(body)
        if q.get("temperature") is False:
            b.pop("temperature", None)
        if q.get("tool_choice") is False:
            b.pop("tool_choice", None)
        mt = min(b.pop("max_tokens"), q.get("cap") or 10 ** 9)
        b[q.get("mt") or "max_tokens"] = mt
        return b

    def chat(self, messages: list[dict], tools: list[dict] | None = None, max_tokens: int | None = None, cache: bool = True) -> dict:
        body = {"model": self.model, "messages": messages,
                "max_tokens": int(max_tokens or self.s.get("LLM_MAX_TOKENS") or 2000),
                "temperature": float(self.s.get("LLM_TEMPERATURE") or 0)}
        if tools:
            body["tools"] = tools
            body["tool_choice"] = "auto"
        cp = None
        if cache and str(self.s.get("LLM_CACHE", "true")).lower() in ("true", "1", "yes", "on"):
            ck = hashlib.sha256(json.dumps({"u": self.base, **body}, ensure_ascii=False, sort_keys=True, default=str).encode()).hexdigest()
            cp = ENV_FILE.parent / "llm_cache" / ck[:2] / (ck + ".json")
            if cp.exists() and not self.fresh:
                try:
                    data = json.loads(cp.read_text(encoding="utf-8"))
                    return {"message": _message(data), "usage": {}, "finish": data["choices"][0].get("finish_reason"), "cached": True}
                except (ValueError, KeyError, IndexError, TypeError, AttributeError, OSError):
                    pass
        for n in range(5):
            sent = self._body(body)
            try:
                data = self._post("/chat/completions", sent)
                break
            except LLMError as e:
                if n == 4 or not self._adapt(e, sent):
                    raise
        try:
            out = {"message": _message(data), "usage": data.get("usage") or {}, "finish": data["choices"][0].get("finish_reason")}
        except (KeyError, IndexError, TypeError, AttributeError) as e:
            d = data.get("error") if isinstance(data, dict) else None
            raise LLMError("AI 서버가 예상과 다른 답을 줬습니다: " + (str(d.get("message") or d) if isinstance(d, dict) else json.dumps(data, ensure_ascii=False))[:400], 502) from e
        if cp:
            try:
                cp.parent.mkdir(parents=True, exist_ok=True)
                cp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
                _restrict(cp)
            except OSError:
                pass
        return out

    # ------------------------------------------------------------ 연결 확인
    def health(self) -> dict:
        """지금 서버에 실제로 물어본다 (저장해 둔 답을 쓰지 않는다). ok = 대화가 되는가"""
        import requests
        out = {"base": self.base, "model": self.model, "steps": [], "ok": False}

        def step(name, ok, detail, t=None):
            out["steps"].append({"name": name, "ok": ok, "detail": detail, "ms": int((time.time() - t) * 1000) if t else None})
        t = time.time()
        px = net.proxy_of(self.base)
        try:
            r = self.http.get(self.root + "/health/liveliness", headers=self._headers(), timeout=(10, 15))
            step("서버 연결", True, ("LiteLLM" if r.status_code < 400 else "응답함 (LiteLLM 이 아닌 서버)") + (f" · 프록시 {px} 를 거침" if px else ""), t)
        except requests.exceptions.RequestException as e:
            step("서버 연결", False, net.why(e, self.base, CA_HINT))
            return out
        t = time.time()
        try:
            r = self.http.get(self.base + "/models", headers=self._headers(), timeout=(10, 20))
            if r.status_code < 400:
                ids = [m.get("id") for m in (r.json().get("data") or []) if isinstance(m, dict)]
                out["models"] = ids[:200]
                step("모델 목록", True, f"모델 {len(ids)}개" + ("" if not ids or self.model in ids else f". 설정한 모델 '{self.model}' 은 목록에 없습니다"), t)
            else:                       # 목록만 막아 둔 키도 있다: 대화가 되는지로 판단
                step("모델 목록", False if r.status_code == 401 else None, self._why(r)[:200], t)
        except (requests.exceptions.RequestException, ValueError, AttributeError) as e:
            step("모델 목록", None, "목록을 읽지 못했습니다: " + str(e)[:120], t)
        t = time.time()
        try:
            res = self.chat([{"role": "user", "content": "Reply with the single word: pong"}], max_tokens=64, cache=False)
            txt = (res["message"].get("content") or "").strip()
            step("대화", True, f"응답: {txt[:40]!r}" if txt else "응답이 옴 (생각하는 모델이라 짧은 질문에는 글이 비어 있을 수 있음)", t)
            out["ok"] = True
        except LLMError as e:
            step("대화", False, str(e)[:400], t)
            return out
        t = time.time()
        no = "도구 호출을 지원하지 않는 모델입니다. 글(JSON) 방식으로 바꿔서 동작하지만, 지원하는 모델이 더 정확합니다"
        try:
            tool = {"type": "function", "function": {"name": "ping", "description": "Call this tool.",
                                                     "parameters": {"type": "object", "properties": {"x": {"type": "string"}}}}}
            res = self.chat([{"role": "user", "content": "Call the ping tool with x='1'."}], tools=[tool], max_tokens=1000, cache=False)
            tc = bool(res["message"].get("tool_calls"))
            step("도구 호출", tc or None, "지원" if tc else no, t)
        except LLMError as e:
            tc = False
            step("도구 호출", None, no if e.no_tools else str(e)[:200], t)
        out["tool_calling"] = tc
        if tc:
            self.quirks.pop("no_tools", None)
        return out


def _message(data: dict) -> dict:
    """서버마다 다른 답 모양을 하나로: 글은 문자열, 도구 호출은 id·이름·인자(문자열)"""
    m = data["choices"][0]["message"]
    c = m.get("content")
    if isinstance(c, list):
        c = "".join(x if isinstance(x, str) else str(x.get("text") or "") for x in c if isinstance(x, (str, dict)))
    out = {**m, "content": c}
    tcs = m.get("tool_calls") or ([{"function": m["function_call"]}] if m.get("function_call") else [])
    calls = []
    for i, tc in enumerate(tcs):
        f = tc.get("function") or {}
        a = f.get("arguments")
        if f.get("name"):
            calls.append({"id": tc.get("id") or f"call_{i}", "type": "function",
                          "function": {"name": f["name"], "arguments": a if isinstance(a, str) else json.dumps(a if a is not None else {}, ensure_ascii=False)}})
    out.pop("function_call", None)
    if calls:
        out["tool_calls"] = calls
    else:
        out.pop("tool_calls", None)
    return out
