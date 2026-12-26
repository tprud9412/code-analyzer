"""SQLite 저장소: output/analyzer.db

한 파일에 분석 결과와 검증 기록을 모두 둔다. 표준 라이브러리 sqlite3 만 사용 (추가 설치 없음).
다른 도구(동적 검증 도구 등)가 이 DB 를 직접 읽어도 되도록 표/뷰 이름과 컬럼을 고정한다.

표
  runs          분석 회차 (id, root, name, only_re, created, stats)
  candidates    회차별 검토 후보 (run_id, key, type, cat, priority, title, repo, file, line, fn, method, path,
                exposure, auth, origin, data=전체 JSON)
  findings      회차별 취약점 경로 (run_id, idx, cand_key, verdict, cat, sev, confidence, score, repo, file, line, fn, data)
  records       검증 기록 로그 (stream = verdicts / corrections / ai_candidates / repo_notes / chats_log, rec=JSON)
  chats         AI 대화 (conv, created, updated, title, data)
뷰
  v_verdicts        후보 key 별 현재 판정
  v_corrections     보정 (상태 반영)
  v_ai_candidates   AI 가 추가로 찾은 후보
  v_repo_notes      레포별 최신 AI 구조 분석 메모
  v_latest_candidates  가장 최근 회차의 후보 + 현재 판정 (동적 검증 도구는 이것만 읽으면 됨)
API 키 등 AI 설정은 여기 넣지 않는다 (~/.code-analyzer/settings.env).
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, root TEXT, name TEXT, only_re TEXT, created REAL, stats TEXT);
CREATE TABLE IF NOT EXISTS candidates (
  run_id TEXT, key TEXT, type TEXT, cat TEXT, priority TEXT, title TEXT, repo TEXT, file TEXT, line INTEGER, fn TEXT,
  method TEXT, path TEXT, exposure TEXT, auth TEXT, origin TEXT, data TEXT, PRIMARY KEY (run_id, key));
CREATE INDEX IF NOT EXISTS ix_cand_key ON candidates(key);
CREATE INDEX IF NOT EXISTS ix_cand_repo ON candidates(run_id, repo);
CREATE TABLE IF NOT EXISTS findings (
  run_id TEXT, idx INTEGER, cand_key TEXT, verdict TEXT, cat TEXT, sev TEXT, confidence TEXT, score REAL, repo TEXT,
  file TEXT, line INTEGER, fn TEXT, data TEXT, PRIMARY KEY (run_id, idx));
CREATE TABLE IF NOT EXISTS records (id INTEGER PRIMARY KEY AUTOINCREMENT, stream TEXT NOT NULL, at REAL, rec TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_rec_stream ON records(stream, id);
CREATE TABLE IF NOT EXISTS chats (conv TEXT PRIMARY KEY, created REAL, updated REAL, title TEXT, data TEXT);

DROP VIEW IF EXISTS v_verdicts;
CREATE VIEW v_verdicts AS
  SELECT json_extract(r.rec,'$.key') AS key, json_extract(r.rec,'$.verdict') AS verdict,
         json_extract(r.rec,'$.confidence') AS confidence, json_extract(r.rec,'$.reason') AS reason,
         json_extract(r.rec,'$.source') AS source, json_extract(r.rec,'$.by') AS by_whom,
         json_extract(r.rec,'$.test_request') AS test_request, json_extract(r.rec,'$.priority') AS priority,
         r.at AS at, r.rec AS rec
  FROM records r JOIN (SELECT MAX(id) AS id FROM records WHERE stream='verdicts' GROUP BY json_extract(rec,'$.key')) m ON r.id = m.id;
DROP VIEW IF EXISTS v_corrections;
CREATE VIEW v_corrections AS
  SELECT json_extract(b.rec,'$.id') AS id, json_extract(b.rec,'$.op') AS op,
         COALESCE((SELECT json_extract(u.rec,'$.status') FROM records u WHERE u.stream='corrections'
                   AND json_extract(u.rec,'$.update') = 1 AND json_extract(u.rec,'$.id') = json_extract(b.rec,'$.id')
                   ORDER BY u.id DESC LIMIT 1), json_extract(b.rec,'$.status')) AS status,
         json_extract(b.rec,'$.reason') AS reason, json_extract(b.rec,'$.by') AS by_whom, b.at AS at, b.rec AS rec
  FROM records b WHERE b.stream='corrections' AND json_extract(b.rec,'$.update') IS NULL;
DROP VIEW IF EXISTS v_ai_candidates;
CREATE VIEW v_ai_candidates AS
  SELECT json_extract(r.rec,'$.key') AS key, json_extract(r.rec,'$.type') AS type, json_extract(r.rec,'$.cat') AS cat,
         json_extract(r.rec,'$.priority') AS priority, json_extract(r.rec,'$.title') AS title,
         json_extract(r.rec,'$.repo') AS repo, json_extract(r.rec,'$.file') AS file, json_extract(r.rec,'$.line') AS line,
         json_extract(r.rec,'$.reason') AS reason, r.at AS at, r.rec AS rec
  FROM records r JOIN (SELECT MAX(id) AS id FROM records WHERE stream='ai_candidates' GROUP BY json_extract(rec,'$.key')) m ON r.id = m.id;
DROP VIEW IF EXISTS v_repo_notes;
CREATE VIEW v_repo_notes AS
  SELECT json_extract(r.rec,'$.repo') AS repo, json_extract(r.rec,'$.role') AS role, json_extract(r.rec,'$.summary') AS summary,
         r.at AS at, r.rec AS rec
  FROM records r JOIN (SELECT MAX(id) AS id FROM records WHERE stream='repo_notes' GROUP BY json_extract(rec,'$.repo')) m ON r.id = m.id;
DROP VIEW IF EXISTS v_latest_candidates;
CREATE VIEW v_latest_candidates AS
  SELECT c.*, v.verdict AS review_verdict, v.confidence AS review_confidence, v.reason AS review_reason,
         v.source AS review_source, v.test_request AS review_test_request
  FROM candidates c LEFT JOIN v_verdicts v ON v.key = c.key
  WHERE c.run_id = (SELECT id FROM runs ORDER BY created DESC LIMIT 1);
"""

STREAMS = {"verdicts.jsonl": "verdicts", "corrections.jsonl": "corrections", "ai_candidates.jsonl": "ai_candidates",
           "repo_notes.jsonl": "repo_notes", "chats.jsonl": "chats_log"}


class DB:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.con = sqlite3.connect(str(self.path), check_same_thread=False, timeout=30)
        self.con.execute("PRAGMA journal_mode=WAL")
        self.con.execute("PRAGMA synchronous=NORMAL")
        with self.lock:
            self.con.executescript(SCHEMA)
            self.con.commit()

    def __del__(self):
        con = self.__dict__.get("con")          # 연결은 자기 문장 캐시와 서로 가리켜서 놓기만 해서는 닫히지 않는다 → 다른 분석을 열어도 앞 폴더가 잠겨 있었다
        if con:
            con.close()

    # ------------------------------------------------------------ 기록 로그
    def append(self, name: str, rec: dict) -> None:
        stream = STREAMS.get(name, name)
        with self.lock:
            self.con.execute("INSERT INTO records(stream, at, rec) VALUES (?,?,?)",
                             (stream, rec.get("at", time.time()), json.dumps(rec, ensure_ascii=False)))
            self.con.commit()

    def read(self, name: str) -> list[dict]:
        stream = STREAMS.get(name, name)
        with self.lock:
            rows = self.con.execute("SELECT rec FROM records WHERE stream=? ORDER BY id", (stream,)).fetchall()
        out = []
        for (r,) in rows:
            try:
                out.append(json.loads(r))
            except ValueError:
                continue
        return out

    # ------------------------------------------------------------ 대화
    def save_chat(self, conv: str, created: float, updated: float, title: str, data: dict) -> None:
        with self.lock:
            self.con.execute("INSERT OR REPLACE INTO chats(conv, created, updated, title, data) VALUES (?,?,?,?,?)",
                             (conv, created, updated, title, json.dumps(data, ensure_ascii=False)))
            self.con.commit()

    def load_chats(self, limit: int = 100) -> list[dict]:
        with self.lock:
            rows = self.con.execute("SELECT data FROM chats ORDER BY created DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for (d,) in reversed(rows):
            try:
                out.append(json.loads(d))
            except ValueError:
                continue
        return out

    def delete_chat(self, conv: str) -> None:
        with self.lock:
            self.con.execute("DELETE FROM chats WHERE conv=?", (conv,))
            self.con.commit()

    # ------------------------------------------------------------ 분석 회차
    def save_run(self, run_id: str, meta: dict, stats: dict, findings: list[dict], candidates: list[dict]) -> None:
        kbf = {c.get("finding_idx"): c["key"] for c in candidates if c.get("type") == "INJECTION"}
        with self.lock:
            cur = self.con.cursor()
            cur.execute("INSERT OR REPLACE INTO runs(id, root, name, only_re, created, stats) VALUES (?,?,?,?,?,?)",
                        (run_id, meta.get("root"), meta.get("name"), meta.get("only"), meta.get("created", time.time()),
                         json.dumps(stats or {}, ensure_ascii=False)))
            cur.execute("DELETE FROM candidates WHERE run_id=?", (run_id,))
            cur.execute("DELETE FROM findings WHERE run_id=?", (run_id,))
            cur.executemany(
                "INSERT INTO candidates VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [(run_id, c["key"], c["type"], c["cat"], c["priority"], c["title"], c["repo"], c["file"], c["line"], c.get("fn"),
                  (c.get("entry") or {}).get("method"), (c.get("entry") or {}).get("path"),
                  (c.get("entry") or {}).get("exposure") or (c.get("facts") or {}).get("verdict"),
                  (c.get("entry") or {}).get("auth") or (c.get("facts") or {}).get("auth"), c.get("origin", "code"),
                  json.dumps(c, ensure_ascii=False, default=str)) for c in candidates])
            cur.executemany(
                "INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [(run_id, i, kbf.get(i), f["verdict"], f["sink"]["cat"], f["sink"].get("sev"), f.get("confidence"), f.get("score"),
                  f["sink"]["repo"], f["sink"]["file"], f["sink"]["line"], f.get("fn_label"),
                  json.dumps(f, ensure_ascii=False, default=str)) for i, f in enumerate(findings)])
            self.con.commit()

    def runs(self) -> list[dict]:
        with self.lock:
            rows = self.con.execute("SELECT r.id, r.root, r.name, r.only_re, r.created, r.stats, "
                                    "(SELECT COUNT(*) FROM candidates c WHERE c.run_id=r.id) FROM runs r ORDER BY created DESC").fetchall()
        return [{"id": r[0], "root": r[1], "name": r[2], "only": r[3], "created": r[4], "stats": json.loads(r[5] or "{}"),
                 "candidates": r[6]} for r in rows]

    def counts(self) -> dict:
        with self.lock:
            out = {t: self.con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ("runs", "candidates", "findings", "chats")}
            for st in ("verdicts", "corrections", "ai_candidates", "repo_notes"):
                out[st] = self.con.execute("SELECT COUNT(*) FROM records WHERE stream=?", (st,)).fetchone()[0]
        return out

    # ------------------------------------------------------------ 예전 파일 옮기기
    def migrate_files(self, review_dir: Path) -> int:
        """예전 버전의 output/review/*.jsonl, chats/*.json 을 DB 로 옮기고 .migrated 로 이름을 바꾼다."""
        n = 0
        review_dir = Path(review_dir)
        for name in STREAMS:
            f = review_dir / name
            if not f.exists():
                continue
            with self.lock:
                for line in f.read_text(encoding="utf-8").splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    self.con.execute("INSERT INTO records(stream, at, rec) VALUES (?,?,?)",
                                     (STREAMS[name], rec.get("at", time.time()), json.dumps(rec, ensure_ascii=False)))
                    n += 1
                self.con.commit()
            f.rename(f.with_suffix(f.suffix + ".migrated"))
        cd = review_dir / "chats"
        if cd.is_dir():
            for f in cd.glob("*.json"):
                try:
                    d = json.loads(f.read_text(encoding="utf-8"))
                    title = next((e["text"] for e in d.get("events", []) if e.get("kind") == "user"), "")[:40]
                    self.save_chat(d["id"], d.get("created", 0), d.get("updated", 0), title, d)
                    f.rename(f.with_suffix(".json.migrated"))
                    n += 1
                except (ValueError, KeyError, OSError):
                    continue
        return n


_DB: DB | None = None


def open_db(path: Path) -> DB:
    global _DB
    if _DB is None or _DB.path != Path(path):
        _DB = DB(path)
    return _DB


def get() -> DB | None:
    return _DB


def close_db() -> None:
    global _DB
    if _DB is not None:
        with _DB.lock:
            _DB.con.close()
        _DB = None
