"""앱을 만든 쪽이 가진 이름 대응표(R8 · ProGuard 의 mapping.txt)로 원래 이름을 되살린다.

R8 은 클래스 · 메서드 · 필드의 이름을 a, b, c 로 바꾸고, 원래 이름은 앱에 남기지 않는다. 대신 빌드할 때 mapping.txt 를 따로 만든다.
그 파일이 있으면 이름을 빠짐없이 되살릴 수 있다. 없으면 어떤 도구로도 다 되살리지 못한다 (남은 단서로 일부만 짐작한다).

  find(앱 파일)                         앱 옆에 둔 대응표를 찾는다
  inside(앱 파일, 쓸 곳)                 AAB 안에 든 대응표를 꺼낸다 (스토어에 올리는 묶음에는 저절로 들어간다)
  build_ids(앱 파일)                    R8 이 dex 에 적어 둔 대응표 번호
  tiny(대응표, 쓸 곳, 앱의 클래스들, 번호)   jadx 가 읽는 Tiny v2 로 바꾼다. 다른 빌드의 대응표면 쓰지 않는다: 틀린 이름이 붙는다

정규식을 쓰지 않는다."""
from __future__ import annotations

import json
import shutil
import zipfile
from pathlib import Path

from .dexread import is_dex

IN_AAB = "BUNDLE-METADATA/com.android.tools.build.obfuscation/proguard.map"
_PRIM = {"void": "V", "boolean": "Z", "byte": "B", "char": "C", "short": "S", "int": "I", "long": "J", "float": "F", "double": "D"}
_RESIDUAL = "com.android.tools.r8.residualsignature"          # R8 이 인자를 줄이거나 바꾼 메서드의, 앱 안에서의 꼴


def find(app: Path) -> Path | None:
    """앱 파일 옆의 대응표: <이름>.mapping.txt · <이름>-mapping.txt · <이름>_mapping.txt · mapping.txt"""
    stem = app.name[:-len(app.suffix)] if app.suffix else app.name
    for n in (f"{stem}.mapping.txt", f"{stem}-mapping.txt", f"{stem}_mapping.txt", f"{app.name}.mapping.txt", "mapping.txt"):
        if (p := app.with_name(n)).is_file():
            return p
    return None


def inside(app: Path, out: Path) -> Path | None:
    try:
        with zipfile.ZipFile(app) as z, z.open(IN_AAB) as a, open(out, "wb") as b:
            shutil.copyfileobj(a, b)
        return out
    except (KeyError, zipfile.BadZipFile, OSError):
        return None


def build_ids(app: Path) -> set:
    """dex 에 적힌 `~~R8{… "pg-map-id":"7307523" …}` 의 번호들"""
    out = set()
    try:
        with zipfile.ZipFile(app) as z:
            for i in z.infolist():
                if not is_dex(i.filename) or i.file_size > 600 * 1024 * 1024:
                    continue
                data, at = z.read(i), -1
                while (at := data.find(b"~~R8{", at + 1)) >= 0:
                    end = data.find(b"}", at, at + 1000)
                    try:
                        got = json.loads(data[at + 4:end + 1]).get("pg-map-id") if end > 0 else None
                    except ValueError:
                        got = None
                    if got:
                        out.add(str(got).lower())
    except (zipfile.BadZipFile, OSError):
        pass
    return out


def _lines(p: Path):
    with open(p, encoding="utf-8", errors="replace") as fh:
        yield from fh


def _class(line: str) -> tuple | None:
    """원래.이름 -> a.b:"""
    if line[:1] in ("#", " ", "\t", "\n", "\r", "") or " -> " not in line or not (s := line.rstrip()).endswith(":"):
        return None
    a, _, b = s[:-1].partition(" -> ")
    return a.strip(), b.strip()


def _desc(t: str, to: dict) -> str:
    """java.lang.String[] → [Ljava/lang/String;  (앱 안의 이름으로)"""
    t, n = t.strip(), 0
    while t.endswith("[]"):
        t, n = t[:-2].strip(), n + 1
    return "[" * n + (_PRIM.get(t) or "L" + to.get(t, t).replace(".", "/") + ";")


def _member(s: str) -> tuple | None:
    """멤버 한 줄 → (종류, 줄 범위, 앱 안의 이름, 원래 이름, 꼴의 재료)
    12:15:void com.x.Y.save(int,java.lang.String):30:33 -> a   ·   int count -> b"""
    left, _, obf = s.rpartition(" -> ")
    if not left:
        return None
    if "(" not in left:
        typ, _, name = left.strip().rpartition(" ")
        return ("f", "", obf.strip(), name, typ) if typ else None
    head, _, rest = left.partition("(")
    *span, sig = head.split(":")
    ret, _, name = sig.strip().rpartition(" ")
    return ("m", ":".join(span), obf.strip(), name, (ret, rest.partition(")")[0])) if ret else None


def tiny(src: Path, out: Path, known, ids=frozenset()) -> dict:
    """mapping.txt → Tiny v2. known: 앱에 들어 있는 클래스 이름들. → {classes, members, share, id, now: {앱 안의 이름: 원래 이름}} 또는 {why: 쓰지 않은 까닭}"""
    to, ident = {}, ""                                       # 원래 클래스 → 앱 안의 이름
    try:
        for l in _lines(src):
            if l[:1] == "#" and "pg_map_id:" in l:
                ident = l.partition("pg_map_id:")[2].strip().lower()
            elif (c := _class(l)) is not None:
                to[c[0]] = c[1]
    except OSError as e:
        return {"why": f"읽지 못했습니다: {e}"}
    if not to:
        return {"why": "R8 · ProGuard 의 대응표 형식이 아닙니다"}
    mine, known = set(to.values()), set(known)
    share = sum(c in mine for c in known) / len(known) if known else 0.0
    same = None if not ident or not ids else any(x.startswith(ident) or ident.startswith(x) for x in ids)
    if same is False:
        return {"why": f"다른 빌드의 대응표입니다 (대응표 번호 {ident[:12]}, 앱에 적힌 번호 {', '.join(sorted(x[:12] for x in ids))})", "share": round(share, 2)}
    if known and share < 0.5:
        return {"why": f"이 앱의 대응표가 아닙니다 (앱의 클래스 가운데 {share:.0%} 만 들어 있습니다)", "share": round(share, 2)}

    got = {"classes": 0, "members": 0, "share": round(share, 2), "id": {True: "same", None: "unknown"}[same],
           "now": {b: a for a, b in to.items() if a != b and (not known or b in known)}}

    def flush(w, cur, rows):
        lines, seen = [], set()
        for kind, _span, obf, name, sig, fixed in rows:
            name = name.rpartition(".")[2]
            if name.startswith("<") or not obf:
                continue
            d = fixed or (_desc(sig, to) if kind == "f" else "(" + "".join(_desc(a, to) for a in sig[1].split(",") if a.strip()) + ")" + _desc(sig[0], to))
            if (kind, obf, d) not in seen:
                seen.add((kind, obf, d))
                if name != obf:
                    lines.append(f"\t{kind}\t{d}\t{obf}\t{name}\n")
        if lines or cur[0] != cur[1]:
            w.write(f"c\t{cur[1].replace('.', '/')}\t{cur[0].replace('.', '/')}\n" + "".join(lines))
            got["classes"] += cur[0] != cur[1]
            got["members"] += len(lines)

    with open(out, "w", encoding="utf-8", newline="\n") as w:
        w.write("tiny\t2\t0\tofficial\tnamed\n")
        cur, rows = None, []
        for l in _lines(src):
            if (c := _class(l)) is not None:
                if cur and rows is not None:
                    flush(w, cur, rows)
                cur, rows = c, [] if not known or c[1] in known else None          # 앱에 없는 클래스(줄여서 없어진 것)는 건너뛴다
            elif cur and rows is not None and (s := l.strip()):
                if s[:1] == "#":
                    if _RESIDUAL in s and rows:
                        try:
                            rows[-1] = (*rows[-1][:5], str(json.loads(s[1:]).get("signature") or ""))
                        except ValueError:
                            pass
                elif (m := _member(s)) is not None:
                    # 줄 범위가 같은 줄이 잇달아 나오면 안에 펼쳐 넣은 메서드들이다: 맨 끝의 것이 그 메서드 자신이다
                    if m[1] and rows and rows[-1][0] == "m" and rows[-1][1:3] == m[1:3]:
                        rows[-1] = (*m, "")
                    else:
                        rows.append((*m, ""))
        if cur and rows is not None:
            flush(w, cur, rows)
    return got
