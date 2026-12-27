"""공개 라이브러리 이름 사전(analyzer/data/libnames.xz)을 만든다: 이름이 지워지지 않은 공개 연습용 앱들에서 라이브러리 클래스만 뽑는다.

  python bench/make_libnames.py <앱.apk> … [--out analyzer/data/libnames.xz]

앱마다 한 비트("판")를 준다: 같은 클래스라도 라이브러리 판에 따라 메서드가 다르다. 앱 자신의 코드는 넣지 않는다."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from analyzer import dexread as D, libnames as L, nameclues as C          # noqa: E402

LIBS = ("androidx.", "kotlin.", "kotlinx.", "okhttp3.", "okio.", "retrofit2.", "com.google.gson.", "com.google.android.material.", "com.google.crypto.tink.",
        "com.bumptech.glide.", "com.google.zxing.", "dagger.", "javax.inject.", "io.reactivex.", "com.squareup.", "org.reactivestreams.")


def collect(apps: list) -> dict:
    """이름이 남은 앱들 → {라이브러리 클래스: Lib}"""
    libs, meths = {}, {}
    for v, app in enumerate(apps):
        for _, d in D.open_all(Path(app)):
            for k in d.classes():
                if not k.name.startswith(LIBS) or C.gone_class(k.name.replace("$", ".").rpartition(".")[2]) and not k.name.rpartition("$")[2].isdigit():
                    continue
                fs, ms = d.members(k)
                if k.name not in libs:
                    libs[k.name] = L.Lib(k.name, k.source if " " not in k.source else "", k.flags & 0x7E10,
                                         tuple(x for x in ((k.parent,) if k.parent != "java.lang.Object" else ()) + k.ifaces if x))
                    meths[k.name] = {}
                c, mm = libs[k.name], meths[k.name]
                have = {(f[0], f[1]) for f in c.fields}
                for f in fs:
                    _, n, t = d.field(f.idx)
                    if (n, t) not in have and not C.gone(n) and " " not in n:
                        c.fields.append((n, t, bool(f.flags & D.STATIC)))
                for m in ms:
                    _, n, p = d.method(m.idx)
                    if n[:1] == "<" or m.flags & D.SYNTHETIC and not L.made(L.plain(n)) or " " in n or n.startswith(("access$", "lambda$")) or n.endswith("$annotations"):
                        continue
                    key = (L.plain(n), d.desc(p), bool(m.flags & D.STATIC))
                    old = mm.get(key)
                    tk = L.tokens(d, m.code) if m.code else ()
                    mm[key] = ((old[0] if old else 0) | 1 << v, tk or (old[1] if old else ()))      # 토큰은 나중 판의 것
    for n, c in libs.items():
        c.meths = [(*k, *v, k[0]) for k, v in meths[n].items()]
    return {n: c for n, c in libs.items() if c.meths or c.fields or c.src or any("__" in u for u in c.ups)}      # 끝: 나눠 적은 파일을 모은 빈 클래스


def main():
    a = sys.argv[1:]
    out = Path(a[a.index("--out") + 1]) if "--out" in a else L.DATA
    libs = collect([x for i, x in enumerate(a) if x != "--out" and (not i or a[i - 1] != "--out")])
    size = L.dump(libs, out)
    print(f"클래스 {len(libs):,} · 메서드 {sum(len(c.meths) for c in libs.values()):,} · 필드 {sum(len(c.fields) for c in libs.values()):,} → {out} ({size / 1024:,.0f} KB)")


if __name__ == "__main__":
    main()
