"""모양이 이상한 설정 파일이 레포 전체의 분석을 막지 않는다 (헬름 템플릿 값이 문자열로 읽히는 Ingress, 곁가지 단계의 예외)."""
import json, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from analyzer import gateway as G
from analyzer.code import graph as GR

HELM = """apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: x
  annotations: "{{ .Values.annotations }}"
spec:
  rules:
    - "{{ range }}"
    - host: a.com
      http:
        paths:
          - path: /api
            backend: {service: {name: api, port: {number: 80}}}
          - path: /b
            backend: "{{ x }}"
"""


def main():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        r = root / "g" / "app"
        r.mkdir(parents=True)
        (r / "ing.yaml").write_text(HELM, encoding="utf-8")
        (r / "good.conf").write_text("server { location /x { proxy_pass http://b; } }", encoding="utf-8")
        (r / "requirements.txt").write_text("flask", encoding="utf-8")
        (r / "a.py").write_text("P = 340282366920938463463374607431768211507\ndef handler(x):\n    pow(x, 340282366920938463463374607431768211507)\n    return eval(x)\n", encoding="utf-8")
        rt = G.scan_repo_routes(r, root)
        assert {x["path"] for x in rt} == {"/api", "/b", "/x"} and any(x["target"] == "api:80" for x in rt), rt
        orig = GR.scan_repo_routes, GR.scan_configs

        def boom(d, *_a):
            if d.exists():
                raise RuntimeError("깨짐")
            return orig[0](d, root) if _a else orig[1](d)
        GR.scan_repo_routes = GR.scan_configs = boom
        try:
            out = Path(GR.extract_repo(str(r), str(root), str(root / "cache")))
        finally:
            GR.scan_repo_routes, GR.scan_configs = orig
        t = out.read_text(encoding="utf-8")
        assert "handler" in t and "failed_parts" in t and json.loads(t.splitlines()[0])
        facts = GR._read_json(out)
        assert any(f["name"] == "handler" for f in facts["functions"]), "64비트를 넘는 숫자가 있어도 저장소가 빠지지 않는다"
        assert GR._loads(GR._dumps(["\ud800", 2 ** 70]))[0] == "\ud800"
    print("OK broken_config (이상한 설정이 있어도 코드 분석은 계속, 실패는 기록)")


if __name__ == "__main__":
    main()
