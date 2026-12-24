"""들어가는 길(메뉴 · 화면 · 버튼)과 그대로 보낼 수 있는 요청 (analyzer/code/screens.py · reqbuild.py)

  python tests/access_test.py
"""
import json
import os
import subprocess
import sys
import tmpdir
from pathlib import Path

HOME = Path(__file__).resolve().parent.parent
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
SPRING = {
    "pom.xml": "<project><artifactId>api</artifactId><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>",
    "src/main/java/a/OrderController.java": '''package a;
import org.springframework.web.bind.annotation.*;
import org.springframework.jdbc.core.JdbcTemplate;
@RestController
@RequestMapping("/api/orders")
public class OrderController {
    private JdbcTemplate jdbcTemplate;
    @PostMapping("/{orderId}/cancel")
    public String cancel(@PathVariable Long orderId, @RequestBody CancelRequest req, @RequestHeader("X-Channel") String channel) {
        jdbcTemplate.update("UPDATE orders SET reason='" + req.getReason() + "' WHERE id=" + orderId);
        return "ok";
    }
    @PostMapping("/internal/sync")
    public String sync(@RequestBody CancelRequest req) {
        jdbcTemplate.update("UPDATE orders SET memo='" + req.getReason() + "'");
        return "ok";
    }
}
''',
    "src/main/java/a/CancelRequest.java": '''package a;
import java.util.List;
public class CancelRequest {
    private String reason;
    private List<Item> items;
    private Refund refund;
    public String getReason() { return reason; }
}
''',
    "src/main/java/a/Item.java": "package a;\npublic class Item {\n    private Long productId;\n    private int qty;\n}\n",
    "src/main/java/a/Refund.java": "package a;\npublic class Refund {\n    private String bankAccount;\n    private boolean partial;\n}\n",
}
FRONT = {
    "package.json": '{"name":"web","dependencies":{"react":"18","react-dom":"18","axios":"1"}}',
    "src/api/order.js": '''import axios from 'axios';
export const cancelOrder = (id, body) => axios.post(`/api/orders/${id}/cancel`, body, { headers: { 'X-Channel': 'WEB' } });
''',
    "src/api/client.js": '''import axios from 'axios';
axios.interceptors.request.use((config) => {
  config.headers.Authorization = `Bearer ${localStorage.getItem('t')}`;
  return config;
});
''',
    "src/pages/order/OrderList.jsx": '''import { cancelOrder } from '../../api/order';
export default function OrderList() {
  const handleCancel = async (id) => {
    await cancelOrder(id, { reason: 'x' });
  };
  return (
    <div>
      <button
        onClick={() => handleCancel(1)}
      >
        주문 취소
      </button>
    </div>
  );
}
''',
    "src/App.jsx": '''import OrderList from './pages/order/OrderList';
export default function App() {
  return (
    <Routes>
      <Route path="/order/list" element={<OrderList />} />
    </Routes>
  );
}
''',
    "src/layout/menu.js": '''export const MENU = [
  {
    label: '주문 관리',
    children: [
      { label: '주문 목록', path: '/order/list' },
      { label: '배송 조회', path: '/order/ship' },
    ],
  },
];
''',
}
JSP = {
    "pom.xml": SPRING["pom.xml"],
    "src/main/java/b/NoticeController.java": '''package b;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.*;
import org.springframework.jdbc.core.JdbcTemplate;
@Controller
public class NoticeController {
    private JdbcTemplate jdbcTemplate;
    @GetMapping("/notice/write")
    public String form() { return "notice/write"; }
    @PostMapping("/notice/save")
    public String save(@RequestParam String title, @RequestParam Long cateNo) {
        jdbcTemplate.update("INSERT INTO n VALUES('" + title + "')");
        return "redirect:/notice";
    }
}
''',
    "src/main/webapp/WEB-INF/views/notice/write.jsp": '''<h1>글쓰기</h1>
<form action="${ctx}/notice/save" method="post">
  <input name="title">
  <button type="submit">등록</button>
</form>
''',
    "src/main/webapp/WEB-INF/views/common/gnb.jsp": '''<ul>
  <li><a href="#">고객센터</a>
    <ul>
      <li><a href="${ctx}/notice/write">공지 등록</a></li>
    </ul>
  </li>
</ul>
''',
}


# EUC-KR 로 저장된 JSP 프로젝트. 메뉴는 한 줄에 몰려 있고 이름 하나는 다국어 태그다
OLD = {
    "pom.xml": SPRING["pom.xml"],
    "src/main/java/c/ShipController.java": '''package c;
import org.springframework.web.bind.annotation.*;
import org.springframework.jdbc.core.JdbcTemplate;
@RestController
public class ShipController {
    private JdbcTemplate jdbcTemplate;
    // 배송 목록을 찾는다
    @GetMapping("/ship/list")
    public Object list(@RequestParam String keyword) {
        return jdbcTemplate.queryForList("SELECT * FROM ship WHERE nm LIKE '%" + keyword + "%' AND memo <> '취소 주문'");
    }
    @GetMapping("/ship/back")
    public Object back(@RequestParam String keyword) {
        return jdbcTemplate.queryForList("SELECT * FROM ship WHERE back LIKE '%" + keyword + "%'");
    }
}
''',
    "src/main/resources/messages_ko.properties": "menu.back=반품 접수\n",
    "src/main/webapp/WEB-INF/views/common/top.jsp": '''<%@ page contentType="text/html; charset=EUC-KR" pageEncoding="EUC-KR"%>
<ul class="gnb"><li><a href="#">배송 관리</a><ul><li><a href="/ship/list">배송 조회</a></li><li><a href="/ship/back"><spring:message code="menu.back"/></a></li></ul></li></ul>
''',
}


def put(base: Path, files: dict, enc: str = "utf-8"):
    for k, v in files.items():
        p = base / k
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(v, encoding=enc)
    (base / ".git").mkdir()


def main() -> int:
    bad = 0

    def ok(name, cond, info=""):
        nonlocal bad
        bad += not cond
        print(("ok   " if cond else "FAIL ") + name + ("" if cond else f" — {info}"))
    td = tmpdir.make("ca_access_")
    for n, f in (("api", SPRING), ("web", FRONT), ("jsp", JSP)):
        put(td / "src" / n, f)
    put(td / "src" / "old", OLD, "cp949")
    r = subprocess.run([sys.executable, "cli.py", "analyze", str(td / "src"), "--out", str(td / "out"), "--workers", "1"], cwd=HOME, capture_output=True,
                       text=True, encoding="utf-8", errors="replace", env={**os.environ, "CA_NO_HISTORY": "1", "PYTHONIOENCODING": "utf-8"})
    if r.returncode or "[screens]" in r.stdout:
        print(r.stdout[-1500:], r.stderr[-1500:])
        return 1
    C = json.loads((td / "out" / "candidates.json").read_text(encoding="utf-8"))

    def cand(path):
        return next(c for c in C if c["cat"] == "SQLI" and (c.get("entry") or {}).get("path") == path)
    c = cand("/api/orders/{orderId}/cancel")
    a, q = c["access"], c["request_template"]
    ok("React: 메뉴 두 단계", a["menu"] == ["주문 관리", "주문 목록"], a)
    ok("React: 화면 주소와 버튼", a["url"] == "/order/list" and a["action"] == "주문 취소", a)
    head, _, body = q.partition("\n\n")
    try:
        js = json.loads(body)
    except ValueError:
        js = {}
    ok("본문에 DTO 필드가 안쪽까지 다 있다", js == {"reason": "test", "items": [{"productId": 1, "qty": 1}], "refund": {"bankAccount": "test", "partial": True}}, q)
    ok("요청 첫 줄에 빈칸이 없다", head.startswith("POST /api/orders/1/cancel HTTP/1.1\nHost: {{HOST}}\n"), q)
    ok("코드가 읽는 헤더와 화면이 보내는 값", "X-Channel: WEB" in head and "channel: test" not in head, q)
    ok("토큰 방식이면 Authorization", "Authorization: Bearer {{TOKEN}}" in head and "Cookie:" not in head, q)
    ok("길이가 맞다", f"Content-Length: {len(body.encode())}" in head, q)
    s = cand("/api/orders/internal/sync")
    ok("부르는 화면이 없으면 없다고 한다", s["access"]["found"] is False and "직접" in s["access"]["text"] and s["request_template"], s.get("access"))
    n = cand("/notice/save")
    ok("JSP: 폼 버튼 · 화면 · 메뉴", n["access"]["menu"] == ["고객센터", "공지 등록"] and n["access"]["action"] == "등록", n["access"])
    ok("폼 형식 본문", n["request_template"].endswith("\n\ntitle=test&cateNo=1") and "x-www-form-urlencoded" in n["request_template"], n["request_template"])
    ok("요청에 설명이 섞이지 않는다", not any("# " in c["request_template"] or "<" in c["request_template"].split("\n\n")[0] for c in C if c.get("request_template")))
    o, b = cand("/ship/list"), cand("/ship/back")
    ok("EUC-KR · 한 줄 메뉴에서도 그 링크의 이름", o["access"]["menu"] == ["배송 관리", "배송 조회"], o["access"])
    ok("다국어 태그로 적은 메뉴 이름", b["access"]["menu"] == ["배송 관리", "반품 접수"], b["access"])
    ok("EUC-KR 코드 발췌가 깨지지 않는다", any("취소 주문" in (e.get("code") or "") for e in o["evidence"]) and "\ufffd" not in json.dumps(C, ensure_ascii=False), o["evidence"][:1])
    print("실패", bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
