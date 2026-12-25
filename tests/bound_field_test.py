"""요청 값이 메서드 인자가 아니라 클래스의 필드로 들어오는 틀 (Struts 2 · JAX-RS · ASP.NET Razor Pages)

  python tests/bound_field_test.py

줄 끝의 '// 잡음' 은 요청 값이 거기까지 가는 것, '// 아님' 은 가지 않는 것이다. 기능마다 받는 값의 이름도 본다.
"""
import json, os, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import tmpdir

ACTS = ["plain", "getter", "own", "list", "first", "part", "ses", "late", "over", "inner", "num", "base", "note", "file"]
F = {
    "st/pom.xml": "<project><dependencies><dependency><artifactId>struts2-core</artifactId><version>6.3.0</version></dependency></dependencies></project>\n",
    "st/src/main/resources/struts.xml": "<struts>\n  <package name=\"shop\" extends=\"struts-default\">\n" + "".join(
        f'    <action name="{m}" class="s.DocAction" method="{m}"><result>/ok.jsp</result></action>\n' for m in ACTS) +
        "    <action name=\"model\" class=\"s.ModelAction\" method=\"save\"><result>/ok.jsp</result></action>\n    <action name=\"lom\" class=\"s.LomAction\" method=\"run\"><result>/ok.jsp</result></action>\n  </package>\n</struts>\n",
    "st/src/main/java/s/BaseAction.java": """package s;
public class BaseAction extends ActionSupport implements SessionAware {
    protected Map<String, Object> session;
    private String page;
    public void setSession(Map<String, Object> session) { this.session = session; }
    public String getPage() { return page; }
    public void setPage(String page) { this.page = page; }
}
""",
    "st/src/main/java/s/DocAction.java": """package s;
public class DocAction extends BaseAction {
    private DocService docService;
    private String name;
    private String kind;
    private String sort;
    private String fixed = "a";
    private int no;
    private Doc doc;
    private Memo memo = new Memo();
    private String uploadFileName;
    public void setDocService(DocService s) { this.docService = s; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public void setKind(String kind) { this.kind = kind; }
    public void setSort(String sort) { this.sort = sort; }
    public String getFixed() { return fixed; }
    public void setNo(int no) { this.no = no; }
    public Doc getDoc() { return doc; }
    public void setDoc(Doc doc) { this.doc = doc; }
    public Memo getMemo() { return memo; }
    public void setUploadFileName(String n) { this.uploadFileName = n; }

    public String plain() throws Exception {
        new FileInputStream("/d/" + name); // 잡음
        return SUCCESS;
    }
    public String getter() throws Exception {
        new FileInputStream("/d/" + getName()); // 잡음
        return SUCCESS;
    }
    public String own() throws Exception {
        new FileInputStream("/d/" + fixed); // 아님
        return SUCCESS;
    }
    public String list() throws Exception {
        doc = docService.first();
        new FileInputStream("/d/" + doc.title); // 아님
        return SUCCESS;
    }
    public String first() throws Exception {
        if (kind == null) kind = "a";
        new FileInputStream("/d/" + kind); // 잡음
        return SUCCESS;
    }
    public String part() throws Exception {
        new FileInputStream("/d/" + docService); // 아님
        return SUCCESS;
    }
    public String ses() throws Exception {
        new FileInputStream("/d/" + session.get("dir")); // 아님
        return SUCCESS;
    }
    public String late() throws Exception {
        String s = this.sort;
        new FileInputStream("/d/" + s); // 잡음
        return SUCCESS;
    }
    public String over() throws Exception {
        sort = "a";
        new FileInputStream("/d/" + sort); // 아님
        return SUCCESS;
    }
    public String inner() throws Exception {
        new FileInputStream("/d/" + doc.getTitle()); // 잡음
        return SUCCESS;
    }
    public String num() throws Exception {
        new FileInputStream("/d/" + no); // 아님
        return SUCCESS;
    }
    public String base() throws Exception {
        new FileInputStream("/d/" + getPage()); // 잡음
        return SUCCESS;
    }
    public String note() throws Exception {
        new FileInputStream("/d/" + memo.getText()); // 잡음
        return SUCCESS;
    }
    public String file() throws Exception {
        new FileOutputStream("/d/" + uploadFileName); // 잡음
        return SUCCESS;
    }
}
""",
    "st/src/main/java/s/Doc.java": "package s;\npublic class Doc {\n    String title;\n    public String getTitle() { return title; }\n    public void setTitle(String t) { this.title = t; }\n}\n",
    "st/src/main/java/s/Memo.java": "package s;\npublic class Memo {\n    private String text;\n    public String getText() { return text; }\n    public void setText(String t) { this.text = t; }\n}\n",
    "st/src/main/java/s/DocService.java": "package s;\n@Service\npublic class DocService {\n    public Doc first() { return new Doc(); }\n}\n",
    "st/src/main/java/s/ModelAction.java": """package s;
public class ModelAction extends ActionSupport implements ModelDriven<Memo> {
    private Memo m = new Memo();
    public Memo getModel() { return m; }
    public String save() throws Exception {
        new FileInputStream("/d/" + m.getText()); // 잡음
        return SUCCESS;
    }
}
""",
    "st/src/main/java/s/LomAction.java": """package s;
@Data
public class LomAction extends ActionSupport {
    @Autowired private String root;
    private String title;
    public String run() throws Exception {
        new FileInputStream("/d/" + title); // 잡음
        new FileInputStream("/d/" + root); // 아님
        return SUCCESS;
    }
}
""",
    # 액션이 아닌 클래스의 setter 는 요청이 채우지 않는다
    "st/src/main/java/s/Job.java": """package s;
public class Job {
    private String dir;
    public void setDir(String dir) { this.dir = dir; }
    public void run() throws Exception {
        new FileInputStream("/d/" + dir); // 아님
    }
}
""",
    "jx/pom.xml": "<project><dependencies><dependency><artifactId>jersey-server</artifactId><version>3.1.3</version></dependency></dependencies></project>\n",
    "jx/src/main/java/j/ReportResource.java": """package j;
@Path("/reports")
public class ReportResource {
    @QueryParam("doc-file") private String file;
    @HeaderParam("X-Tenant") String tenant;
    @BeanParam private Form form;
    @QueryParam("n") private int n;
    @Inject private ReportDao dao;
    private String root = "/srv";

    @GET @Path("/raw")
    public Response raw() throws IOException {
        return Response.ok(new FileInputStream("/srv/" + file)).build(); // 잡음
    }
    @GET @Path("/head")
    public Response head() throws IOException {
        return Response.ok(new FileInputStream("/srv/" + tenant)).build(); // 잡음
    }
    @GET @Path("/bean")
    public Response bean() throws IOException {
        return Response.ok(new FileInputStream("/srv/" + form.q)).build(); // 잡음
    }
    @GET @Path("/num")
    public Response num() throws IOException {
        return Response.ok(new FileInputStream("/srv/" + n)).build(); // 아님
    }
    @GET @Path("/index")
    public Response index() throws IOException {
        return Response.ok(new FileInputStream(root + "/index.txt")).build(); // 아님
    }
    @GET @Path("/find")
    public Response find(@QueryParam("q") String word, @Context UriInfo uri) throws IOException {
        return Response.ok(new FileInputStream("/srv/" + word)).build(); // 잡음
    }
    @POST @Path("/{id}")
    public Response save(@PathParam("id") Long id, Form body) throws IOException {
        dao.save(id, body);
        return Response.ok().build();
    }
}
""",
    "jx/src/main/java/j/Form.java": "package j;\npublic class Form {\n    @QueryParam(\"q\") String q;\n}\n",
    "rz/rz.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>\n',
    "rz/Pages/Files/Down.cshtml.cs": """namespace Rz.Pages.Files;
public class DownModel : PageModel {
    private readonly string _root = "x";
    [BindProperty(SupportsGet = true)] public string Name { get; set; }
    [BindProperty] public string Kind { get; set; }
    [BindProperty] public Input Box { get; set; }
    public string Title { get; set; }
    public IActionResult OnGet() {
        return PhysicalFile("/srv/" + Name, "x"); // 잡음
    }
    public IActionResult OnGetKind() {
        return PhysicalFile("/srv/" + Kind, "x"); // 아님
    }
    public IActionResult OnPostKind() {
        return PhysicalFile("/srv/" + Kind, "x"); // 잡음
    }
    public IActionResult OnPostBox() {
        return PhysicalFile("/srv/" + Box.Path, "x"); // 잡음
    }
    public IActionResult OnPostTitle() {
        return PhysicalFile("/srv/" + Title, "x"); // 아님
    }
    public IActionResult OnPostRoot() {
        return PhysicalFile("/srv/" + _root, "x"); // 아님
    }
}
public class Input { public string Path { get; set; } }
""",
    "rz/Pages/All.cshtml.cs": """namespace Rz.Pages;
[BindProperties]
public class AllModel : PageModel {
    public string Any { get; set; }
    public IActionResult OnPost() {
        return PhysicalFile("/srv/" + Any, "x"); // 잡음
    }
}
""",
}
# 기능이 받는 값 (이름, 객체 전체면 +). 요청에 적는 이름은 REQ 에서 본다
INPUTS = {"/plain.action": ["name"], "/own.action": [], "/part.action": [], "/ses.action": [], "/list.action": [], "/over.action": [], "/first.action": ["kind"], "/base.action": ["page"], "/note.action": ["memo+"], "/model.action": ["m+"],
          "/lom.action": ["title"], "/reports/raw": ["file"], "/reports/index": [], "/reports/find": ["word"], "/reports/{id}": ["body+", "id"], "/reports/bean": ["form+"],
          "GET /Files/Down": ["Name"], "GET /Files/Down?handler=Kind": [], "POST /Files/Down?handler=Kind": ["Kind"], "/Files/Down?handler=Title": []}
REQ = {"/plain.action": "name=", "/reports/raw": "GET /reports/raw?doc-file=", "/reports/head": "X-Tenant:", "/reports/find": "GET /reports/find?q=", "/inner.action": "doc.title=", "/model.action": "text=", "/Files/Down?handler=Box": "Box.Path="}


def main() -> int:
    td = tmpdir.make("ca_bound_")
    want = {}
    for k, v in F.items():
        p = td / "src" / k
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(v, encoding="utf-8")
        for n, l in enumerate(v.split("\n"), 1):
            if "// 잡음" in l or "// 아님" in l:
                want[(k.split("/", 1)[1], n)] = "// 잡음" in l
    r = subprocess.run([sys.executable, "-W", "ignore", str(HERE.parent / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "out"), "--workers", "1"], cwd=str(HERE.parent),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", env={**os.environ, "CA_NO_HISTORY": "1", "PYTHONIOENCODING": "utf-8"})
    try:
        cands = [c for f in ("candidates.json", "authz_inventory.json") for c in json.loads((td / "out" / f).read_text(encoding="utf-8"))]
    except OSError:
        print("분석 실패\n" + (r.stdout + r.stderr)[-2000:])
        return 1
    got = {(c["file"], c["line"]) for c in cands if c["cat"] == "PATH" and (c.get("facts") or {}).get("source_confirmed")}
    bad = [f"{f}:{n} {'요청 값이 가는데 찾지 못했다' if a else '요청 값이 아닌데 그렇다고 했다'}" for (f, n), a in want.items() if ((f, n) in got) != a]
    ins, raws = {}, {}
    for c in cands:
        path = (c.get("entry") or {}).get("path")
        if c["cat"] == "AUTHZ" and "inputs" in (c.get("facts") or {}):
            ins[path] = ins[f"{c['entry'].get('method')} {path}"] = sorted(i["name"] + "+" * i["whole"] for i in c["facts"]["inputs"])
        raws.setdefault(path, []).append(c.get("request_template") or "")
    bad += [f"{p} 이(가) 받는 값: {ins.get(p)} (답 {a})" for p, a in INPUTS.items() if ins.get(p) != a]
    bad += [f"{p} 요청에 '{a}' 가 없다: {(raws.get(p) or ['(없음)'])[0][:80]!r}" for p, a in REQ.items() if not any(a in x for x in raws.get(p) or [])]
    print(f"필드로 들어오는 요청 값: {len(want) + len(INPUTS) + len(REQ)}건 가운데 틀린 것 {len(bad)}")
    for b in bad:
        print("  ✘", b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
