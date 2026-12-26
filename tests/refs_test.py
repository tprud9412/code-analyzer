"""본문으로 받은 다른 것의 번호를 누구 것인지 보지 않고 저장하는 자리만 짚는가.

주소는 /workspaces/{workspace_id}/… 로 묶음을 정하고 앞의 의존성이 그 묶음의 사람인지 본다. 본문의 project_id 는 따로 확인해야 한다.
표본마다 # BAD(짚어야 함)와 # OK(두지 않아야 함)를 처리 함수의 첫 줄에 적었다. OK 는 세 갈래다.
  · 찾아보거나 견주거나 검사 함수에 넘긴다   · 가리키는 자료가 묶음으로 나뉘지 않는다(나라 코드)   · 저장하지 않는다

  python tests/refs_test.py
"""
from __future__ import annotations

import json
import subprocess
import sys

import tmpdir

ROOT = tmpdir.Path(__file__).resolve().parent.parent
sys.stdout.reconfigure(encoding="utf-8")
SRC = {
    "py": {"requirements.txt": "fastapi\nsqlalchemy\n", "app/models.py": '''from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class Project(Base):
    __tablename__ = "projects"
    id: Mapped[str] = mapped_column(primary_key=True)
    workspace_id: Mapped[str] = mapped_column()
    title: Mapped[str] = mapped_column()


class Country(Base):
    __tablename__ = "countries"
    id: Mapped[str] = mapped_column(primary_key=True)
    title: Mapped[str] = mapped_column()


class Issue(Base):
    __tablename__ = "issues"
    id: Mapped[str] = mapped_column(primary_key=True)
    workspace_id: Mapped[str] = mapped_column()
    project_id: Mapped[str] = mapped_column()
    parent_issue_id: Mapped[str] = mapped_column()
    country_id: Mapped[str] = mapped_column()
''', "app/schemas.py": '''from typing import Optional
from pydantic import BaseModel


class IssueCreate(BaseModel):
    title: str
    project_id: Optional[str] = None


class IssueUpdate(BaseModel):
    title: Optional[str] = None
    project_id: Optional[str] = None
    parent_issue_id: Optional[str] = None
    country_id: Optional[str] = None
''', "app/service.py": '''from .models import Issue, Project


class IssueService:
    def __init__(self, session):
        self.session = session

    async def create(self, workspace_id, title, project_id=None):
        issue = Issue(workspace_id=workspace_id, title=title, project_id=project_id)
        self.session.add(issue)
        await self.session.commit()
        return issue

    async def create_checked(self, workspace_id, title, project_id=None):
        project = await self.session.get(Project, project_id)
        if project is None or project.workspace_id != workspace_id:
            raise ValueError("project")
        issue = Issue(workspace_id=workspace_id, title=title, project_id=project_id)
        self.session.add(issue)
        await self.session.commit()
        return issue
''', "app/main.py": '''from fastapi import APIRouter, Depends, FastAPI, HTTPException
from .deps import get_db, require_member
from .models import Issue
from .schemas import IssueCreate, IssueUpdate
from .service import IssueService

app = FastAPI()
router = APIRouter(prefix="/workspaces/{workspace_id}/issues")


async def ensure_refs(session, workspace_id, project_id):
    if project_id not in await session.allowed(workspace_id):
        raise HTTPException(status_code=404)


@router.post("/")
async def create_issue(workspace_id: str, body: IssueCreate, user=Depends(require_member), session=Depends(get_db)):  # BAD
    return await IssueService(session).create(workspace_id=workspace_id, title=body.title, project_id=body.project_id)


@router.post("/checked")
async def create_checked(workspace_id: str, body: IssueCreate, user=Depends(require_member), session=Depends(get_db)):  # OK
    return await IssueService(session).create_checked(workspace_id=workspace_id, title=body.title, project_id=body.project_id)


@router.post("/ensured")
async def create_ensured(workspace_id: str, body: IssueCreate, user=Depends(require_member), session=Depends(get_db)):  # OK
    await ensure_refs(session, workspace_id, body.project_id)
    return await IssueService(session).create(workspace_id=workspace_id, title=body.title, project_id=body.project_id)


@router.patch("/{issue_id}/parent")
async def set_parent(workspace_id: str, issue_id: str, body: IssueUpdate, user=Depends(require_member), session=Depends(get_db)):  # BAD
    issue = await session.scalar(select(Issue).where(Issue.id == issue_id, Issue.workspace_id == workspace_id))
    issue.title = body.title
    session.add(Issue(workspace_id=workspace_id, id=issue_id, parent_issue_id=body.parent_issue_id))
    return issue


@router.patch("/{issue_id}/country")
async def set_country(workspace_id: str, issue_id: str, body: IssueUpdate, user=Depends(require_member), session=Depends(get_db)):  # OK
    session.add(Issue(workspace_id=workspace_id, id=issue_id, country_id=body.country_id))
    return {"ok": True}


@router.post("/preview")
async def preview(workspace_id: str, body: IssueCreate, user=Depends(require_member)):  # OK
    return {"title": body.title, "project": str(body.project_id)}


app.include_router(router)
''', "app/deps.py": '''from fastapi import Header, HTTPException


async def get_db():
    yield None


async def require_member(workspace_id: str, authorization: str = Header()):
    user = decode(authorization)
    if user is None or workspace_id not in user.workspaces:
        raise HTTPException(status_code=403)
    return user
'''},
    "ts": {"package.json": '{"name":"ts","dependencies":{"express":"4.19.2","typeorm":"0.3.20"}}', "src/entities.ts": '''import { Column, Entity, PrimaryGeneratedColumn } from "typeorm";

@Entity()
export class Folder {
  @PrimaryGeneratedColumn("uuid") id: string;
  @Column() orgId: string;
  @Column() title: string;
}

@Entity()
export class Memo {
  @PrimaryGeneratedColumn("uuid") id: string;
  @Column() orgId: string;
  @Column() folderId: string;
  @Column() text: string;
}
''', "src/app.ts": '''import express from "express";
import { AppDataSource } from "./db";
import { Folder, Memo } from "./entities";
import { requireOrgMember } from "./auth";

const app = express();
app.use(express.json());
const memos = AppDataSource.getRepository(Memo);
const folders = AppDataSource.getRepository(Folder);

app.post("/orgs/:orgId/memos", requireOrgMember, async (req, res) => {  // BAD
  const { text, folderId } = req.body;
  const memo = await memos.save({ orgId: req.params.orgId, folderId, text });
  res.json(memo);
});

app.post("/orgs/:orgId/notes", requireOrgMember, async (req, res) => {  // OK
  const { text, folderId } = req.body;
  const folder = await folders.findOneBy({ id: folderId, orgId: req.params.orgId });
  if (!folder) return res.sendStatus(404);
  const memo = await memos.save({ orgId: req.params.orgId, folderId, text });
  res.json(memo);
});

app.listen(3000);
''', "src/db.ts": "import { DataSource } from \"typeorm\";\nexport const AppDataSource = new DataSource({ type: \"postgres\" });\n", "src/auth.ts": '''export function requireOrgMember(req, res, next) {
  const user = readToken(req.headers.authorization);
  if (!user || !user.orgs.includes(req.params.orgId)) return res.sendStatus(403);
  req.user = user;
  next();
}
'''},
    "java": {"pom.xml": "<project><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>", "src/main/java/a/Label.java": '''package a;
import jakarta.persistence.*;
@Entity
public class Label {
    @Id private Long id;
    private Long teamId;
    private String title;
}
''', "src/main/java/a/Card.java": '''package a;
import jakarta.persistence.*;
@Entity
public class Card {
    @Id private Long id;
    private Long teamId;
    private Long labelId;
    public void setTeamId(Long v) { this.teamId = v; }
    public void setLabelId(Long v) { this.labelId = v; }
}
''', "src/main/java/a/CardReq.java": '''package a;
public class CardReq {
    private Long labelId;
    private String title;
    public Long getLabelId() { return labelId; }
    public String getTitle() { return title; }
}
''', "src/main/java/a/LabelRepository.java": '''package a;
import org.springframework.data.jpa.repository.JpaRepository;
public interface LabelRepository extends JpaRepository<Label, Long> {
    boolean existsByIdAndTeamId(Long id, Long teamId);
}
''', "src/main/java/a/CardRepository.java": '''package a;
import org.springframework.data.jpa.repository.JpaRepository;
public interface CardRepository extends JpaRepository<Card, Long> {
}
''', "src/main/java/a/CardController.java": '''package a;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/teams/{teamId}/cards")
public class CardController {
    private final CardRepository cards;
    private final LabelRepository labels;
    public CardController(CardRepository cards, LabelRepository labels) { this.cards = cards; this.labels = labels; }

    @PostMapping
    @PreAuthorize("@teams.isMember(#teamId, authentication.name)")
    public Card create(@PathVariable Long teamId, @RequestBody CardReq req) {  // BAD
        Card c = new Card();
        c.setTeamId(teamId);
        c.setLabelId(req.getLabelId());
        return cards.save(c);
    }

    @PostMapping("/safe")
    @PreAuthorize("@teams.isMember(#teamId, authentication.name)")
    public Card createSafe(@PathVariable Long teamId, @RequestBody CardReq req) {  // OK
        if (!labels.existsByIdAndTeamId(req.getLabelId(), teamId)) throw new IllegalArgumentException("label");
        Card c = new Card();
        c.setTeamId(teamId);
        c.setLabelId(req.getLabelId());
        return cards.save(c);
    }
}
'''},
    "go": {"go.mod": "module x\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n\tgorm.io/gorm v1.25.0\n)\n", "main.go": '''package main

import (
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type Channel struct {
	ID       uint
	TenantID string
	Title    string
}

type Post struct {
	ID        uint
	TenantID  string
	ChannelID uint
	Text      string
}

type PostReq struct {
	ChannelID uint   `json:"channel_id"`
	Text      string `json:"text"`
}

var db *gorm.DB

func createPost(c *gin.Context) { // BAD
	var req PostReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.Status(400)
		return
	}
	db.Create(&Post{TenantID: c.Param("tenant_id"), ChannelID: req.ChannelID, Text: req.Text})
	c.Status(201)
}

func createSafe(c *gin.Context) { // OK
	var req PostReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.Status(400)
		return
	}
	var ch Channel
	if err := db.Where("id = ? AND tenant_id = ?", req.ChannelID, c.Param("tenant_id")).First(&ch).Error; err != nil {
		c.Status(404)
		return
	}
	db.Create(&Post{TenantID: c.Param("tenant_id"), ChannelID: req.ChannelID, Text: req.Text})
	c.Status(201)
}

func main() {
	r := gin.Default()
	g := r.Group("/tenants/:tenant_id", requireTenant)
	g.POST("/posts", createPost)
	g.POST("/safe", createSafe)
	r.Run()
}

func requireTenant(c *gin.Context) {
	if userTenant(c.GetHeader("Authorization")) != c.Param("tenant_id") {
		c.AbortWithStatus(403)
		return
	}
	c.Next()
}
'''},
}


def main() -> int:
    td, want = tmpdir.make("ca_refs_"), {}
    for name, files in SRC.items():
        for rel, text in files.items():
            p = td / "src" / name / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="\n")
            for n, line in enumerate(text.split("\n"), 1):
                if line.endswith(("# BAD", "// BAD", "# OK", "// OK")):
                    want[(name, rel, n)] = line.endswith("BAD")
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "o"), "--workers", "2"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode or "Traceback" in r.stdout + r.stderr:
        print(r.stdout[-1500:], r.stderr[-1500:])
        return 1
    rows = [c for f in ("candidates.json", "candidates_low.json", "authz_inventory.json") if (td / "o" / f).exists() for c in json.loads((td / "o" / f).read_text(encoding="utf-8")) if isinstance(c, dict)]
    got = {(c["repo"], c["file"], c["line"] + d) for c in rows if c.get("type") == "AUTHZ" and any("확인하지 않고 저장" in x for x in c.get("flags") or []) for d in (0, 1, 2)}
    bad = [f"{'못 찾음' if v else '헛것'} {k}" for k, v in sorted(want.items()) if v != (k in got)]
    print("\n".join(bad))
    print(f"본문의 다른 번호: 짚을 곳 {sum(want.values())}, 두지 않을 곳 {len(want) - sum(want.values())}, 틀린 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
