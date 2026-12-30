"""둘 다 비어 있으면 통과하는 비교 (analyzer/code/blanks.py). 표본은 이 시험을 위해 지어낸 것이다.

  통과   소속이 같은지 비교하는데 그 칸이 비어 있을 수 있다. 소속이 없는 사람은 소속이 없는 기록을 모두 연다
  막힘   칸이 비어 있을 수 없거나, 비어 있는지 먼저 보거나, 같으면 돌려보내는 비교다

  python tests/blanks_test.py
"""
from __future__ import annotations

import contextlib
import io
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(Path(__file__).resolve().parent), str(ROOT)]
sys.stdout.reconfigure(encoding="utf-8")
import tmpdir
from analyzer.code import run
from analyzer.code.blanks import _columns, twins

DJANGO = {"manage.py": "import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'farm.settings')\n", "requirements.txt": "Django==5.0\n", "farm/__init__.py": "",
          "farm/settings.py": "ROOT_URLCONF = 'farm.urls'\nINSTALLED_APPS = ['django.contrib.auth', 'barn']\nMIDDLEWARE = ['django.contrib.auth.middleware.AuthenticationMiddleware']\n", "barn/__init__.py": "",
          "farm/urls.py": """from django.urls import path
from barn import views
urlpatterns = [
    path('logs/<int:log_id>/coop', views.by_coop),
    path('logs/<int:log_id>/coop-line', views.by_coop_line),
    path('logs/<int:log_id>/region', views.by_region),
    path('logs/<int:log_id>/asked', views.by_coop_asked),
    path('logs/<int:log_id>/together', views.by_coop_together),
    path('growers/<int:user_id>/reset-password', views.reset_password),
    path('growers/<int:user_id>/rename', views.rename),
]
""", "barn/models.py": """from django.contrib.auth.models import User
from django.db import models


class Grower(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE)
    coop = models.ForeignKey(
        'Coop',
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
    )
    region = models.ForeignKey('Region', on_delete=models.CASCADE)


class FieldLog(models.Model):
    writer = models.ForeignKey(User, on_delete=models.CASCADE)
    text = models.TextField()
""", "barn/views.py": """from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.http import HttpResponseForbidden, JsonResponse
from django.shortcuts import get_object_or_404
from .models import FieldLog


@login_required
def by_coop(request, log_id):
    log = get_object_or_404(FieldLog, pk=log_id)
    if request.user.grower.coop != log.writer.grower.coop:
        return HttpResponseForbidden()
    log.delete()
    return JsonResponse({'ok': True})


@login_required
def by_coop_line(request, log_id):
    log = get_object_or_404(FieldLog, pk=log_id)
    me = request.user
    if (
        me.has_perm('barn.read_log')
        and me.grower.coop_id != log.writer.grower.coop_id
    ):
        return HttpResponseForbidden()
    return JsonResponse({'text': log.text})


@login_required
def by_region(request, log_id):
    log = get_object_or_404(FieldLog, pk=log_id)
    if request.user.grower.region != log.writer.grower.region:
        return HttpResponseForbidden()
    log.delete()
    return JsonResponse({'ok': True})


@login_required
def by_coop_asked(request, log_id):
    log = get_object_or_404(FieldLog, pk=log_id)
    if request.user.grower.coop is None:
        return HttpResponseForbidden()
    if request.user.grower.coop != log.writer.grower.coop:
        return HttpResponseForbidden()
    log.delete()
    return JsonResponse({'ok': True})


@login_required
def by_coop_together(request, log_id):
    log = get_object_or_404(FieldLog, pk=log_id)
    if not request.user.grower.coop_id or request.user.grower.coop_id != log.writer.grower.coop_id:
        return HttpResponseForbidden()
    log.delete()
    return JsonResponse({'ok': True})


@login_required
def reset_password(request, user_id):
    grower = get_object_or_404(User, pk=user_id)
    if request.user.has_perm('barn.manage') and request.user.grower.coop != grower.grower.coop:
        return HttpResponseForbidden()
    grower.set_password(User.objects.make_random_password())
    grower.save()
    return JsonResponse({'ok': True})


@login_required
def rename(request, user_id):
    member = get_object_or_404(User, pk=user_id)
    if request.user.has_perm('barn.manage') and member.grower.coop != request.user.grower.coop:
        return HttpResponseForbidden()
    member.first_name = request.POST['name']
    member.save()
    return JsonResponse({'ok': True})
"""}
PRISMA = {"package.json": '{"name":"kiln","dependencies":{"express":"4","jsonwebtoken":"9","@prisma/client":"6"}}\n', "prisma/schema.prisma": """model User {
  id       String  @id
  studioId String?
  guildId  String
}

model Kiln {
  id       String  @id
  studioId String?
  guildId  String
}

model Glaze {
  id       String @id
  studioId String
}
""", "src/app.js": """const express = require('express');
const jwt = require('jsonwebtoken');
const { PrismaClient } = require('@prisma/client');
const prisma = new PrismaClient();
const app = express();
app.use(express.json());

const auth = async (req, res, next) => {
  try {
    const { sub } = jwt.verify(req.headers.authorization, process.env.JWT_SECRET);
    req.user = await prisma.user.findUnique({ where: { id: sub } });
    next();
  } catch (e) {
    return res.status(401).end();
  }
};

app.delete('/kilns/:id/studio', auth, async (req, res) => {
  const kiln = await prisma.kiln.findUnique({ where: { id: req.params.id } });
  if (kiln.studioId !== req.user.studioId) return res.status(403).end();
  await prisma.kiln.delete({ where: { id: kiln.id } });
  res.json({ ok: true });
});

app.delete('/kilns/:id/guild', auth, async (req, res) => {
  const kiln = await prisma.kiln.findUnique({ where: { id: req.params.id } });
  if (kiln.guildId !== req.user.guildId) return res.status(403).end();
  await prisma.kiln.delete({ where: { id: kiln.id } });
  res.json({ ok: true });
});

app.delete('/glazes/:id', auth, async (req, res) => {
  const glaze = await prisma.glaze.findUnique({ where: { id: req.params.id } });
  if (glaze.studioId !== req.user.studioId) return res.status(403).end();
  await prisma.glaze.delete({ where: { id: glaze.id } });
  res.json({ ok: true });
});

app.delete('/kilns/:id/asked', auth, async (req, res) => {
  if (!req.user.studioId) return res.status(403).end();
  const kiln = await prisma.kiln.findUnique({ where: { id: req.params.id } });
  if (kiln.studioId !== req.user.studioId) return res.status(403).end();
  await prisma.kiln.delete({ where: { id: kiln.id } });
  res.json({ ok: true });
});

app.post('/kilns/:id/adopt', auth, async (req, res) => {
  const kiln = await prisma.kiln.findUnique({ where: { id: req.params.id } });
  if (kiln.studioId === req.user.studioId) return res.status(409).json({ error: 'already yours' });
  await prisma.kiln.update({ where: { id: kiln.id }, data: { studioId: req.user.studioId } });
  res.json({ ok: true });
});

app.listen(3000);
"""}
LARAVEL = {"composer.json": '{"require":{"laravel/framework":"^11.0"}}\n', "routes/api.php": """<?php
use App\\Http\\Controllers\\LoomController;
use Illuminate\\Support\\Facades\\Route;
Route::middleware('auth:sanctum')->group(function () {
    Route::delete('/looms/{id}/mill', [LoomController::class, 'byMill']);
    Route::delete('/looms/{id}/town', [LoomController::class, 'byTown']);
});
""", "app/Models/Loom.php": "<?php\nnamespace App\\Models;\nuse Illuminate\\Database\\Eloquent\\Model;\nclass Loom extends Model { protected $fillable = ['name']; }\n",
           "app/Models/User.php": "<?php\nnamespace App\\Models;\nuse Illuminate\\Foundation\\Auth\\User as Authenticatable;\nclass User extends Authenticatable { protected $fillable = ['name']; }\n",
           "database/migrations/2026_01_01_000000_create_tables.php": """<?php
use Illuminate\\Database\\Migrations\\Migration;
use Illuminate\\Database\\Schema\\Blueprint;
use Illuminate\\Support\\Facades\\Schema;
return new class extends Migration {
    public function up(): void {
        Schema::create('users', function (Blueprint $table) {
            $table->id();
            $table->foreignId('mill_id')->nullable()->constrained();
            $table->foreignId('town_id')->constrained();
        });
        Schema::create('looms', function (Blueprint $table) {
            $table->id();
            $table->foreignId('mill_id')->nullable()->constrained();
            $table->foreignId('town_id')->constrained();
        });
    }
};
""", "app/Http/Controllers/LoomController.php": """<?php
namespace App\\Http\\Controllers;
use App\\Models\\Loom;
use Illuminate\\Http\\Request;
class LoomController extends Controller {
    public function byMill(Request $request, $id) {
        $loom = Loom::findOrFail($id);
        if ($loom->mill_id !== $request->user()->mill_id) {
            abort(403);
        }
        $loom->delete();
        return response()->noContent();
    }
    public function byTown(Request $request, $id) {
        $loom = Loom::findOrFail($id);
        if ($loom->town_id !== $request->user()->town_id) {
            abort(403);
        }
        $loom->delete();
        return response()->noContent();
    }
}
"""}
SRC = {"farm": DJANGO, "kiln": PRISMA, "loom": LARAVEL}
WANT = {("farm", "/logs/<int:log_id>/coop"): True, ("farm", "/logs/<int:log_id>/coop-line"): True, ("farm", "/logs/<int:log_id>/region"): False, ("farm", "/logs/<int:log_id>/asked"): False, ("farm", "/logs/<int:log_id>/together"): False, ("farm", "/growers/<int:user_id>/reset-password"): True, ("farm", "/growers/<int:user_id>/rename"): True,
        ("kiln", "/kilns/:id/studio"): True, ("kiln", "/kilns/:id/guild"): False, ("kiln", "/glazes/:id"): False, ("kiln", "/kilns/:id/asked"): False, ("kiln", "/kilns/:id/adopt"): False,
        ("loom", "/api/looms/{id}/mill"): True, ("loom", "/api/looms/{id}/town"): False}

# 모델 파일 → 비어 있을 수 있는 칸
MODELS = {
    "barn/models.py": ("class A(models.Model):\n    x = models.ForeignKey(\n        B,\n        null=True,\n    )\n    y = models.ForeignKey(B)\n    class Meta:\n        ordering = ['x']\n    z = models.IntegerField(null=True)\n    def f(self, w: int | None = None):\n        v = None\n\ndef g(u: str | None):\n    pass\n", {"x", "z"}),
    "app/models/user.py": ("class User(Base):\n    __tablename__ = 'users'\n    id = Column(Integer, primary_key=True)\n    a_id = Column(Integer, ForeignKey('a.id'), nullable=True)\n    b_id: Mapped[Optional[int]] = mapped_column(ForeignKey('b.id'))\n    c_id: Mapped[int] = mapped_column(ForeignKey('c.id'))\n", {"a_id", "b_id"}),
    "src/user.entity.ts": ("@Entity()\nexport class User {\n  @PrimaryGeneratedColumn() id: number;\n  @Column({ nullable: true })\n  aId: string;\n  @Column()\n  bId: string;\n  @ManyToOne(() => Org, (o) => o.users, {\n    nullable: true,\n  })\n  org: Org;\n  c: string | null;\n  find(id?: string) { return 1; }\n}\nexport function x(a?: string) {}\n", {"aId", "org", "c"}),
    "src/db/schema/a.ts": ("export const kilns = pgTable(\"kiln\", {\n\tkilnId: text(\"kilnId\").notNull().primaryKey(),\n\taId: text(\"aId\").references(() => a.id),\n\tbId: text(\"bId\")\n\t\t.notNull()\n\t\t.references(() => b.id),\n});\n", {"aId"}),
    "src/models/user.js": ("const User = sequelize.define('User', {\n  aId: { type: DataTypes.INTEGER, allowNull: true },\n  bId: {\n    type: DataTypes.INTEGER,\n    allowNull: false,\n  },\n});\n", {"aId"}),
    "src/Entity/Member.php": ("class Member\n{\n    #[ORM\\Column(nullable: true)]\n    private int $a;\n    private ?Team $b = null;\n    private Org $c;\n}\n", {"a", "b"}),
    "src/domain/User.kt": ("data class User(\n    val id: Long,\n    val aId: Long?,\n    val bId: Long,\n)\n", {"aId"}),
    "Models/User.cs": ("public class User {\n    public int Id { get; set; }\n    public Guid? AId { get; set; }\n    public Guid BId { get; set; }\n}\n", {"AId"}),
    "domain/User.java": ("@Entity\npublic class User {\n    @Id\n    private Long id;\n    @Column(name = \"a_id\", nullable = true)\n    private Long aId;\n    @Nullable private Long bId;\n    private Long cId;\n}\n", {"aId", "bId"}),
    "db/schema.rb": ("create_table \"users\", force: :cascade do |t|\n  t.references :a, null: true\n  t.bigint \"b_id\", null: false\nend\n", {"a"}),
}
SAME = (("request.user.profile.gym", "user.profile.gym:"), ("'x.y') and user.profile.gym_id", "member.profile.gym"), ("$request->user()->team_id", "$post->team_id"), ("req.user?.orgId", "project.orgId"), ("getLoginUser().getCompanyId()", "order.getCompanyId()"),
        ("current_user.team_id", "@post.team_id"), ("String(me.team)", "String(other.team)"))
NOT_SAME = (("a.id", "b.id"), ("user.id", "post.userId"), ("orgId", "user.orgId"), ("user.gym", "user.gym"), ("a.b[0]", "c.b[0]"), ("user.role", "'ADMIN'"))


def main() -> int:
    td = tmpdir.make("ca_blanks_")
    for repo, files in SRC.items():
        for name, text in files.items():
            p = td / "src" / repo / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="\n")
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        run.analyze(td / "src", td / "out", workers=2)
    bad = [x for x in said.getvalue().splitlines() if any(w in x for w in ("실패", "건너뜀", "일부만"))]
    got = {}
    for f in ("candidates", "candidates_low", "authz_inventory"):
        for c in json.loads((td / "out" / f"{f}.json").read_text(encoding="utf-8")):
            if c.get("type") == "AUTHZ":
                got[(c["repo"], c["entry"]["path"])] = c
    ok = 0
    for at, want in WANT.items():
        c = got.get(at)
        if c is None:
            bad.append(f"{at}: 진입점이 없다. 같은 저장소의 것: {[k[1] for k in got if k[0] == at[0]]}")
            continue
        have = [f for f in c["flags"] if "둘 다 비어 있으면 통과한다" in f]
        shown = [e for e in c["evidence"] if e["kind"] == "blank"]
        if bool(have) != want or bool(shown) != want:
            bad.append(f"{at}: {'통과' if want else '막힘'} 이어야 한다 {c['flags']}")
        elif want and not (".py:" in have[0] or ".prisma:" in have[0] or ".php:" in have[0]):
            bad.append(f"{at}: 칸이 적힌 자리를 말하지 않는다 {have}")
        else:
            ok += 1
    for name, (text, want) in MODELS.items():
        have = {n for _m, n, _at, blank in _columns(name, text) if blank}
        if have != want:
            bad.append(f"{name}: 비어 있을 수 있는 칸은 {sorted(want)} 인데 {sorted(have)}")
        else:
            ok += 1
    bad += [f"같은 칸이다: {a} · {b}" for a, b in SAME if not twins(a, b)] + [f"같은 칸이 아니다: {a} · {b}" for a, b in NOT_SAME if twins(a, b)]
    print("\n".join(["실패:", *bad]) if bad else f"통과: 둘 다 비어 있으면 통과하는 비교 {ok}가지")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
