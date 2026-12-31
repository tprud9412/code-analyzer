"""옆 기능에는 주인 확인이 있는데 여기에는 없다는 말을, 고를 것이 있는 주소에만 붙이는가

  python tests/beside_test.py

로그인한 사람만 오고 아무것도 고르지 않는 기능(새로 만들기 · 내 목록)에는 누구의 것인지 견줄 것이 없다. 그런 곳에 붙이면 볼 것만 는다.
주소에 자리가 있으면 이름이 번호 같지 않아도(라라벨의 {shelf}) 무엇을 고르는 것이다. SRC 는 묶음 → {파일: 글}, WANT 는 (묶음, 주소) → 말해야 하는 옆 주소(없으면 빈 글)
"""
from __future__ import annotations

import contextlib
import io
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import tmpdir
from analyzer.code import run

sys.stdout.reconfigure(encoding="utf-8")
SAID = "같은 클래스의 다른 진입점"
SRC = {
    "beside-laravel": {
        "composer.json": '{"require": {"laravel/framework": "^11.0", "laravel/sanctum": "^4.0"}}\n',
        "routes/api.php": r"""<?php
use App\Http\Controllers\ShelfController;
use Illuminate\Support\Facades\Route;

Route::middleware('auth:sanctum')->group(function () {
    Route::get('/shelves/{shelf}', [ShelfController::class, 'show']);
    Route::post('/shelves', [ShelfController::class, 'store']);
    Route::put('/shelves/{shelf}', [ShelfController::class, 'rename']);
});
""",
        "app/Models/Shelf.php": r"""<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;

class Shelf extends Model
{
    protected $fillable = ['label', 'keeper_id'];
}
""",
        "app/Http/Requests/RenameShelf.php": r"""<?php
namespace App\Http\Requests;
use Illuminate\Foundation\Http\FormRequest;

class RenameShelf extends FormRequest
{
    public function rules(): array
    {
        return ['label' => 'required|string'];
    }

    public function fulfill()
    {
        $shelf = $this->route('shelf');
        $shelf->update($this->validated());
        return $shelf;
    }
}
""",
        "app/Http/Controllers/ShelfController.php": r"""<?php
namespace App\Http\Controllers;
use App\Http\Requests\RenameShelf;
use App\Models\Shelf;
use Illuminate\Http\Request;

class ShelfController extends Controller
{
    public function show(Request $request, Shelf $shelf)
    {
        if ($shelf->keeper_id !== $request->user()->id) {
            abort(404);
        }
        return $shelf;
    }

    public function store(Request $request)
    {
        return Shelf::create(['label' => $request->input('label'), 'keeper_id' => $request->user()->id]);
    }

    public function rename(RenameShelf $request)
    {
        return $request->fulfill();
    }
}
""",
    },
    "beside-nest": {
        "package.json": '{"dependencies": {"@nestjs/common": "10.0.0", "@nestjs/passport": "10.0.0", "typeorm": "0.3.20"}}\n',
        "src/shelves.controller.ts": """import { Body, Controller, ForbiddenException, Get, Param, Post, Put, Req, UseGuards } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { Shelf } from './shelf.entity';

@Controller('shelves')
@UseGuards(AuthGuard('jwt'))
export class ShelvesController {
  constructor(@InjectRepository(Shelf) private readonly shelves: Repository<Shelf>) {}

  @Get(':shelfId')
  async one(@Param('shelfId') shelfId: string, @Req() req) {
    const shelf = await this.shelves.findOneBy({ id: shelfId });
    if (shelf.keeperId !== req.user.id) {
      throw new ForbiddenException();
    }
    return shelf;
  }

  @Post()
  async create(@Body() body, @Req() req) {
    return this.shelves.save({ label: body.label, keeperId: req.user.id });
  }

  @Put(':shelfId')
  async rename(@Param('shelfId') shelfId: string, @Body() body) {
    return this.shelves.update({ id: shelfId }, { label: body.label });
  }
}
""",
        "src/shelf.entity.ts": """import { Column, Entity, PrimaryGeneratedColumn } from 'typeorm';

@Entity()
export class Shelf {
  @PrimaryGeneratedColumn('uuid') id: string;
  @Column() keeperId: string;
  @Column() label: string;
}
""",
    },
}
WANT = {("beside-laravel", "PUT /api/shelves/{shelf}"): "GET /api/shelves/{shelf}", ("beside-laravel", "POST /api/shelves"): "",
        ("beside-nest", "PUT /shelves/:shelfId"): "GET /shelves/:shelfId", ("beside-nest", "POST /shelves"): ""}


def main() -> int:
    td, bad = tmpdir.make("ca_beside_"), []
    for repo, files in SRC.items():
        for name, text in files.items():
            p = td / "src" / repo / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="\n")
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        run.analyze(td / "src", td / "out", workers=2)
    bad += [x for x in said.getvalue().splitlines() if any(w in x for w in ("실패", "건너뜀", "일부만", "[blind]"))]
    got = {}
    for f in ("candidates", "candidates_low", "authz_inventory"):
        for c in json.loads((td / "out" / f"{f}.json").read_text(encoding="utf-8")):
            if c.get("type") == "AUTHZ":
                got[(c["repo"], f"{c['entry']['method']} {c['entry']['path']}")] = c
    for at, other in WANT.items():
        if at not in got:
            bad.append(f"{at}: 진입점이 없다. 있는 것: {sorted(got)}")
            continue
        now = [x for x in got[at]["flags"] if x.startswith(SAID)]
        if bool(now) != bool(other) or other and other not in now[0]:
            bad.append(f"{at}: 옆 기능 {other or '없음'} 이어야 하는데 {now} (모두 {got[at]['flags']})")
    print("\n".join(["실패:", *bad]) if bad else f"통과: 옆 기능의 주인 확인을 고를 것이 있는 주소에만 말한다 ({len(WANT)}곳)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
