"""소유자 확인 누락(IDOR)을 프레임워크별로: Go(gin+gorm) · Node(Express+mongoose) · PHP(Laravel).

  python tests/owner_frameworks_test.py

식별자만으로 조회·수정·삭제하는 진입점은 검토 대기열(candidates.json)에 인가 후보로 나오고,
소유자 조건으로 조회하거나 소유자를 비교·정책으로 확인하는 진입점은 나오지 않아야 한다.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SETS = {'go': {'go.mod': 'module svc\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n\tgorm.io/gorm v1.25.0\n)\n',
        'main.go': 'package main\n'
                   '\n'
                   'import (\n'
                   '\t"io"\n'
                   '\t"net/http"\n'
                   '\t"strconv"\n'
                   '\n'
                   '\t"github.com/gin-gonic/gin"\n'
                   '\t"gorm.io/gorm"\n'
                   ')\n'
                   '\n'
                   'type Note struct {\n'
                   '\tID      uint\n'
                   '\tOwnerID uint\n'
                   '\tBody    string\n'
                   '}\n'
                   '\n'
                   'var db *gorm.DB\n'
                   '\n'
                   'var sessions = map[string]uint{}\n'
                   '\n'
                   'func authRequired(c *gin.Context) {\n'
                   '\tuid, ok := sessions[c.GetHeader("Authorization")]\n'
                   '\tif !ok {\n'
                   '\t\tc.AbortWithStatus(http.StatusUnauthorized)\n'
                   '\t\treturn\n'
                   '\t}\n'
                   '\tc.Set("uid", uid)\n'
                   '\tc.Next()\n'
                   '}\n'
                   '\n'
                   'func getNote(c *gin.Context) {\n'
                   '\tvar n Note\n'
                   '\tif err := db.First(&n, c.Param("id")).Error; err != nil {\n'
                   '\t\tc.Status(404)\n'
                   '\t\treturn\n'
                   '\t}\n'
                   '\tc.JSON(200, n)\n'
                   '}\n'
                   '\n'
                   'func getMyNote(c *gin.Context) {\n'
                   '\tvar n Note\n'
                   '\tuid := c.GetUint("uid")\n'
                   '\tif err := db.Where("id = ? AND owner_id = ?", c.Param("id"), uid).First(&n).Error; err != nil {\n'
                   '\t\tc.Status(404)\n'
                   '\t\treturn\n'
                   '\t}\n'
                   '\tc.JSON(200, n)\n'
                   '}\n'
                   '\n'
                   'func deleteNote(c *gin.Context) {\n'
                   '\tdb.Delete(&Note{}, c.Param("id"))\n'
                   '\tc.Status(204)\n'
                   '}\n'
                   '\n'
                   'func deleteMyNote(c *gin.Context) {\n'
                   '\tvar n Note\n'
                   '\tdb.First(&n, c.Param("id"))\n'
                   '\tif n.OwnerID != c.GetUint("uid") {\n'
                   '\t\tc.Status(403)\n'
                   '\t\treturn\n'
                   '\t}\n'
                   '\tdb.Delete(&n)\n'
                   '\tc.Status(204)\n'
                   '}\n'
                   '\n'
                   'func importNotes(c *gin.Context) {\n'
                   '\tbody, _ := io.ReadAll(c.Request.Body)\n'
                   '\tn, _ := strconv.Atoi(c.Query("count"))\n'
                   '\tbuf := make([]byte, n)\n'
                   '\tcopy(buf, body)\n'
                   '\tc.Status(200)\n'
                   '}\n'
                   '\n'
                   'func main() {\n'
                   '\tr := gin.Default()\n'
                   '\tg := r.Group("/notes", authRequired)\n'
                   '\tg.GET("/:id", getNote)\n'
                   '\tg.GET("/mine/:id", getMyNote)\n'
                   '\tg.DELETE("/:id", deleteNote)\n'
                   '\tg.DELETE("/mine/:id", deleteMyNote)\n'
                   '\tg.POST("/import", importNotes)\n'
                   '\tr.Run()\n'
                   '}\n'},
 'laravel': {'app/Http/Controllers/TicketController.php': '<?php\n'
                                                          'namespace App\\Http\\Controllers;\n'
                                                          '\n'
                                                          'use App\\Models\\Ticket;\n'
                                                          'use Illuminate\\Http\\Request;\n'
                                                          '\n'
                                                          'class TicketController extends Controller\n'
                                                          '{\n'
                                                          '    public function show($id)\n'
                                                          '    {\n'
                                                          '        return Ticket::findOrFail($id);\n'
                                                          '    }\n'
                                                          '\n'
                                                          '    public function showMine(Request $request, $id)\n'
                                                          '    {\n'
                                                          "        return Ticket::where('user_id', $request->user()->id)->findOrFail($id);\n"
                                                          '    }\n'
                                                          '\n'
                                                          '    public function destroy($id)\n'
                                                          '    {\n'
                                                          '        Ticket::destroy($id);\n'
                                                          '        return response()->noContent();\n'
                                                          '    }\n'
                                                          '\n'
                                                          '    public function destroyPolicy(Ticket $ticket)\n'
                                                          '    {\n'
                                                          "        $this->authorize('delete', $ticket);\n"
                                                          '        $ticket->delete();\n'
                                                          '        return response()->noContent();\n'
                                                          '    }\n'
                                                          '\n'
                                                          '    public function update(Request $request, $id)\n'
                                                          '    {\n'
                                                          '        $ticket = Ticket::findOrFail($id);\n'
                                                          '        $ticket->update($request->all());\n'
                                                          '        return $ticket;\n'
                                                          '    }\n'
                                                          '}\n',
             'app/Models/Ticket.php': '<?php\n'
                                      'namespace App\\Models;\n'
                                      'use Illuminate\\Database\\Eloquent\\Model;\n'
                                      'class Ticket extends Model { protected $guarded = []; }\n',
             'composer.json': '{"require":{"laravel/framework":"^10"}}\n',
             'routes/api.php': '<?php\n'
                               'use Illuminate\\Support\\Facades\\Route;\n'
                               'use App\\Http\\Controllers\\TicketController;\n'
                               '\n'
                               "Route::middleware('auth:sanctum')->group(function () {\n"
                               "    Route::get('/tickets/{id}', [TicketController::class, 'show']);\n"
                               "    Route::get('/tickets/mine/{id}', [TicketController::class, 'showMine']);\n"
                               "    Route::delete('/tickets/{id}', [TicketController::class, 'destroy']);\n"
                               "    Route::delete('/tickets/policy/{ticket}', [TicketController::class, 'destroyPolicy']);\n"
                               "    Route::put('/tickets/{id}', [TicketController::class, 'update']);\n"
                               '});\n'},
 'node': {'app.js': "const express = require('express');\n"
                    'const app = express();\n'
                    'app.use(express.json());\n'
                    "app.use('/docs', require('./routes/docs'));\n"
                    'app.listen(3000);\n',
          'auth.js': 'exports.requireLogin = (req, res, next) => { if (!req.user) return res.sendStatus(401); next(); };\n',
          'models/Doc.js': "const mongoose = require('mongoose');\n"
                           "module.exports = mongoose.model('Doc', new mongoose.Schema({ owner: mongoose.ObjectId, title: String, body: String "
                           '}));\n',
          'package.json': '{"name":"api","dependencies":{"express":"^4","mongoose":"^7"}}\n',
          'routes/docs.js': "const express = require('express');\n"
                            "const Doc = require('../models/Doc');\n"
                            "const auth = require('../auth');\n"
                            'const router = express.Router();\n'
                            'router.use(auth.requireLogin);\n'
                            '\n'
                            "router.get('/:id', async (req, res) => {\n"
                            '  const doc = await Doc.findById(req.params.id);\n'
                            '  res.json(doc);\n'
                            '});\n'
                            '\n'
                            "router.get('/mine/:id', async (req, res) => {\n"
                            '  const doc = await Doc.findOne({ _id: req.params.id, owner: req.user.id });\n'
                            '  res.json(doc);\n'
                            '});\n'
                            '\n'
                            "router.delete('/:id', async (req, res) => {\n"
                            '  await Doc.deleteOne({ _id: req.params.id });\n'
                            '  res.sendStatus(204);\n'
                            '});\n'
                            '\n'
                            "router.delete('/checked/:id', async (req, res) => {\n"
                            '  const doc = await Doc.findById(req.params.id);\n'
                            '  if (!doc || String(doc.owner) !== req.user.id) return res.sendStatus(403);\n'
                            '  await doc.deleteOne();\n'
                            '  res.sendStatus(204);\n'
                            '});\n'
                            '\n'
                            "router.put('/:id', async (req, res) => {\n"
                            '  const doc = await Doc.findByIdAndUpdate(req.params.id, req.body, { new: true });\n'
                            '  res.json(doc);\n'
                            '});\n'
                            'module.exports = router;\n'}}
WANT = {'go': ['DELETE /notes/{id}', 'GET /notes/{id}'],
 'laravel': ['DELETE /api/tickets/{id}', 'GET /api/tickets/{id}', 'PUT /api/tickets/{id}'],
 'node': ['DELETE /docs/:id', 'GET /docs/:id', 'PUT /docs/:id']}


def run(name: str, files: dict) -> list:
    with tempfile.TemporaryDirectory() as td:
        for rel, text in files.items():
            p = Path(td) / "src" / "grp" / "app" / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        out = Path(td) / "out"
        subprocess.run([sys.executable, "-W", "ignore", str(ROOT / "cli.py"), "analyze", str(Path(td) / "src"), "--out", str(out),
                        "--workers", "1"], cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace")
        if not (out / "candidates.json").exists():
            return ["<분석 실패>"]
        cands = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
    return sorted({f"{c['entry']['method']} {c['entry']['path']}" for c in cands if c["type"] == "AUTHZ" and c.get("entry")})


def main() -> int:
    bad = 0
    for name, files in SETS.items():
        got = run(name, files)
        if got != WANT[name]:
            print(f"FAIL {name}: {WANT[name]} 이어야 한다 → {got}")
            bad += 1
    if bad:
        return 1
    print(f"OK 프레임워크별 소유자 확인 누락 ({', '.join(SETS)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
