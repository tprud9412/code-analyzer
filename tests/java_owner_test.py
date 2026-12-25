"""Java(Spring) 소유자 확인 누락: 식별자만으로 조회·삭제하는 진입점은 잡고,
소유자를 조건에 넣은 파생 질의(findByIdAndOwner)나 직접 비교한 처리기는 잡지 않는다.

  python tests/java_owner_test.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILES = {'src/main/java/demo/Note.java': 'package demo;\n'
                                 '\n'
                                 'import javax.persistence.*;\n'
                                 '\n'
                                 '@Entity\n'
                                 'public class Note {\n'
                                 '    @Id private Long id;\n'
                                 '    private String owner;\n'
                                 '    private String body;\n'
                                 '    public String getOwner() { return owner; }\n'
                                 '}\n',
 'src/main/java/demo/NoteController.java': 'package demo;\n'
                                           '\n'
                                           'import java.security.Principal;\n'
                                           'import org.springframework.web.bind.annotation.*;\n'
                                           '\n'
                                           '@RestController\n'
                                           '@RequestMapping("/notes")\n'
                                           'public class NoteController {\n'
                                           '    private final NoteRepository repo;\n'
                                           '    public NoteController(NoteRepository repo) { this.repo = repo; }\n'
                                           '\n'
                                           '    @GetMapping("/{id}")\n'
                                           '    public Note get(@PathVariable Long id, Principal principal) {\n'
                                           '        return repo.findById(id).orElseThrow();\n'
                                           '    }\n'
                                           '\n'
                                           '    @GetMapping("/owned/{id}")\n'
                                           '    public Note getOwned(@PathVariable Long id, Principal principal) {\n'
                                           '        return repo.findByIdAndOwner(id, principal.getName()).orElseThrow();\n'
                                           '    }\n'
                                           '\n'
                                           '    @DeleteMapping("/{id}")\n'
                                           '    public void delete(@PathVariable Long id, Principal principal) {\n'
                                           '        repo.deleteById(id);\n'
                                           '    }\n'
                                           '\n'
                                           '    @DeleteMapping("/owned/{id}")\n'
                                           '    public void deleteOwned(@PathVariable Long id, Principal principal) {\n'
                                           '        Note n = repo.findById(id).orElseThrow();\n'
                                           '        if (!n.getOwner().equals(principal.getName())) throw new RuntimeException("forbidden");\n'
                                           '        repo.delete(n);\n'
                                           '    }\n'
                                           '}\n',
 'src/main/java/demo/NoteRepository.java': 'package demo;\n'
                                           '\n'
                                           'import java.util.Optional;\n'
                                           'import org.springframework.data.jpa.repository.JpaRepository;\n'
                                           '\n'
                                           'public interface NoteRepository extends JpaRepository<Note, Long> {\n'
                                           '    Optional<Note> findByIdAndOwner(Long id, String owner);\n'
                                           '}\n'}


def main() -> int:
    with tempfile.TemporaryDirectory() as td:
        for rel, text in FILES.items():
            p = Path(td) / "src" / "grp" / "app" / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        out = Path(td) / "out"
        r = subprocess.run([sys.executable, "-W", "ignore", str(ROOT / "cli.py"), "analyze", str(Path(td) / "src"), "--out", str(out),
                            "--workers", "1"], cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace")
        if not (out / "candidates.json").exists():
            print("FAIL 분석 실패:", r.stdout[-400:], r.stderr[-400:])
            return 1
        cands = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
    flag = "그 값으로 확인하는 곳이 없음"                       # Principal 을 받기만 하고 쓰지 않는다
    got = sorted(c["fn"] for c in cands if c["type"] == "AUTHZ" and any(flag in f for f in c.get("flags") or []))
    want = ["NoteController.delete", "NoteController.get"]
    if got != want:
        print(f"FAIL Java 소유자 확인 누락: {want} 이어야 한다 → {got}")
        return 1
    print("OK Java 소유자 확인 누락 (잡을 것 2, 파생 질의·직접 비교 2는 제외)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
