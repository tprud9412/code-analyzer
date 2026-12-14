"""C: 셸 명령을 printf 식으로 조립해 popen/system 에 넘기는데, 같은 저장소의 다른 곳은 quote 함수로 감싸고
한 함수만 매개변수를 그대로 끼워 넣는 경우 (인용 누락, CWE-78). 옛 방식(K&R) 정의와 #if 블록 안의 정의도 함수로 읽어야 한다.
인용한 곳, 숫자만 끼워 넣는 곳, 인용 관례가 없는 저장소는 잡지 않는다.

  python tests/c_shell_quote_test.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KNR = r'''#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern char *shell_quote();

#if HAVE_POPEN
	static FILE *
runcmd(cmd)
	char *cmd;
{
	FILE *fd;
	fd = popen(cmd, "r");
	return (fd);
}
#endif

	char *
open_alt(filename)
	char *filename;
{
	char *q;
	char cmd[512];
	q = shell_quote(filename);
	snprintf(cmd, sizeof(cmd), "viewer %s", q);
	free(q);
	runcmd(cmd);
	return (NULL);
}

	void
list_dir(dirname)
	char *dirname;
{
	char *qd;
	char cmd[512];
	qd = shell_quote(dirname);
	snprintf(cmd, sizeof(cmd), "ls %s", qd);
	free(qd);
	runcmd(cmd);
}

	void
close_alt(altname, filename)
	char *altname;
	char *filename;
{
	char cmd[512];
	snprintf(cmd, sizeof(cmd), "closer %s %s", filename, altname);
	runcmd(cmd);
}

	void
set_width(cols)
	int cols;
{
	char cmd[64];
	snprintf(cmd, sizeof(cmd), "stty cols %d", cols);
	runcmd(cmd);
}
'''
PLAIN = r'''#include <stdio.h>
#include <stdlib.h>

void play(const char *track)
{
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "player %s", track);
    system(cmd);
}

void stop(const char *track)
{
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "stopper %s", track);
    system(cmd);
}
'''


def main() -> int:
    with tempfile.TemporaryDirectory() as td:
        for repo, text in (("pager", KNR), ("jukebox", PLAIN)):
            p = Path(td) / "src" / "grp" / repo / "run.c"
            (p.parent / ".git").mkdir(parents=True, exist_ok=True)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        out = Path(td) / "out"
        r = subprocess.run([sys.executable, "-W", "ignore", str(ROOT / "cli.py"), "analyze", str(Path(td) / "src"), "--out", str(out),
                            "--workers", "1"], cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace")
        if not (out / "candidates.json").exists():
            print("FAIL 분석 실패:", r.stdout[-400:], r.stderr[-400:])
            return 1
        cands = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
    got = sorted((c["repo"].split("/")[-1], c.get("fn")) for c in cands if "인용 없이" in json.dumps(c, ensure_ascii=False))
    want = [("pager", "close_alt")]
    if got != want:
        print(f"FAIL 인용 누락: {want} 이어야 한다 → {got}")
        return 1
    print("OK C 셸 명령 인용 누락 (잡을 것 1, 인용한 곳·숫자만 넣는 곳·관례 없는 저장소 4는 제외)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
