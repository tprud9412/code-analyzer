"""C / C++ · 셸 스크립트 · 바이너리 점검 테스트.

  python tests/native_langs_test.py

임시 폴더에 작은 저장소를 만들어 전체 분석(추출 → 그래프 → 역추적 → 후보)을 돌린다.
파일 이름이 `bad_*` 이면 그 규칙이 그 파일에서 나와야 하고, `ok_*` 이면 그 파일에서 아무것도 나오면 안 된다
(findings.json 에도 candidates.json 에도 없어야 한다). 바이너리는 컴파일러 없이 struct 로 만든 ELF/PE/Mach-O 를 쓴다.
"""
from __future__ import annotations

import json
import random
import re
import struct
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.code import binscan, extract_native, redos, shscan  # noqa: E402
from analyzer.code import sinks as S  # noqa: E402
from analyzer.code.run import analyze  # noqa: E402

# 규칙 → {파일: 내용}. 한 저장소에 모두 들어가므로 함수 이름은 파일마다 다르게 쓴다.
C_FILES: dict[str, dict[str, str]] = {
    "c-system": {
        "bad_param_snprintf.c": r'''
#include <stdio.h>
#include <stdlib.h>
void run_tool_a1(const char *name) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "tool --name %s", name);
    system(cmd);
}
''',
        "bad_main_argv.c": r'''
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv) {
    char cmd[512] = "convert ";
    strcat(cmd, argv[1]);
    return system(cmd);
}
''',
        "bad_popen_getenv.c": r'''
#include <stdio.h>
#include <stdlib.h>
int list_dir_a2(void) {
    char cmd[300];
    const char *d = getenv("TARGET_DIR");
    sprintf(cmd, "ls %s", d);
    FILE *p = popen(cmd, "r");
    return p != NULL;
}
''',
        "bad_cpp_string.cpp": r'''
#include <cstdlib>
#include <string>
void run_tool_a3(const std::string& name) {
    std::string cmd = "tool " + name;
    std::system(cmd.c_str());
}
''',
        "bad_cpp_method.cpp": r'''
#include <cstdlib>
#include <string>
class RunnerA4 {
public:
    int go_a4(const std::string& arg) {
        std::string cmd = "pack ";
        cmd += arg;
        return system(cmd.c_str());
    }
};
''',
        "ok_literal.c": r'''
#include <stdlib.h>
void cleanup_a5(void) {
    system("rm -f /tmp/app.lock");
}
''',
        "ok_global_const.c": r'''
#include <stdlib.h>
static const char *g_cmd_a6 = "ls -l";
void list_a6(void) {
    system(g_cmd_a6);
}
''',
        "ok_numeric.c": r'''
#include <stdio.h>
#include <stdlib.h>
void stop_a7(int pid) {
    char cmd[64];
    snprintf(cmd, sizeof cmd, "kill %d", pid);
    system(cmd);
}
''',
        "ok_literal_parts.c": r'''
#include <stdio.h>
#include <stdlib.h>
void rotate_a8(void) {
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "%s %s", "logrotate", "/etc/logrotate.conf");
    system(cmd);
}
''',
    },
    "c-exec-shell": {
        "bad_sh_c.c": r'''
#include <unistd.h>
void spawn_b1(const char *job) {
    execl("/bin/sh", "sh", "-c", job, (char *)0);
}
''',
        "ok_argv_exec.c": r'''
#include <unistd.h>
void list_b2(const char *dir) {
    execl("/bin/ls", "ls", "-l", dir, (char *)0);
}
''',
    },
    "c-exec-path": {
        "bad_path.c": r'''
#include <unistd.h>
void launch_b3(const char *prog, char **args) {
    execv(prog, args);
}
''',
        "ok_fixed.c": r'''
#include <unistd.h>
void launch_b4(void) {
    char *args[] = {"date", "-u", 0};
    execv("/bin/date", args);
}
''',
    },
    "c-priv-drop-unchecked": {
        "bad_setuid.c": r'''
#include <unistd.h>
void drop_p1(int uid) {
    setgid(uid);
    setuid(uid);
}
''',
        "ok_setuid_checked.c": r'''
#include <unistd.h>
#include <stdlib.h>
void drop_p2(int uid) {
    if (setgid(uid) != 0) abort();
    if (setuid(uid) != 0) abort();
}
''',
    },
    "c-deviant-unchecked-return": {
        "bad_deviant.c": r'''
int read_blk(int fd, char *b, int n);
int dv0(int fd, char *b) { if (read_blk(fd, b, 16) < 0) return -1; return 0; }
int dv1(int fd, char *b) { if (read_blk(fd, b, 16) < 0) return -1; return 0; }
int dv2(int fd, char *b) { if (read_blk(fd, b, 16) < 0) return -1; return 0; }
int dv3(int fd, char *b) { if (read_blk(fd, b, 16) < 0) return -1; return 0; }
int dv4(int fd, char *b) { if (read_blk(fd, b, 16) < 0) return -1; return 0; }
int dv5(int fd, char *b) { int r = read_blk(fd, b, 16); return r; }
int dv6(int fd, char *b) { int r = read_blk(fd, b, 16); return r; }
int dv7(int fd, char *b) { int r = read_blk(fd, b, 16); return r; }
int dv8(int fd, char *b) { return read_blk(fd, b, 16); }
int dv9(int fd, char *b) { return read_blk(fd, b, 16); }
int dv10(int fd, char *b) { return read_blk(fd, b, 16); }
int dv_careless(int fd, char *b) {
    read_blk(fd, b, 16);
    return b[0];
}
''',
        "ok_deviant.c": r'''
int read_blk(int fd, char *b, int n);
void trace_msg(const char *m);
int dv_explicit(int fd, char *b) {
    (void)read_blk(fd, b, 16);
    trace_msg("always dropped everywhere");
    return 0;
}
''',
    },
    "c-loop-le-sizeof": {
        "bad_loop.c": r'''
void fill_l1(void) {
    char buf[16];
    int i;
    for (i = 0; i <= sizeof(buf); i++) buf[i] = 0;
}
''',
        "ok_loop.c": r'''
void fill_l2(void) {
    char buf[16];
    unsigned i;
    for (i = 0; i < sizeof(buf); i++) buf[i] = 0;
}
''',
    },
    "c-format": {
        "bad_printf.c": r'''
#include <stdio.h>
void show_c1(const char *msg) {
    printf(msg);
}
''',
        "bad_own_wrapper.c": r'''
#include <sys/socket.h>
void emit_w1(int lvl, const char *fmt, ...);
void serve_w1(int fd) {
    char line[128];
    recv(fd, line, sizeof(line) - 1, 0);
    emit_w1(1, line);
}
''',
        "ok_own_wrapper.c": r'''
#include <sys/socket.h>
void emit_w2(int lvl, const char *fmt, ...);
static const char *fmts_w2[] = {"a %d", "b %d"};
void serve_w2(int fd, int k) {
    char line[128];
    recv(fd, line, sizeof(line) - 1, 0);
    emit_w2(1, "%s", line);
    emit_w2(1, fmts_w2[k], 3);
    emit_w2(1, "done");
    emit_w2(1, k ? "yes
" : "no
");
    emit_w2(1, fmts_w2[k]);
}
char *expand_w2(int *err, const char *string, ...);
char *use_expand_w2(int fd) {
    char spec[64];
    int e;
    recv(fd, spec, sizeof(spec) - 1, 0);
    return expand_w2(&e, spec);
}
void relay_w2(const char *fmt, ...) {
    emit_w2(2, fmt);
}
''',
        "bad_syslog.c": r'''
#include <syslog.h>
void audit_c2(const char *user_msg) {
    syslog(LOG_ERR, user_msg);
}
''',
        "bad_snprintf_fmt.c": r'''
#include <stdio.h>
void fmt_c3(char *out, size_t n, const char *tmpl) {
    snprintf(out, n, tmpl);
}
''',
        "ok_literal.c": r'''
#include <stdio.h>
void show_c4(const char *msg, int flag) {
    printf("%s\n", msg);
    fprintf(stderr, flag ? "yes\n" : "no\n");
    puts(msg);
}
''',
        "ok_variadic_wrapper.c": r'''
#include <stdarg.h>
#include <stdio.h>
void logf_c5(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}
''',
        "ok_cpp_pack_wrapper.cpp": r'''
#include <cstdio>
#include <memory>
#include <string>
#include <vector>
template <typename... Args>
std::string fmtstr_c7(const std::string& format, Args... args) {
    int size = std::snprintf(nullptr, 0, format.c_str(), args...) + 1;
    std::vector<char> buf(size);
    std::snprintf(buf.data(), size, format.c_str(), args...);
    std::shared_ptr<std::string> out = std::make_shared<std::string>(buf.data());
    return *out;
}
''',
        "ok_gettext.c": r'''
#include <stdio.h>
#define _(s) gettext(s)
static const char *banner_c6 = "ready\n";
void hello_c6(const char *name) {
    printf(_("hello %s\n"), name);
    printf(banner_c6);
}
''',
    },
    "c-gets": {
        "bad_gets.c": r'''
#include <stdio.h>
void ask_d1(void) {
    char name[32];
    gets(name);
    puts(name);
}
''',
        "ok_fgets.c": r'''
#include <stdio.h>
void ask_d2(void) {
    char name[32];
    if (fgets(name, sizeof name, stdin))
        puts(name);
}
''',
    },
    "c-scanf-unbounded": {
        "bad_scanf.c": r'''
#include <stdio.h>
void ask_e1(void) {
    char name[32];
    scanf("%s", name);
}
''',
        "bad_sscanf.c": r'''
#include <stdio.h>
void parse_e2(const char *line) {
    char key[16];
    int v;
    sscanf(line, "%s %d", key, &v);
}
''',
        "ok_width.c": r'''
#include <stdio.h>
void ask_e3(const char *line) {
    char name[32];
    int n;
    scanf("%31s", name);
    scanf("%d", &n);
    sscanf(line, "%31[^:]:%d", name, &n);
}
''',
    },
    "c-strcpy-fixed": {
        "bad_strcpy.c": r'''
#include <string.h>
void copy_f1(const char *src) {
    char buf[32];
    strcpy(buf, src);
}
''',
        "bad_strcat.c": r'''
#include <string.h>
void join_f2(const char *dir, const char *file) {
    char path[64] = "/srv/";
    strcat(path, dir);
    strcat(path, file);
}
''',
        "ok_literal.c": r'''
#include <string.h>
void copy_f3(void) {
    char buf[32];
    strcpy(buf, "hello");
    strcat(buf, " world");
}
''',
        "ok_checked.c": r'''
#include <string.h>
int copy_f4(const char *src) {
    char buf[32];
    if (strlen(src) >= sizeof(buf))
        return -1;
    strcpy(buf, src);
    return 0;
}
''',
        "ok_len_var.c": r'''
#include <string.h>
int copy_f5(const char *src) {
    char buf[32];
    size_t n = strlen(src);
    if (n > 31)
        return -1;
    strcpy(buf, src);
    return 0;
}
''',
        "ok_bounded.c": r'''
#include <string.h>
void copy_f6(const char *src) {
    char buf[32];
    strncpy(buf, src, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = 0;
}
''',
        "ok_heap.c": r'''
#include <stdlib.h>
#include <string.h>
char *dup_f7(const char *src) {
    char *p = malloc(strlen(src) + 1);
    if (p)
        strcpy(p, src);
    return p;
}
''',
        "ok_smaller_array.c": r'''
#include <string.h>
void copy_f8(void) {
    char small[8] = "abc";
    char big[64];
    strcpy(big, small);
}
''',
    },
    "c-sprintf-fixed": {
        "bad_sprintf.c": r'''
#include <stdio.h>
void label_g1(const char *name) {
    char buf[48];
    sprintf(buf, "name=%s;", name);
}
''',
        "ok_numeric.c": r'''
#include <stdio.h>
void label_g2(int n, const char *name) {
    char buf[48];
    sprintf(buf, "n=%d", n);
    sprintf(buf, "%.20s", name);
    snprintf(buf, sizeof buf, "name=%s", name);
}
''',
    },
    "c-memcpy-size": {
        "bad_memcpy.c": r'''
#include <string.h>
void fill_h1(const char *src, size_t n) {
    char buf[64];
    memcpy(buf, src, n);
}
''',
        "bad_recv.c": r'''
#include <sys/socket.h>
int read_h2(int fd, int len) {
    char pkt[128];
    return recv(fd, pkt, len, 0);
}
''',
        "ok_sizeof.c": r'''
#include <string.h>
#include <sys/socket.h>
void fill_h3(int fd, const char *src) {
    char buf[64];
    memcpy(buf, src, sizeof(buf));
    memcpy(buf, src, 16);
    recv(fd, buf, sizeof buf, 0);
}
''',
        "ok_checked.c": r'''
#include <string.h>
int fill_h4(const char *src, size_t n) {
    char buf[64];
    if (n > sizeof(buf))
        return -1;
    memcpy(buf, src, n);
    return 0;
}
''',
        "ok_heap.c": r'''
#include <stdlib.h>
#include <string.h>
char *fill_h5(const char *src, size_t n) {
    char *p = malloc(n);
    if (p)
        memcpy(p, src, n);
    return p;
}
''',
    },
    "c-alloca": {
        "bad_alloca.c": r'''
#include <alloca.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv) {
    int n = atoi(argv[1]);
    char *p = alloca(n);
    memset(p, 0, 1);
    return 0;
}
''',
        "ok_const.c": r'''
#include <alloca.h>
void scratch_i2(void) {
    char *p = alloca(64);
    p[0] = 0;
}
''',
    },
    "c-vla": {
        "bad_vla.c": r'''
#include <stdlib.h>
int main(int argc, char **argv) {
    int n = atoi(argv[1]);
    char buf[n];
    buf[0] = 0;
    return buf[0];
}
''',
        "ok_fixed.c": r'''
#define ROWS 16
void grid_j2(void) {
    char buf[ROWS];
    char two[ROWS * 2];
    buf[0] = two[0] = 0;
}
''',
    },
    "c-alloc-mul": {
        "bad_mul.c": r'''
#include <stdlib.h>
int main(int argc, char **argv) {
    size_t w = strtoul(argv[1], 0, 10);
    size_t h = strtoul(argv[2], 0, 10);
    char *img = malloc(w * h);
    return img == 0;
}
''',
        "ok_checked.c": r'''
#include <stdint.h>
#include <stdlib.h>
int main(int argc, char **argv) {
    size_t w = strtoul(argv[1], 0, 10);
    size_t h = strtoul(argv[2], 0, 10);
    if (h != 0 && w > SIZE_MAX / h)
        return 1;
    char *img = malloc(w * h);
    int *row = malloc(w * sizeof(int));
    char *z = calloc(w, h);
    return img == 0 || row == 0 || z == 0;
}
''',
    },
    "c-alloc-len-mul": {
        "bad_macro_alloc.c": r'''
#include <stdlib.h>
#include <wchar.h>
#define MALLOC_Q1(ctx, n) (ctx->alloc_fn((n)))
struct ctx_q1 { void *(*alloc_fn)(size_t); };
wchar_t *copy_q1(struct ctx_q1 *ctx, const wchar_t *s) {
    size_t need = wcslen(s) + 1;
    wchar_t *r = MALLOC_Q1(ctx, need * sizeof(wchar_t));
    return r;
}
''',
        "ok_checked_alloc.c": r'''
#include <stdlib.h>
#include <stdint.h>
#include <wchar.h>
wchar_t *copy_q2(const wchar_t *s) {
    size_t need = wcslen(s) + 1;
    if (need > SIZE_MAX / sizeof(wchar_t))
        return NULL;
    return malloc(need * sizeof(wchar_t));
}
char *copy_q3(const char *s) {
    return malloc((strlen(s) + 1) * sizeof(char));
}
int main(int argc, char **argv) {
    wchar_t *w = malloc((wcslen(L"x") + argc) * sizeof(wchar_t));
    return w == 0;
}
''',
    },
    "c-archive-entry-path": {
        "bad_extract.cpp": r'''
#include <string>
#include "miniz.h"
bool unpack_r1(mz_zip_archive *zip, const std::string &out) {
    mz_uint n = mz_zip_reader_get_num_files(zip);
    for (mz_uint i = 0; i < n; i++) {
        mz_zip_archive_file_stat st;
        if (!mz_zip_reader_file_stat(zip, i, &st)) continue;
        std::string dst = out + "/" + st.m_filename;
        mz_zip_reader_extract_to_file(zip, i, dst.c_str(), 0);
    }
    return true;
}
''',
        "ok_extract_checked.cpp": r'''
#include <string>
#include <cstring>
#include "miniz.h"
bool unpack_r2(mz_zip_archive *zip, const std::string &out) {
    mz_uint n = mz_zip_reader_get_num_files(zip);
    for (mz_uint i = 0; i < n; i++) {
        mz_zip_archive_file_stat st;
        if (!mz_zip_reader_file_stat(zip, i, &st)) continue;
        if (strstr(st.m_filename, "..") || st.m_filename[0] == '/') continue;
        std::string dst = out + "/" + st.m_filename;
        mz_zip_reader_extract_to_file(zip, i, dst.c_str(), 0);
    }
    return true;
}
size_t list_r3(mz_zip_archive *zip) {
    mz_zip_archive_file_stat st;
    mz_zip_reader_file_stat(zip, 0, &st);
    return strlen(st.m_filename);
}
''',
    },
    "c-use-after-free": {
        "bad_uaf.c": r'''
#include <stdlib.h>
struct node_k1 { int len; };
void drop_k1(struct node_k1 *p) {
    free(p);
    p->len = 0;
}
''',
        "ok_reassign.c": r'''
#include <stdlib.h>
struct node_k2 { int len; };
struct node_k2 *reset_k2(struct node_k2 *p) {
    free(p);
    p = malloc(sizeof(*p));
    if (p)
        p->len = 0;
    return p;
}
void clear_k2(struct node_k2 **pp, struct node_k2 *q) {
    free(q);
    q = NULL;
    *pp = q;
}
''',
    },
    "c-double-free": {
        "bad_double.c": r'''
#include <stdlib.h>
void drop_l1(char *p, int failed) {
    free(p);
    if (failed)
        free(p);
}
''',
        "bad_delete.cpp": r'''
struct ItemL2 { int v; };
void drop_l2(ItemL2 *p) {
    delete p;
    delete p;
}
''',
        "ok_null.c": r'''
#include <stdlib.h>
void drop_l3(char *p, char *q) {
    free(p);
    p = NULL;
    free(p);
    free(q);
}
''',
    },
    "c-file": {
        "bad_fopen.c": r'''
#include <stdio.h>
int main(int argc, char **argv) {
    FILE *f = fopen(argv[1], "r");
    return f == NULL;
}
''',
        "bad_getenv_unlink.c": r'''
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
void purge_m2(void) {
    char path[512];
    snprintf(path, sizeof(path), "/var/cache/app/%s", getenv("CACHE_ID"));
    unlink(path);
}
''',
        "ok_literal.c": r'''
#include <stdio.h>
FILE *conf_m3(void) {
    return fopen("/etc/app.conf", "r");
}
''',
        "ok_no_source.c": r'''
#include <stdio.h>
FILE *open_m4(const char *path) {
    return fopen(path, "rb");
}
''',
        "ok_prefix_check.c": r'''
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv) {
    char real[PATH_MAX];
    if (realpath(argv[1], real) == NULL)
        return 1;
    if (strncmp(real, "/srv/data/", 10) != 0)
        return 1;
    FILE *f = fopen(real, "r");
    return f == NULL;
}
''',
    },
}

SHELL_FILES: dict[str, dict[str, str]] = {
    "sh-eval-input": {
        "bad_positional.sh": '#!/bin/sh\nset -e\neval "$1"\n',
        "bad_read.bash": '#!/bin/bash\nread -r -p "command: " cmd\neval "$cmd"\n',
        "bad_propagated.sh": '#!/bin/sh\nACTION="$2"\nfull="run_$ACTION"\neval $full\n',
        "bad_shebang_noext": '#!/usr/bin/env bash\neval "deploy_$1"\n',
        "ok_ssh_agent.sh": '#!/bin/sh\neval "$(ssh-agent -s)"\neval "$(pyenv init -)"\n',
        "ok_function_arg.sh": '#!/bin/sh\nrun() {\n  eval "$1"\n}\nrun "ls -l"\n',
        "ok_single_quoted.sh": "#!/bin/sh\neval 'echo $1'\n",
        "ok_getopt.sh": '#!/bin/bash\nPARSED=$(getopt -o ab: -- "$@")\neval set -- "$PARSED"\n',
        "ok_comment.sh": '#!/bin/sh\n# eval "$1" would be dangerous\necho "$1"\n',
    },
    "sh-shell-c-input": {
        "bad_bash_c.sh": '#!/bin/sh\nbash -c "ls $1"\n',
        "bad_read.sh": '#!/bin/sh\nread target\nsudo sh -c "ping -c1 $target"\n',
        "ok_passed_as_arg.sh": '#!/bin/sh\nsh -c \'ls "$1"\' -- "$1"\n',
        "ok_literal.sh": '#!/bin/sh\nbash -c "make -j4 all"\nbash ./build.sh "$1"\n',
    },
    "sh-remote-exec": {
        "bad_proc_subst.sh": "#!/bin/bash\nbash <(curl -s https://example.org/install.sh)\n",
        "bad_cmd_subst.sh": '#!/bin/sh\nsh -c "$(curl -fsSL https://example.org/install.sh)"\n',
        "ok_download_verify.sh": "#!/bin/sh\ncurl -fsSLo /tmp/i.sh https://example.org/install.sh\nsha256sum -c i.sha256\n",
    },
    "build-curl-pipe-sh": {
        "bad_pipe.zsh": "#!/bin/zsh\ncurl -fsSL https://example.org/install.sh | sh\n",
        "ok_pipe_grep.zsh": "#!/bin/zsh\ncurl -fsSL https://example.org/list.txt | grep shell\n",
    },
    "sh-rm-unquoted": {
        "bad_positional.sh": "#!/bin/sh\nrm -rf $1/build\n",
        "ok_unset_env.sh": "#!/bin/sh\nrm -rf $DESTDIR/usr/share/app\n",
        "ok_quoted.sh": '#!/bin/sh\nrm -rf "$1/build"\nrm -rf "${DESTDIR:?}/usr"\n',
        "ok_literal_var.sh": "#!/bin/sh\nBUILD=build\nrm -rf $BUILD\nrm -rf ./dist\nrm -f $1\n",
        "ok_nounset.sh": "#!/bin/sh\nset -eu\nrm -rf $DESTDIR/usr/share/app\n",
    },
    "ps-iex-input": {
        "bad_param.ps1": "param(\n  [string]$Command,\n  [int]$Retry = 3\n)\nInvoke-Expression $Command\n",
        "bad_read_host.ps1": '$name = Read-Host "name"\n$c = "Get-Item $name"\n$c | iex\n',
        "ok_literal.ps1": '$c = "Get-Date"\nInvoke-Expression $c\nWrite-Host "iex is not used here"\n',
        "ok_function_param.ps1": "function Invoke-Step {\n  param([string]$Code)\n  Write-Host $Code\n}\nInvoke-Step 'x'\n",
    },
    "ps-remote-exec": {
        "bad_downloadstring.ps1": "iex ((New-Object System.Net.WebClient).DownloadString('https://example.org/i.ps1'))\n",
        "bad_irm.ps1": "irm https://example.org/i.ps1 | iex\n",
        "ok_outfile.ps1": "Invoke-WebRequest https://example.org/a.zip -OutFile a.zip\nExpand-Archive a.zip\n",
    },
    "ps-plaintext-securestring": {
        "bad_literal.ps1": '$pw = ConvertTo-SecureString "Sup3rS3cret!x" -AsPlainText -Force\n',
        "ok_env.ps1": "$pw = ConvertTo-SecureString $env:DB_PASSWORD -AsPlainText -Force\n",
    },
    "bat-cmd-input": {
        "bad_arg.bat": '@echo off\r\ncmd /c "dir %1"\r\n',
        "bad_set_p.cmd": '@echo off\r\nset /p NAME=Name: \r\npowershell -Command "Get-Item %NAME%"\r\n',
        "ok_literal.bat": '@echo off\r\nREM cmd /c "dir %1"\r\ncmd /c "dir C:\\temp"\r\nset OUT=build\r\ncmd /c "rmdir /s /q %OUT%"\r\n',
    },
    "hardcoded-secret": {
        "bad_token.ps1": '$apiKey = "9f8a7b6c5d4e3f2a1b0c"\n',
        "bad_set.bat": "@echo off\r\nset DB_PASSWORD=Xk29fLq81mZp77aa\r\n",
        "ok_placeholder.ps1": '$password = "YOUR_PASSWORD_HERE"\n$token = $env:API_TOKEN\n',
    },
}


# ----------------------------------------------------------------------------- 합성 바이너리
def make_elf(e_type=3, stack_flags=6, relro=True, syms=("__stack_chk_fail", "__memcpy_chk", "printf"), extra=b"") -> bytes:
    """64비트 리틀엔디언 ELF. stack_flags=None 이면 GNU_STACK 없음, 7 이면 실행 가능한 스택."""
    strtab = b"\x00"
    offs = []
    for s in syms:
        offs.append(len(strtab))
        strtab += s.encode() + b"\x00"
    symtab = b"\x00" * 24 + b"".join(struct.pack("<IBBHQQ", o, 0x12, 0, 0, 0, 0) for o in offs)
    dynamic = struct.pack("<QQ", 0, 0)
    ph = [(1, 5), (2, 6)]                              # PT_LOAD, PT_DYNAMIC
    if stack_flags is not None:
        ph.append((0x6474E551, stack_flags))
    if relro:
        ph.append((0x6474E552, 4))
    phoff = 64
    sym_off = phoff + 56 * len(ph)
    str_off = sym_off + len(symtab)
    dyn_off = str_off + len(strtab)
    sh_off = dyn_off + len(dynamic)
    phdrs = b""
    for p_type, flags in ph:
        off, size = (dyn_off, len(dynamic)) if p_type == 2 else (0, sh_off)
        phdrs += struct.pack("<IIQQQQQQ", p_type, flags, off, off, off, size, size, 8)
    sh = b"\x00" * 64
    sh += struct.pack("<IIQQQQIIQQ", 0, 11, 2, 0, sym_off, len(symtab), 2, 1, 8, 24)      # .dynsym → link 2
    sh += struct.pack("<IIQQQQIIQQ", 0, 3, 2, 0, str_off, len(strtab), 0, 0, 1, 0)        # .dynstr
    ehdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr += struct.pack("<HHIQQQIHHHHHH", e_type, 62, 1, 0, phoff, sh_off, 0, 64, 56, len(ph), 64, 3, 0)
    return ehdr + phdrs + symtab + strtab + dynamic + sh + extra


def make_pe(dllchars=0, imports=("strcpy", "system"), is64=True, machine=None) -> bytes:
    step = 8 if is64 else 4
    opt_size = (112 if is64 else 96) + 16 * 8
    hdr_end = 0x40 + 4 + 20 + opt_size + 40
    raw = (hdr_end + 0x1FF) & ~0x1FF
    base = 0x1000
    # .idata: [descriptor, null descriptor] [thunks] [hint/names] [dll name]
    thunks_rva = base + 40
    names_rva = thunks_rva + step * (len(imports) + 1)
    names, name_rvas = b"", []
    for n in imports:
        name_rvas.append(names_rva + len(names))
        names += b"\x00\x00" + n.encode() + b"\x00"
    dll_rva = names_rva + len(names)
    sec = struct.pack("<IIIII", thunks_rva, 0, 0, dll_rva, thunks_rva) + b"\x00" * 20
    sec += b"".join(struct.pack("<Q" if is64 else "<I", r) for r in name_rvas) + b"\x00" * step
    sec += names + b"msvcrt.dll\x00"
    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, 0x20B if is64 else 0x10B)
    struct.pack_into("<H", opt, 70, dllchars)
    struct.pack_into("<I", opt, 108 if is64 else 92, 16)
    struct.pack_into("<II", opt, (112 if is64 else 96) + 8, base, 40)                      # import directory
    mach = machine if machine is not None else (0x8664 if is64 else 0x14C)
    coff = struct.pack("<HHIIIHH", mach, 1, 0, 0, 0, opt_size, 0x0002)
    sect = b".idata\x00\x00" + struct.pack("<IIIIIIHHI", len(sec), base, len(sec), raw, 0, 0, 0, 0, 0xC0000040)
    dos = bytearray(0x40)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    out = bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + sect
    return out + b"\x00" * (raw - len(out)) + sec


def make_macho(flags=0, syms=("_strcpy", "_gets")) -> bytes:
    strtab = b"\x00"
    offs = []
    for s in syms:
        offs.append(len(strtab))
        strtab += s.encode() + b"\x00"
    symoff = 32 + 24
    nlist = b"".join(struct.pack("<IBBHQ", o, 0x01, 0, 0, 0) for o in offs)
    stroff = symoff + len(nlist)
    hdr = b"\xcf\xfa\xed\xfe" + struct.pack("<IIIIIII", 0x01000007, 3, 2, 1, 24, flags, 0)
    return hdr + struct.pack("<IIIIII", 2, 24, symoff, len(syms), stroff, len(strtab)) + nlist + strtab


_PEM = b"-----BEGIN RSA PRIVATE KEY-----\n" + b"MIIEowIBAAKCAQEAx7Fq2n0v9TtWcZk3yB1uJ5pQ8dHsLrE4aVg6mNoPfXwKzYb\n" + \
       b"-----END RSA PRIVATE KEY-----\n"
ELF_OK = make_elf()
ELF_BAD = make_elf(e_type=2, stack_flags=None, relro=False, syms=("gets", "strcpy", "system", "printf"))


def binary_unit_tests() -> list[str]:
    errs = []

    def expect(name, res, missing=(), dangerous=(), secrets=0, none=False):
        if none:
            if res is not None:
                errs.append(f"바이너리 {name}: 아무것도 나오면 안 된다 → {res}")
            return
        if res is None:
            errs.append(f"바이너리 {name}: 결과가 있어야 한다")
            return
        text = " ".join(res["missing"])
        for m in missing:
            if m not in text:
                errs.append(f"바이너리 {name}: 누락 항목 '{m}' 이 있어야 한다 → {res['missing']}")
        for d in dangerous:
            if d not in res["dangerous"]:
                errs.append(f"바이너리 {name}: 위험 함수 '{d}' 가 있어야 한다 → {res['dangerous']}")
        if len(res["secrets"]) != secrets:
            errs.append(f"바이너리 {name}: 비밀값 {secrets}건이어야 한다 → {res['secrets']}")

    # ---- ELF: 보호 기법마다 bad / ok
    expect("elf-ok", binscan.scan_bytes(ELF_OK), none=True)
    expect("elf-bad", binscan.scan_bytes(ELF_BAD), missing=("NX", "PIE", "RELRO", "카나리", "FORTIFY"),
           dangerous=("gets", "strcpy", "system"))
    expect("elf-nx-bad", binscan.scan_bytes(make_elf(stack_flags=7)), missing=("NX",))
    expect("elf-pie-bad", binscan.scan_bytes(make_elf(e_type=2)), missing=("PIE",))
    expect("elf-relro-bad", binscan.scan_bytes(make_elf(relro=False)), missing=("RELRO",))
    expect("elf-canary-bad", binscan.scan_bytes(make_elf(syms=("__memcpy_chk", "memcpy", "read"))), missing=("카나리",))
    expect("elf-fortify-bad", binscan.scan_bytes(make_elf(syms=("__stack_chk_fail", "memcpy"))), missing=("FORTIFY",))
    expect("elf-setuid-shell-bad", binscan.scan_bytes(make_elf(syms=("__stack_chk_fail", "__memcpy_chk", "setuid", "system"))), missing=("셸을 부름",))
    expect("elf-chroot-bad", binscan.scan_bytes(make_elf(syms=("__stack_chk_fail", "__memcpy_chk", "chroot", "printf"))), missing=("chroot",))
    ok_chroot = binscan.scan_bytes(make_elf(syms=("__stack_chk_fail", "__memcpy_chk", "chroot", "chdir", "setuid")))
    assert not ok_chroot or not any("chroot" in m or "셸" in m for m in ok_chroot["missing"]), ok_chroot
    expect("elf-import-bad", binscan.scan_bytes(make_elf(syms=("__stack_chk_fail", "__strcpy_chk", "popen", "execve"))),
           dangerous=("popen", "execve"))
    expect("elf-import-ok(fgets≠gets)", binscan.scan_bytes(make_elf(syms=("__stack_chk_fail", "__fgets_chk", "fgets", "strncpy"))),
           none=True)
    expect("elf-secret-bad", binscan.scan_bytes(make_elf(extra=b"\x00cfg\x00" + _PEM)), secrets=1)
    expect("elf-secret-ok(머리글 상수만)", binscan.scan_bytes(make_elf(extra=b"\x00-----BEGIN RSA PRIVATE KEY-----\x00PEM\x00")),
           none=True)
    expect("elf-aws-bad", binscan.scan_bytes(make_elf(extra=b"\x00key=AKIAIOSFODNN7ABCDEFG\x00")), secrets=1)
    expect("elf-aws-ok(문서 예시)", binscan.scan_bytes(make_elf(extra=b"\x00key=AKIAIOSFODNN7EXAMPLE\x00")), none=True)
    obj = bytearray(ELF_BAD)
    struct.pack_into("<H", obj, 16, 1)                 # ET_REL: 링크 전 오브젝트는 보호 기법/ import 를 보지 않는다
    expect("elf-object-ok", binscan.scan_bytes(bytes(obj)), none=True)
    # ---- PE
    full = 0x0020 | 0x0040 | 0x0100 | 0x4000
    expect("pe-ok", binscan.scan_bytes(make_pe(full, imports=("ExitProcess", "strncpy"))), none=True)
    expect("pe-bad", binscan.scan_bytes(make_pe(0)), missing=("ASLR", "NX", "CFG"), dangerous=("strcpy", "system"))
    expect("pe-aslr-bad", binscan.scan_bytes(make_pe(full & ~0x0040, imports=("ExitProcess",))), missing=("ASLR",))
    expect("pe-nx-bad", binscan.scan_bytes(make_pe(full & ~0x0100, imports=("ExitProcess",))), missing=("NX",))
    expect("pe-cfg-bad", binscan.scan_bytes(make_pe(full & ~0x4000, imports=("ExitProcess",))), missing=("CFG",))
    expect("pe-highentropy-bad", binscan.scan_bytes(make_pe(full & ~0x0020, imports=("ExitProcess",))), missing=("HIGH_ENTROPY_VA",))
    expect("pe32-safeseh-bad", binscan.scan_bytes(make_pe(0x0040 | 0x0100 | 0x4000, imports=("ExitProcess",), is64=False)),
           missing=("SafeSEH",))
    expect("pe32-safeseh-ok(NO_SEH)", binscan.scan_bytes(make_pe(0x0040 | 0x0100 | 0x4000 | 0x0400, imports=("ExitProcess",),
                                                                 is64=False)), none=True)
    expect("pe-import-bad", binscan.scan_bytes(make_pe(full, imports=("WinExec", "lstrcpyA", "CreateFileW"))),
           dangerous=("WinExec", "lstrcpyA"))
    # ---- Mach-O
    expect("macho-ok", binscan.scan_bytes(make_macho(0x200000, syms=("___stack_chk_fail", "_memcpy", "_printf"))), none=True)
    expect("macho-bad", binscan.scan_bytes(make_macho(0)), missing=("PIE", "카나리"), dangerous=("strcpy", "gets"))
    expect("macho-stackexec-bad", binscan.scan_bytes(make_macho(0x200000 | 0x20000, syms=("___stack_chk_fail", "_printf"))),
           missing=("NX",))
    # ---- 잘린/깨진 파일: 예외 없이 끝나야 한다 (scan_bytes 가 삼키는 것에 기대지 않고 해석기를 직접 부른다)
    rnd = random.Random(7)
    samples = [ELF_BAD, make_pe(0), make_pe(0, is64=False), make_macho(0), ELF_OK + _PEM]
    for data in samples:
        for cut in list(range(0, min(len(data), 400), 3)) + [len(data) - 1]:
            try:
                binscan.scan_bytes(data[:cut])
            except Exception as e:  # noqa: BLE001
                errs.append(f"바이너리: 잘린 파일({cut}바이트)에서 예외 {type(e).__name__}: {e}")
                break
        for _ in range(300):
            b = bytearray(data)
            for _k in range(rnd.randint(1, 12)):
                b[rnd.randrange(8, len(b))] = rnd.randrange(256)
            try:
                binscan.scan_bytes(bytes(b))
                fn = {"elf": binscan._elf, "pe": binscan._pe, "macho": binscan._macho}[binscan.kind_of(bytes(b[:8]))]
                try:
                    fn(bytes(b))
                except (ValueError, struct.error):
                    pass                               # 범위 검사에 걸린 것 (scan_bytes 가 None 으로 바꾼다)
            except Exception as e:  # noqa: BLE001
                errs.append(f"바이너리: 깨진 파일에서 예외 {type(e).__name__}: {e}")
                break
    if binscan.kind_of(b"\xca\xfe\xba\xbe\x00\x00\x00\x34") != "":
        errs.append("바이너리: Java .class (CAFEBABE, 버전 52) 를 Mach-O 로 보면 안 된다")
    return errs


def redos_checks() -> list[str]:
    """새로 추가한 정규식은 모두 ReDoS 판정이 SAFE 여야 한다"""
    errs = []
    pats: list[tuple[str, str]] = []
    for mod in (extract_native, shscan, binscan):
        for name, v in vars(mod).items():
            if isinstance(v, re.Pattern):
                p = v.pattern.decode("latin-1") if isinstance(v.pattern, bytes) else v.pattern
                pats.append((f"{mod.__name__.split('.')[-1]}.{name}", p))
    for i, part in enumerate(extract_native.C_SRC_PARTS):   # 합친 식은 분석기 한도를 넘어 조각별로 확인
        pats.append((f"extract_native.C_SRC_PARTS[{i}]", part))
    for r in S._R:
        if r["fam"] == "c":
            for k in ("code", "nocode", "ctx", "recv", "if_file", "unless_file"):
                if r.get(k) and r[k] not in ("", "new"):
                    pats.append((f"sinks.{r['id']}.{k}", r[k]))
    for s in S.SANITIZERS:
        if s["fam"] == "c" and s.get("recv"):
            pats.append((f"sinks.{s['id']}.recv", s["recv"]))
    for name, p in pats:
        flags = ""
        m = re.match(r"^\(\?([a-z]+)\)", p)
        if m:
            flags, p = m.group(1), p[m.end():]
        kind = redos.analyze(p, flags)["kind"]
        if kind != "SAFE":
            errs.append(f"ReDoS: {name} 이 {kind} — {p[:80]}")
    return errs


def _is_bad(rel: str) -> bool:
    return rel.rsplit("/", 1)[-1].startswith("bad_")


def run_pipeline() -> list[str]:
    errs = []
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        root, out = Path(td) / "src", Path(td) / "out"
        for group in (C_FILES, SHELL_FILES):
            for rule, files in group.items():
                for rel, body in files.items():
                    p = root / "grp" / rule / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes(body.lstrip("\n").encode("utf-8"))
        bins = {
            "binary-hardening/bin/bad_app": ELF_BAD,                      # 확장자 없는 ELF, 빌드 산출물 폴더
            "binary-hardening/bad_tool.exe": make_pe(0),
            "binary-hardening/bad_key.so": make_elf(extra=b"\x00" + _PEM),
            "binary-hardening/ok_app": ELF_OK,
            "binary-hardening/ok_tool.dll": make_pe(0x0020 | 0x0040 | 0x0100 | 0x4000, imports=("ExitProcess",)),
            "binary-hardening/ok_truncated.so": ELF_BAD[:70],
            "binary-hardening/ok_text.bin": b"MZ this is not a PE file at all\n" * 4,
            "binary-hardening/node_modules/pkg/ok_addon.node": ELF_BAD,   # 의존성 폴더는 보지 않는다
            "binary-hardening/tests/fixtures/ok_sample.exe": make_pe(0),  # 테스트 픽스처도 보지 않는다
        }
        for rel, data in bins.items():
            p = root / "grp" / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        analyze(root, out, workers=1)
        findings = json.loads((out / "findings.json").read_text(encoding="utf-8"))
        cands = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
        if isinstance(cands, dict):
            cands = cands.get("candidates") or []
        f_rules, f_any, c_rules, c_any = set(), {}, set(), {}
        for f in findings:
            s = f["sink"]
            path = (s["repo"] + "/" + s["file"]).replace("\\", "/")
            if f.get("verdict") != "SANITIZED":
                f_rules.add((s["rule"], path))
                f_any.setdefault(path, []).append(s["rule"])
        for c in cands:
            path = (c["repo"] + "/" + c["file"]).replace("\\", "/")
            c_rules.add(((c.get("facts") or {}).get("rule"), path))
            c_any.setdefault(path, []).append((c.get("facts") or {}).get("rule") or c.get("cat"))
        for group, kind in ((C_FILES, "c"), (SHELL_FILES, "sh")):
            for rule, files in group.items():
                for rel in files:
                    suffix = rule + "/" + rel
                    got_f = any(r == rule and p.endswith(suffix) for r, p in f_rules)
                    got_c = any(r == rule and p.endswith(suffix) for r, p in c_rules)
                    if _is_bad(rel):
                        if kind == "c" and not got_f:
                            errs.append(f"미탐: {rule} 이 {rel} 의 findings 에 나와야 한다 (나온 것: "
                                        f"{[v for p, v in f_any.items() if p.endswith(suffix)]})")
                        if not got_c:
                            errs.append(f"미탐: {rule} 이 {rel} 의 후보에 나와야 한다 (나온 것: "
                                        f"{[v for p, v in c_any.items() if p.endswith(suffix)]})")
                    else:
                        extra = [v for p, v in f_any.items() if p.endswith(suffix)] + \
                                [v for p, v in c_any.items() if p.endswith(suffix)]
                        if extra:
                            errs.append(f"오탐: {rule}/{rel} 에서는 아무것도 나오면 안 된다 → {extra}")
        for rel in bins:
            n = [c for c in cands if (c["repo"] + "/" + c["file"]).replace("\\", "/").endswith(rel)]
            if _is_bad(rel) and (len(n) != 1 or n[0]["cat"] != "BINARY"):
                errs.append(f"바이너리: {rel} 에서 요약 후보가 정확히 1건 나와야 한다 → {len(n)}건")
            if not _is_bad(rel) and n:
                errs.append(f"바이너리 오탐: {rel} 에서는 아무것도 나오면 안 된다 → {[c['title'] for c in n]}")
        # main(argc, argv) 는 진입점: 호출자 없음이 아니라 진입점 도달로 판정
        v = [f["verdict"] for f in findings if f["sink"]["file"].endswith("c-system/bad_main_argv.c")]
        if v and v[0] == "NO_CALLER":
            errs.append("main(argc, argv) 가 진입점으로 잡히지 않았다 (NO_CALLER)")
        # 호출자 없는 라이브러리 함수: 파라미터가 sink 로 가면 NO_CALLER 로 남는다
        v = [f["verdict"] for f in findings if f["sink"]["file"].endswith("c-system/bad_param_snprintf.c")]
        if v and v[0] != "NO_CALLER":
            errs.append(f"호출자 없는 함수의 파라미터 흐름은 NO_CALLER 여야 한다 → {v[0]}")
    return errs


def main() -> int:
    errs = redos_checks() + binary_unit_tests() + run_pipeline()
    n = sum(len(v) for v in C_FILES.values()) + sum(len(v) for v in SHELL_FILES.values()) + 9 + 27
    if errs:
        print(f"FAIL {len(errs)}/{n}")
        for e in errs:
            print("  " + e)
        return 1
    print(f"OK C/C++·셸·바이너리 {n}건")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
