"""바이너리 점검 (ELF / PE / Mach-O). 표준 라이브러리(struct)만 쓰고, 아무것도 실행하지 않는다.

바이너리 하나에서 요약 한 건만 만든다 (눈에 띄는 것이 없으면 None):
  - 보호 기법 누락   ELF: NX, PIE, RELRO, 스택 카나리(__stack_chk_fail), FORTIFY_SOURCE
                    PE : ASLR(DYNAMICBASE), NX, CFG(GUARD_CF), SafeSEH(32비트), HIGH_ENTROPY_VA(64비트)
                    Mach-O: PIE, 스택 실행 허용, 스택 카나리
  - 위험 함수 import  gets, strcpy, strcat, sprintf, vsprintf, system, popen, exec* …
  - 내장 비밀값       개인키 PEM 블록, AWS 액세스 키 등 형식이 뚜렷한 것만

잘린/깨진 파일에서도 예외를 내지 않는다: 모든 위치를 범위 검사하고, 그래도 생기는 예외는 호출부가 삼킨다.
"""
from __future__ import annotations

import re
import struct
from pathlib import Path

MAX_BYTES = 64 * 1024 * 1024
BIN_EXT = {".so", ".dll", ".exe", ".dylib", ".elf", ".bin", ".o", ".ko", ".sys", ".out", ".node", ".pyd", ".ocx", ".scr",
           ".efi", ".axf", ".cpl", ".drv", ".bundle"}
_SKIP_PARTS = frozenset(("node_modules", "vendor", ".git", "test", "tests", "testdata", "test_data", "fixtures", "fixture",
                         "__tests__", "spec", "specs", "third_party", "thirdparty", "site-packages"))

_DANGEROUS = frozenset((
    "gets", "strcpy", "stpcpy", "strcat", "sprintf", "vsprintf", "wcscpy", "wcscat", "system", "popen", "execl", "execlp",
    "execle", "execv", "execvp", "execve", "execvpe", "mktemp", "tmpnam", "tempnam", "getwd",
    "_wsystem", "_popen", "_wpopen", "WinExec", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW",
    "lstrcpyA", "lstrcpyW", "lstrcatA", "lstrcatW", "_execl", "_execlp", "_execv", "_execvp", "_spawnl", "_spawnlp",
    "_spawnv", "_spawnvp", "_mktemp", "_tempnam"))
# 카나리/FORTIFY 판단의 전제: 버퍼를 다루는 함수를 쓰는 바이너리여야 '없다' 가 의미가 있다
_BUFFER_FN = frozenset(("strcpy", "strcat", "sprintf", "vsprintf", "memcpy", "memmove", "strncpy", "strncat", "snprintf",
                        "vsnprintf", "gets", "fgets", "read", "recv", "fread", "stpcpy", "memset"))
_CANARY = ("__stack_chk_fail", "__stack_chk_guard", "__stack_smash_handler", "__intel_security_cookie")

# 내장 비밀값 (형식이 뚜렷한 것만)
_PEM_HEADERS = (b"-----BEGIN RSA PRIVATE KEY-----", b"-----BEGIN EC PRIVATE KEY-----", b"-----BEGIN DSA PRIVATE KEY-----",
                b"-----BEGIN OPENSSH PRIVATE KEY-----", b"-----BEGIN PRIVATE KEY-----", b"-----BEGIN PGP PRIVATE KEY BLOCK-----")
_AWS_KEY = re.compile(rb"(?<![A-Za-z0-9])AKIA[A-Z2-7]{16}(?![A-Za-z0-9])")
_GH_TOKEN = re.compile(rb"(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{36}(?![A-Za-z0-9])")
_GOOGLE_KEY = re.compile(rb"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])")
_B64 = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")


def kind_of(head: bytes) -> str:
    """파일 앞부분으로 형식을 판별: 'elf' | 'pe' | 'macho' | ''"""
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:2] == b"MZ":
        return "pe"
    m = head[:4]
    if m in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        return "macho"
    if m == b"\xca\xfe\xba\xbe" and len(head) >= 8 and struct.unpack(">I", head[4:8])[0] < 45:
        return "macho"                                # fat 바이너리 (같은 매직의 Java .class 는 버전이 45 이상)
    return ""


def skip_path(rel: str) -> bool:
    return any(p.lower() in _SKIP_PARTS for p in rel.replace("\\", "/").split("/")[:-1])


def candidate_name(name: str) -> bool:
    """확장자로 바이너리 후보인가 (확장자 없는 파일은 호출부가 매직으로 확인)"""
    low = name.lower()
    suf = Path(low).suffix
    return suf in BIN_EXT or ".so." in low


class _R:
    """범위 검사를 하는 읽기 도우미. 범위를 벗어나면 ValueError."""

    def __init__(self, data: bytes, little: bool = True):
        self.d, self.e = data, "<" if little else ">"

    def u(self, off: int, size: int) -> int:
        if off < 0 or off + size > len(self.d):
            raise ValueError("out of range")
        return struct.unpack_from(self.e + {1: "B", 2: "H", 4: "I", 8: "Q"}[size], self.d, off)[0]

    def cstr(self, off: int, limit: int = 256) -> str:
        if off < 0 or off >= len(self.d):
            raise ValueError("out of range")
        end = self.d.find(b"\x00", off, off + limit)
        if end < 0:
            end = min(len(self.d), off + limit)
        return self.d[off:end].decode("latin-1")


# ----------------------------------------------------------------------------- ELF
def _elf(data: bytes) -> dict | None:
    if len(data) < 52:
        return None
    is64 = data[4] == 2
    r = _R(data, little=data[5] != 2)
    e_type, e_machine = r.u(16, 2), r.u(18, 2)
    if is64:
        e_phoff, e_shoff = r.u(32, 8), r.u(40, 8)
        e_phentsize, e_phnum, e_shentsize, e_shnum = r.u(54, 2), r.u(56, 2), r.u(58, 2), r.u(60, 2)
    else:
        e_phoff, e_shoff = r.u(28, 4), r.u(32, 4)
        e_phentsize, e_phnum, e_shentsize, e_shnum = r.u(42, 2), r.u(44, 2), r.u(46, 2), r.u(48, 2)
    arch = {3: "x86", 62: "x86-64", 40: "ARM", 183: "AArch64", 8: "MIPS", 243: "RISC-V", 20: "PowerPC", 21: "PowerPC64"}.get(
        e_machine, f"machine {e_machine}")
    kind = {1: "오브젝트", 2: "실행 파일", 3: "공유 객체/PIE", 4: "코어"}.get(e_type, "ELF")
    if e_type == 4:
        return None
    gnu_stack = None
    relro = interp = False
    dyn = None
    loads = []
    for i in range(min(e_phnum, 256)):
        o = e_phoff + i * e_phentsize
        p_type = r.u(o, 4)
        if is64:
            p_flags, p_offset, p_vaddr, p_filesz = r.u(o + 4, 4), r.u(o + 8, 8), r.u(o + 16, 8), r.u(o + 32, 8)
        else:
            p_offset, p_vaddr, p_filesz, p_flags = r.u(o + 4, 4), r.u(o + 8, 4), r.u(o + 16, 4), r.u(o + 24, 4)
        if p_type == 0x6474E551:
            gnu_stack = p_flags
        elif p_type == 0x6474E552:
            relro = True
        elif p_type == 3:
            interp = True
        elif p_type == 2:
            dyn = (p_offset, p_filesz)
        elif p_type == 1:
            loads.append((p_vaddr, p_offset, p_filesz))

    def v2o(va: int) -> int:
        for vaddr, off, fsz in loads:
            if vaddr <= va < vaddr + fsz:
                return off + (va - vaddr)
        raise ValueError("unmapped")

    # 동적 심볼: 섹션 헤더(SHT_DYNSYM) → 없으면 PT_DYNAMIC 의 DT_SYMTAB/DT_STRTAB
    undefined, defined = set(), set()
    symsz = 24 if is64 else 16

    def read_syms(symoff: int, count: int, stroff: int, strsz: int) -> None:
        for k in range(1, min(count, 100_000)):
            so = symoff + k * symsz
            if so + symsz > len(data):
                break
            st_name = r.u(so, 4)
            shndx = r.u(so + 6, 2) if is64 else r.u(so + 14, 2)
            if st_name == 0 or st_name >= strsz:
                continue
            nm = r.cstr(stroff + st_name).split("@")[0]
            (undefined if shndx == 0 else defined).add(nm)

    got_syms = False
    for i in range(min(e_shnum, 4096)):
        o = e_shoff + i * e_shentsize
        if o + (64 if is64 else 40) > len(data):
            break
        sh_type = r.u(o + 4, 4)
        if sh_type not in (11, 2):                    # DYNSYM / SYMTAB
            continue
        if is64:
            sh_offset, sh_size, sh_link = r.u(o + 24, 8), r.u(o + 32, 8), r.u(o + 40, 4)
        else:
            sh_offset, sh_size, sh_link = r.u(o + 16, 4), r.u(o + 20, 4), r.u(o + 24, 4)
        lo = e_shoff + sh_link * e_shentsize
        if sh_link >= e_shnum or lo + (64 if is64 else 40) > len(data):
            continue
        stroff, strsz = (r.u(lo + 24, 8), r.u(lo + 32, 8)) if is64 else (r.u(lo + 16, 4), r.u(lo + 20, 4))
        read_syms(sh_offset, sh_size // symsz, stroff, strsz)
        got_syms = True
    bind_now = False
    if dyn is not None:
        doff, dsz = dyn
        ent = 16 if is64 else 8
        d_symtab = d_strtab = d_strsz = None
        d_rpaths = []
        for k in range(min(dsz // ent, 4096)):
            o = doff + k * ent
            if o + ent > len(data):
                break
            tag, val = (r.u(o, 8), r.u(o + 8, 8)) if is64 else (r.u(o, 4), r.u(o + 4, 4))
            if tag == 0:
                break
            if tag == 24 or (tag == 30 and val & 8) or (tag == 0x6FFFFFFB and val & 1):
                bind_now = True
            elif tag == 6:
                d_symtab = val
            elif tag == 5:
                d_strtab = val
            elif tag == 10:
                d_strsz = val
            elif tag in (15, 29):                     # DT_RPATH / DT_RUNPATH
                d_rpaths.append(val)
        if not got_syms and d_symtab is not None and d_strtab is not None and d_strsz:
            try:
                so, sto = v2o(d_symtab), v2o(d_strtab)
                if so < sto:                          # 흔한 배치: 심볼 표 바로 뒤에 문자열 표
                    read_syms(so, (sto - so) // symsz, sto, d_strsz)
                    got_syms = True
            except ValueError:
                pass
    # 라이브러리 검색 경로가 상대 경로이거나 누구나 쓸 수 있는 곳이면 그 자리에 놓인 라이브러리가 로드된다 (checksec 의 RPATH/RUNPATH)
    bad_rpath = []
    if dyn is not None and d_rpaths and d_strtab is not None:
        try:
            base = v2o(d_strtab)
            for off in d_rpaths[:4]:
                st = base + off
                if 0 <= st < len(data):
                    end = data.find(b"\x00", st, st + 1024)
                    txt = data[st:end if end >= 0 else st + 1024].decode("latin-1")
                    for part in txt.split(":"):
                        if part == "" or part == "." or part.startswith(("./", "../", "/tmp", "/var/tmp", "/dev/shm", "/home/")) or \
                                (not part.startswith(("/", "$ORIGIN", "${ORIGIN}"))):
                            bad_rpath.append(part or "(빈 항목=현재 폴더)")
        except ValueError:
            pass
    missing = []
    linked = e_type in (2, 3) and e_phnum > 0
    if linked:
        if gnu_stack is None:
            missing.append("NX (GNU_STACK 없음 → 스택 실행 가능)")
        elif gnu_stack & 1:
            missing.append("NX (실행 가능한 스택)")
        if e_type == 2:
            missing.append("PIE (고정 주소 실행 파일 → ASLR 효과 없음)")
        if not relro and (dyn is not None):
            missing.append("RELRO (GOT 덮어쓰기 가능)")
        has_canary = any(c in undefined or c in defined for c in _CANARY) or b"__stack_chk_fail" in data
        buf_used = sorted((undefined | defined) & _BUFFER_FN)
        if got_syms and undefined and not has_canary and buf_used:
            missing.append("스택 카나리 (__stack_chk_fail 참조 없음)")
        fort = any(n.startswith("__") and n.endswith("_chk") for n in undefined)
        if got_syms and not fort and undefined & {"strcpy", "strcat", "sprintf", "vsprintf", "memcpy", "gets", "stpcpy"}:
            missing.append("FORTIFY_SOURCE (__*_chk 함수 없음)")
    # 링크 전 오브젝트(.o/.ko)는 보호 기법·import 를 판단할 단계가 아니다 → 내장 비밀값만 본다
    if linked and bad_rpath:
        missing.append("안전한 라이브러리 검색 경로 (RPATH/RUNPATH 에 상대·임시 경로: " + ", ".join(sorted(set(bad_rpath))[:3]) + ")")
    if linked and got_syms:
        # 임포트 조합 (cwe_checker 의 기호 목록 기반 점검 중 순서 정보 없이도 의미가 있는 것만)
        if undefined & {"setuid", "seteuid", "setreuid", "setresuid", "setgid", "setegid"} and undefined & {"system", "popen"}:
            missing.append("권한을 바꾸는 프로그램이 셸을 부름 (setuid 계열 + system/popen → PATH·환경변수로 권한 상승, CWE-426)")
        if "chroot" in undefined and "chdir" not in undefined and "fchdir" not in undefined:
            missing.append("chroot 뒤 chdir 없음 (작업 폴더가 감옥 밖에 남아 탈출 가능, CWE-243)")
    dangerous = sorted(undefined & _DANGEROUS) if linked else []
    del bind_now, interp
    return {"format": "ELF", "arch": arch, "kind": kind, "missing": missing, "dangerous": dangerous}


# ----------------------------------------------------------------------------- PE
def _pe(data: bytes) -> dict | None:
    r = _R(data)
    if len(data) < 0x40:
        return None
    pe = r.u(0x3C, 4)
    if pe + 24 > len(data) or data[pe:pe + 4] != b"PE\x00\x00":
        return None
    machine, nsec, optsz, chars = r.u(pe + 4, 2), r.u(pe + 6, 2), r.u(pe + 20, 2), r.u(pe + 22, 2)
    opt = pe + 24
    magic = r.u(opt, 2)
    if magic not in (0x10B, 0x20B):
        return None
    is64 = magic == 0x20B
    dllchars = r.u(opt + 70, 2)
    ndirs = r.u(opt + (108 if is64 else 92), 4)
    dirs = opt + (112 if is64 else 96)

    def ddir(i: int):
        if i >= min(ndirs, 16) or dirs + i * 8 + 8 > len(data):
            return 0, 0
        return r.u(dirs + i * 8, 4), r.u(dirs + i * 8 + 4, 4)

    secs = []
    so = opt + optsz
    for i in range(min(nsec, 96)):
        o = so + i * 40
        if o + 40 > len(data):
            break
        vsize, vaddr, rsize, raw = r.u(o + 8, 4), r.u(o + 12, 4), r.u(o + 16, 4), r.u(o + 20, 4)
        secs.append((vaddr, max(vsize, rsize), raw, rsize))

    def rva(a: int) -> int:
        for vaddr, vsz, raw, rsz in secs:
            if vaddr <= a < vaddr + vsz and a - vaddr < rsz:
                return raw + (a - vaddr)
        raise ValueError("unmapped rva")

    arch = {0x14C: "x86", 0x8664: "x86-64", 0x1C0: "ARM", 0x1C4: "ARMv7", 0xAA64: "ARM64"}.get(machine, f"machine {machine:#x}")
    is_dll = bool(chars & 0x2000)
    dotnet = ddir(14)[0] != 0
    missing = []
    if not dllchars & 0x0040:
        missing.append("ASLR (DYNAMICBASE 꺼짐)")
    elif is64 and not dllchars & 0x0020 and not dotnet:
        missing.append("HIGH_ENTROPY_VA (64비트 ASLR 엔트로피 낮음)")
    if not dllchars & 0x0100:
        missing.append("NX (NXCOMPAT 꺼짐 → DEP 미적용)")
    if not dotnet:
        if not dllchars & 0x4000:
            missing.append("CFG (GUARD_CF 꺼짐)")
        if not is64 and machine == 0x14C and not dllchars & 0x0400:
            safeseh = False
            lc_rva, lc_size = ddir(10)
            if lc_rva and lc_size >= 72:
                try:
                    lo = rva(lc_rva)
                    safeseh = r.u(lo, 4) >= 72 and r.u(lo + 64, 4) != 0 and r.u(lo + 68, 4) != 0
                except ValueError:
                    safeseh = False
            if not safeseh:
                missing.append("SafeSEH (SEH 처리기 표 없음)")
    imports = set()
    imp_rva, _imp_size = ddir(1)
    if imp_rva:
        try:
            io = rva(imp_rva)
            total = 0
            for k in range(2048):
                d = io + k * 20
                if d + 20 > len(data):
                    break
                oft, name_rva, ft = r.u(d, 4), r.u(d + 12, 4), r.u(d + 16, 4)
                if not name_rva and not ft:
                    break
                try:
                    to = rva(oft or ft)
                except ValueError:
                    continue
                step = 8 if is64 else 4
                while total < 65536 and to + step <= len(data):
                    total += 1
                    v = r.u(to, step)
                    to += step
                    if v == 0:
                        break
                    if v >> (63 if is64 else 31):
                        continue                      # 서수 import
                    try:
                        imports.add(r.cstr(rva(v & 0x7FFFFFFF) + 2))
                    except ValueError:
                        break
        except ValueError:
            pass
    return {"format": "PE", "arch": arch, "kind": ".NET 어셈블리" if dotnet else ("DLL" if is_dll else "실행 파일"),
            "missing": missing, "dangerous": sorted(imports & _DANGEROUS)}


# ----------------------------------------------------------------------------- Mach-O
def _macho(data: bytes, depth: int = 0) -> dict | None:
    if len(data) < 28:
        return None
    m = data[:4]
    if m == b"\xca\xfe\xba\xbe":
        if depth:
            return None
        r = _R(data, little=False)
        n = r.u(4, 4)
        for i in range(min(n, 8)):
            off, size = r.u(8 + i * 20 + 8, 4), r.u(8 + i * 20 + 12, 4)
            if 0 < off < len(data) and off + size <= len(data):
                return _macho(data[off:off + size], depth + 1)      # 첫 번째 아키텍처만
        return None
    little = m in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")
    is64 = m in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")
    r = _R(data, little)
    cputype, filetype, ncmds, flags = r.u(4, 4), r.u(12, 4), r.u(16, 4), r.u(24, 4)
    arch = {7: "x86", 0x01000007: "x86-64", 12: "ARM", 0x0100000C: "ARM64"}.get(cputype, f"cpu {cputype:#x}")
    kind = {1: "오브젝트", 2: "실행 파일", 6: "동적 라이브러리", 8: "번들"}.get(filetype, "Mach-O")
    off = 32 if is64 else 28
    undefined = set()
    for _ in range(min(ncmds, 2048)):
        if off + 8 > len(data):
            break
        cmd, size = r.u(off, 4), r.u(off + 4, 4)
        if size < 8:
            break
        if cmd == 2 and off + 24 <= len(data):        # LC_SYMTAB
            symoff, nsyms, stroff, strsize = r.u(off + 8, 4), r.u(off + 12, 4), r.u(off + 16, 4), r.u(off + 20, 4)
            ent = 16 if is64 else 12
            for k in range(min(nsyms, 200_000)):
                so = symoff + k * ent
                if so + ent > len(data):
                    break
                strx, n_type = r.u(so, 4), r.u(so + 4, 1)
                if n_type & 0xE0 or (n_type & 0x0E) != 0 or not n_type & 1 or strx == 0 or strx >= strsize:
                    continue                          # 디버그 심볼 / 정의된 심볼 / 지역 심볼
                nm = r.cstr(stroff + strx)
                undefined.add(nm[1:] if nm.startswith("_") else nm)
        off += size
    missing = []
    if filetype == 2 and not flags & 0x200000:
        missing.append("PIE (MH_PIE 꺼짐 → ASLR 효과 없음)")
    if flags & 0x20000:
        missing.append("NX (MH_ALLOW_STACK_EXECUTION: 스택 실행 허용)")
    if filetype in (2, 6, 8) and undefined and undefined & _BUFFER_FN and \
            not ({"__stack_chk_fail", "__stack_chk_guard"} & undefined) and b"___stack_chk_fail" not in data:
        missing.append("스택 카나리 (___stack_chk_fail 참조 없음)")
    return {"format": "Mach-O", "arch": arch, "kind": kind, "missing": missing,
            "dangerous": sorted(undefined & _DANGEROUS) if filetype != 1 else []}


# ----------------------------------------------------------------------------- 내장 비밀값
def _secrets(data: bytes) -> list[str]:
    out = []
    for h in _PEM_HEADERS:
        i = data.find(h)
        while i >= 0 and len(out) < 5:
            j = i + len(h)
            while j < len(data) and j < i + len(h) + 4 and data[j] in b"\r\n\\n":
                j += 1
            run = 0
            while j + run < len(data) and run < 64 and data[j + run] in _B64:
                run += 1
            if run >= 40:                             # 머리글 뒤에 실제 base64 본문이 이어질 때만 (파서의 문자열 상수 제외)
                out.append(f"{h.decode()[11:-5]} @0x{i:x}")
                break
            i = data.find(h, i + 1)
    for label, rx in (("AWS 액세스 키", _AWS_KEY), ("GitHub 토큰", _GH_TOKEN), ("Google API 키", _GOOGLE_KEY)):
        for m in rx.finditer(data):
            v = m.group(0).decode("latin-1")
            if "EXAMPLE" in v:
                continue
            if label == "AWS 액세스 키" and not any(ch.isdigit() for ch in v[4:]):
                continue                              # 대문자 단어열이 우연히 맞은 경우
            out.append(f"{label} {v[:8]}… @0x{m.start():x}")
            break
    return out


def scan_bytes(data: bytes) -> dict | None:
    """바이너리 내용 → {"format", "arch", "kind", "missing", "dangerous", "secrets"} (눈에 띄는 것이 없거나 해석 실패면 None)"""
    try:
        k = kind_of(data[:8])
        if not k:
            return None
        res = {"elf": _elf, "pe": _pe, "macho": _macho}[k](data)
        if res is None:
            return None
        res["secrets"] = _secrets(data)
    except Exception:  # noqa: BLE001 - 잘린/깨진 바이너리
        return None
    if not (res["missing"] or res["dangerous"] or res["secrets"]):
        return None
    return res


_ABI_DIRS = frozenset(("arm64-v8a", "armeabi-v7a", "armeabi", "x86", "x86_64", "mips", "mips64", "riscv64"))


def scan_repo(repo: str, repo_dir: Path, limit: int = 30) -> tuple[list[dict], int]:
    """레포 안의 바이너리를 찾아 요약을 만든다 → (요약 목록, 상한 때문에 뺀 개수).
    소스 순회와 달리 빌드 산출물 폴더(bin/, build/, dist/ …)도 본다. node_modules·vendor·.git·테스트 픽스처는 제외."""
    from ..common import walk
    out, over = [], 0
    abi_seen: set[str] = set()
    try:
        for dirpath, dirnames, filenames in walk(repo_dir):
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in _SKIP_PARTS and not d.startswith(".")
                                 and d not in ("__pycache__", "venv", "bower_components", "__MACOSX"))
            for name in sorted(filenames):
                if "." in name and not candidate_name(name):
                    continue
                p = Path(dirpath) / name
                try:
                    rel = p.relative_to(repo_dir).as_posix()
                except ValueError:
                    continue
                # 같은 라이브러리를 CPU 종류별로 넣어 둔 사본(lib/arm64-v8a/x.so, lib/armeabi-v7a/x.so)은 처음 것만 본다
                segs = rel.split("/")
                if len(segs) >= 2 and segs[-2].lower() in _ABI_DIRS:
                    k = "/".join(segs[:-2]) + "/*/" + segs[-1]
                    if k in abi_seen:
                        continue
                    abi_seen.add(k)
                if len(out) >= limit:                 # 상한을 넘으면 개수만 센다 (내용은 읽지 않음)
                    try:
                        with open(p, "rb") as fh:
                            over += 1 if kind_of(fh.read(8)) and not skip_path(rel) else 0
                    except OSError:
                        pass
                    continue
                r = scan_file(repo, rel, p)
                if r is not None:
                    out.append(r)
    except OSError:
        pass
    return out, over


def scan_file(repo: str, rel: str, path: Path) -> dict | None:
    """바이너리 파일 하나 → 템플릿 후보 형식의 요약 한 건 (없으면 None). 64MB 초과·제외 경로는 건너뜀."""
    try:
        if skip_path(rel):
            return None
        size = path.stat().st_size
        if size < 28 or size > MAX_BYTES:
            return None
        with open(path, "rb") as fh:
            head = fh.read(8)
            if not kind_of(head):
                return None
            data = head + fh.read()
    except OSError:
        return None
    res = scan_bytes(data)
    if res is None:
        return None
    parts = []
    if res["missing"]:
        parts.append("보호 기법 누락: " + ", ".join(res["missing"]))
    if res["dangerous"]:
        parts.append("위험 함수 import: " + ", ".join(res["dangerous"][:20]))
    if res["secrets"]:
        parts.append("내장 비밀값: " + ", ".join(res["secrets"]))
    desc = f"{res['format']} {res['arch']} {res['kind']} — 누락된 보호 기법 {len(res['missing'])} · 위험 함수 " \
           f"{len(res['dangerous'])} · 내장 비밀값 {len(res['secrets'])}"
    prio = "P2" if res["secrets"] or "gets" in res["dangerous"] else "P3"
    return {"repo": repo, "file": rel, "line": 1, "cat": "BINARY", "rule": "binary-hardening", "desc": desc,
            "code": " | ".join(parts)[:600], "prio": prio, "binary": res}
