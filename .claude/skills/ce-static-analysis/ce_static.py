"""Read-only helpers for static code analysis of a running Windows game (Cheat Engine workflow).

Usage (run with plain `python`, NOT `python -I`, so user-site capstone is importable):
  python ce_static.py base <process.exe>
  python ce_static.py dis  <process.exe> <rva_hex> <size_hex>
  python ce_static.py aob  <process.exe> "F3 0F 11 44 10 6C ?? ??"
  python ce_static.py const <process.exe> <rva_hex> [count]
  python ce_static.py re   <process.exe> <python-bytes-regex>

Everything is read-only (ReadProcessMemory). Addresses printed as +RVA from the main module base.
"""
import ctypes, re, struct, sys
from ctypes import wintypes

k = ctypes.WinDLL('kernel32', use_last_error=True)
k.OpenProcess.restype = wintypes.HANDLE
k.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
k.CloseHandle.argtypes = [ctypes.c_void_p]


class PE32(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG), ("dwFlags", wintypes.DWORD),
                ("szExeFile", ctypes.c_char * 260)]


class ME32(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("th32ModuleID", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD),
                ("GlblcntUsage", wintypes.DWORD), ("ProccntUsage", wintypes.DWORD), ("modBaseAddr", ctypes.c_void_p),
                ("modBaseSize", wintypes.DWORD), ("hModule", wintypes.HMODULE),
                ("szModule", ctypes.c_char * 256), ("szExePath", ctypes.c_char * 260)]


k.Process32First.argtypes = k.Process32Next.argtypes = [ctypes.c_void_p, ctypes.POINTER(PE32)]
k.Module32First.argtypes = k.Module32Next.argtypes = [ctypes.c_void_p, ctypes.POINTER(ME32)]


def find_pid(name):
    """PID of the process by exe name. The PID changes on every game restart, so always resolve by name."""
    s = k.CreateToolhelp32Snapshot(0x2, 0)
    pe = PE32(); pe.dwSize = ctypes.sizeof(pe)
    ok = k.Process32First(s, ctypes.byref(pe)); pid = None
    while ok:
        if pe.szExeFile.decode(errors='ignore').lower() == name.lower():
            pid = pe.th32ProcessID
        ok = k.Process32Next(s, ctypes.byref(pe))
    k.CloseHandle(s)
    if pid is None:
        sys.exit("process not found: " + name)
    return pid


def main_module(pid):
    s = k.CreateToolhelp32Snapshot(0x18, pid)
    me = ME32(); me.dwSize = ctypes.sizeof(me)
    if not k.Module32First(s, ctypes.byref(me)):
        sys.exit("cannot enumerate modules (stale pid or access denied)")
    base, size = me.modBaseAddr, me.modBaseSize
    k.CloseHandle(s)
    return base, size


def rpm(h, addr, n):
    b = ctypes.create_string_buffer(n); r = ctypes.c_size_t()
    k.ReadProcessMemory(h, ctypes.c_void_p(addr), b, n, ctypes.byref(r))
    return b.raw[:r.value]


def open_target(name):
    pid = find_pid(name)
    h = k.OpenProcess(0x0410, False, pid)
    if not h:
        sys.exit("OpenProcess failed (run elevated?)")
    base, size = main_module(pid)
    return h, base, size


def aob_to_regex(s):
    out = b''
    for t in s.split():
        out += b'.' if t == '??' else re.escape(bytes.fromhex(t))
    return out


def scan(h, base, size, pattern, chunk=0x1000000):
    rx = re.compile(pattern, re.S)
    hits = []
    for off in range(0, size, chunk):
        d = rpm(h, base + off, chunk + 64)
        for m in rx.finditer(d):
            if m.start() < chunk:
                hits.append(off + m.start())
    return hits


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    cmd, name = sys.argv[1], sys.argv[2]
    h, base, size = open_target(name)
    if cmd == 'base':
        print("base 0x%X size 0x%X" % (base, size))
    elif cmd == 'dis':
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        rva, n = int(sys.argv[3], 16), int(sys.argv[4], 16)
        d = rpm(h, base + rva, n)
        for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(d, base + rva):
            print("+%X: %-24s %s %s" % (i.address - base, i.bytes.hex(' '), i.mnemonic, i.op_str))
    elif cmd == 'aob':
        hits = scan(h, base, size, aob_to_regex(sys.argv[3]))
        print(len(hits), "hit(s):", ["+%X" % a for a in hits[:50]])
    elif cmd == 're':
        hits = scan(h, base, size, sys.argv[3].encode('latin1').decode('unicode_escape').encode('latin1'))
        print(len(hits), "hit(s):", ["+%X" % a for a in hits[:80]])
    elif cmd == 'const':
        rva = int(sys.argv[3], 16); cnt = int(sys.argv[4]) if len(sys.argv) > 4 else 4
        d = rpm(h, base + rva, cnt * 4)
        print("+%X floats:" % rva, [round(x, 6) for x in struct.unpack('<%df' % (len(d) // 4), d)], d.hex(' '))
    else:
        sys.exit(__doc__)


if __name__ == '__main__':
    main()
