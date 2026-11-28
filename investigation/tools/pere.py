#!/usr/bin/env python3
"""Minimal PE RE helper: string xrefs + function discovery via pefile/capstone.
usage: re.py <pe> xrefs <substr>...   |  re.py <pe> callers <substr>  |  re.py <pe> func <hexva>
"""
import sys, bisect, re
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP

pe_path = sys.argv[1]
pe = pefile.PE(pe_path, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__
text = next(s for s in pe.sections if s.Name.startswith(b".text"))
text_va = image_base + text.VirtualAddress
text_bytes = text.get_data()

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True

def va2off(va):
    for s in pe.sections:
        b = image_base + s.VirtualAddress
        if b <= va < b + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (va - b)
    return None

def off2va(off):
    for s in pe.sections:
        if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
            return image_base + s.VirtualAddress + (off - s.PointerToRawData)
    return None

# --- index instructions per function: seeds = call targets, exports, vtable pointers
import struct
def off2va_(off):
    return off2va(off)
seeds = set()
raw = text_bytes
for i in range(len(raw) - 5):
    if raw[i] == 0xE8:
        rel = struct.unpack_from("<i", raw, i + 1)[0]
        t = text_va + i + 5 + rel
        if text_va <= t < text_va + len(raw):
            seeds.add(t)
try:
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
    for e in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        seeds.add(image_base + e.address)
except Exception:
    pass
for sec in pe.sections:
    if sec.Name.startswith(b".rdata") or sec.Name.startswith(b".data"):
        r = data[sec.PointerToRawData:sec.PointerToRawData+sec.SizeOfRawData]
        for o in range(0, len(r) - 8, 8):
            q = struct.unpack_from("<Q", r, o)[0]
            if text_va <= q < text_va + len(raw):
                seeds.add(q)
seeds = sorted(seeds)
insns = {}
for k, sv in enumerate(seeds):
    end = seeds[k + 1] if k + 1 < len(seeds) else text_va + len(raw)
    o = va2off(sv)
    if o is None:
        continue
    chunk = data[o:o + (end - sv)]
    prev_jmp_end = False
    for ins in md.disasm(chunk, sv):
        if ins.mnemonic == "int3":
            break
        insns[ins.address] = ins
        if ins.mnemonic in ("ret", "retf"):
            # continue only if no padding follows
            pass
addrs = sorted(insns)
func_seeds = set(seeds)

def func_start(va):
    """Walk back to the nearest non-ret/jmp preceded by padding or int3/ret."""
    i = bisect.bisect_left(addrs, va)
    while i > 0:
        a = addrs[i - 1]
        ins = insns[a]
        m = ins.mnemonic
        if m in ("int3", "ret", "retf", "jmp") and insns[addrs[i]].mnemonic not in ("int3", "ret"):
            # next instruction begins a new function unless it's a jmp target we know
            return addrs[i]
        i -= 1
    return addrs[0]

def rip_target(ins):
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            return ins.address + ins.size + op.mem.disp
    return None

def strings_ascii(minlen=6):
    out = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minlen, data):
        out.append((m.start(), m.group().decode("ascii", "replace")))
    return out

def strings_utf16(minlen=6):
    out = []
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % minlen, data):
        out.append((m.start(), m.group().decode("utf-16le", "replace")))
    return out

ALLSTR = strings_ascii() + strings_utf16()

def xrefs(substr):
    hits = [(o, s) for o, s in ALLSTR if substr.lower() in s.lower()]
    for off, s in hits:
        va = off2va(off)
        if va is None:
            continue
        print(f"STR  va={va:#x} off={off:#x}: {s[:100]!r}")
        for a in addrs:
            ins = insns[a]
            t = rip_target(ins)
            if t is not None and va <= t < va + len(s) * (2 if "\x00" in s else 1) + 1:
                fs = func_start(a)
                print(f"   xref @ {a:#x}  ({ins.mnemonic} {ins.op_str})   in func ~{fs:#x}")

def callers(substr):
    """find functions referencing substr, then find call sites to those funcs."""
    hit = [(o, s) for o, s in ALLSTR if substr.lower() in s.lower()]
    targets = set()
    for off, s in hit:
        va = off2va(off)
        if va is None: continue
        for a in addrs:
            ins = insns[a]
            t = rip_target(ins)
            if t is not None and va <= t < va + len(s) + 1:
                targets.add(func_start(a))
    print("functions referencing it:", [hex(t) for t in targets])
    for a in addrs:
        ins = insns[a]
        if ins.mnemonic == "call" and ins.operands and ins.operands[0].type == X86_OP_IMM and ins.operands[0].imm in targets:
            print(f"   call @ {a:#x} from func ~{func_start(a):#x}")

def dump(start_va, max_ins=400):
    i = bisect.bisect_left(addrs, start_va)
    n = 0
    while i < len(addrs) and n < max_ins:
        ins = insns[addrs[i]]
        cmt = ""
        t = rip_target(ins)
        if t is not None:
            o = va2off(t)
            if o is not None:
                s = data[o:o+80]
                m = re.match(rb"[\x20-\x7e]{4,}", s)
                if m: cmt = "  ; " + m.group().decode("ascii", "replace")[:60]
                else:
                    m = re.match(rb"(?:[\x20-\x7e]\x00){4,}", s)
                    if m: cmt = "  ; L" + m.group().decode("utf-16le", "replace")[:60]
        imm = ""
        for op in ins.operands:
            if op.type == X86_OP_IMM and ins.mnemonic in ("mov", "cmp", "call"):
                if ins.mnemonic == "call": imm = f"  ; -> {op.imm:#x}"
        print(f"{ins.address:#x}: {ins.mnemonic:8} {ins.op_str}{cmt}{imm}")
        i += 1; n += 1
        if ins.mnemonic == "ret" and n > 5:
            break

def callersof(target, ctx=14):
    for a in addrs:
        ins = insns[a]
        if ins.mnemonic == "call" and ins.operands and ins.operands[0].type == X86_OP_IMM and ins.operands[0].imm == target:
            i = bisect.bisect_left(addrs, a)
            lo = max(0, i - ctx)
            fs = func_start(a)
            print(f"--- call @ {a:#x} in func ~{fs:#x}")
            for k in range(lo, i + 1):
                x = insns[addrs[k]]
                if x.mnemonic in ("mov", "lea", "xor", "movzx", "cmp", "call", "test"):
                    c = ""
                    t = rip_target(x)
                    if t is not None and x.mnemonic == "lea":
                        o = va2off(t)
                        if o is not None:
                            m = re.match(rb"[\x20-\x7e]{4,}", data[o:o+80])
                            if m: c = "  ; " + m.group().decode("ascii","replace")[:50]
                    if x.mnemonic == "call": c = f"  ; -> {x.operands[0].imm:#x}"
                    print(f"   {x.address:#x}: {x.mnemonic:6} {x.op_str}{c}")

def func_start2(va):
    i = bisect.bisect_right(seeds, va) - 1
    return seeds[i] if i >= 0 else addrs[0]

def cmdtable(target):
    rows = []
    for a in addrs:
        ins = insns[a]
        if ins.mnemonic == "call" and ins.operands and ins.operands[0].type == X86_OP_IMM and ins.operands[0].imm == target:
            fs = func_start2(a)
            i0 = bisect.bisect_left(addrs, fs); i1 = bisect.bisect_left(addrs, a)
            name = ""; cmdv = None; ln = None; payload = []
            for k in range(i0, i1 + 1):
                x = insns[addrs[k]]
                t = rip_target(x)
                if t is not None and x.mnemonic == "lea":
                    o = va2off(t)
                    if o is not None:
                        m = re.match(rb"[A-Za-z_][A-Za-z0-9_:]{3,60}", data[o:o+80])
                        if m and ("'" not in m.group().decode()) and not m.group().startswith(b"[Driver]"):
                            cand = m.group().decode()
                            if "enter" not in cand and "leave" not in cand: name = name or cand
                if x.mnemonic == "mov" and len(x.operands) == 2:
                    op0, op1 = x.operands
                    if op0.type == X86_OP_REG and x.reg_name(op0.reg) in ("cl", "ecx", "cx", "dl", "edx", "dx") and op1.type == X86_OP_IMM:
                        cmdv = op1.imm
                    if op0.type == X86_OP_REG and x.reg_name(op0.reg) in ("r8d", "r8w", "r8") and op1.type == X86_OP_IMM:
                        ln = op1.imm
                    if op0.type == X86_OP_MEM and op1.type == X86_OP_IMM and x.reg_name(op0.mem.base) == "rsp" and op0.size == 1:
                        payload.append((op0.mem.disp, op1.imm & 0xff))
            rows.append((fs, a, name, cmdv, ln, payload))
    for fs, a, name, cmdv, ln, payload in rows:
        pl = " ".join(f"{v:02x}" for _, v in sorted(payload)) if payload else ""
        print(f"func {fs:#x}  call {a:#x}  {name:40s} cmd={('%#x' % cmdv) if cmdv is not None else '????':>5s}  len={ln}  payload[{pl}]")

def ptrs(substr):
    import struct
    for off, st in ALLSTR:
        if substr.lower() not in st.lower(): continue
        va = off2va(off)
        if va is None: continue
        needle = struct.pack("<Q", va)
        for m in re.finditer(re.escape(needle), data):
            pva = off2va(m.start())
            print(f"STR {st[:60]!r} @ {va:#x}  <- qword ptr @ file {m.start():#x} va {pva:#x}")
            if pva is None: continue
            for a in addrs:
                ins = insns[a]
                t = rip_target(ins)
                if t is not None and pva <= t < pva + 16:
                    print(f"      code xref @ {a:#x} ({ins.mnemonic} {ins.op_str}) in func ~{func_start2(a):#x}")

def ptrva(va):
    import struct
    needle = struct.pack("<Q", va)
    for m in re.finditer(re.escape(needle), data):
        pva = off2va(m.start())
        if pva is None: continue
        print(f"qword ptr to {va:#x} @ file {m.start():#x} va {pva:#x}")
        for a in addrs:
            ins = insns[a]
            t = rip_target(ins)
            if t is not None and pva - 32 <= t <= pva + 32:
                print(f"      code ref @ {a:#x} ({ins.mnemonic} {ins.op_str}) in func ~{func_start2(a):#x}")

def fname(fs):
    """first identifier-like string referenced by the function starting at fs"""
    i = bisect.bisect_left(addrs, fs)
    n = 0
    while i < len(addrs) and n < 400:
        x = insns[addrs[i]]
        t = rip_target(x)
        if t is not None and x.mnemonic == "lea":
            o = va2off(t)
            if o is not None:
                m = re.match(rb"[A-Za-z_][A-Za-z0-9_:]{3,60}", data[o:o+80])
                if m:
                    c = m.group().decode()
                    if not c.startswith("[Driver]") and not c.startswith("[%s]") and "enter" not in c and "leave" not in c:
                        return c
        if x.mnemonic == "ret": n += 200
        i += 1; n += 1
    return ""

def vtables(minrun=6):
    import struct
    for sec in pe.sections:
        if not (sec.Name.startswith(b".rdata") or sec.Name.startswith(b".data")): continue
        raw = data[sec.PointerToRawData:sec.PointerToRawData+sec.SizeOfRawData]
        sv = image_base + sec.VirtualAddress
        run = []
        for off in range(0, len(raw) - 8, 8):
            q = struct.unpack_from("<Q", raw, off)[0]
            if text_va <= q < text_va + len(text_bytes):
                run.append((sv + off, q))
            else:
                if len(run) >= minrun:
                    print(f"--- table @ {run[0][0]:#x} ({len(run)} entries)")
                    for a, q in run:
                        print(f"   {a:#x}: {q:#x}  {fname(q)}")
                run = []

cmd = sys.argv[2]
if cmd == "vtables":
    vtables()
elif cmd == "ptrva":
    ptrva(int(sys.argv[3], 16))
elif cmd == "start":
    print(hex(func_start2(int(sys.argv[3], 16))))
elif cmd == "ptrs":
    for sub in sys.argv[3:]:
        print(f"=== {sub!r} ==="); ptrs(sub)
elif cmd == "func2":
    dump(func_start2(int(sys.argv[3], 16)), int(sys.argv[4]) if len(sys.argv) > 4 else 400)
elif cmd == "cmdtable":
    cmdtable(int(sys.argv[3], 16))
elif cmd == "callersof":
    callersof(int(sys.argv[3], 16), int(sys.argv[4]) if len(sys.argv) > 4 else 14)
elif cmd == "xrefs":
    for s in sys.argv[3:]:
        print(f"=== {s!r} ==="); xrefs(s)
elif cmd == "callers":
    callers(sys.argv[3])
elif cmd == "func":
    dump(int(sys.argv[3], 16), int(sys.argv[4]) if len(sys.argv) > 4 else 400)
elif cmd == "funcs":
    # list function starts (approx) with their first string reference
    starts = set()
    for a in addrs:
        ins = insns[a]
        if ins.mnemonic == "call" and ins.operands and ins.operands[0].type == X86_OP_IMM:
            starts.add(ins.operands[0].imm)
    for s in sorted(starts):
        print(hex(s))
