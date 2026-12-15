#!/usr/bin/env python3
"""Count ARMv8.1 LSE atomic instructions in ARM64 PE files (or raw binaries).

Usage: lse_scan.py <dir-or-file> [out.csv]
Scans executable PE sections if `pefile` is installed, else the whole file.
Hits in data can be false positives; treat counts as an upper bound.
"""
import os, struct, sys

# (name, mask, value)
PATTERNS = [
    ("LD<op>/SWP", 0x3F200C00, 0x38200000),  # LDADD/LDCLR/LDEOR/LDSET/..., SWP
    ("CAS",        0x3FA07C00, 0x08A07C00),
    ("CASP",       0xBFA07C00, 0x08207C00),
]

def classify(w):
    for name, m, v in PATTERNS:
        if (w & m) == v:
            return name
    return None

def regions(path, data):
    try:
        import pefile
        pe = pefile.PE(data=data, fast_load=True)
        out = []
        for s in pe.sections:
            if s.Characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
                out.append(data[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData])
        return out or [data]
    except Exception:
        return [data]

def scan(path):
    with open(path, "rb") as f:
        data = f.read()
    counts = {}
    for r in regions(path, data):
        n = len(r) // 4
        for (w,) in struct.iter_unpack("<I", r[: n * 4]):
            c = classify(w)
            if c:
                counts[c] = counts.get(c, 0) + 1
    return counts

def selftest():
    assert classify(0xB8200041) == "LD<op>/SWP"   # LDADD W0,W1,[X2]
    assert classify(0x88A07C41) == "CAS"          # CAS  W0,W1,[X2]
    assert classify(0xD503201F) is None           # NOP

def main():
    selftest()
    target = sys.argv[1]
    out = sys.argv[2] if len(sys.argv) > 2 else None
    files = [target] if os.path.isfile(target) else [
        os.path.join(d, f) for d, _, fs in os.walk(target) for f in fs
        if f.lower().endswith((".exe", ".dll", ".sys", ".efi"))]
    rows = []
    for p in files:
        c = scan(p)
        if c:
            rows.append((p, sum(c.values()), c))
    rows.sort(key=lambda r: -r[1])
    lines = ["file,total," + ",".join(n for n, _, _ in PATTERNS)]
    for p, t, c in rows:
        lines.append(f"{p},{t}," + ",".join(str(c.get(n, 0)) for n, _, _ in PATTERNS))
    text = "\n".join(lines)
    if out:
        with open(out, "w") as f:
            f.write(text + "\n")
    print(text[:4000])

if __name__ == "__main__":
    main()
