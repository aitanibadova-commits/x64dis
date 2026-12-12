#!/usr/bin/env python3
"""Differential test: compare x64dis against GNU objdump on real binaries.

For every instruction objdump prints in the .text section, x64dis decodes the same
address and the two are compared on instruction length and on the mnemonic.

    tools/compare_objdump.py build/x64dis /usr/bin/ls /usr/bin/bash ...

Exit status is non-zero if the length agreement drops below --min-length (default 100%).
"""
import argparse
import collections
import re
import subprocess
import sys

LINE = re.compile(r"^\s*([0-9a-f]+):\t((?:[0-9a-f]{2} )+)\s*\t?(.*)$")
PREFIXES = {"lock", "rep", "repz", "repe", "repnz", "repne", "bnd", "notrack", "data16", "addr32",
            "cs", "ds", "es", "ss", "fs", "gs", "rex", "rex.w", "xacquire", "xrelease"}

# objdump and x64dis spell a few instructions differently; both names are correct.
ALIASES = {
    "movsd": {"movsd", "movs"}, "movsq": {"movs"}, "movsb": {"movs"}, "movsw": {"movs"},
    "stosq": {"stos"}, "stosd": {"stos"}, "stosb": {"stos"}, "stosw": {"stos"},
    "lodsq": {"lods"}, "lodsd": {"lods"}, "lodsb": {"lods"}, "lodsw": {"lods"},
    "scasq": {"scas"}, "scasd": {"scas"}, "scasb": {"scas"}, "scasw": {"scas"},
    "cmpsq": {"cmps"}, "cmpsd": {"cmps", "cmpsd"}, "cmpsb": {"cmps"}, "cmpsw": {"cmps"},
    "insd": {"ins"}, "insb": {"ins"}, "outsd": {"outs"}, "outsb": {"outs"},
    "pushf": {"pushf", "pushfq", "pushfw"}, "popf": {"popf", "popfq", "popfw"},
    "iretd": {"iret", "iretd"}, "iretw": {"iret", "iretw"}, "xlat": {"xlat", "xlatb"},
    "fnstsw": {"fnstsw"}, "fwait": {"fwait", "wait"}, "int1": {"int1", "icebp"},
    "sal": {"sal", "shl"}, "nop": {"nop", "xchg"}, "xchg": {"xchg", "nop"},
    "movabs": {"movabs", "mov"}, "mov": {"mov", "movabs"},
    "sysretq": {"sysret", "sysretq"}, "insw": {"ins"}, "outsw": {"outs"}, "iret": {"iret", "iretw"}, "ud1": {"ud1"}, "ud0": {"ud0"},
}


def objdump_lines(path):
    out = subprocess.run(["objdump", "-d", "-M", "intel", "-j", ".text", "-w", "--insn-width=15", path],
                         capture_output=True, text=True).stdout
    for line in out.splitlines():
        m = LINE.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        raw = bytes.fromhex(m.group(2).replace(" ", ""))
        text = m.group(3).strip()
        words = text.split()
        while words and (words[0] in PREFIXES or words[0].startswith("{")):
            words.pop(0)
        mnem = words[0] if words else "(prefix)"
        yield addr, raw, mnem, text


STRING_OPS = {"movs", "stos", "lods", "scas", "cmps", "ins", "outs", "movsb", "movsw", "movsd", "movsq",
              "stosb", "stosw", "stosd", "stosq", "lodsb", "lodsd", "lodsq", "scasb", "scasd", "scasq",
              "cmpsb", "cmpsw", "cmpsq", "xlat"}


def normalize_objdump(text):
    """objdump text -> the x64dis spelling: lower case, no comments, no symbol suffixes."""
    text = re.sub(r"\s+#.*$", "", text)
    # objdump prints negative displacements as 64-bit unsigned values
    text = re.sub(r"\+0x(f[0-9a-f]{15})\b", lambda m: "-" + hex((1 << 64) - int(m.group(1), 16)), text)
    text = re.sub(r"^(?:data16 |addr32 |\{evex\} )+", "", text)
    seg = re.match(r"^(cs|ds|es|ss|fs|gs) (\S+) (.*?)\[", text)
    if seg:  # "cs nop word ptr [..]" -> "nop word ptr cs:[..]"
        text = f"{seg.group(2)} {seg.group(3)}{seg.group(1)}:[" + text[seg.end():]
    text = re.sub(r"\b([0-9a-f]+) <[^>]*>$", r"0x\1", text)
    text = re.sub(r"\s+", " ", text.strip()).lower()
    text = text.replace(",", ", ")
    words = text.split(" ")
    while words and (words[0] in PREFIXES - {"lock", "rep", "repne", "repz", "repe", "repnz"} or words[0] == "notrack"):
        words.pop(0)
    text = " ".join(words)
    return text.replace("repz ", "rep ").replace("repnz ", "repne ").replace("repe ", "rep ")


def x64dis_decode(tool, items):
    """Decode every objdump instruction with x64dis in one process (hex mode, one per line)."""
    payload = "\n".join(f"{addr:x} {raw.hex()}" for addr, raw, _, _ in items)
    res = subprocess.run([tool, "batch"], input=payload, capture_output=True, text=True)
    if res.returncode != 0:
        sys.exit(res.stderr)
    return [line.split("\t") for line in res.stdout.splitlines()]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("tool")
    ap.add_argument("binaries", nargs="+")
    ap.add_argument("--min-length", type=float, default=100.0)
    ap.add_argument("--min-mnemonic", type=float, default=0.0)
    ap.add_argument("--show", type=int, default=15, help="mismatches to print")
    ap.add_argument("--operands", action="store_true", help="also compare the full operand text")
    args = ap.parse_args()

    total = len_ok = mn_ok = text_ok = 0
    text_mismatch = collections.Counter()
    text_examples = {}
    mismatches = collections.Counter()
    examples = {}
    for path in args.binaries:
        # skip what objdump itself cannot decode: data embedded in .text shows up as "(bad)",
        # dangling REX bytes, invalid segment registers ("?") or APX REX2 prefixes
        items = [it for it in objdump_lines(path)
                 if it[2] not in ("(bad)", "(prefix)") and "(bad)" not in it[3] and "?" not in it[3]
                 and not it[3].startswith(("rex", "{rex2", "repz rex", "repnz rex"))
                 and " rex." not in it[3]]
        if not items:
            continue
        decoded = x64dis_decode(args.tool, items)
        for (addr, raw, mnem, text), (length, ours) in zip(items, decoded):
            total += 1
            if int(length) == len(raw):
                len_ok += 1
            else:
                mismatches[f"length: objdump={len(raw)} ours={length} ({text.split()[0]})"] += 1
                examples.setdefault(f"length: objdump={len(raw)} ours={length} ({text.split()[0]})", (path, addr, raw.hex(), text, ours))
                continue
            words = ours.split()
            while words and words[0] in PREFIXES:
                words.pop(0)
            our_mn = words[0] if words else ""
            if our_mn == mnem or mnem in ALIASES.get(our_mn, ()) or our_mn in ALIASES.get(mnem, ()):
                mn_ok += 1
                if args.operands:
                    # string instructions: objdump spells out the implicit operands
                    # ("rep stos qword ptr es:[rdi], rax"), x64dis uses the short form ("rep stosq")
                    # broadcast: objdump "dword bcst [m]", x64dis "dword ptr [m]{1to16}"
                    ours_n = re.sub(r"(\w+) ptr (\S*?\[[^\]]*\])\{1to\d+\}", r"\1 bcst \2", ours.strip())
                    if mnem in STRING_OPS or normalize_objdump(text) == ours_n:
                        text_ok += 1
                    else:
                        text_mismatch[mnem] += 1
                        text_examples.setdefault(mnem, (normalize_objdump(text), ours))
            else:
                k = f"mnemonic: objdump={mnem} ours={our_mn}"
                mismatches[k] += 1
                examples.setdefault(k, (path, addr, raw.hex(), text, ours))
        print(f"{path}: {len(items)} instructions", file=sys.stderr)

    if not total:
        sys.exit("no instructions compared")
    lp, mp = 100.0 * len_ok / total, 100.0 * mn_ok / total
    print(f"\ninstructions compared : {total}")
    print(f"length agreement      : {len_ok} ({lp:.4f}%)")
    print(f"mnemonic agreement    : {mn_ok} ({mp:.4f}%)")
    if args.operands:
        print(f"full text agreement   : {text_ok} ({100.0 * text_ok / total:.4f}%)")
        for k, n in text_mismatch.most_common(args.show):
            a, b = text_examples[k]
            print(f"  {n:6d}  {k}\n          objdump: {a}\n          x64dis : {b}")
    if mismatches:
        print(f"\ntop mismatches:")
        for k, n in mismatches.most_common(args.show):
            path, addr, raw, text, ours = examples[k]
            print(f"  {n:6d}  {k}\n          e.g. {raw}  objdump: {text}  |  x64dis: {ours}")
    ok = lp >= args.min_length and mp >= args.min_mnemonic
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
