<div align="center">

# x64dis

**An x86-64 disassembler and control-flow graph builder, written from scratch in C++20.**

Table-driven decoder for legacy, SSE, VEX (AVX/AVX2/FMA/BMI), EVEX (AVX-512) and XOP encodings ·
ELF and Windows PE loaders with PLT/IAT import naming and `.eh_frame`/`.pdata` function discovery ·
recursive-descent CFG recovery with
switch-table resolution and no-return inference · Graphviz output.

[![CI](https://github.com/aitanibadova-commits/x64dis/actions/workflows/ci.yml/badge.svg)](https://github.com/aitanibadova-commits/x64dis/actions/workflows/ci.yml)
![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C?logo=cplusplus)
![dependencies](https://img.shields.io/badge/dependencies-none-success)
![license](https://img.shields.io/badge/license-MIT-blue)

<img src="docs/demo.gif" width="820" alt="x64dis listing functions and disassembling one">

</div>

---

## Accuracy

The decoder is tested differentially against GNU objdump: every instruction objdump prints in
`.text` is decoded by x64dis at the same address and compared byte-length, mnemonic and full
operand text (`tools/compare_objdump.py`).

| Corpus (Ubuntu 24.04) | Instructions | Length | Mnemonic | Full text |
|---|---:|---:|---:|---:|
| `ls`, `bash`, `python3`, `libc`, `libstdc++`, `libcrypto`, `libavcodec`, `libx265`, `libdav1d` | **8,616,650** | **99.9994%** | **99.9993%** | **99.995%** |

The corpus is chosen to be hostile: `libavcodec`, `libx265` and `libdav1d` are dense with
hand-written AVX2/AVX-512 assembly, and `libcrypto` contains AES-NI, SHA, PCLMUL and AMD XOP code.
The remaining differences (≈50 instructions) are data tables embedded in `.text` that objdump
decodes as APX/REX2 or invalid-segment encodings.

## What it does

```console
$ x64dis --bytes hex "62 f1 75 58 fe 00 c4 e2 69 b8 5c 24 20 f3 0f 1e fa 0f 05" 0x401000
    401000:  62 f1 75 58 fe 00             vpaddd zmm0, zmm1, dword ptr [rax]{1to16}
    401006:  c4 e2 69 b8 5c 24 20          vfmadd231ps xmm3, xmm2, xmmword ptr [rsp+0x20]
    40100d:  f3 0f 1e fa                   endbr64
    401011:  0f 05                         syscall
```

```console
$ x64dis funcs ./dispatch
address             blocks   insns  edges     cc  name
0x10c0                   3      28      2      1  main
0x1240                   1      11      0      1  die
0x1270                  24     121     37     15  run  [switch]
...
$ x64dis cfg ./dispatch run | dot -Tsvg > run.svg
```

<p align="center"><img src="docs/cfg-run.svg" alt="CFG of a bytecode interpreter loop with a 9-way jump table" width="100%"></p>

The graph above is the interpreter loop from [`examples/dispatch.c`](examples/dispatch.c) compiled
with `gcc -O2`. Several features show up in it:

- The **9-way `switch` jump table** is resolved; its edges are drawn as dashed purple lines.
  GCC hoisted the table base (`lea r12, [rip+...]`) out of the loop into the entry block, so the
  matcher follows the base register back across blocks to find it.
- **True/false edges** of conditional branches are shown in green and red.
- **`die()` is inferred to be no-return**: it only calls `exit`, so nothing falls through after
  `call die`.
- **PLT calls** are named (`__printf_chk@plt`, `__stack_chk_fail@plt`), and so are **string
  operands** (`"bad opcode"`, `"%ld\n"`).

## Windows PE

The same commands work on 64-bit Windows executables and DLLs:

- Functions come from the COFF symbol table and exports, or from the `.pdata` exception table in
  stripped files. On x64, every non-leaf function must have a `.pdata` entry.
- Imports are named twice: at their IAT slots (`call qword ptr [rip+...] <CreateFileA@iat>`) and
  at the `jmp [rip+slot]` stubs that MinGW emits (`call ... <printf@thunk>`).
- Both jump-table idioms are recovered: offsets relative to the table (GCC, Clang, MinGW) and
  RVAs relative to `__ImageBase` (MSVC: `mov ecx, [rdx+rax*4+rva]`).
- `ExitProcess`, `exit` and `__report_gsfailure` count as no-return calls even through the IAT.

```console
$ x64dis funcs dispatch-stripped.exe | grep switch
0x140001530             22     120     32     12  sub_140001530  [switch]
```

The tests build `examples/dispatch.c` with MinGW-w64, with and without symbols, and check that
stripped and unstripped builds yield the same functions. CI also compares the decoder with
objdump on that EXE, and runs a fuzz test that corrupts PE headers.

## Commands

| Command | |
|---|---|
| `x64dis disasm <elf> [section\|function]` | Linear sweep with symbol headers and annotations (default `.text`) |
| `x64dis funcs <elf>` | Function discovery with block / instruction / edge counts and cyclomatic complexity |
| `x64dis cfg <elf> <function\|0xaddr>` | Control-flow graph of one function as Graphviz DOT |
| `x64dis sections <elf>` | Section table and entry point |
| `x64dis hex "<bytes>" [addr]` | Decode raw hex, e.g. from a debugger or an exploit write-up |
| `x64dis raw <file> [addr]` | Disassemble a flat binary (shellcode, firmware blob) |
| `x64dis batch` | Machine interface: `addr hex` lines in, `length<TAB>text` out |

Flags: `--bytes` shows instruction bytes, and `--no-tables` disables jump-table resolution.

## Architecture

```mermaid
flowchart LR
    B[bytes] --> P[prefixes<br/>legacy · REX]
    P --> E{escape}
    E -->|1-byte| M1[one-byte map]
    E -->|0F| M2[0F map · SSE by<br/>mandatory prefix]
    E -->|0F 38 / 0F 3A| M3[three-byte maps]
    E -->|C4 / C5| VX[VEX]
    E -->|62| EV[EVEX]
    E -->|8F| XO[XOP]
    VX --> T[(VEX/EVEX table<br/>~500 entries)]
    EV --> T
    M1 & M2 & M3 & T & XO --> O[operands<br/>ModRM · SIB · disp · imm]
    O --> I[Instruction]
    I --> F[Intel syntax]
    I --> C[CFG builder]
    L[ELF / PE loader<br/>symbols · imports · .eh_frame / .pdata] --> C
    C --> D[DOT]
```

| File | |
|---|---|
| `src/decoder.cpp` | Prefix handling, the one-byte, 0F, 0F38 and 0F3A maps, x87, opcode groups, SSE with mandatory prefixes, VEX/EVEX/XOP front ends, ModRM/SIB/VSIB addressing |
| `src/vex_table.hpp` | Declarative VEX/EVEX table: map, prefix, W, ModRM.reg/mod constraints, operand shapes, element size, and `{d\|q}` names selected by W |
| `src/format.cpp` | Intel-syntax printer: operand sizes, `{k}{z}`, `{1toN}`, `{rn-sae}`, objdump-compatible spellings |
| `src/image.cpp` | ELF64 parser: sections, `.symtab`/`.dynsym`, PLT names resolved through GOT relocations, `.eh_frame` CIE/FDE parser |
| `src/pe.cpp` | PE32+ parser: sections, COFF symbols, exports, imports (IAT slots `name@iat`, jump stubs `name@thunk`), `.pdata` RUNTIME_FUNCTION table with chained entries skipped |
| `src/cfg.cpp` | Recursive descent, block splitting, switch-table recovery, no-return inference, function discovery, DOT |
| `tools/main.cpp` | Command-line front end |
| `tools/compare_objdump.py` | Differential tester against objdump |

### Decoder details that are easy to get wrong

- **Operand size**: REX.W beats `66`. Near branches, `push` and `pop` default to 64-bit. `B8+r`
  with REX.W takes a full imm64 (`movabs`).
- **Byte registers**: without REX, encodings 4–7 are `ah ch dh bh`; with any REX prefix they are
  `spl bpl sil dil`.
- **Addressing**: `rm=100` means a SIB byte follows. `mod=00 rm=101` is RIP-relative.
  `base=101 mod=00` means no base, only disp32. `r12` always needs a SIB and `r13` always needs a
  displacement.
- **Mandatory prefixes**: `66`/`F3`/`F2` select between e.g. `movups`/`movupd`/`movss`/`movsd`
  and are consumed rather than printed. `F3 0F B8` is `popcnt`, and `F3 0F BC` is `tzcnt`, not
  `rep bsf`.
- **EVEX compressed displacement**: an 8-bit displacement is scaled by the bytes accessed (disp8·N).
  N depends on the vector length, on broadcast and on the operand shape.
- **EVEX register extension**: EVEX.R' and V' reach registers 16–31. EVEX.X extends `r/m` when
  it names a register. In VSIB addressing, V' extends the vector index instead.
- **Rounding**: with `b=1` and a register operand, `L'L` is the rounding mode and not the vector
  length.
- **Predicates**: immediates are folded into the mnemonic (`vcmpneq_oqpd`, `vpcmpltub`,
  `pclmulhqlqdq`) the same way objdump does.

## Robustness

- The decoder never reads past the buffer it is given. Each test decodes every truncation of a
  long instruction from an exact-size heap buffer, so AddressSanitizer catches any overread.
- A deterministic fuzz test decodes 200,000 random byte strings and checks that
  `1 ≤ length ≤ input`.
- The whole suite and full-binary runs are clean under ASan and UBSan.
- The ELF and PE parsers bound-check every offset. Malformed files raise `ImageError` instead of reading
  out of range.

## Download

Each [release](https://github.com/aitanibadova-commits/x64dis/releases) has prebuilt static
binaries, so no compiler or runtime is needed:

- **Linux x86-64:** `x64dis-<version>-linux-x86_64.tar.gz`
- **Windows x86-64:** `x64dis-<version>-windows-x86_64.zip`

Both are built by [a workflow](.github/workflows/release.yml) from the tagged source; a version bump in `CMakeLists.txt` publishes a new release. The Windows
binary is smoke-tested on a Windows runner before it is attached. Compare each download with
`SHA256SUMS`.

## Build

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
./build/x64dis-tests
./build/x64dis funcs /usr/bin/ls

# sanitizers
cmake -S . -B build-asan -DCMAKE_BUILD_TYPE=Debug -DX64DIS_SANITIZE=ON && cmake --build build-asan -j

# differential test against objdump
python3 tools/compare_objdump.py build/x64dis /usr/bin/ls /usr/bin/bash --operands
```

Use it as a library:

```cmake
include(FetchContent)
FetchContent_Declare(x64dis GIT_REPOSITORY https://github.com/aitanibadova-commits/x64dis GIT_TAG v1.0.0)
FetchContent_MakeAvailable(x64dis)
target_link_libraries(your_target PRIVATE x64dis::x64dis)
```

```cpp
#include <x64dis/decoder.hpp>

x64dis::Instruction insn = x64dis::decode(bytes, size, address);
if (insn.valid()) std::puts(x64dis::format(insn).c_str());
```

## Limitations

- **64-bit mode only.** 16- and 32-bit code is out of scope.
- **Not decoded:**
  - MPX (`bnd*`, beyond the `bnd` branch prefix);
  - AMD FMA4;
  - AVX-512 FP16 (opcode maps 5 and 6: the length is right but the name is generic);
  - APX (REX2 and extended EVEX).
- **Jump tables:** only the PIC idiom that GCC and Clang emit is recognized (32-bit offsets
  relative to the table). Absolute 64-bit tables from non-PIC code are not.
- **Function discovery** uses symbols, `.eh_frame` / `.pdata`, the entry point and direct call targets.
  Functions that are reached only through pointers and have no unwind info are missed.

## License

MIT
