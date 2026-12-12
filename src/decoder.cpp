// x86-64 instruction decoder.
//
// Reference: Intel SDM Vol. 2, Appendix A (opcode maps) and Chapter 2 (instruction format):
//
//   [legacy prefixes] [REX | VEX | EVEX] opcode [ModRM] [SIB] [displacement] [immediate]
//
// Operand specifications follow the SDM notation: E = ModRM r/m, G = ModRM reg, I = immediate,
// J = relative offset, M = memory only, Z = register in the low 3 bits of the opcode;
// size suffixes b = byte, w = word, d = dword, q = qword, v = operand size, z = word or dword.
#include <cstring>
#include <mutex>
#include <set>

#include "x64dis/decoder.hpp"
#include "vex_table.hpp"

namespace x64dis {
namespace {

enum Spec : std::uint8_t {
    _,                                   // no operand
    Eb, Ew, Ed, Eq, Ev, Ey, Ev64,        // r/m operands (Ev64: default 64-bit, push/pop/call/jmp)
    Gb, Gw, Gd, Gq, Gv, Gy,              // reg operands
    Ib, Iw, Iz, Iv, sIb,                 // immediates (sIb: imm8 sign-extended to operand size)
    Jb, Jz,                              // relative branch targets
    M, Mb, Mw, Md, Mq, Mt, Mx,           // memory only (M: size-less, e.g. lea)
    Ob, Ov,                              // moffs
    Zb, Zv, Z64,                         // register encoded in the opcode
    AL, CL, DX, rAX, eAX, One,           // fixed operands
    Sw, Cd, Dd,                          // segment / control / debug register from ModRM.reg
    Vx, Vss, Vsd, Wx, Wss, Wsd, Wq, Wd, Ux, Mxx,  // SSE: V = reg, W = r/m, U = r/m register only
    Pq, Qq, Nq,                          // MMX
    Ry, Ed_q,                            // GPR from r/m (register), dword/qword r/m
    St0, Sti,                            // x87
};

enum Flags : std::uint8_t {
    kD64 = 1,      // default operand size is 64 bits (push, pop, near branches)
    kF64 = 2,      // operand size forced to 64 bits
    kGroup = 4,    // mnemonic selected by ModRM.reg
    kInvalid64 = 8,
};

struct Entry {
    const char* mnemonic;
    Spec a = _, b = _, c = _;
    std::uint8_t flags = 0;
    Flow flow = Flow::Normal;
};

bool needs_modrm(Spec s) {
    switch (s) {
        case Eb: case Ew: case Ed: case Eq: case Ev: case Ey: case Ev64:
        case Gb: case Gw: case Gd: case Gq: case Gv: case Gy:
        case M: case Mb: case Mw: case Md: case Mq: case Mt: case Mx:
        case Sw: case Cd: case Dd:
        case Vx: case Vss: case Vsd: case Wx: case Wss: case Wsd: case Wq: case Wd: case Ux: case Mxx:
        case Pq: case Qq: case Nq: case Ry: case Ed_q: case Sti:
            return true;
        default:
            return false;
    }
}

// ------------------------------------------------------------------------------------------
// One-byte opcode map (64-bit mode).
// ------------------------------------------------------------------------------------------
constexpr const char* kArith[8] = {"add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"};
constexpr const char* kShift[8] = {"rol", "ror", "rcl", "rcr", "shl", "shr", "shl", "sar"};  // /6 is an alias of shl
constexpr const char* kJcc[16] = {"jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja",
                                  "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg"};
constexpr const char* kCmov[16] = {"cmovo", "cmovno", "cmovb", "cmovae", "cmove", "cmovne", "cmovbe", "cmova",
                                   "cmovs", "cmovns", "cmovp", "cmovnp", "cmovl", "cmovge", "cmovle", "cmovg"};
constexpr const char* kSet[16] = {"seto", "setno", "setb", "setae", "sete", "setne", "setbe", "seta",
                                  "sets", "setns", "setp", "setnp", "setl", "setge", "setle", "setg"};

struct OneByteMap {
    Entry e[256];

    constexpr OneByteMap() : e{} {
        for (auto& x : e) x = {nullptr, _, _, _, kInvalid64};
        for (int i = 0; i < 8; ++i) {
            int b = i * 8;
            e[b + 0] = {kArith[i], Eb, Gb};
            e[b + 1] = {kArith[i], Ev, Gv};
            e[b + 2] = {kArith[i], Gb, Eb};
            e[b + 3] = {kArith[i], Gv, Ev};
            e[b + 4] = {kArith[i], AL, Ib};
            e[b + 5] = {kArith[i], rAX, Iz};
        }
        for (int i = 0; i < 8; ++i) {
            e[0x50 + i] = {"push", Z64, _, _, kD64};
            e[0x58 + i] = {"pop", Z64, _, _, kD64};
            e[0x91 + i - 1 + 1] = {"xchg", Zv, rAX};  // 0x91..0x97 (0x90 handled separately)
            e[0xb0 + i] = {"mov", Zb, Ib};
            e[0xb8 + i] = {"mov", Zv, Iv};
        }
        e[0x98] = {"cwde"};       // name adjusted by operand size
        e[0x63] = {"movsxd", Gv, Ed};
        e[0x68] = {"push", Iz, _, _, kD64};
        e[0x69] = {"imul", Gv, Ev, Iz};
        e[0x6a] = {"push", sIb, _, _, kD64};
        e[0x6b] = {"imul", Gv, Ev, sIb};
        e[0x6c] = {"insb"};
        e[0x6d] = {"insd"};
        e[0x6e] = {"outsb"};
        e[0x6f] = {"outsd"};
        for (int i = 0; i < 16; ++i) e[0x70 + i] = {kJcc[i], Jb, _, _, kF64, Flow::CondJump};
        e[0x80] = {nullptr, Eb, Ib, _, kGroup};
        e[0x81] = {nullptr, Ev, Iz, _, kGroup};
        e[0x83] = {nullptr, Ev, sIb, _, kGroup};
        e[0x84] = {"test", Eb, Gb};
        e[0x85] = {"test", Ev, Gv};
        e[0x86] = {"xchg", Eb, Gb};
        e[0x87] = {"xchg", Ev, Gv};
        e[0x88] = {"mov", Eb, Gb};
        e[0x89] = {"mov", Ev, Gv};
        e[0x8a] = {"mov", Gb, Eb};
        e[0x8b] = {"mov", Gv, Ev};
        e[0x8c] = {"mov", Ev, Sw};
        e[0x8d] = {"lea", Gv, M};
        e[0x8e] = {"mov", Sw, Ew};
        e[0x8f] = {"pop", Ev64, _, _, kD64};
        e[0x90] = {"nop"};
        e[0x99] = {"cdq"};
        e[0x9b] = {"fwait"};
        e[0x9c] = {"pushf", _, _, _, kD64};
        e[0x9d] = {"popf", _, _, _, kD64};
        e[0x9e] = {"sahf"};
        e[0x9f] = {"lahf"};
        e[0xa0] = {"movabs", AL, Ob};
        e[0xa1] = {"movabs", rAX, Ov};
        e[0xa2] = {"movabs", Ob, AL};
        e[0xa3] = {"movabs", Ov, rAX};
        e[0xa4] = {"movsb"};
        e[0xa5] = {"movsd"};
        e[0xa6] = {"cmpsb"};
        e[0xa7] = {"cmpsd"};
        e[0xa8] = {"test", AL, Ib};
        e[0xa9] = {"test", rAX, Iz};
        e[0xaa] = {"stosb"};
        e[0xab] = {"stosd"};
        e[0xac] = {"lodsb"};
        e[0xad] = {"lodsd"};
        e[0xae] = {"scasb"};
        e[0xaf] = {"scasd"};
        e[0xc0] = {nullptr, Eb, Ib, _, kGroup};
        e[0xc1] = {nullptr, Ev, Ib, _, kGroup};
        e[0xc2] = {"ret", Iw, _, _, kF64, Flow::Ret};
        e[0xc3] = {"ret", _, _, _, kF64, Flow::Ret};
        e[0xc6] = {nullptr, Eb, Ib, _, kGroup};
        e[0xc7] = {nullptr, Ev, Iz, _, kGroup};
        e[0xc8] = {"enter", Iw, Ib, _, kD64};
        e[0xc9] = {"leave", _, _, _, kD64};
        e[0xca] = {"retf", Iw, _, _, 0, Flow::Ret};
        e[0xcb] = {"retf", _, _, _, 0, Flow::Ret};
        e[0xcc] = {"int3", _, _, _, 0, Flow::Stop};
        e[0xcd] = {"int", Ib};
        e[0xcf] = {"iretd", _, _, _, 0, Flow::Ret};
        e[0xd0] = {nullptr, Eb, One, _, kGroup};
        e[0xd1] = {nullptr, Ev, One, _, kGroup};
        e[0xd2] = {nullptr, Eb, CL, _, kGroup};
        e[0xd3] = {nullptr, Ev, CL, _, kGroup};
        e[0xd7] = {"xlat"};
        e[0xe0] = {"loopne", Jb, _, _, kF64, Flow::CondJump};
        e[0xe1] = {"loope", Jb, _, _, kF64, Flow::CondJump};
        e[0xe2] = {"loop", Jb, _, _, kF64, Flow::CondJump};
        e[0xe3] = {"jrcxz", Jb, _, _, kF64, Flow::CondJump};  // jecxz with 67
        e[0xe4] = {"in", AL, Ib};
        e[0xe5] = {"in", eAX, Ib};
        e[0xe6] = {"out", Ib, AL};
        e[0xe7] = {"out", Ib, eAX};
        e[0xe8] = {"call", Jz, _, _, kF64, Flow::Call};
        e[0xe9] = {"jmp", Jz, _, _, kF64, Flow::Jump};
        e[0xeb] = {"jmp", Jb, _, _, kF64, Flow::Jump};
        e[0xec] = {"in", AL, DX};
        e[0xed] = {"in", eAX, DX};
        e[0xee] = {"out", DX, AL};
        e[0xef] = {"out", DX, eAX};
        e[0xf1] = {"int1"};
        e[0xf4] = {"hlt", _, _, _, 0, Flow::Stop};
        e[0xf5] = {"cmc"};
        e[0xf6] = {nullptr, Eb, _, _, kGroup};
        e[0xf7] = {nullptr, Ev, _, _, kGroup};
        e[0xf8] = {"clc"};
        e[0xf9] = {"stc"};
        e[0xfa] = {"cli"};
        e[0xfb] = {"sti"};
        e[0xfc] = {"cld"};
        e[0xfd] = {"std"};
        e[0xfe] = {nullptr, Eb, _, _, kGroup};
        e[0xff] = {nullptr, Ev, _, _, kGroup};
        for (int i = 0; i < 256; ++i)
            if (e[i].mnemonic || (e[i].flags & kGroup)) e[i].flags &= static_cast<std::uint8_t>(~kInvalid64);
    }
};
constexpr OneByteMap kMap1;

// ------------------------------------------------------------------------------------------
// SSE / MMX instructions in the 0F map: name per mandatory prefix (none, 66, F3, F2).
// ------------------------------------------------------------------------------------------
struct SseEntry {
    std::uint8_t op;
    const char* names[4];
    Spec dst, src;
    bool imm8 = false;
};

constexpr SseEntry kSse[] = {
    {0x10, {"movups", "movupd", "movss", "movsd"}, Vx, Wx},
    {0x11, {"movups", "movupd", "movss", "movsd"}, Wx, Vx},
    {0x12, {"movlps", "movlpd", "movsldup", "movddup"}, Vx, Wq},
    {0x13, {"movlps", "movlpd", nullptr, nullptr}, Mq, Vx},
    {0x14, {"unpcklps", "unpcklpd", nullptr, nullptr}, Vx, Wx},
    {0x15, {"unpckhps", "unpckhpd", nullptr, nullptr}, Vx, Wx},
    {0x16, {"movhps", "movhpd", "movshdup", nullptr}, Vx, Wq},
    {0x17, {"movhps", "movhpd", nullptr, nullptr}, Mq, Vx},
    {0x28, {"movaps", "movapd", nullptr, nullptr}, Vx, Wx},
    {0x29, {"movaps", "movapd", nullptr, nullptr}, Wx, Vx},
    {0x2a, {"cvtpi2ps", "cvtpi2pd", "cvtsi2ss", "cvtsi2sd"}, Vx, Ed_q},
    {0x2b, {"movntps", "movntpd", nullptr, nullptr}, Mxx, Vx},
    {0x2c, {"cvttps2pi", "cvttpd2pi", "cvttss2si", "cvttsd2si"}, Gy, Wx},
    {0x2d, {"cvtps2pi", "cvtpd2pi", "cvtss2si", "cvtsd2si"}, Gy, Wx},
    {0x2e, {"ucomiss", "ucomisd", nullptr, nullptr}, Vx, Wx},
    {0x2f, {"comiss", "comisd", nullptr, nullptr}, Vx, Wx},
    {0x50, {"movmskps", "movmskpd", nullptr, nullptr}, Gy, Ux},
    {0x51, {"sqrtps", "sqrtpd", "sqrtss", "sqrtsd"}, Vx, Wx},
    {0x52, {"rsqrtps", nullptr, "rsqrtss", nullptr}, Vx, Wx},
    {0x53, {"rcpps", nullptr, "rcpss", nullptr}, Vx, Wx},
    {0x54, {"andps", "andpd", nullptr, nullptr}, Vx, Wx},
    {0x55, {"andnps", "andnpd", nullptr, nullptr}, Vx, Wx},
    {0x56, {"orps", "orpd", nullptr, nullptr}, Vx, Wx},
    {0x57, {"xorps", "xorpd", nullptr, nullptr}, Vx, Wx},
    {0x58, {"addps", "addpd", "addss", "addsd"}, Vx, Wx},
    {0x59, {"mulps", "mulpd", "mulss", "mulsd"}, Vx, Wx},
    {0x5a, {"cvtps2pd", "cvtpd2ps", "cvtss2sd", "cvtsd2ss"}, Vx, Wx},
    {0x5b, {"cvtdq2ps", "cvtps2dq", "cvttps2dq", nullptr}, Vx, Wx},
    {0x5c, {"subps", "subpd", "subss", "subsd"}, Vx, Wx},
    {0x5d, {"minps", "minpd", "minss", "minsd"}, Vx, Wx},
    {0x5e, {"divps", "divpd", "divss", "divsd"}, Vx, Wx},
    {0x5f, {"maxps", "maxpd", "maxss", "maxsd"}, Vx, Wx},
    {0x60, {"punpcklbw", "punpcklbw", nullptr, nullptr}, Pq, Qq},
    {0x61, {"punpcklwd", "punpcklwd", nullptr, nullptr}, Pq, Qq},
    {0x62, {"punpckldq", "punpckldq", nullptr, nullptr}, Pq, Qq},
    {0x63, {"packsswb", "packsswb", nullptr, nullptr}, Pq, Qq},
    {0x64, {"pcmpgtb", "pcmpgtb", nullptr, nullptr}, Pq, Qq},
    {0x65, {"pcmpgtw", "pcmpgtw", nullptr, nullptr}, Pq, Qq},
    {0x66, {"pcmpgtd", "pcmpgtd", nullptr, nullptr}, Pq, Qq},
    {0x67, {"packuswb", "packuswb", nullptr, nullptr}, Pq, Qq},
    {0x68, {"punpckhbw", "punpckhbw", nullptr, nullptr}, Pq, Qq},
    {0x69, {"punpckhwd", "punpckhwd", nullptr, nullptr}, Pq, Qq},
    {0x6a, {"punpckhdq", "punpckhdq", nullptr, nullptr}, Pq, Qq},
    {0x6b, {"packssdw", "packssdw", nullptr, nullptr}, Pq, Qq},
    {0x6c, {nullptr, "punpcklqdq", nullptr, nullptr}, Vx, Wx},
    {0x6d, {nullptr, "punpckhqdq", nullptr, nullptr}, Vx, Wx},
    {0x6e, {"movd", "movd", nullptr, nullptr}, Pq, Ed_q},
    {0x6f, {"movq", "movdqa", "movdqu", nullptr}, Pq, Qq},
    {0x70, {"pshufw", "pshufd", "pshufhw", "pshuflw"}, Pq, Qq, true},
    {0x74, {"pcmpeqb", "pcmpeqb", nullptr, nullptr}, Pq, Qq},
    {0x75, {"pcmpeqw", "pcmpeqw", nullptr, nullptr}, Pq, Qq},
    {0x76, {"pcmpeqd", "pcmpeqd", nullptr, nullptr}, Pq, Qq},
    {0x7c, {nullptr, "haddpd", nullptr, "haddps"}, Vx, Wx},
    {0x7d, {nullptr, "hsubpd", nullptr, "hsubps"}, Vx, Wx},
    {0x7e, {"movd", "movd", "movq", nullptr}, Ed_q, Pq},
    {0x7f, {"movq", "movdqa", "movdqu", nullptr}, Qq, Pq},
    {0xc2, {"cmpps", "cmppd", "cmpss", "cmpsd"}, Vx, Wx, true},
    {0xc6, {"shufps", "shufpd", nullptr, nullptr}, Vx, Wx, true},
    {0xd0, {nullptr, "addsubpd", nullptr, "addsubps"}, Vx, Wx},
    {0xd1, {"psrlw", "psrlw", nullptr, nullptr}, Pq, Qq},
    {0xd2, {"psrld", "psrld", nullptr, nullptr}, Pq, Qq},
    {0xd3, {"psrlq", "psrlq", nullptr, nullptr}, Pq, Qq},
    {0xd4, {"paddq", "paddq", nullptr, nullptr}, Pq, Qq},
    {0xd5, {"pmullw", "pmullw", nullptr, nullptr}, Pq, Qq},
    {0xd6, {nullptr, "movq", "movq2dq", "movdq2q"}, Wq, Vx},
    {0xd7, {"pmovmskb", "pmovmskb", nullptr, nullptr}, Gd, Nq},
    {0xd8, {"psubusb", "psubusb", nullptr, nullptr}, Pq, Qq},
    {0xd9, {"psubusw", "psubusw", nullptr, nullptr}, Pq, Qq},
    {0xda, {"pminub", "pminub", nullptr, nullptr}, Pq, Qq},
    {0xdb, {"pand", "pand", nullptr, nullptr}, Pq, Qq},
    {0xdc, {"paddusb", "paddusb", nullptr, nullptr}, Pq, Qq},
    {0xdd, {"paddusw", "paddusw", nullptr, nullptr}, Pq, Qq},
    {0xde, {"pmaxub", "pmaxub", nullptr, nullptr}, Pq, Qq},
    {0xdf, {"pandn", "pandn", nullptr, nullptr}, Pq, Qq},
    {0xe0, {"pavgb", "pavgb", nullptr, nullptr}, Pq, Qq},
    {0xe1, {"psraw", "psraw", nullptr, nullptr}, Pq, Qq},
    {0xe2, {"psrad", "psrad", nullptr, nullptr}, Pq, Qq},
    {0xe3, {"pavgw", "pavgw", nullptr, nullptr}, Pq, Qq},
    {0xe4, {"pmulhuw", "pmulhuw", nullptr, nullptr}, Pq, Qq},
    {0xe5, {"pmulhw", "pmulhw", nullptr, nullptr}, Pq, Qq},
    {0xe6, {nullptr, "cvttpd2dq", "cvtdq2pd", "cvtpd2dq"}, Vx, Wx},
    {0xe7, {"movntq", "movntdq", nullptr, nullptr}, Mq, Pq},
    {0xe8, {"psubsb", "psubsb", nullptr, nullptr}, Pq, Qq},
    {0xe9, {"psubsw", "psubsw", nullptr, nullptr}, Pq, Qq},
    {0xea, {"pminsw", "pminsw", nullptr, nullptr}, Pq, Qq},
    {0xeb, {"por", "por", nullptr, nullptr}, Pq, Qq},
    {0xec, {"paddsb", "paddsb", nullptr, nullptr}, Pq, Qq},
    {0xed, {"paddsw", "paddsw", nullptr, nullptr}, Pq, Qq},
    {0xee, {"pmaxsw", "pmaxsw", nullptr, nullptr}, Pq, Qq},
    {0xef, {"pxor", "pxor", nullptr, nullptr}, Pq, Qq},
    {0xf0, {nullptr, nullptr, nullptr, "lddqu"}, Vx, M},
    {0xf1, {"psllw", "psllw", nullptr, nullptr}, Pq, Qq},
    {0xf2, {"pslld", "pslld", nullptr, nullptr}, Pq, Qq},
    {0xf3, {"psllq", "psllq", nullptr, nullptr}, Pq, Qq},
    {0xf4, {"pmuludq", "pmuludq", nullptr, nullptr}, Pq, Qq},
    {0xf5, {"pmaddwd", "pmaddwd", nullptr, nullptr}, Pq, Qq},
    {0xf6, {"psadbw", "psadbw", nullptr, nullptr}, Pq, Qq},
    {0xf7, {"maskmovq", "maskmovdqu", nullptr, nullptr}, Pq, Nq},
    {0xf8, {"psubb", "psubb", nullptr, nullptr}, Pq, Qq},
    {0xf9, {"psubw", "psubw", nullptr, nullptr}, Pq, Qq},
    {0xfa, {"psubd", "psubd", nullptr, nullptr}, Pq, Qq},
    {0xfb, {"psubq", "psubq", nullptr, nullptr}, Pq, Qq},
    {0xfc, {"paddb", "paddb", nullptr, nullptr}, Pq, Qq},
    {0xfd, {"paddw", "paddw", nullptr, nullptr}, Pq, Qq},
    {0xfe, {"paddd", "paddd", nullptr, nullptr}, Pq, Qq},
};

const SseEntry* find_sse(std::uint8_t op) {
    for (const auto& s : kSse)
        if (s.op == op) return &s;
    return nullptr;
}

// 0F 38 and 0F 3A maps (most entries need the 66 prefix).
struct ThreeByte {
    std::uint8_t op;
    const char* name;      // with 66 prefix
    const char* name_np;   // without prefix (MMX form or a different instruction)
};

constexpr ThreeByte k0F38[] = {
    {0x00, "pshufb", "pshufb"}, {0x01, "phaddw", "phaddw"}, {0x02, "phaddd", "phaddd"},
    {0x03, "phaddsw", "phaddsw"}, {0x04, "pmaddubsw", "pmaddubsw"}, {0x05, "phsubw", "phsubw"},
    {0x06, "phsubd", "phsubd"}, {0x07, "phsubsw", "phsubsw"}, {0x08, "psignb", "psignb"},
    {0x09, "psignw", "psignw"}, {0x0a, "psignd", "psignd"}, {0x0b, "pmulhrsw", "pmulhrsw"},
    {0x10, "pblendvb", nullptr}, {0x14, "blendvps", nullptr}, {0x15, "blendvpd", nullptr},
    {0x17, "ptest", nullptr}, {0x1c, "pabsb", "pabsb"}, {0x1d, "pabsw", "pabsw"}, {0x1e, "pabsd", "pabsd"},
    {0x20, "pmovsxbw", nullptr}, {0x21, "pmovsxbd", nullptr}, {0x22, "pmovsxbq", nullptr},
    {0x23, "pmovsxwd", nullptr}, {0x24, "pmovsxwq", nullptr}, {0x25, "pmovsxdq", nullptr},
    {0x28, "pmuldq", nullptr}, {0x29, "pcmpeqq", nullptr}, {0x2a, "movntdqa", nullptr},
    {0x2b, "packusdw", nullptr}, {0x30, "pmovzxbw", nullptr}, {0x31, "pmovzxbd", nullptr},
    {0x32, "pmovzxbq", nullptr}, {0x33, "pmovzxwd", nullptr}, {0x34, "pmovzxwq", nullptr},
    {0x35, "pmovzxdq", nullptr}, {0x37, "pcmpgtq", nullptr}, {0x38, "pminsb", nullptr},
    {0x39, "pminsd", nullptr}, {0x3a, "pminuw", nullptr}, {0x3b, "pminud", nullptr},
    {0x3c, "pmaxsb", nullptr}, {0x3d, "pmaxsd", nullptr}, {0x3e, "pmaxuw", nullptr},
    {0x3f, "pmaxud", nullptr}, {0x40, "pmulld", nullptr}, {0x41, "phminposuw", nullptr},
    {0xc8, nullptr, "sha1nexte"}, {0xc9, nullptr, "sha1msg1"}, {0xca, nullptr, "sha1msg2"},
    {0xcb, nullptr, "sha256rnds2"}, {0xcc, nullptr, "sha256msg1"}, {0xcd, nullptr, "sha256msg2"},
    {0xdb, "aesimc", nullptr}, {0xdc, "aesenc", nullptr}, {0xdd, "aesenclast", nullptr},
    {0xde, "aesdec", nullptr}, {0xdf, "aesdeclast", nullptr},
};

constexpr ThreeByte k0F3A[] = {
    {0x08, "roundps", nullptr}, {0x09, "roundpd", nullptr}, {0x0a, "roundss", nullptr},
    {0x0b, "roundsd", nullptr}, {0x0c, "blendps", nullptr}, {0x0d, "blendpd", nullptr},
    {0x0e, "pblendw", nullptr}, {0x0f, "palignr", "palignr"}, {0x14, "pextrb", nullptr},
    {0x15, "pextrw", nullptr}, {0x16, "pextrd", nullptr}, {0x17, "extractps", nullptr},
    {0x20, "pinsrb", nullptr}, {0x21, "insertps", nullptr}, {0x22, "pinsrd", nullptr},
    {0x40, "dpps", nullptr}, {0x41, "dppd", nullptr}, {0x42, "mpsadbw", nullptr},
    {0x44, "pclmulqdq", nullptr}, {0x60, "pcmpestrm", nullptr}, {0x61, "pcmpestri", nullptr},
    {0x62, "pcmpistrm", nullptr}, {0x63, "pcmpistri", nullptr}, {0xcc, nullptr, "sha1rnds4"},
    {0xdf, "aeskeygenassist", nullptr},
};

template <std::size_t N>
const ThreeByte* find3(const ThreeByte (&t)[N], std::uint8_t op) {
    for (const auto& e : t)
        if (e.op == op) return &e;
    return nullptr;
}

// Mnemonics need stable storage (Instruction keeps a string_view): VEX names are built once.
std::string_view intern(const std::string& s);

// ------------------------------------------------------------------------------------------
class Decoder {
public:
    Decoder(const std::uint8_t* code, std::size_t size, std::uint64_t address)
        : p_(code), size_(size > 15 ? 15 : size) {
        insn_.address = address;
    }

    Instruction run() {
        if (!decode_all() || !ok_) {
            Instruction bad;
            bad.address = insn_.address;
            bad.length = size_ ? 1 : 0;
            if (size_) bad.bytes[0] = p_[0];
            bad.mnemonic = "(bad)";
            bad.flow = Flow::Invalid;
            return bad;
        }
        insn_.length = static_cast<std::uint8_t>(pos_);
        std::memcpy(insn_.bytes.data(), p_, pos_);
        resolve_relative();
        return insn_;
    }

private:
    // --- byte access ------------------------------------------------------------------
    bool have(std::size_t n) const { return pos_ + n <= size_; }
    std::uint8_t next() {
        if (!have(1)) { ok_ = false; return 0; }
        return p_[pos_++];
    }
    std::uint64_t read_le(int n) {
        if (!have(static_cast<std::size_t>(n))) { ok_ = false; return 0; }
        std::uint64_t v = 0;
        for (int i = 0; i < n; ++i) v |= std::uint64_t(p_[pos_ + i]) << (8 * i);
        pos_ += static_cast<std::size_t>(n);
        return v;
    }
    std::int64_t read_signed(int n) {
        std::uint64_t v = read_le(n);
        int shift = 64 - 8 * n;
        return static_cast<std::int64_t>(v << shift) >> shift;
    }

    // --- prefixes ------------------------------------------------------------------------
    bool decode_all() {
        for (;;) {
            if (!have(1)) return false;
            std::uint8_t b = p_[pos_];
            switch (b) {
                case 0xf0: insn_.lock = true; break;
                case 0xf2: insn_.repne = true; last_rep_ = 0xf2; break;
                case 0xf3: insn_.rep = true; last_rep_ = 0xf3; break;
                case 0x66: insn_.opsize = true; break;
                case 0x67: insn_.addrsize = true; break;
                case 0x2e: insn_.segment = {RegClass::Seg, 1}; break;
                case 0x36: insn_.segment = {RegClass::Seg, 2}; break;
                case 0x3e: insn_.segment = {RegClass::Seg, 3}; break;
                case 0x26: insn_.segment = {RegClass::Seg, 0}; break;
                case 0x64: insn_.segment = {RegClass::Seg, 4}; break;
                case 0x65: insn_.segment = {RegClass::Seg, 5}; break;
                default: goto done;
            }
            ++pos_;
        }
    done:
        if ((p_[pos_] & 0xf0) == 0x40) {
            insn_.rex = p_[pos_++];
            if (!have(1)) return false;
            // a REX followed by a legacy prefix is ignored by the CPU
        }
        std::uint8_t op = next();
        if (!ok_) return false;

        if (op == 0xc4 || op == 0xc5) return decode_vex(op);
        if (op == 0x62) return decode_evex();
        if (op == 0x8f && have(1) && (p_[pos_] & 0x1f) >= 8) return decode_xop();
        if (op == 0x0f) return decode_0f();
        return decode_one_byte(op);
    }

    bool rex_w() const { return insn_.rex & 8; }
    int rex_r() const { return (insn_.rex & 4) ? 8 : 0; }
    int rex_x() const { return (insn_.rex & 2) ? 8 : 0; }
    int rex_b() const { return (insn_.rex & 1) ? 8 : 0; }

    int operand_size(std::uint8_t flags) const {
        if (flags & kF64) return 8;
        if (flags & kD64) return insn_.opsize ? 2 : 8;
        if (rex_w()) return 8;
        return insn_.opsize ? 2 : 4;
    }

    // --- ModRM / SIB ----------------------------------------------------------------------
    struct ModRM { std::uint8_t mod = 0, reg = 0, rm = 0; bool present = false; };

    void read_modrm() {
        if (modrm_.present) return;
        std::uint8_t b = next();
        modrm_ = {static_cast<std::uint8_t>(b >> 6), static_cast<std::uint8_t>((b >> 3) & 7),
                  static_cast<std::uint8_t>(b & 7), true};
        if (modrm_.mod != 3) read_memory();
    }

    void read_memory() {
        MemRef m;
        m.seg = insn_.segment;
        const RegClass addr = insn_.addrsize ? RegClass::Gpr32 : RegClass::Gpr64;
        int disp_size = modrm_.mod == 1 ? 1 : modrm_.mod == 2 ? 4 : 0;
        if (modrm_.rm == 4) {
            std::uint8_t sib = next();
            std::uint8_t scale = sib >> 6, index = (sib >> 3) & 7, base = sib & 7;
            int idx = index + rex_x();
            sib_index_ = static_cast<std::uint8_t>(idx);
            if (idx != 4) m.index = {addr, static_cast<std::uint8_t>(idx)};

            m.scale = static_cast<std::uint8_t>(1 << scale);
            if (base == 5 && modrm_.mod == 0) {
                disp_size = 4;  // no base, disp32
            } else {
                m.base = {addr, static_cast<std::uint8_t>(base + rex_b())};
            }
            // a SIB byte without an index is redundant unless the base is rsp/r12: objdump shows riz
            if (idx == 4 && ((m.base.valid() && (base & 7) != 4) || scale)) m.riz = true;
            sib_present_ = true;
        } else if (modrm_.rm == 5 && modrm_.mod == 0) {
            m.base = {insn_.addrsize ? RegClass::Eip : RegClass::Rip, 0};
            disp_size = 4;
        } else {
            m.base = {addr, static_cast<std::uint8_t>(modrm_.rm + rex_b())};
        }
        if (disp_size) m.disp = read_signed(disp_size);
        m.disp_size = static_cast<std::uint8_t>(disp_size);
        mem_ = m;
    }

    // --- operands ------------------------------------------------------------------------------
    Reg gpr(int num, int size) const {
        switch (size) {
            case 1:
                if (!insn_.rex && num >= 4 && num < 8) return {RegClass::Gpr8High, static_cast<std::uint8_t>(num - 4)};
                return {RegClass::Gpr8, static_cast<std::uint8_t>(num)};
            case 2: return {RegClass::Gpr16, static_cast<std::uint8_t>(num)};
            case 4: return {RegClass::Gpr32, static_cast<std::uint8_t>(num)};
            default: return {RegClass::Gpr64, static_cast<std::uint8_t>(num)};
        }
    }

    Operand reg_op(Reg r, int size) {
        Operand o;
        o.kind = OpKind::Reg;
        o.reg = r;
        o.size = static_cast<std::uint8_t>(size);
        return o;
    }

    Operand mem_op(int size) {
        Operand o;
        o.kind = OpKind::Mem;
        o.mem = mem_;
        o.size = static_cast<std::uint8_t>(size);
        return o;
    }

    Operand imm_op(std::int64_t v, int size) {
        Operand o;
        o.kind = OpKind::Imm;
        o.imm = v;
        o.size = static_cast<std::uint8_t>(size);
        return o;
    }

    Operand rel_op(std::int64_t v) {
        Operand o;
        o.kind = OpKind::Rel;
        o.imm = v;
        return o;
    }

    // r/m operand of GPR class
    Operand rm_gpr(int size) {
        read_modrm();
        if (modrm_.mod == 3) return reg_op(gpr(modrm_.rm + rex_b(), size), size);
        return mem_op(size);
    }

    RegClass vec_class() const { return vec_len_ == 32 ? RegClass::Ymm : vec_len_ == 64 ? RegClass::Zmm : RegClass::Xmm; }

    Operand rm_vec(int mem_size) {
        read_modrm();
        if (modrm_.mod == 3) return reg_op({vec_class(), static_cast<std::uint8_t>(modrm_.rm + rex_b() + evex_x_)}, vec_len_);
        return mem_op(mem_size);
    }

    Operand reg_vec() {
        read_modrm();
        return reg_op({vec_class(), static_cast<std::uint8_t>(modrm_.reg + rex_r() + evex_r2_)}, vec_len_);
    }

    bool operand(Spec s, int opsz, Operand& out) {
        switch (s) {
            case _: return false;
            case Eb: out = rm_gpr(1); return true;
            case Ew: out = rm_gpr(2); return true;
            case Ed: out = rm_gpr(4); return true;
            case Eq: out = rm_gpr(8); return true;
            case Ev: case Ev64: out = rm_gpr(opsz); return true;
            case Ey: out = rm_gpr(rex_w() ? 8 : 4); return true;
            case Ed_q: out = rm_gpr(rex_w() || vex_w_ ? 8 : 4); return true;
            case Ry: read_modrm(); out = reg_op(gpr(modrm_.rm + rex_b(), 8), 8); return true;
            case Gb: read_modrm(); out = reg_op(gpr(modrm_.reg + rex_r(), 1), 1); return true;
            case Gw: read_modrm(); out = reg_op(gpr(modrm_.reg + rex_r(), 2), 2); return true;
            case Gd: read_modrm(); out = reg_op(gpr(modrm_.reg + rex_r(), 4), 4); return true;
            case Gq: read_modrm(); out = reg_op(gpr(modrm_.reg + rex_r(), 8), 8); return true;
            case Gv: read_modrm(); out = reg_op(gpr(modrm_.reg + rex_r(), opsz), opsz); return true;
            case Gy: read_modrm(); { int sz = rex_w() || vex_w_ ? 8 : 4; out = reg_op(gpr(modrm_.reg + rex_r(), sz), sz); } return true;
            case M: case Mb: case Mw: case Md: case Mq: case Mt: case Mx: case Mxx: {
                read_modrm();
                if (modrm_.mod == 3) { ok_ = false; return false; }  // memory operand required
                int sz = s == M ? 0 : s == Mb ? 1 : s == Mw ? 2 : s == Md ? 4 : s == Mq ? 8 : s == Mt ? 10 : vec_len_;
                if (s == Mx) sz = 16;
                out = mem_op(sz);
                return true;
            }
            case Ib: out = imm_op(static_cast<std::int64_t>(read_le(1)), 1); return true;
            case sIb: out = imm_op(read_signed(1), opsz); return true;
            case Iw: out = imm_op(static_cast<std::int64_t>(read_le(2)), 2); return true;
            case Iz: out = opsz == 2 ? imm_op(read_signed(2), 2) : imm_op(read_signed(4), opsz); return true;
            case Iv: out = imm_op(opsz == 8 ? static_cast<std::int64_t>(read_le(8)) : read_signed(opsz), opsz); return true;
            case Jb: out = rel_op(read_signed(1)); return true;
            case Jz: out = rel_op(read_signed(4)); return true;
            case Ob: case Ov: {
                int asz = insn_.addrsize ? 4 : 8;
                MemRef m;
                m.seg = insn_.segment;
                m.disp = static_cast<std::int64_t>(read_le(asz));
                m.disp_size = static_cast<std::uint8_t>(asz);
                mem_ = m;
                out = mem_op(0);   // moffs: objdump prints no size
                return true;
            }
            case Zb: out = reg_op(gpr((op_ & 7) + rex_b(), 1), 1); return true;
            case Zv: out = reg_op(gpr((op_ & 7) + rex_b(), opsz), opsz); return true;
            case Z64: { int sz = insn_.opsize ? 2 : 8; out = reg_op(gpr((op_ & 7) + rex_b(), sz), sz); return true; }
            case AL: out = reg_op({RegClass::Gpr8, 0}, 1); return true;
            case CL: out = reg_op({RegClass::Gpr8, 1}, 1); return true;
            case DX: out = reg_op({RegClass::Gpr16, 2}, 2); return true;
            case rAX: out = reg_op(gpr(0, opsz), opsz); return true;
            case eAX: { int sz = insn_.opsize ? 2 : 4; out = reg_op(gpr(0, sz), sz); return true; }
            case One: out = imm_op(1, 0); return true;   // size 0: printed as a plain "1"
            case Sw: read_modrm(); if (modrm_.reg > 5) { ok_ = false; return false; } out = reg_op({RegClass::Seg, modrm_.reg}, 2); return true;
            case Cd: read_modrm(); out = reg_op({RegClass::Cr, static_cast<std::uint8_t>(modrm_.reg + rex_r())}, 8); return true;
            case Dd: read_modrm(); out = reg_op({RegClass::Dr, static_cast<std::uint8_t>(modrm_.reg + rex_r())}, 8); return true;
            case Vx: case Vss: case Vsd: out = reg_vec(); return true;
            case Wx: out = rm_vec(vec_len_); return true;
            case Wss: case Wd: out = rm_vec(4); return true;
            case Wsd: case Wq: out = rm_vec(8); return true;
            case Ux: read_modrm(); if (modrm_.mod != 3) { ok_ = false; return false; } out = rm_vec(vec_len_); return true;
            case Pq: read_modrm(); out = reg_op({RegClass::Mmx, modrm_.reg}, 8); return true;
            case Qq: read_modrm(); out = modrm_.mod == 3 ? reg_op({RegClass::Mmx, modrm_.rm}, 8) : mem_op(8); return true;
            case Nq: read_modrm(); if (modrm_.mod != 3) { ok_ = false; return false; } out = reg_op({RegClass::Mmx, modrm_.rm}, 8); return true;
            case St0: out = reg_op({RegClass::St, 0}, 10); return true;
            case Sti: read_modrm(); out = reg_op({RegClass::St, modrm_.rm}, 10); return true;
        }
        return false;
    }

    bool emit(const char* mnemonic, std::initializer_list<Spec> specs, std::uint8_t flags, Flow flow) {
        if (!mnemonic) return false;
        insn_.mnemonic = mnemonic;
        insn_.flow = flow;
        int opsz = operand_size(flags);
        // ModRM must be read before any immediate, so read it first if any operand needs it.
        for (Spec s : specs)
            if (needs_modrm(s)) { read_modrm(); break; }
        for (Spec s : specs) {
            Operand o;
            if (operand(s, opsz, o)) insn_.ops[insn_.op_count++] = o;
            if (!ok_) return false;
        }
        return ok_;
    }

    bool emit(const Entry& e, const char* mnemonic = nullptr) {
        return emit(mnemonic ? mnemonic : e.mnemonic, {e.a, e.b, e.c}, e.flags, e.flow);
    }

    // --- one-byte map ------------------------------------------------------------------------
    bool decode_one_byte(std::uint8_t op) {
        op_ = op;
        if (op >= 0xd8 && op <= 0xdf) return decode_x87(op);
        const Entry& e = kMap1.e[op];
        if (e.flags & kInvalid64) return false;

        if (e.flags & kGroup) {
            read_modrm();
            if (!ok_) return false;
            const std::uint8_t r = modrm_.reg;
            switch (op) {
                case 0x80: case 0x81: case 0x83: return emit(e, kArith[r]);
                case 0xc0: case 0xc1: case 0xd0: case 0xd1: case 0xd2: case 0xd3: return emit(e, kShift[r]);
                case 0xc6: case 0xc7:
                    if (r == 0) return emit(e, "mov");
                    if (r == 7 && modrm_.mod == 3 && modrm_.rm == 0) {  // xabort / xbegin
                        if (op == 0xc6) return emit("xabort", {Ib}, 0, Flow::Normal);
                        return emit("xbegin", {Jz}, kF64, Flow::CondJump);
                    }
                    return false;
                case 0xf6: case 0xf7: {
                    static constexpr const char* names[8] = {"test", "test", "not", "neg", "mul", "imul", "div", "idiv"};
                    if (r <= 1) return emit(names[r], {e.a, op == 0xf6 ? Ib : Iz}, 0, Flow::Normal);
                    return emit(e, names[r]);
                }
                case 0xfe:
                    if (r == 0) return emit(e, "inc");
                    if (r == 1) return emit(e, "dec");
                    return false;
                case 0xff:
                    switch (r) {
                        case 0: return emit(e, "inc");
                        case 1: return emit(e, "dec");
                        case 2: return emit("call", {Ev64}, kF64, Flow::Call);
                        case 3: if (!emit("call", {M}, 0, Flow::Call)) return false; insn_.ops[0].size = rex_w() ? 10 : 6; return true;
                        case 4: return emit("jmp", {Ev64}, kF64, Flow::Jump);
                        case 5: if (!emit("jmp", {M}, 0, Flow::Jump)) return false; insn_.ops[0].size = rex_w() ? 10 : 6; return true;
                        case 6: return emit("push", {Ev64}, kD64, Flow::Normal);
                        default: return false;
                    }
            }
            return false;
        }

        switch (op) {
            case 0x90:
                if (rex_b()) return emit("xchg", {Zv, rAX}, 0, Flow::Normal);
                if (last_rep_ == 0xf3) { insn_.rep = false; return emit("pause", {}, 0, Flow::Normal); }
                if (insn_.opsize) return emit("xchg", {rAX, rAX}, 0, Flow::Normal);
                return emit(e);
            case 0x98: return emit(rex_w() ? "cdqe" : insn_.opsize ? "cbw" : "cwde", {}, 0, Flow::Normal);
            case 0x99: return emit(rex_w() ? "cqo" : insn_.opsize ? "cwd" : "cdq", {}, 0, Flow::Normal);
            case 0xa5: case 0xa7: case 0xab: case 0xad: case 0xaf: case 0x6d: case 0x6f: {
                static const char* base[] = {"movs", "cmps", "stos", "lods", "scas", "ins", "outs"};
                int k = op == 0xa5 ? 0 : op == 0xa7 ? 1 : op == 0xab ? 2 : op == 0xad ? 3 : op == 0xaf ? 4 : op == 0x6d ? 5 : 6;
                char sfx = (op == 0x6d || op == 0x6f) ? (insn_.opsize ? 'w' : 'd') : (rex_w() ? 'q' : insn_.opsize ? 'w' : 'd');
                return emit(intern_cstr(std::string(base[k]) + sfx), {}, 0, Flow::Normal);
            }
            case 0xb8: case 0xb9: case 0xba: case 0xbb: case 0xbc: case 0xbd: case 0xbe: case 0xbf:
                return emit(rex_w() ? "movabs" : "mov", {Zv, Iv}, 0, Flow::Normal);
            case 0xcf: return emit(rex_w() ? "iretq" : insn_.opsize ? "iretw" : "iret", {}, 0, Flow::Ret);
            case 0x8e:
                if (!have(1)) return false;
                return emit("mov", {Sw, (p_[pos_] >> 6) == 3 ? Ev : Ew}, 0, Flow::Normal);
            case 0xe3: return emit(insn_.addrsize ? "jecxz" : "jrcxz", {Jb}, kF64, Flow::CondJump);
            case 0xcb: return emit(rex_w() ? "retfq" : insn_.opsize ? "retfw" : "retf", {}, 0, Flow::Ret);
            case 0xca: return emit(rex_w() ? "retfq" : insn_.opsize ? "retfw" : "retf", {Iw}, 0, Flow::Ret);
            case 0xc9: return emit(insn_.opsize ? "leavew" : "leave", {}, kD64, Flow::Normal);
            case 0x9b: {
                // fwait followed by a no-wait x87 control instruction is the waiting form
                // (fstenv, fstcw, fsave, fstsw, finit, fclex): decode it as one instruction
                if (have(2)) {
                    const std::uint8_t a = p_[pos_], b = p_[pos_ + 1];
                    const int reg = (b >> 3) & 7;
                    const char* merged = nullptr;
                    int size = 0;
                    bool mem = (b >> 6) != 3;
                    if (a == 0xd9 && mem && reg == 6) merged = "fstenv";
                    else if (a == 0xd9 && mem && reg == 7) { merged = "fstcw"; size = 2; }
                    else if (a == 0xdd && mem && reg == 6) merged = "fsave";
                    else if (a == 0xdd && mem && reg == 7) { merged = "fstsw"; size = 2; }
                    else if (a == 0xdb && b == 0xe2) merged = "fclex";
                    else if (a == 0xdb && b == 0xe3) merged = "finit";
                    else if (a == 0xdf && b == 0xe0) merged = "fstsw";
                    if (merged) {
                        pos_ += 1;
                        read_modrm();
                        insn_.mnemonic = merged;
                        insn_.flow = Flow::Normal;
                        if (mem) insn_.ops[insn_.op_count++] = mem_op(size);
                        else if (a == 0xdf) insn_.ops[insn_.op_count++] = reg_op({RegClass::Gpr16, 0}, 2);
                        return ok_;
                    }
                }
                return emit(e);
            }
            case 0x8c:  // a segment register stored to memory is always 16 bits
                if (!have(1)) return false;
                return emit("mov", {(p_[pos_] >> 6) == 3 ? Ev : Ew, Sw}, 0, Flow::Normal);
            default:
                return emit(e);
        }
    }

    // --- x87 -----------------------------------------------------------------------------------
    bool decode_x87(std::uint8_t op) {
        read_modrm();
        if (!ok_) return false;
        const int row = op - 0xd8;
        const int r = modrm_.reg;
        if (modrm_.mod != 3) {
            static constexpr const char* mem[8][8] = {
                {"fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr", "fdiv", "fdivr"},
                {"fld", nullptr, "fst", "fstp", "fldenv", "fldcw", "fnstenv", "fnstcw"},
                {"fiadd", "fimul", "ficom", "ficomp", "fisub", "fisubr", "fidiv", "fidivr"},
                {"fild", "fisttp", "fist", "fistp", nullptr, "fld", nullptr, "fstp"},
                {"fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr", "fdiv", "fdivr"},
                {"fld", "fisttp", "fst", "fstp", "frstor", nullptr, "fnsave", "fnstsw"},
                {"fiadd", "fimul", "ficom", "ficomp", "fisub", "fisubr", "fidiv", "fidivr"},
                {"fild", "fisttp", "fist", "fistp", "fbld", "fild", "fbstp", "fistp"},
            };
            static constexpr std::uint8_t size[8][8] = {
                {4, 4, 4, 4, 4, 4, 4, 4}, {4, 0, 4, 4, 0, 2, 0, 2}, {4, 4, 4, 4, 4, 4, 4, 4}, {4, 4, 4, 4, 0, 10, 0, 10},
                {8, 8, 8, 8, 8, 8, 8, 8}, {8, 8, 8, 8, 0, 0, 0, 2}, {2, 2, 2, 2, 2, 2, 2, 2}, {2, 2, 2, 2, 10, 8, 10, 8},
            };
            if (!mem[row][r]) return false;
            insn_.mnemonic = mem[row][r];
            insn_.flow = Flow::Normal;
            insn_.ops[insn_.op_count++] = mem_op(size[row][r]);
            return true;
        }
        insn_.flow = Flow::Normal;
        const std::uint8_t b = static_cast<std::uint8_t>(0xc0 | (r << 3) | modrm_.rm);
        auto two = [&](const char* m, bool st0_first) {
            insn_.mnemonic = m;
            Operand st0 = reg_op({RegClass::St, 0}, 0), sti = reg_op({RegClass::St, modrm_.rm}, 10);  // implicit st0 prints as "st"
            insn_.ops[0] = st0_first ? st0 : sti;
            insn_.ops[1] = st0_first ? sti : st0;
            insn_.op_count = 2;
            return true;
        };
        auto one = [&](const char* m) {
            insn_.mnemonic = m;
            insn_.ops[0] = reg_op({RegClass::St, modrm_.rm}, 10);
            insn_.op_count = 1;
            return true;
        };
        auto none = [&](const char* m) { insn_.mnemonic = m; return true; };
        static constexpr const char* arith[8] = {"fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr", "fdiv", "fdivr"};
        switch (op) {
            case 0xd8: return r == 2 || r == 3 ? one(arith[r]) : two(arith[r], true);
            case 0xd9:
                if (r == 0) return one("fld");
                if (r == 1) return one("fxch");
                switch (b) {
                    case 0xd0: return none("fnop");      case 0xe0: return none("fchs");
                    case 0xe1: return none("fabs");      case 0xe4: return none("ftst");
                    case 0xe5: return none("fxam");      case 0xe8: return none("fld1");
                    case 0xe9: return none("fldl2t");    case 0xea: return none("fldl2e");
                    case 0xeb: return none("fldpi");     case 0xec: return none("fldlg2");
                    case 0xed: return none("fldln2");    case 0xee: return none("fldz");
                    case 0xf0: return none("f2xm1");     case 0xf1: return none("fyl2x");
                    case 0xf2: return none("fptan");     case 0xf3: return none("fpatan");
                    case 0xf4: return none("fxtract");   case 0xf5: return none("fprem1");
                    case 0xf6: return none("fdecstp");   case 0xf7: return none("fincstp");
                    case 0xf8: return none("fprem");     case 0xf9: return none("fyl2xp1");
                    case 0xfa: return none("fsqrt");     case 0xfb: return none("fsincos");
                    case 0xfc: return none("frndint");   case 0xfd: return none("fscale");
                    case 0xfe: return none("fsin");      case 0xff: return none("fcos");
                }
                return false;
            case 0xda: {
                static constexpr const char* n[4] = {"fcmovb", "fcmove", "fcmovbe", "fcmovu"};
                if (r < 4) return two(n[r], true);
                if (b == 0xe9) return none("fucompp");
                return false;
            }
            case 0xdb: {
                static constexpr const char* n[4] = {"fcmovnb", "fcmovne", "fcmovnbe", "fcmovnu"};
                if (r < 4) return two(n[r], true);
                if (b == 0xe2) return none("fnclex");
                if (b == 0xe0) return none("fneni(8087 only)");
                if (b == 0xe1) return none("fndisi(8087 only)");
                if (b == 0xe4) return none("fnsetpm(287 only)");
                if (b == 0xe3) return none("fninit");
                if (r == 5) return two("fucomi", true);
                if (r == 6) return two("fcomi", true);
                return false;
            }
            case 0xdc: {
                static constexpr const char* n[8] = {"fadd", "fmul", "fcom", "fcomp", "fsubr", "fsub", "fdivr", "fdiv"};
                return r == 2 || r == 3 ? one(n[r]) : two(n[r], false);
            }
            case 0xdd: {
                static constexpr const char* n[8] = {"ffree", nullptr, "fst", "fstp", "fucom", "fucomp", nullptr, nullptr};
                return n[r] ? one(n[r]) : false;
            }
            case 0xde: {
                static constexpr const char* n[8] = {"faddp", "fmulp", nullptr, nullptr, "fsubrp", "fsubp", "fdivrp", "fdivp"};
                if (b == 0xd9) return none("fcompp");
                return n[r] ? two(n[r], false) : false;
            }
            case 0xdf:
                if (b == 0xe0) {
                    insn_.mnemonic = "fnstsw";
                    insn_.ops[0] = reg_op({RegClass::Gpr16, 0}, 2);
                    insn_.op_count = 1;
                    return true;
                }
                if (r == 0) return one("ffreep");
                if (r == 5) return two("fucomip", true);
                if (r == 6) return two("fcomip", true);
                return false;
        }
        return false;
    }

    // --- two-byte map 0F xx -----------------------------------------------------------------
    int mandatory_prefix() const {
        // the last of 66 / F3 / F2 decides; F2/F3 take precedence over 66
        if (last_rep_ == 0xf3) return 2;
        if (last_rep_ == 0xf2) return 3;
        if (insn_.opsize) return 1;
        return 0;
    }

    bool decode_0f() {
        std::uint8_t op = next();
        if (!ok_) return false;
        op_ = op;

        if (op == 0x38) return decode_0f38();
        if (op == 0x3a) return decode_0f3a();

        if (op >= 0x80 && op <= 0x8f) return emit(kJcc[op & 15], {Jz}, kF64, Flow::CondJump);
        if (op >= 0x40 && op <= 0x4f) return emit(kCmov[op & 15], {Gv, Ev}, 0, Flow::Normal);
        if (op >= 0x90 && op <= 0x9f) return emit(kSet[op & 15], {Eb}, 0, Flow::Normal);
        if (op >= 0xc8 && op <= 0xcf) return emit("bswap", {Zv}, 0, Flow::Normal);

        switch (op) {
            case 0x00: {
                read_modrm();
                static constexpr const char* n[8] = {"sldt", "str", "lldt", "ltr", "verr", "verw", nullptr, nullptr};
                return n[modrm_.reg] ? emit(n[modrm_.reg], {Ew}, 0, Flow::Normal) : false;
            }
            case 0x01: return decode_grp7();
            case 0x02: return emit("lar", {Gv, Ew}, 0, Flow::Normal);
            case 0x03: return emit("lsl", {Gv, Ew}, 0, Flow::Normal);
            case 0x05: return emit("syscall", {}, 0, Flow::Syscall);
            case 0x06: return emit("clts", {}, 0, Flow::Normal);
            case 0x07: return emit(rex_w() ? "sysretq" : "sysret", {}, 0, Flow::Ret);
            case 0x08: return emit("invd", {}, 0, Flow::Normal);
            case 0x09: return emit("wbinvd", {}, 0, Flow::Normal);
            case 0x0b: return emit("ud2", {}, 0, Flow::Stop);
            case 0x0d: return emit("prefetchw", {Mb}, 0, Flow::Normal);
            case 0x0e: return emit("femms", {}, 0, Flow::Normal);
            case 0x0f: {  // 3DNow!: ModRM, then the real opcode as an imm8 suffix
                Operand dst, src;
                read_modrm();
                if (!ok_) return false;
                insn_.mnemonic = "3dnow";
                insn_.flow = Flow::Normal;
                operand(Pq, 8, dst);
                operand(Qq, 8, src);
                const std::uint8_t sfx = next();
                static constexpr std::pair<std::uint8_t, const char*> k3dnow[] = {
                    {0x0c, "pi2fw"}, {0x0d, "pi2fd"}, {0x1c, "pf2iw"}, {0x1d, "pf2id"}, {0x8a, "pfnacc"},
                    {0x8e, "pfpnacc"}, {0x90, "pfcmpge"}, {0x94, "pfmin"}, {0x96, "pfrcp"}, {0x97, "pfrsqrt"},
                    {0x9a, "pfsub"}, {0x9e, "pfadd"}, {0xa0, "pfcmpgt"}, {0xa4, "pfmax"}, {0xa6, "pfrcpit1"},
                    {0xa7, "pfrsqit1"}, {0xaa, "pfsubr"}, {0xae, "pfacc"}, {0xb0, "pfcmpeq"}, {0xb4, "pfmul"},
                    {0xb6, "pfrcpit2"}, {0xb7, "pmulhrw"}, {0xbb, "pswapd"}, {0xbf, "pavgusb"}};
                for (auto [code, n] : k3dnow)
                    if (code == sfx) insn_.mnemonic = n;
                insn_.ops[0] = dst;
                insn_.ops[1] = src;
                insn_.op_count = 2;
                return ok_;
            }
            case 0x18: {
                read_modrm();
                static constexpr const char* n[8] = {"prefetchnta", "prefetcht0", "prefetcht1", "prefetcht2", "nop", "nop", "nop", "nop"};
                return emit(n[modrm_.reg], {modrm_.reg < 4 ? Mb : Ev}, 0, Flow::Normal);
            }
            case 0x19: case 0x1a: case 0x1b: case 0x1c: case 0x1d: case 0x1f:
                return emit("nop", {Ev}, 0, Flow::Normal);
            case 0x1e:
                if (last_rep_ == 0xf3 && have(1) && (p_[pos_] & 0xf8) == 0xc8) {   // rdsspd / rdsspq
                    insn_.rep = false;
                    return emit(rex_w() ? "rdsspq" : "rdsspd", {Ey}, 0, Flow::Normal);
                }
                if (last_rep_ == 0xf3 && have(1) && (p_[pos_] == 0xfa || p_[pos_] == 0xfb)) {
                    insn_.rep = false;
                    std::uint8_t b = next();
                    return emit(b == 0xfa ? "endbr64" : "endbr32", {}, 0, Flow::Normal);
                }
                return emit("nop", {Ev}, 0, Flow::Normal);
            case 0x20: return emit("mov", {Ry, Cd}, kF64, Flow::Normal);
            case 0x21: return emit("mov", {Ry, Dd}, kF64, Flow::Normal);
            case 0x22: return emit("mov", {Cd, Ry}, kF64, Flow::Normal);
            case 0x23: return emit("mov", {Dd, Ry}, kF64, Flow::Normal);
            case 0x30: return emit("wrmsr", {}, 0, Flow::Normal);
            case 0x31: return emit("rdtsc", {}, 0, Flow::Normal);
            case 0x32: return emit("rdmsr", {}, 0, Flow::Normal);
            case 0x33: return emit("rdpmc", {}, 0, Flow::Normal);
            case 0x34: return emit("sysenter", {}, 0, Flow::Syscall);
            case 0x35: return emit("sysexit", {}, 0, Flow::Ret);
            case 0x37: return emit("getsec", {}, 0, Flow::Normal);
            case 0x71: case 0x72: case 0x73: return decode_shift_imm(op);
            case 0x77: return emit("emms", {}, 0, Flow::Normal);
            case 0x78: return emit("vmread", {Ey, Gy}, kF64, Flow::Normal);
            case 0x79: return emit("vmwrite", {Gy, Ey}, kF64, Flow::Normal);
            case 0xa0: return emit("push", {}, 0, Flow::Normal) && push_seg(4);
            case 0xa1: return emit("pop", {}, 0, Flow::Normal) && push_seg(4);
            case 0xa2: return emit("cpuid", {}, 0, Flow::Normal);
            case 0xa3: return emit("bt", {Ev, Gv}, 0, Flow::Normal);
            case 0xa4: return emit("shld", {Ev, Gv, Ib}, 0, Flow::Normal);
            case 0xa5: return emit("shld", {Ev, Gv, CL}, 0, Flow::Normal);
            case 0xa8: return emit("push", {}, 0, Flow::Normal) && push_seg(5);
            case 0xa9: return emit("pop", {}, 0, Flow::Normal) && push_seg(5);
            case 0xaa: return emit("rsm", {}, 0, Flow::Normal);
            case 0xab: return emit("bts", {Ev, Gv}, 0, Flow::Normal);
            case 0xac: return emit("shrd", {Ev, Gv, Ib}, 0, Flow::Normal);
            case 0xad: return emit("shrd", {Ev, Gv, CL}, 0, Flow::Normal);
            case 0xae: return decode_grp15();
            case 0xaf: return emit("imul", {Gv, Ev}, 0, Flow::Normal);
            case 0xb0: return emit("cmpxchg", {Eb, Gb}, 0, Flow::Normal);
            case 0xb1: return emit("cmpxchg", {Ev, Gv}, 0, Flow::Normal);
            case 0xb2: return emit("lss", {Gv, M}, 0, Flow::Normal);
            case 0xb3: return emit("btr", {Ev, Gv}, 0, Flow::Normal);
            case 0xb4: return emit("lfs", {Gv, M}, 0, Flow::Normal);
            case 0xb5: return emit("lgs", {Gv, M}, 0, Flow::Normal);
            case 0xb6: return emit("movzx", {Gv, Eb}, 0, Flow::Normal);
            case 0xb7: return emit("movzx", {Gv, Ew}, 0, Flow::Normal);
            case 0xb8:
                if (last_rep_ == 0xf3) { insn_.rep = false; return emit("popcnt", {Gv, Ev}, 0, Flow::Normal); }
                return false;
            case 0xb9: return emit("ud1", {Gv, Ev}, 0, Flow::Stop);
            case 0xba: {
                read_modrm();
                static constexpr const char* n[8] = {nullptr, nullptr, nullptr, nullptr, "bt", "bts", "btr", "btc"};
                return n[modrm_.reg] ? emit(n[modrm_.reg], {Ev, Ib}, 0, Flow::Normal) : false;
            }
            case 0xbb: return emit("btc", {Ev, Gv}, 0, Flow::Normal);
            case 0xbc:
                if (last_rep_ == 0xf3) { insn_.rep = false; return emit("tzcnt", {Gv, Ev}, 0, Flow::Normal); }
                return emit("bsf", {Gv, Ev}, 0, Flow::Normal);
            case 0xbd:
                if (last_rep_ == 0xf3) { insn_.rep = false; return emit("lzcnt", {Gv, Ev}, 0, Flow::Normal); }
                return emit("bsr", {Gv, Ev}, 0, Flow::Normal);
            case 0xbe: return emit("movsx", {Gv, Eb}, 0, Flow::Normal);
            case 0xbf: return emit("movsx", {Gv, Ew}, 0, Flow::Normal);
            case 0xc0: return emit("xadd", {Eb, Gb}, 0, Flow::Normal);
            case 0xc1: return emit("xadd", {Ev, Gv}, 0, Flow::Normal);
            case 0xc3: return emit("movnti", {M, Gy}, 0, Flow::Normal);
            case 0xc4: {
                const bool xmm = insn_.opsize;
                insn_.opsize = false;
                if (!emit("pinsrw", {xmm ? Vx : Pq, Ew, Ib}, 0, Flow::Normal)) return false;
                if (insn_.ops[1].kind == OpKind::Reg) insn_.ops[1] = reg_op(gpr(insn_.ops[1].reg.num, 4), 4);  // r32 form
                return true;
            }
            case 0xc5: return emit("pextrw", {Gd, insn_.opsize ? Ux : Nq, Ib}, 0, Flow::Normal);
            case 0xc7: return decode_grp9();
            case 0xff: return emit("ud0", {Gv, Ev}, 0, Flow::Stop);
        }
        return decode_sse(op);
    }

    bool push_seg(std::uint8_t seg) {
        insn_.ops[insn_.op_count++] = reg_op({RegClass::Seg, seg}, 2);
        return true;
    }

    bool decode_sse(std::uint8_t op) {
        const SseEntry* s = find_sse(op);
        if (!s) return false;
        const int pfx = mandatory_prefix();
        const char* name = s->names[pfx];
        if (!name) return false;
        if (pfx == 2) insn_.rep = false;
        if (pfx == 3) insn_.repne = false;
        if (pfx == 1) insn_.opsize = false;

        vec_len_ = 16;
        Spec dst = s->dst, src = s->src;
        // MMX forms use mm registers; with a 66/F3/F2 prefix they become xmm forms.
        auto to_xmm = [](Spec x) { return x == Pq ? Vx : x == Qq ? Wx : x == Nq ? Ux : x; };
        if (pfx != 0) { dst = to_xmm(dst); src = to_xmm(src); }
        if (op == 0x7e && pfx == 2) { dst = Vx; src = Wq; }
        if ((op == 0x12 || op == 0x16) && pfx == 2) src = Wx;                 // movsldup / movshdup                   // movq xmm, xmm/m64
        if (op == 0xd6 && pfx == 2) { dst = Vx; src = Nq; }                   // movq2dq
        if (op == 0xd6 && pfx == 3) { dst = Pq; src = Ux; }                   // movdq2q
        if ((op == 0x6e || op == 0x7e) && rex_w()) name = "movq";
        if ((op == 0x10 || op == 0x11) && pfx >= 2) {                        // movss / movsd scalar memory size
            Spec scalar = pfx == 2 ? Wss : Wsd;
            if (op == 0x10) src = scalar; else dst = scalar;
        }
        // scalar arithmetic, conversions and compares read only one element from memory
        const bool scalar_op = (op >= 0x51 && op <= 0x5f && op != 0x5b) || op == 0xc2 || op == 0x2c || op == 0x2d;
        if (scalar_op && pfx >= 2) src = pfx == 2 ? Wss : Wsd;
        if ((op == 0x2e || op == 0x2f) && pfx <= 1) src = pfx == 0 ? Wss : Wsd;
        if ((op == 0x5a && pfx == 0) || (op == 0xe6 && pfx == 2) || ((op == 0x2c || op == 0x2d) && pfx <= 1)) src = Wq;
        if (op == 0x2a && pfx <= 1) src = Qq;                                  // cvtpi2ps / cvtpi2pd
        if ((op == 0x2c || op == 0x2d) && pfx <= 1) dst = Pq;                  // cvttps2pi / cvtps2pi
        if (op == 0xe7 && pfx == 1) dst = Mxx;                                 // movntdq
        if (pfx == 0 && (op == 0x12 || op == 0x16) && have(1) && (p_[pos_] >> 6) == 3)
            name = op == 0x12 ? "movhlps" : "movlhps";                       // register forms
        if (op == 0xc2) return decode_cmp_predicate(name, dst, src);
        if (pfx == 0 && op >= 0x60 && op <= 0x62) {                          // MMX punpckl*: 32-bit memory source
            if (!emit(name, {dst, src}, 0, Flow::Normal)) return false;
            if (insn_.ops[1].kind == OpKind::Mem) insn_.ops[1].size = 4;
            return true;
        }
        if (s->imm8) return emit(name, {dst, src, Ib}, 0, Flow::Normal);
        return emit(name, {dst, src}, 0, Flow::Normal);
    }

    // cmpps/cmppd/cmpss/cmpsd with predicates 0-7 print as cmpltps, cmpneqsd, ...
    bool decode_cmp_predicate(const char* name, Spec dst, Spec src) {
        if (!emit(name, {dst, src, Ib}, 0, Flow::Normal)) return false;
        const std::uint64_t pred = static_cast<std::uint64_t>(insn_.ops[2].imm);
        static constexpr const char* kPred[8] = {"eq", "lt", "le", "unord", "neq", "nlt", "nle", "ord"};
        if (pred < 8) {
            std::string n(name);
            insn_.mnemonic = intern(n.substr(0, 3) + kPred[pred] + n.substr(3));
            --insn_.op_count;
        }
        return true;
    }

    bool decode_shift_imm(std::uint8_t op) {
        read_modrm();
        if (!ok_ || modrm_.mod != 3) return false;
        static constexpr const char* g12[8] = {nullptr, nullptr, "psrlw", nullptr, "psraw", nullptr, "psllw", nullptr};
        static constexpr const char* g13[8] = {nullptr, nullptr, "psrld", nullptr, "psrad", nullptr, "pslld", nullptr};
        static constexpr const char* g14[8] = {nullptr, nullptr, "psrlq", "psrldq", nullptr, nullptr, "psllq", "pslldq"};
        const char* name = (op == 0x71 ? g12 : op == 0x72 ? g13 : g14)[modrm_.reg];
        if (!name) return false;
        vec_len_ = 16;
        bool xmm = insn_.opsize;
        insn_.opsize = false;
        return emit(name, {xmm ? Ux : Nq, Ib}, 0, Flow::Normal);
    }

    bool decode_grp7() {
        read_modrm();
        if (!ok_) return false;
        if (last_rep_ == 0xf3) {   // CET shadow stack
            if (modrm_.mod != 3 && modrm_.reg == 5) { insn_.rep = false; return emit("rstorssp", {Mq}, 0, Flow::Normal); }
            if (modrm_.mod == 3 && modrm_.reg == 5 && modrm_.rm == 2) { insn_.rep = false; return emit("saveprevssp", {}, 0, Flow::Normal); }
            if (modrm_.mod == 3 && modrm_.reg == 5 && modrm_.rm == 0) { insn_.rep = false; return emit("setssbsy", {}, 0, Flow::Normal); }
        }
        if (modrm_.mod != 3) {
            static constexpr const char* n[8] = {"sgdt", "sidt", "lgdt", "lidt", "smsw", nullptr, "lmsw", "invlpg"};
            if (!n[modrm_.reg]) return false;
            return emit(n[modrm_.reg], {modrm_.reg == 4 || modrm_.reg == 6 ? Ew : M}, 0, Flow::Normal);
        }
        const std::uint8_t b = static_cast<std::uint8_t>(0xc0 | (modrm_.reg << 3) | modrm_.rm);
        switch (b) {
            case 0xc1: return emit("vmcall", {}, 0, Flow::Normal);
            case 0xc2: return emit("vmlaunch", {}, 0, Flow::Normal);
            case 0xc3: return emit("vmresume", {}, 0, Flow::Normal);
            case 0xc4: return emit("vmxoff", {}, 0, Flow::Normal);
            case 0xc8: return emit("monitor", {}, 0, Flow::Normal);
            case 0xc9: return emit("mwait", {}, 0, Flow::Normal);
            case 0xca: return emit("clac", {}, 0, Flow::Normal);
            case 0xcb: return emit("stac", {}, 0, Flow::Normal);
            case 0xd0: return emit("xgetbv", {}, 0, Flow::Normal);
            case 0xd1: return emit("xsetbv", {}, 0, Flow::Normal);
            case 0xd5: return emit("xend", {}, 0, Flow::Normal);
            case 0xd6: return emit("xtest", {}, 0, Flow::Normal);
            case 0xee: return emit("rdpkru", {}, 0, Flow::Normal);
            case 0xef: return emit("wrpkru", {}, 0, Flow::Normal);
            case 0xf8: return emit("swapgs", {}, 0, Flow::Normal);
            case 0xf9: return emit("rdtscp", {}, 0, Flow::Normal);
        }
        if (modrm_.reg == 4) return emit("smsw", {Ev}, 0, Flow::Normal);
        if (modrm_.reg == 6) return emit("lmsw", {Ew}, 0, Flow::Normal);
        return false;
    }

    bool decode_grp9() {
        read_modrm();
        if (!ok_) return false;
        if (modrm_.mod != 3) {
            if (modrm_.reg == 1) return emit(rex_w() ? "cmpxchg16b" : "cmpxchg8b", {rex_w() ? Mx : Mq}, 0, Flow::Normal);
            if (modrm_.reg == 6) return emit("vmptrld", {Mq}, 0, Flow::Normal);
            if (modrm_.reg == 7) return emit("vmptrst", {Mq}, 0, Flow::Normal);
            return false;
        }
        if (modrm_.reg == 6) return emit("rdrand", {Ev}, 0, Flow::Normal);
        if (modrm_.reg == 7) {
            if (last_rep_ == 0xf3) { insn_.rep = false; return emit("rdpid", {Ry}, kF64, Flow::Normal); }
            return emit("rdseed", {Ev}, 0, Flow::Normal);
        }
        return false;
    }

    bool decode_grp15() {
        read_modrm();
        if (!ok_) return false;
        if (modrm_.mod != 3) {
            static constexpr const char* n[8] = {"fxsave", "fxrstor", "ldmxcsr", "stmxcsr", "xsave", "xrstor", "xsaveopt", "clflush"};
            const char* name = n[modrm_.reg];
            if (insn_.opsize && modrm_.reg == 7) { insn_.opsize = false; name = "clflushopt"; }
            if (insn_.opsize && modrm_.reg == 6) { insn_.opsize = false; name = "clwb"; }
            if (rex_w() && modrm_.reg <= 1) name = modrm_.reg == 0 ? "fxsave64" : "fxrstor64";
            if (rex_w() && (modrm_.reg == 4 || modrm_.reg == 5)) name = modrm_.reg == 4 ? "xsave64" : "xrstor64";
            return emit(name, {modrm_.reg == 2 || modrm_.reg == 3 ? Md : M}, 0, Flow::Normal);
        }
        if (last_rep_ == 0xf3 && modrm_.reg == 5) {
            insn_.rep = false;
            return emit(rex_w() ? "incsspq" : "incsspd", {Ey}, 0, Flow::Normal);
        }
        if (last_rep_ == 0xf3 && modrm_.reg <= 3) {
            insn_.rep = false;
            static constexpr const char* n[4] = {"rdfsbase", "rdgsbase", "wrfsbase", "wrgsbase"};
            return emit(n[modrm_.reg], {Ey}, 0, Flow::Normal);
        }
        if (modrm_.reg == 5) return emit("lfence", {}, 0, Flow::Normal);
        if (modrm_.reg == 6) return emit("mfence", {}, 0, Flow::Normal);
        if (modrm_.reg == 7) return emit("sfence", {}, 0, Flow::Normal);
        return false;
    }

    bool decode_0f38() {
        std::uint8_t op = next();
        if (!ok_) return false;
        const int pfx = mandatory_prefix();
        vec_len_ = 16;
        if (op == 0xf0 || op == 0xf1) {
            if (pfx == 3) {
                insn_.repne = false;
                return emit("crc32", {Gy, op == 0xf0 ? Eb : Ev}, 0, Flow::Normal);
            }
            return emit("movbe", op == 0xf0 ? std::initializer_list<Spec>{Gv, Ev} : std::initializer_list<Spec>{Ev, Gv}, 0, Flow::Normal);
        }
        if (op == 0xf6) {
            if (pfx == 1) { insn_.opsize = false; return emit("adcx", {Gy, Ey}, 0, Flow::Normal); }
            if (pfx == 2) { insn_.rep = false; return emit("adox", {Gy, Ey}, 0, Flow::Normal); }
            return false;
        }
        const ThreeByte* e = find3(k0F38, op);
        if (!e) {
            read_modrm();  // keep the length right for unknown entries
            return emit("(0f38)", {}, 0, Flow::Normal);
        }
        if (pfx == 1 && e->name) {
            insn_.opsize = false;
            // pmovsx / pmovzx read half, a quarter or an eighth of a register from memory
            const int lo = op & 0x0f;
            if ((op & 0xf0) == 0x20 || (op & 0xf0) == 0x30) {
                if (lo <= 5) {
                    static constexpr Spec kSrc[6] = {Wq, Wd, Wd, Wq, Wd, Wq};
                    Spec src = kSrc[lo];
                    if (lo == 2) src = Wd;   // bq: 2 bytes, printed as word
                    if (!emit(e->name, {Vx, src}, 0, Flow::Normal)) return false;
                    if (insn_.ops[1].kind == OpKind::Mem) insn_.ops[1].size = static_cast<std::uint8_t>(lo == 2 ? 2 : lo == 1 || lo == 4 ? 4 : 8);
                    return true;
                }
            }
            if (!emit(e->name, {Vx, Wx}, 0, Flow::Normal)) return false;
            if (op == 0x10 || op == 0x14 || op == 0x15)   // pblendvb / blendvps / blendvpd: implicit xmm0
                insn_.ops[insn_.op_count++] = reg_op({RegClass::Xmm, 0}, 16);
            return true;
        }
        if (pfx == 0 && e->name_np) {
            bool sha = op >= 0xc8;
            if (!emit(e->name_np, {sha ? Vx : Pq, sha ? Wx : Qq}, 0, Flow::Normal)) return false;
            if (op == 0xcb) insn_.ops[insn_.op_count++] = reg_op({RegClass::Xmm, 0}, 16);   // sha256rnds2: implicit xmm0
            return true;
        }
        read_modrm();
        return emit("(0f38)", {}, 0, Flow::Normal);
    }

    bool decode_0f3a() {
        std::uint8_t op = next();
        if (!ok_) return false;
        const int pfx = mandatory_prefix();
        vec_len_ = 16;
        const ThreeByte* e = find3(k0F3A, op);
        const char* name = nullptr;
        bool mmx = false;
        if (e && pfx == 1) name = e->name;
        if (e && pfx == 0) { name = e->name_np; mmx = op == 0x0f; }
        if (pfx == 1) insn_.opsize = false;
        if (!name) {
            read_modrm();
            next();
            return emit("(0f3a)", {}, 0, Flow::Normal);
        }
        if (op == 0x16 && rex_w()) name = "pextrq";
        if (op == 0x22 && rex_w()) name = "pinsrq";
        if (op >= 0x14 && op <= 0x17) {
            if (!emit(name, {op == 0x16 ? Ed_q : op == 0x14 ? Eb : op == 0x15 ? Ew : Ed, Vx, Ib}, 0, Flow::Normal)) return false;
            // pextrb / pextrw to a register write the whole r32
            if ((op == 0x14 || op == 0x15) && insn_.ops[0].kind == OpKind::Reg) insn_.ops[0] = reg_op(gpr(modrm_.rm + rex_b(), 4), 4);
            return true;
        }
        if (op == 0x20) return emit(name, {Vx, Eb, Ib}, 0, Flow::Normal);
        if (op == 0x22) return emit(name, {Vx, Ed_q, Ib}, 0, Flow::Normal);
        if (!emit(name, {mmx ? Pq : Vx, mmx ? Qq : Wx, Ib}, 0, Flow::Normal)) return false;
        if (op == 0x44) apply_predicates();
        return true;
    }

    // --- VEX / EVEX / XOP --------------------------------------------------------------------
    struct VexState {
        int map = 1, pp = 0, vvvv = 0;   // vvvv already inverted: register number 0..15
        bool w = false;
        bool evex = false, bcst_bit = false, zero = false;
        int aaa = 0, ll = 0;
    };

    RegClass cls_for(int len) const { return len >= 64 ? RegClass::Zmm : len == 32 ? RegClass::Ymm : RegClass::Xmm; }

    int elem_size(const vex::Entry& e, const VexState& v) const { return e.elem ? e.elem : (v.w ? 8 : 4); }

    // Memory operand with EVEX compressed displacement (disp8 * N, N = bytes accessed).
    Operand vex_mem(int size, const VexState& v) {
        Operand o = mem_op(size);
        if (v.evex && modrm_.mod == 1 && size > 0) o.mem.disp *= size;
        return o;
    }

    Operand vex_vec_rm(int len, int mem_size, const VexState& v, int elem, bool allow_bcst) {
        if (modrm_.mod == 3)
            return reg_op({cls_for(len), static_cast<std::uint8_t>(modrm_.rm + rex_b() + evex_x_)}, len);
        if (v.evex && v.bcst_bit && allow_bcst) {
            insn_.broadcast = static_cast<std::uint8_t>(mem_size / elem);
            return vex_mem(elem, v);
        }
        return vex_mem(mem_size, v);
    }

    bool vex_operand(vex::Op op, const vex::Entry& e, const VexState& v, Operand& out) {
        const int L = vec_len_;
        const int half = L / 2 < 16 ? 16 : L / 2;
        const int elem = elem_size(e, v);
        const int gsz = v.w ? 8 : 4;
        auto vreg = [&](int len, int num) { return reg_op({cls_for(len), static_cast<std::uint8_t>(num)}, len); };
        const int reg_num = modrm_.reg + rex_r() + evex_r2_;
        const int vvvv_num = v.vvvv + evex_v2_;
        switch (op) {
            case vex::o_: return false;
            case vex::V: out = vreg(L, reg_num); return true;
            case vex::Vx: out = vreg(16, reg_num); return true;
            case vex::Vh: out = vreg(half, reg_num); return true;
            case vex::H: out = vreg(L, vvvv_num); return true;
            case vex::Hx: out = vreg(16, vvvv_num); return true;
            case vex::W: out = vex_vec_rm(L, L, v, elem, true); return true;
            case vex::Wx: out = vex_vec_rm(16, 16, v, elem, false); return true;
            case vex::Wy: out = vex_vec_rm(32, 32, v, elem, false); return true;
            case vex::Wh: out = vex_vec_rm(half, L / 2, v, elem, true); return true;
            case vex::Wq4: out = vex_vec_rm(16, L / 4, v, elem, false); return true;
            case vex::Wq8: out = vex_vec_rm(16, L / 8, v, elem, false); return true;
            case vex::Ws: out = vex_vec_rm(16, elem, v, elem, false); return true;
            case vex::Wd: out = vex_vec_rm(16, 4, v, elem, false); return true;
            case vex::Wqw: out = vex_vec_rm(16, 8, v, elem, false); return true;
            case vex::Ww: out = vex_vec_rm(16, 2, v, elem, false); return true;
            case vex::Wb: out = vex_vec_rm(16, 1, v, elem, false); return true;
            case vex::U: case vex::Ux:
                if (modrm_.mod != 3) { ok_ = false; return false; }
                out = vreg(op == vex::U ? L : 16, modrm_.rm + rex_b() + evex_x_);
                return true;
            case vex::M: case vex::Mx: case vex::Md: case vex::Mq:
                if (modrm_.mod != 3) {
                    out = vex_mem(op == vex::M ? L : op == vex::Mx ? 16 : op == vex::Md ? 4 : 8, v);
                    return true;
                }
                ok_ = false;
                return false;
            case vex::Gy: out = reg_op(gpr(modrm_.reg + rex_r(), gsz), gsz); return true;
            case vex::Gd: out = reg_op(gpr(modrm_.reg + rex_r(), 4), 4); return true;
            case vex::By: out = reg_op(gpr(v.vvvv, gsz), gsz); return true;
            case vex::Ey: out = modrm_.mod == 3 ? reg_op(gpr(modrm_.rm + rex_b(), gsz), gsz) : vex_mem(gsz, v); return true;
            case vex::Ed: out = modrm_.mod == 3 ? reg_op(gpr(modrm_.rm + rex_b(), 4), 4) : vex_mem(4, v); return true;
            case vex::Ew: out = modrm_.mod == 3 ? reg_op(gpr(modrm_.rm + rex_b(), 4), 4) : vex_mem(2, v); return true;
            case vex::Eb: out = modrm_.mod == 3 ? reg_op(gpr(modrm_.rm + rex_b(), 4), 4) : vex_mem(1, v); return true;
            case vex::Rd:
                if (modrm_.mod != 3) { ok_ = false; return false; }
                out = reg_op(gpr(modrm_.rm + rex_b(), 4), 4);
                return true;
            case vex::Kr: out = reg_op({RegClass::Mask, static_cast<std::uint8_t>(modrm_.reg & 7)}, 8); return true;
            case vex::Kv: out = reg_op({RegClass::Mask, static_cast<std::uint8_t>(v.vvvv & 7)}, 8); return true;
            case vex::Km: out = modrm_.mod == 3 ? reg_op({RegClass::Mask, static_cast<std::uint8_t>(modrm_.rm & 7)}, 8) : vex_mem(8, v); return true;
            case vex::Ib: out = imm_op(static_cast<std::int64_t>(read_le(1)), 1); return true;
            case vex::Is4: {
                std::uint8_t imm = static_cast<std::uint8_t>(read_le(1));
                out = vreg(L, imm >> 4);
                return true;
            }
            case vex::VSd: case vex::VSq: {
                if (modrm_.mod == 3 || !sib_present_) { ok_ = false; return false; }
                // the index register is a vector: dword indices fill L (or half of it for
                // qword data), qword indices always fill L
                int idx_len = op == vex::VSq ? L : (v.w ? half : L);
                Operand o = vex_mem(elem, v);
                o.mem.index = {cls_for(idx_len), static_cast<std::uint8_t>(sib_index_ + evex_v2_)};
                o.mem.riz = false;
                out = o;
                return true;
            }
        }
        return false;
    }

    // "vpxor{d|q}" -> "vpxord" / "vpxorq"
    std::string_view pick_name(const char* name, bool w) {
        const char* brace = std::strchr(name, '{');
        if (!brace) return name;
        const char* bar = std::strchr(brace, '|');
        const char* close = std::strchr(brace, '}');
        std::string s(name, brace);
        if (w) s.append(bar + 1, close);
        else s.append(brace + 1, bar);
        s += close + 1;
        return intern(s);
    }

    const vex::Entry* vex_lookup(const VexState& v, std::uint8_t op) const {
        const std::uint8_t enc = v.evex ? vex::EVEXONLY : vex::VEXONLY;
        const int mod = have(1) ? p_[pos_] >> 6 : -1;
        const int reg = have(1) ? (p_[pos_] >> 3) & 7 : -1;
        for (const auto& e : vex::kTable) {
            if (e.op != op || e.map != v.map || e.pp != v.pp || !(e.enc & enc)) continue;
            if (e.w >= 0 && e.w != static_cast<int>(v.w)) continue;
            if (e.reg >= 0 && e.reg != reg) continue;
            if (e.mod == 0 && mod == 3) continue;
            if (e.mod == 3 && mod != 3) continue;
            return &e;
        }
        return nullptr;
    }

    bool vex_finish(const VexState& v, std::uint8_t op) {
        op_ = op;
        insn_.flow = Flow::Normal;
        if (v.map == 1 && op == 0x77 && !v.evex) {
            insn_.mnemonic = vec_len_ == 32 ? "vzeroall" : "vzeroupper";
            return true;
        }
        if (!v.evex && v.map == 1 && decode_kmask(v, op)) return ok_;
        if (!ok_) return false;

        std::string_view name;
        vex::Op ops[4] = {};
        vex::Entry fma{};
        const vex::Entry* e = vex_lookup(v, op);
        if (!e && v.map == 2 && v.pp == 1 && ((op >= 0x96 && op <= 0x9f) || (op >= 0xa6 && op <= 0xaf) || (op >= 0xb6 && op <= 0xbf))) {
            // FMA: 0x?6 fmaddsub, ?7 fmsubadd, ?8/?9 fmadd, ?A/?B fmsub, ?C/?D fnmadd, ?E/?F fnmsub;
            // odd low nibble (from 9) = scalar; high nibble 9/A/B = operand order 132/213/231.
            static constexpr const char* kOp[10] = {"fmaddsub", "fmsubadd", "fmadd", "fmadd", "fmsub", "fmsub", "fnmadd", "fnmadd", "fnmsub", "fnmsub"};
            const int lo = op & 15, hi = op >> 4;
            const bool scalar = lo >= 8 && (lo & 1);
            std::string n = std::string("v") + kOp[lo - 6] + (hi == 9 ? "132" : hi == 0xa ? "213" : "231") +
                            (scalar ? (v.w ? "sd" : "ss") : (v.w ? "pd" : "ps"));
            name = intern(n);
            fma = vex::Entry{2, 1, op, -1, -1, -1, vex::BOTH, nullptr, {scalar ? vex::Vx : vex::V, scalar ? vex::Hx : vex::H, scalar ? vex::Ws : vex::W, vex::o_}, 0};
            e = &fma;
        } else if (e) {
            name = pick_name(e->name, v.w);
        } else {
            // unknown VEX/EVEX opcode: still consume ModRM (+ imm8 for map 3) so the length is right
            insn_.mnemonic = v.evex ? "(evex)" : "(vex)";
            read_modrm();
            if (v.map == 3) next();
            return ok_;
        }
        for (int i = 0; i < 4; ++i) ops[i] = e->ops[i];

        read_modrm();
        if (!ok_) return false;

        // EVEX register-register with b=1: embedded rounding / SAE, vector length is 512
        if (v.evex && v.bcst_bit && modrm_.mod == 3) {
            const bool sae_only = name.find("max") != std::string_view::npos || name.find("min") != std::string_view::npos ||
                                  name.find("cvtt") != std::string_view::npos || name.find("comi") != std::string_view::npos ||
                                  name.find("getexp") != std::string_view::npos || name.find("getmant") != std::string_view::npos ||
                                  name.find("range") != std::string_view::npos || name.find("reduce") != std::string_view::npos ||
                                  name.find("rndscale") != std::string_view::npos || name.find("fixupimm") != std::string_view::npos ||
                                  name.find("cmp") != std::string_view::npos || name == "vcvtps2pd" || name == "vcvtss2sd" ||
                                  name == "vcvtph2ps" || name == "vcvtps2ph";
            insn_.rounding = static_cast<std::int8_t>(sae_only ? 4 : v.ll);
            vec_len_ = 64;
        }

        // gathers with qword indices and dword data: the data registers are half length
        if (!v.w && (ops[1] == vex::VSq || ops[0] == vex::VSq)) {
            for (auto& o : ops) {
                if (o == vex::V) o = vex::Vh;
                if (o == vex::H) o = vex::Vh == o ? o : vex::H;
            }
        }

        if (name == "vmovddup" && vec_len_ == 16) ops[1] = vex::Wqw;
        insn_.mnemonic = name;
        for (auto o : ops) {
            if (o == vex::o_) break;
            Operand out;
            if (!vex_operand(o, *e, v, out)) return false;
            insn_.ops[insn_.op_count++] = out;
        }
        if (!ok_) return false;
        if (v.evex) {
            if (v.aaa) insn_.mask = {RegClass::Mask, static_cast<std::uint8_t>(v.aaa)};
            insn_.zeroing = v.zero;
        }
        apply_predicates();
        return true;
    }

    // vcmpps / vpcmpd ...: predicate immediates become part of the mnemonic, as objdump prints them.
    void apply_predicates() {
        std::string_view n = insn_.mnemonic;
        if (insn_.op_count < 3 || insn_.ops[insn_.op_count - 1].kind != OpKind::Imm) return;
        const auto pred = static_cast<std::uint64_t>(insn_.ops[insn_.op_count - 1].imm);
        if (n == "vpclmulqdq" || n == "pclmulqdq") {
            if ((pred & ~0x11ULL) == 0) {   // imm8 bits 0 and 4 select the quadwords
                std::string alias = std::string(n.substr(0, n.size() - 3)) + ((pred & 1) ? "hq" : "lq") + ((pred & 0x10) ? "hq" : "lq") + "dq";
                insn_.mnemonic = intern(alias);
                --insn_.op_count;
            }
            return;
        }
        if (n.starts_with("vcmp") && pred < 32) {
            static constexpr const char* kPred[32] = {
                "eq", "lt", "le", "unord", "neq", "nlt", "nle", "ord", "eq_uq", "nge", "ngt", "false", "neq_oq", "ge", "gt", "true",
                "eq_os", "lt_oq", "le_oq", "unord_s", "neq_us", "nlt_uq", "nle_uq", "ord_s", "eq_us", "nge_uq", "ngt_uq", "false_os",
                "neq_os", "ge_oq", "gt_oq", "true_us"};
            insn_.mnemonic = intern("vcmp" + std::string(kPred[pred]) + std::string(n.substr(4)));
            --insn_.op_count;
        } else if (n.starts_with("vpcmp") && n.size() <= 7 && pred != 3 && pred < 7) {
            // vpcmp{u}{b,w,d,q}
            static constexpr const char* kPred[8] = {"eq", "lt", "le", "", "neq", "nlt", "nle", ""};
            insn_.mnemonic = intern("vpcmp" + std::string(kPred[pred]) + std::string(n.substr(5)));
            --insn_.op_count;
        }
    }

    // AVX-512 opmask instructions (VEX map 0F): kand, kor, kmov, kortest ...
    bool decode_kmask(const VexState& v, std::uint8_t op) {
        const char* base = nullptr;
        enum { KKK, KK, KMOV } form = KKK;
        switch (op) {
            case 0x41: base = "kand"; break;
            case 0x42: base = "kandn"; break;
            case 0x44: base = "knot"; form = KK; break;
            case 0x45: base = "kor"; break;
            case 0x46: base = "kxnor"; break;
            case 0x47: base = "kxor"; break;
            case 0x4a: base = "kadd"; break;
            case 0x4b: base = "kunpck"; break;
            case 0x90: case 0x91: case 0x92: case 0x93: base = "kmov"; form = KMOV; break;
            case 0x98: base = "kortest"; form = KK; break;
            case 0x99: base = "ktest"; form = KK; break;
            default: return false;
        }
        read_modrm();
        if (!ok_) return true;
        std::string sfx;
        if (op == 0x4b) sfx = v.pp == 1 ? "bw" : v.w ? "dq" : "wd";
        else if (op == 0x92 || op == 0x93) sfx = v.pp == 0 ? "w" : v.pp == 1 ? "b" : v.w ? "q" : "d";
        else sfx = v.pp == 1 ? (v.w ? "d" : "b") : (v.w ? "q" : "w");
        insn_.mnemonic = intern(std::string(base) + sfx);
        auto k = [&](int n) { return reg_op({RegClass::Mask, static_cast<std::uint8_t>(n & 7)}, 8); };
        const int msz = sfx == "b" ? 1 : sfx == "w" ? 2 : sfx == "d" ? 4 : 8;
        const int gsz = sfx == "q" ? 8 : 4;
        if (form == KMOV) {
            Operand rm = modrm_.mod == 3 ? k(modrm_.rm) : mem_op(msz);
            switch (op) {
                case 0x90: insn_.ops[0] = k(modrm_.reg); insn_.ops[1] = rm; break;
                case 0x91: if (modrm_.mod == 3) { ok_ = false; return true; } insn_.ops[0] = rm; insn_.ops[1] = k(modrm_.reg); break;
                case 0x92: if (modrm_.mod != 3) { ok_ = false; return true; } insn_.ops[0] = k(modrm_.reg); insn_.ops[1] = reg_op(gpr(modrm_.rm + rex_b(), gsz), gsz); break;
                case 0x93: if (modrm_.mod != 3) { ok_ = false; return true; } insn_.ops[0] = reg_op(gpr(modrm_.reg + rex_r(), gsz), gsz); insn_.ops[1] = k(modrm_.rm); break;
            }
            insn_.op_count = 2;
            return true;
        }
        if (modrm_.mod != 3) { ok_ = false; return true; }
        insn_.ops[insn_.op_count++] = k(modrm_.reg);
        if (form == KKK) insn_.ops[insn_.op_count++] = k(v.vvvv);
        insn_.ops[insn_.op_count++] = k(modrm_.rm);
        return true;
    }

    bool decode_vex(std::uint8_t first) {
        insn_.vex = true;
        if (insn_.rex || insn_.lock || insn_.opsize || last_rep_) return false;  // #UD with these prefixes
        VexState v;
        std::uint8_t b1 = next();
        if (first == 0xc5) {
            insn_.rex = static_cast<std::uint8_t>(0x40 | ((b1 & 0x80) ? 0 : 4));
            v.vvvv = (~b1 >> 3) & 15;
            vec_len_ = (b1 & 4) ? 32 : 16;
            v.pp = b1 & 3;
        } else {
            std::uint8_t b2 = next();
            insn_.rex = static_cast<std::uint8_t>(0x40 | ((b1 & 0x80) ? 0 : 4) | ((b1 & 0x40) ? 0 : 2) | ((b1 & 0x20) ? 0 : 1) | ((b2 & 0x80) ? 8 : 0));
            v.map = b1 & 0x1f;
            v.w = b2 & 0x80;
            v.vvvv = (~b2 >> 3) & 15;
            vec_len_ = (b2 & 4) ? 32 : 16;
            v.pp = b2 & 3;
            if (v.map < 1 || v.map > 3) return false;
        }
        vex_w_ = v.w;
        std::uint8_t op = next();
        if (!ok_) return false;
        return vex_finish(v, op);
    }

    bool decode_evex() {
        insn_.evex = true;
        if (insn_.rex || insn_.opsize || last_rep_) return false;
        std::uint8_t p0 = next(), p1 = next(), p2 = next();
        if (!ok_ || !(p1 & 4)) return false;  // bit 2 of P1 is fixed at 1
        VexState v;
        v.evex = true;
        v.map = p0 & 7;
        insn_.rex = static_cast<std::uint8_t>(0x40 | ((p0 & 0x80) ? 0 : 4) | ((p0 & 0x40) ? 0 : 2) | ((p0 & 0x20) ? 0 : 1) | ((p1 & 0x80) ? 8 : 0));
        evex_r2_ = (p0 & 0x10) ? 0 : 16;
        evex_x_ = (p0 & 0x40) ? 0 : 16;   // EVEX.X extends r/m when it names a register
        v.w = p1 & 0x80;
        vex_w_ = v.w;
        v.vvvv = (~p1 >> 3) & 15;
        v.pp = p1 & 3;
        v.zero = p2 & 0x80;
        v.ll = (p2 >> 5) & 3;
        v.bcst_bit = p2 & 0x10;
        evex_v2_ = (p2 & 8) ? 0 : 16;
        v.aaa = p2 & 7;
        vec_len_ = v.ll == 0 ? 16 : v.ll == 1 ? 32 : 64;
        std::uint8_t op = next();
        if (!ok_) return false;
        if (v.map == 5 || v.map == 6) {  // AVX512-FP16: ModRM, imm8 only for a few map-5 opcodes
            insn_.mnemonic = "(evex-fp16)";
            insn_.flow = Flow::Normal;
            read_modrm();
            return ok_;
        }
        if (v.map < 1 || v.map > 3) return false;
        return vex_finish(v, op);
    }

    static const char* xop_hadd(std::uint8_t op) {
        switch (op) {
            case 0xc1: return "vphaddbw";  case 0xc2: return "vphaddbd";  case 0xc3: return "vphaddbq";
            case 0xc6: return "vphaddwd";  case 0xc7: return "vphaddwq";  case 0xcb: return "vphadddq";
            case 0xd1: return "vphaddubw"; case 0xd2: return "vphaddubd"; case 0xd3: return "vphaddubq";
            case 0xd6: return "vphadduwd"; case 0xd7: return "vphadduwq"; case 0xdb: return "vphaddudq";
            case 0xe1: return "vphsubbw";  case 0xe2: return "vphsubwd";  case 0xe3: return "vphsubdq";
            default: return nullptr;
        }
    }
    static const char* xop_macc(std::uint8_t op) {
        switch (op) {
            case 0x85: return "vpmacssww";  case 0x86: return "vpmacsswd"; case 0x87: return "vpmacssdql";
            case 0x8e: return "vpmacssdd";  case 0x8f: return "vpmacssdqh"; case 0x95: return "vpmacsww";
            case 0x96: return "vpmacswd";   case 0x97: return "vpmacsdql"; case 0x9e: return "vpmacsdd";
            case 0x9f: return "vpmacsdqh";  case 0xa6: return "vpmadcsswd"; case 0xb6: return "vpmadcswd";
            default: return nullptr;
        }
    }

    // AMD XOP (8F escape with map 8, 9 or 10). Map 8 has an imm8, map 10 an imm32.
    bool decode_xop() {
        insn_.xop = true;
        std::uint8_t b1 = next(), b2 = next();
        const int map = b1 & 0x1f;
        insn_.rex = static_cast<std::uint8_t>(0x40 | ((b1 & 0x80) ? 0 : 4) | ((b1 & 0x40) ? 0 : 2) | ((b1 & 0x20) ? 0 : 1) | ((b2 & 0x80) ? 8 : 0));
        vex_w_ = b2 & 0x80;
        const int vvvv = (~b2 >> 3) & 15;
        vec_len_ = (b2 & 4) ? 32 : 16;
        std::uint8_t op = next();
        read_modrm();
        if (!ok_) return false;
        insn_.flow = Flow::Normal;
        static constexpr const char* kSz = "bwdq";
        std::string name;
        bool imm8 = map == 8, imm32 = map == 10, three = true;
        if (map == 8) {
            if (op >= 0xc0 && op <= 0xc3) { name = std::string("vprot") + kSz[op & 3]; three = false; }
            else if (op >= 0xcc && op <= 0xcf) name = std::string("vpcom") + kSz[op & 3];
            else if (op >= 0xec && op <= 0xef) name = std::string("vpcomu") + kSz[op & 3];
            else if (const char* m = xop_macc(op)) name = m;
            else if (op == 0xa2) name = "vpcmov";
            else if (op == 0xa3) name = "vpperm";
            else name = "(xop)";
        } else if (map == 9) {
            if (op >= 0x90 && op <= 0x93) name = std::string("vprot") + kSz[op & 3];
            else if (op >= 0x94 && op <= 0x97) name = std::string("vpshl") + kSz[op & 3];
            else if (op >= 0x98 && op <= 0x9b) name = std::string("vpsha") + kSz[op & 3];
            else if (const char* h = xop_hadd(op)) { name = h; three = false; }
            else if (op >= 0x80 && op <= 0x83) { name = op < 0x82 ? (op == 0x80 ? "vfrczps" : "vfrczpd") : (op == 0x82 ? "vfrczss" : "vfrczsd"); three = false; }
            else name = "(xop)";
        } else if (map == 10) {
            name = op == 0x10 ? "bextr" : "(xop)";
        } else {
            return false;
        }
        insn_.mnemonic = intern(name);
        const bool four = map == 8 && (xop_macc(op) || op == 0xa2 || op == 0xa3);
        const bool nds = map == 8 && op >= 0xcc;   // vpcom*: reg, vvvv, r/m, imm8
        if (four || nds) {
            auto vr = [&](int n) { return reg_op({cls_for(vec_len_), static_cast<std::uint8_t>(n)}, vec_len_); };
            insn_.ops[insn_.op_count++] = vr(modrm_.reg + rex_r());
            insn_.ops[insn_.op_count++] = vr(vvvv);
            Operand rm = modrm_.mod == 3 ? vr(modrm_.rm + rex_b()) : mem_op(vec_len_);
            std::uint8_t ib = static_cast<std::uint8_t>(read_le(1));
            Operand last = four ? vr(ib >> 4) : imm_op(ib, 1);
            if (four && vex_w_) std::swap(rm, last);   // XOP.W swaps the r/m and imm8[7:4] sources
            insn_.ops[insn_.op_count++] = rm;
            insn_.ops[insn_.op_count++] = last;
            return ok_;
        }
        if (name != "(xop)" && map != 10) {
            insn_.ops[insn_.op_count++] = reg_op({cls_for(vec_len_), static_cast<std::uint8_t>(modrm_.reg + rex_r())}, vec_len_);
            Operand rm = modrm_.mod == 3 ? reg_op({cls_for(vec_len_), static_cast<std::uint8_t>(modrm_.rm + rex_b())}, vec_len_) : mem_op(vec_len_);
            insn_.ops[insn_.op_count++] = rm;
            if (three) insn_.ops[insn_.op_count++] = reg_op({cls_for(vec_len_), static_cast<std::uint8_t>(vvvv)}, vec_len_);
        }
        if (imm8) {
            Operand o = imm_op(static_cast<std::int64_t>(read_le(1)), 1);
            if (insn_.op_count && insn_.op_count < 4) insn_.ops[insn_.op_count++] = o;
        }
        if (imm32) read_le(4);
        return ok_;
    }

    void resolve_relative() {
        const std::uint64_t next_ip = insn_.address + insn_.length;
        for (int i = 0; i < insn_.op_count; ++i) {
            Operand& o = insn_.ops[i];
            if (o.kind == OpKind::Rel) o.target = next_ip + static_cast<std::uint64_t>(o.imm);
            if (o.kind == OpKind::Mem && (o.mem.base.cls == RegClass::Rip || o.mem.base.cls == RegClass::Eip))
                o.target = next_ip + static_cast<std::uint64_t>(o.mem.disp);
        }
    }

    const char* intern_cstr(const std::string& s) { return intern(s).data(); }

    const std::uint8_t* p_;
    std::size_t size_;
    std::size_t pos_ = 0;
    bool ok_ = true;
    Instruction insn_;
    std::uint8_t op_ = 0;
    std::uint8_t last_rep_ = 0;
    ModRM modrm_;
    bool sib_present_ = false;
    std::uint8_t sib_index_ = 0;
    MemRef mem_;
    int vec_len_ = 16;
    bool vex_w_ = false;
    int evex_r2_ = 0, evex_v2_ = 0, evex_x_ = 0;
};

}  // namespace

// Interned mnemonic strings: a small, never-shrinking set (a few hundred entries at most).
namespace {
std::string_view intern(const std::string& s) {
    static std::mutex mu;
    static std::set<std::string> pool;
    std::lock_guard lock(mu);
    return *pool.insert(s).first;
}
}  // namespace

Instruction decode(const std::uint8_t* code, std::size_t size, std::uint64_t address) {
    if (size == 0) {
        Instruction i;
        i.address = address;
        return i;
    }
    return Decoder(code, size, address).run();
}

std::uint64_t Instruction::branch_target() const {
    if ((flow == Flow::Jump || flow == Flow::CondJump || flow == Flow::Call) && op_count > 0 && ops[0].kind == OpKind::Rel)
        return ops[0].target;
    return 0;
}

}  // namespace x64dis
