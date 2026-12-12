#include "x64dis/decoder.hpp"

namespace x64dis {
namespace {

constexpr std::string_view kGpr64[] = {"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                                       "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"};
constexpr std::string_view kGpr32[] = {"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
                                       "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"};
constexpr std::string_view kGpr16[] = {"ax",  "cx",  "dx",   "bx",   "sp",   "bp",   "si",   "di",
                                       "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w"};
constexpr std::string_view kGpr8[] = {"al",  "cl",  "dl",   "bl",   "spl",  "bpl",  "sil",  "dil",
                                      "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"};
constexpr std::string_view kGpr8High[] = {"ah", "ch", "dh", "bh"};
constexpr std::string_view kSeg[] = {"es", "cs", "ss", "ds", "fs", "gs"};

constexpr std::string_view kXmm[] = {
    "xmm0",  "xmm1",  "xmm2",  "xmm3",  "xmm4",  "xmm5",  "xmm6",  "xmm7",  "xmm8",  "xmm9",  "xmm10",
    "xmm11", "xmm12", "xmm13", "xmm14", "xmm15", "xmm16", "xmm17", "xmm18", "xmm19", "xmm20", "xmm21",
    "xmm22", "xmm23", "xmm24", "xmm25", "xmm26", "xmm27", "xmm28", "xmm29", "xmm30", "xmm31"};
constexpr std::string_view kYmm[] = {
    "ymm0",  "ymm1",  "ymm2",  "ymm3",  "ymm4",  "ymm5",  "ymm6",  "ymm7",  "ymm8",  "ymm9",  "ymm10",
    "ymm11", "ymm12", "ymm13", "ymm14", "ymm15", "ymm16", "ymm17", "ymm18", "ymm19", "ymm20", "ymm21",
    "ymm22", "ymm23", "ymm24", "ymm25", "ymm26", "ymm27", "ymm28", "ymm29", "ymm30", "ymm31"};
constexpr std::string_view kZmm[] = {
    "zmm0",  "zmm1",  "zmm2",  "zmm3",  "zmm4",  "zmm5",  "zmm6",  "zmm7",  "zmm8",  "zmm9",  "zmm10",
    "zmm11", "zmm12", "zmm13", "zmm14", "zmm15", "zmm16", "zmm17", "zmm18", "zmm19", "zmm20", "zmm21",
    "zmm22", "zmm23", "zmm24", "zmm25", "zmm26", "zmm27", "zmm28", "zmm29", "zmm30", "zmm31"};
constexpr std::string_view kMmx[] = {"mm0", "mm1", "mm2", "mm3", "mm4", "mm5", "mm6", "mm7"};
constexpr std::string_view kSt[] = {"st(0)", "st(1)", "st(2)", "st(3)", "st(4)", "st(5)", "st(6)", "st(7)"};
constexpr std::string_view kCr[] = {"cr0", "cr1", "cr2",  "cr3",  "cr4",  "cr5",  "cr6",  "cr7",
                                    "cr8", "cr9", "cr10", "cr11", "cr12", "cr13", "cr14", "cr15"};
constexpr std::string_view kDr[] = {"dr0", "dr1", "dr2",  "dr3",  "dr4",  "dr5",  "dr6",  "dr7",
                                    "dr8", "dr9", "dr10", "dr11", "dr12", "dr13", "dr14", "dr15"};
constexpr std::string_view kMask[] = {"k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7"};

template <std::size_t N>
std::string_view pick(const std::string_view (&table)[N], std::uint8_t i) {
    return i < N ? table[i] : std::string_view("?");
}

}  // namespace

std::string_view reg_name(Reg r) {
    switch (r.cls) {
        case RegClass::None: return "";
        case RegClass::Gpr8: return pick(kGpr8, r.num);
        case RegClass::Gpr8High: return pick(kGpr8High, r.num);
        case RegClass::Gpr16: return pick(kGpr16, r.num);
        case RegClass::Gpr32: return pick(kGpr32, r.num);
        case RegClass::Gpr64: return pick(kGpr64, r.num);
        case RegClass::Seg: return pick(kSeg, r.num);
        case RegClass::Rip: return "rip";
        case RegClass::Eip: return "eip";
        case RegClass::Xmm: return pick(kXmm, r.num);
        case RegClass::Ymm: return pick(kYmm, r.num);
        case RegClass::Zmm: return pick(kZmm, r.num);
        case RegClass::Mmx: return pick(kMmx, r.num);
        case RegClass::St: return pick(kSt, r.num);
        case RegClass::Cr: return pick(kCr, r.num);
        case RegClass::Dr: return pick(kDr, r.num);
        case RegClass::Mask: return pick(kMask, r.num);
    }
    return "?";
}

Reg full_reg(Reg r) {
    switch (r.cls) {
        case RegClass::Gpr8:
        case RegClass::Gpr16:
        case RegClass::Gpr32:
            return {RegClass::Gpr64, r.num};
        case RegClass::Gpr8High:
            return {RegClass::Gpr64, r.num};  // ah..bh live in rax..rbx
        default:
            return r;
    }
}

}  // namespace x64dis
