#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace x64dis {

enum class RegClass : std::uint8_t {
    None, Gpr8, Gpr8High, Gpr16, Gpr32, Gpr64, Seg, Rip, Eip, Xmm, Ymm, Zmm, Mmx, St, Cr, Dr, Mask
};

struct Reg {
    RegClass cls = RegClass::None;
    std::uint8_t num = 0;

    bool valid() const { return cls != RegClass::None; }
    bool operator==(const Reg&) const = default;
};

std::string_view reg_name(Reg r);

// Full 64-bit register that contains `r` (eax -> rax, ah -> rax); for non-GPRs returns r.
Reg full_reg(Reg r);

enum class OpKind : std::uint8_t { None, Reg, Mem, Imm, Rel };

struct MemRef {
    Reg base, index, seg;
    std::uint8_t scale = 1;
    std::int64_t disp = 0;
    std::uint8_t disp_size = 0;   // encoded displacement bytes (0, 1, 4 or 8)
    bool riz = false;             // SIB byte present without an index (printed as riz*scale)
};

struct Operand {
    OpKind kind = OpKind::None;
    std::uint8_t size = 0;      // in bytes; 0 when it does not apply
    Reg reg;
    MemRef mem;
    std::int64_t imm = 0;       // immediate value (sign-extended where the ISA does so)
    std::uint64_t target = 0;   // absolute address for Rel operands and RIP-relative memory
};

enum class Flow : std::uint8_t {
    Normal,     // falls through to the next instruction
    Jump,       // unconditional jump
    CondJump,   // conditional jump (jcc, loop, jrcxz)
    Call,
    Ret,
    Stop,       // hlt, ud2, int3 at the end of a function...
    Syscall,
    Invalid,
};

struct Instruction {
    std::uint64_t address = 0;
    std::uint8_t length = 0;
    std::array<std::uint8_t, 15> bytes{};
    std::string_view mnemonic = "(bad)";
    std::array<Operand, 4> ops{};
    std::uint8_t op_count = 0;
    Flow flow = Flow::Invalid;

    // prefixes as seen in the encoding
    bool lock = false, rep = false, repne = false, opsize = false, addrsize = false;
    Reg segment;                // segment override prefix
    std::uint8_t rex = 0;       // 0x40..0x4f or 0
    bool vex = false, evex = false, xop = false;

    // AVX-512 decorations
    Reg mask;                   // {k1}..{k7} write mask on the destination
    bool zeroing = false;       // {z}
    std::uint8_t broadcast = 0; // {1toN} on the memory operand, 0 = none
    std::int8_t rounding = -1;  // 0..3 = {rn,rd,ru,rz}-sae, 4 = {sae}, -1 = none

    bool valid() const { return flow != Flow::Invalid; }
    bool is_branch() const { return flow == Flow::Jump || flow == Flow::CondJump; }
    // Target of a direct jump or call, 0 for indirect ones.
    std::uint64_t branch_target() const;
};

// Decodes one instruction in 64-bit mode. Never reads beyond `size` bytes.
// On undecodable input returns an Instruction with flow == Flow::Invalid and length 1.
Instruction decode(const std::uint8_t* code, std::size_t size, std::uint64_t address);

// Intel syntax, e.g. "mov rax, qword ptr [rbp-0x8]"
std::string format(const Instruction& insn);

}  // namespace x64dis
