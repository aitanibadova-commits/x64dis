#include <initializer_list>
#include <string>
#include <vector>

#include "test.hpp"
#include "x64dis/decoder.hpp"

using namespace x64dis;

namespace {

struct Decoded {
    int length;
    int input;
    std::string text;
    Instruction insn;
};

Decoded dis(std::initializer_list<int> bytes, std::uint64_t addr = 0x1000) {
    std::vector<std::uint8_t> b;
    for (int x : bytes) b.push_back(static_cast<std::uint8_t>(x));
    Instruction i = decode(b.data(), b.size(), addr);
    return {i.length, static_cast<int>(b.size()), format(i), i};
}

#define DIS(text_, ...)                                   \
    do {                                                  \
        auto _d = dis({__VA_ARGS__});                     \
        CHECK_EQ(_d.text, std::string(text_));            \
        CHECK_EQ(_d.length, _d.input);                    \
    } while (0)

}  // namespace

TEST(prologue_and_epilogue) {
    DIS("push rbp", 0x55);
    DIS("mov rbp, rsp", 0x48, 0x89, 0xe5);
    DIS("sub rsp, 0x20", 0x48, 0x83, 0xec, 0x20);
    DIS("leave", 0xc9);
    DIS("ret", 0xc3);
    DIS("endbr64", 0xf3, 0x0f, 0x1e, 0xfa);
}

TEST(register_sizes_and_rex) {
    DIS("mov eax, dword ptr [rbp-0x14]", 0x8b, 0x45, 0xec);
    DIS("mov r8d, r9d", 0x45, 0x89, 0xc8);
    DIS("mov sil, 0x41", 0x40, 0xb6, 0x41);       // REX makes sil addressable
    DIS("mov dh, 0x41", 0xb6, 0x41);              // without REX the same encoding is dh
    DIS("mov ax, word ptr [rdi]", 0x66, 0x8b, 0x07);
    DIS("movzx eax, byte ptr [rdi+rsi*1]", 0x0f, 0xb6, 0x04, 0x37);
    DIS("movsxd rax, dword ptr [rbx+0x8]", 0x48, 0x63, 0x43, 0x08);
    DIS("movabs rax, 0x1122334455667788", 0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11);
}

TEST(addressing_modes) {
    DIS("lea rax, [rip+0x10]", 0x48, 0x8d, 0x05, 0x10, 0x00, 0x00, 0x00);
    DIS("mov rax, qword ptr [r12]", 0x49, 0x8b, 0x04, 0x24);      // r12 base needs a SIB byte
    DIS("mov rax, qword ptr [r13+0x0]", 0x49, 0x8b, 0x45, 0x00);  // r13 base needs a displacement
    DIS("lea rdi, [rax*8+0x0]", 0x48, 0x8d, 0x3c, 0xc5, 0x00, 0x00, 0x00, 0x00);
    DIS("mov rax, qword ptr fs:0x28", 0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00);
    DIS("mov eax, dword ptr [ecx+edx*4-0x8]", 0x67, 0x8b, 0x44, 0x91, 0xf8);
    DIS("nop word ptr cs:[rax+rax*1+0x0]", 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00);
}

TEST(rip_relative_target_is_resolved) {
    auto d = dis({0x48, 0x8b, 0x05, 0xf9, 0x0f, 0x00, 0x00}, 0x400000);  // mov rax, [rip+0xff9]
    CHECK_EQ(d.insn.ops[1].target, 0x400000ull + 7 + 0xff9);
}

TEST(branches_and_flow) {
    auto call = dis({0xe8, 0xfb, 0xff, 0xff, 0xff}, 0x2000);
    CHECK(call.insn.flow == Flow::Call);
    CHECK_EQ(call.insn.branch_target(), 0x2000ull);   // call to itself
    auto jcc = dis({0x0f, 0x85, 0x10, 0x00, 0x00, 0x00}, 0x1000);
    CHECK(jcc.insn.flow == Flow::CondJump);
    CHECK_EQ(jcc.insn.branch_target(), 0x1016ull);
    auto jmp_short = dis({0xeb, 0xfe}, 0x1000);
    CHECK_EQ(jmp_short.insn.branch_target(), 0x1000ull);
    auto ind = dis({0xff, 0xe0});
    CHECK_EQ(ind.text, std::string("jmp rax"));
    CHECK(ind.insn.flow == Flow::Jump);
    CHECK_EQ(ind.insn.branch_target(), 0ull);
    CHECK(dis({0x0f, 0x05}).insn.flow == Flow::Syscall);
    CHECK(dis({0x0f, 0x0b}).insn.flow == Flow::Stop);   // ud2
    DIS("call qword ptr [rip+0x2fe2]", 0xff, 0x15, 0xe2, 0x2f, 0x00, 0x00);
    DIS("bnd jmp qword ptr [rip+0x2fe2]", 0xf2, 0xff, 0x25, 0xe2, 0x2f, 0x00, 0x00);
}

TEST(groups_and_immediates) {
    DIS("add dword ptr [rax], 0x7f", 0x83, 0x00, 0x7f);
    DIS("cmp rax, 0xffffffffffffffff", 0x48, 0x83, 0xf8, 0xff);   // imm8 sign-extended to 64 bits
    DIS("test byte ptr [rdi], 0x1", 0xf6, 0x07, 0x01);
    DIS("shl eax, 1", 0xd1, 0xe0);
    DIS("sar rdx, 0x3f", 0x48, 0xc1, 0xfa, 0x3f);
    DIS("imul eax, ecx, 0x64", 0x6b, 0xc1, 0x64);
    DIS("idiv rcx", 0x48, 0xf7, 0xf9);
    DIS("push 0xffffffffffffff80", 0x6a, 0x80);
}

TEST(prefixes) {
    DIS("lock cmpxchg qword ptr [rdi], rsi", 0xf0, 0x48, 0x0f, 0xb1, 0x37);
    DIS("rep stosq", 0xf3, 0x48, 0xab);
    DIS("repne scasb", 0xf2, 0xae);
    DIS("pause", 0xf3, 0x90);
    DIS("tzcnt eax, edi", 0xf3, 0x0f, 0xbc, 0xc7);
    DIS("popcnt rax, rdi", 0xf3, 0x48, 0x0f, 0xb8, 0xc7);
}

TEST(x87) {
    DIS("fld qword ptr [rbp-0x8]", 0xdd, 0x45, 0xf8);
    DIS("fldz", 0xd9, 0xee);
    DIS("faddp st(1), st", 0xde, 0xc1);
    DIS("fucomip st, st(1)", 0xdf, 0xe9);
    DIS("fnstcw word ptr [rsp]", 0xd9, 0x3c, 0x24);
    DIS("fstcw word ptr [rsp]", 0x9b, 0xd9, 0x3c, 0x24);   // fwait + fnstcw
}

TEST(sse) {
    DIS("movsd xmm0, qword ptr [rbp-0x8]", 0xf2, 0x0f, 0x10, 0x45, 0xf8);
    DIS("mulss xmm1, dword ptr [rip+0x10]", 0xf3, 0x0f, 0x59, 0x0d, 0x10, 0x00, 0x00, 0x00);
    DIS("pxor xmm0, xmm0", 0x66, 0x0f, 0xef, 0xc0);
    DIS("movdqu xmm1, xmmword ptr [rsi]", 0xf3, 0x0f, 0x6f, 0x0e);
    DIS("pshufd xmm0, xmm1, 0x1b", 0x66, 0x0f, 0x70, 0xc1, 0x1b);
    DIS("cmpltps xmm0, xmm1", 0x0f, 0xc2, 0xc1, 0x01);
    DIS("cvtsi2sd xmm0, rax", 0xf2, 0x48, 0x0f, 0x2a, 0xc0);
    DIS("pcmpeqb mm0, mm1", 0x0f, 0x74, 0xc1);
    DIS("pmovzxbw xmm0, qword ptr [rdi]", 0x66, 0x0f, 0x38, 0x30, 0x07);
    DIS("aesenc xmm1, xmm2", 0x66, 0x0f, 0x38, 0xdc, 0xca);
    DIS("pclmullqhqdq xmm0, xmm1", 0x66, 0x0f, 0x3a, 0x44, 0xc1, 0x10);
}

TEST(avx_avx2) {
    DIS("vmovdqa xmm0, xmm1", 0xc5, 0xf9, 0x6f, 0xc1);
    DIS("vpxor ymm0, ymm1, ymm2", 0xc5, 0xf5, 0xef, 0xc2);
    DIS("vaddsd xmm0, xmm1, qword ptr [rax]", 0xc5, 0xf3, 0x58, 0x00);
    DIS("vpbroadcastb ymm0, xmm1", 0xc4, 0xe2, 0x7d, 0x78, 0xc1);
    DIS("vpermq ymm1, ymm1, 0xd8", 0xc4, 0xe3, 0xfd, 0x00, 0xc9, 0xd8);
    DIS("vfmadd231ps xmm3, xmm2, xmmword ptr [rsp+0x20]", 0xc4, 0xe2, 0x69, 0xb8, 0x5c, 0x24, 0x20);
    DIS("vpsrldq xmm0, xmm0, 0x2", 0xc5, 0xf9, 0x73, 0xd8, 0x02);
    DIS("vpblendvb ymm0, ymm1, ymm2, ymm3", 0xc4, 0xe3, 0x75, 0x4c, 0xc2, 0x30);
    DIS("vpgatherdd ymm3, dword ptr [r15+ymm4*4], ymm5", 0xc4, 0xc2, 0x55, 0x90, 0x1c, 0xa7);
    DIS("vzeroupper", 0xc5, 0xf8, 0x77);
    DIS("vcmpneq_oqpd ymm0, ymm1, ymm2", 0xc5, 0xf5, 0xc2, 0xc2, 0x0c);
}

TEST(bmi) {
    DIS("andn eax, ebx, ecx", 0xc4, 0xe2, 0x60, 0xf2, 0xc1);
    DIS("blsmsk r11, rdx", 0xc4, 0xe2, 0xa0, 0xf3, 0xd2);
    DIS("shlx rax, rdi, rsi", 0xc4, 0xe2, 0xc9, 0xf7, 0xc7);
    DIS("rorx eax, ecx, 0x7", 0xc4, 0xe3, 0x7b, 0xf0, 0xc1, 0x07);
}

TEST(avx512) {
    DIS("vmovups zmm0, zmmword ptr [rsp+0x40]", 0x62, 0xf1, 0x7c, 0x48, 0x10, 0x44, 0x24, 0x01);  // disp8*64
    DIS("vpxorq ymm17, ymm17, ymmword ptr [rdi]", 0x62, 0xe1, 0xf5, 0x20, 0xef, 0x0f);
    DIS("vmovdqu8 ymm18{k2}{z}, ymmword ptr [rsi]", 0x62, 0xe1, 0x7f, 0xaa, 0x6f, 0x16);
    DIS("vpcmpeqb k1{k2}, ymm16, ymmword ptr [rsi+rdx*1]", 0x62, 0xf1, 0x7d, 0x22, 0x74, 0x0c, 0x16);
    DIS("vpaddd zmm0, zmm1, dword ptr [rax]{1to16}", 0x62, 0xf1, 0x75, 0x58, 0xfe, 0x00);
    DIS("vaddps zmm0, zmm1, zmm2, {rz-sae}", 0x62, 0xf1, 0x74, 0x78, 0x58, 0xc2);
    DIS("vpternlogd zmm0, zmm1, zmm2, 0xfe", 0x62, 0xf3, 0x75, 0x48, 0x25, 0xc2, 0xfe);
    DIS("vpcmpltub k5, ymm26, ymm29", 0x62, 0x93, 0x2d, 0x20, 0x3e, 0xed, 0x01);
    DIS("kortestd k4, k2", 0xc4, 0xe1, 0xf9, 0x98, 0xe2);
    DIS("kmovw k1, edi", 0xc5, 0xf8, 0x92, 0xcf);
}

TEST(xop) {
    DIS("vprotd xmm5, xmm4, 0xe", 0x8f, 0xe8, 0x78, 0xc2, 0xec, 0x0e);
}

TEST(invalid_input_is_reported_not_crashed) {
    auto d = dis({0x0f, 0xff});   // 0f ff = ud0 requires ModRM: truncated
    CHECK(!d.insn.valid());
    CHECK_EQ(d.length, 1);
    CHECK(!dis({0x06}).insn.valid());      // push es is invalid in 64-bit mode
    CHECK(!dis({0x8d, 0xc0}).insn.valid()); // lea with a register operand
    CHECK(!dis({0x48}).insn.valid());      // lone REX prefix
    // more than 15 bytes of prefixes: the CPU raises #GP, the decoder must stop at 15
    std::vector<std::uint8_t> many(20, 0x66);
    Instruction i = decode(many.data(), many.size(), 0);
    CHECK(!i.valid());
    // zero-length input
    Instruction z = decode(nullptr, 0, 0);
    CHECK_EQ(z.length, 0);
}

TEST(decoder_never_reads_past_the_buffer) {
    // every prefix of a long instruction must decode as invalid, not read beyond its end
    const std::uint8_t full[] = {0x62, 0xf1, 0x7c, 0x48, 0x10, 0x84, 0x24, 0x00, 0x01, 0x00, 0x00};
    for (std::size_t n = 1; n < sizeof full; ++n) {
        std::vector<std::uint8_t> part(full, full + n);   // exact-size heap buffer: ASan catches overreads
        Instruction i = decode(part.data(), part.size(), 0);
        CHECK(!i.valid());
    }
    Instruction ok = decode(full, sizeof full, 0);
    CHECK(ok.valid());
    CHECK_EQ(ok.length, 11);
}

TEST(random_bytes_fuzz) {
    // deterministic xorshift fuzz: lengths are always 1..15 and never exceed the input
    std::uint64_t s = 0x9e3779b97f4a7c15ull;
    auto rnd = [&] { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return s; };
    for (int iter = 0; iter < 200000; ++iter) {
        std::size_t n = 1 + rnd() % 15;
        std::vector<std::uint8_t> b(n);
        for (auto& x : b) x = static_cast<std::uint8_t>(rnd());
        Instruction i = decode(b.data(), n, 0x1000);
        if (i.length < 1 || i.length > n) {
            CHECK(false);
            break;
        }
        (void)format(i);
    }
}
