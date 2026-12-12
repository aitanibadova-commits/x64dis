#include <map>
#include <string>
#include <vector>

#include "test.hpp"
#include "x64dis/cfg.hpp"

using namespace x64dis;

namespace {

// In-memory code: the CFG builder only needs bytes by address.
class Buffer : public CodeSource {
public:
    Buffer(std::uint64_t base, std::vector<std::uint8_t> code) : base_(base), code_(std::move(code)) {}
    std::span<const std::uint8_t> code_at(std::uint64_t addr) const override {
        if (addr < base_ || addr >= base_ + code_.size()) return {};
        std::size_t off = addr - base_;
        return {code_.data() + off, std::min<std::size_t>(15, code_.size() - off)};
    }
    std::uint64_t noreturn = 0;
    bool is_noreturn(std::uint64_t t) const override { return t == noreturn; }

private:
    std::uint64_t base_;
    std::vector<std::uint8_t> code_;
};

}  // namespace

TEST(straight_line_function_is_one_block) {
    Buffer b(0x1000, {0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3});
    Function f = build_function(b, 0x1000, "f");
    CHECK_EQ(f.blocks.size(), 1u);
    CHECK_EQ(f.instruction_count(), 5u);
    CHECK(f.blocks.at(0x1000).returns);
    CHECK_EQ(f.cyclomatic_complexity(), 1);
}

TEST(if_else_diamond) {
    // 1000: test edi, edi
    // 1002: je 1009
    // 1004: mov eax, 1
    // 1009... (else) merge
    //   1000 85 ff          test edi, edi
    //   1002 74 07          je 0x100b
    //   1004 b8 01 00 00 00 mov eax, 1
    //   1009 eb 05          jmp 0x1010
    //   100b b8 02 00 00 00 mov eax, 2
    //   1010 c3             ret
    Buffer b(0x1000, {0x85, 0xff, 0x74, 0x07, 0xb8, 0x01, 0, 0, 0, 0xeb, 0x05, 0xb8, 0x02, 0, 0, 0, 0xc3});
    Function f = build_function(b, 0x1000, "diamond");
    CHECK_EQ(f.blocks.size(), 4u);
    CHECK_EQ(f.edge_count(), 4u);
    CHECK_EQ(f.cyclomatic_complexity(), 2);
    const auto& head = f.blocks.at(0x1000);
    CHECK_EQ(head.successors.size(), 2u);
    CHECK(f.blocks.count(0x100b) && f.blocks.count(0x1010));
}

TEST(loop_back_edge_splits_block) {
    //   1000 31 c0     xor eax, eax
    //   1002 ff c0     inc eax          <- loop head (target of the back edge)
    //   1004 39 f8     cmp eax, edi
    //   1006 7c fa     jl 0x1002
    //   1008 c3        ret
    Buffer b(0x1000, {0x31, 0xc0, 0xff, 0xc0, 0x39, 0xf8, 0x7c, 0xfa, 0xc3});
    Function f = build_function(b, 0x1000, "loop");
    CHECK_EQ(f.blocks.size(), 3u);
    CHECK(f.blocks.count(0x1002));
    CHECK_EQ(f.blocks.at(0x1000).successors.size(), 1u);   // falls into the loop head
    CHECK_EQ(f.blocks.at(0x1000).successors[0], 0x1002ull);
    const auto& body = f.blocks.at(0x1002);
    CHECK_EQ(body.successors.size(), 2u);
    CHECK_EQ(f.cyclomatic_complexity(), 2);
}

TEST(calls_are_recorded_and_noreturn_stops_flow) {
    //   1000 e8 0b 00 00 00   call 0x1010
    //   1005 e8 16 00 00 00   call 0x1020   (no-return)
    //   100a 90               nop           (unreachable)
    //   100b c3
    std::vector<std::uint8_t> code = {0xe8, 0x0b, 0, 0, 0, 0xe8, 0x16, 0, 0, 0, 0x90, 0xc3};
    code.resize(0x30, 0xc3);
    Buffer b(0x1000, code);
    b.noreturn = 0x1020;
    Function f = build_function(b, 0x1000, "caller");
    CHECK(f.callees.count(0x1010));
    CHECK(f.callees.count(0x1020));
    CHECK_EQ(f.instruction_count(), 2u);   // decoding stops after the call to the no-return function
}

TEST(dot_output_has_nodes_and_true_false_edges) {
    Buffer b(0x1000, {0x85, 0xff, 0x74, 0x07, 0xb8, 0x01, 0, 0, 0, 0xeb, 0x05, 0xb8, 0x02, 0, 0, 0, 0xc3});
    Function f = build_function(b, 0x1000, "diamond");
    std::string dot = to_dot(f);
    CHECK(dot.find("digraph \"diamond\"") != std::string::npos);
    CHECK(dot.find("b0x1000 -> b0x100b [color=\"#2a9d3a\", xlabel=\"T\"]") != std::string::npos);
    CHECK(dot.find("b0x1000 -> b0x1004 [color=\"#d03b3b\", xlabel=\"F\"]") != std::string::npos);
    CHECK(dot.find("test edi, edi") != std::string::npos);
}

TEST(undecodable_code_ends_the_block_without_crashing) {
    Buffer b(0x1000, {0x31, 0xc0, 0x06, 0x06});   // xor eax,eax ; push es (invalid in 64-bit)
    Function f = build_function(b, 0x1000);
    CHECK_EQ(f.blocks.size(), 1u);
    CHECK(f.instruction_count() >= 1);
}
