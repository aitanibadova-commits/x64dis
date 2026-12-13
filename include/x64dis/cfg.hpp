#pragma once

#include <cstdint>
#include <map>
#include <set>
#include <span>
#include <string>
#include <vector>

#include "x64dis/decoder.hpp"
#include "x64dis/image.hpp"

namespace x64dis {

struct BasicBlock {
    std::uint64_t start = 0, end = 0;          // [start, end)
    std::vector<Instruction> insns;
    std::vector<std::uint64_t> successors;     // intra-procedural edges
    bool returns = false;
};

struct Function {
    std::uint64_t entry = 0;
    std::string name;
    std::map<std::uint64_t, BasicBlock> blocks;   // keyed by start address
    std::set<std::uint64_t> callees;              // direct call targets
    std::set<std::uint64_t> jump_table_targets;   // resolved indirect jump targets
    bool has_indirect_jump = false;
    std::size_t instruction_count() const;
    std::size_t edge_count() const;
    int cyclomatic_complexity() const { return static_cast<int>(edge_count()) - static_cast<int>(blocks.size()) + 2; }
};

// Callback that returns code bytes at an address (empty span = not mapped / not executable).
class CodeSource {
public:
    virtual ~CodeSource() = default;
    virtual std::span<const std::uint8_t> code_at(std::uint64_t addr) const = 0;
    virtual bool is_noreturn(std::uint64_t /*call_target*/) const { return false; }
};

class ImageCodeSource : public CodeSource {
public:
    explicit ImageCodeSource(const Image& image) : elf_(image) {}
    std::span<const std::uint8_t> code_at(std::uint64_t addr) const override;
    bool is_noreturn(std::uint64_t target) const override;
    bool read_i32(std::uint64_t addr, std::int32_t& out) const;   // any mapped section

private:
    const Image& elf_;
    // inferred no-return functions: none of their blocks reaches a ret (e.g. wrappers around
    // exit/abort). Computed on demand and cached; 'in progress' entries break recursion.
    mutable std::map<std::uint64_t, int> noreturn_cache_;   // 0 = returns, 1 = no-return, 2 = in progress
};

// Recursive-descent CFG construction for one function: follows branches, splits blocks at
// every branch target, stops at ret / jmp / hlt / ud2 / calls to known no-return functions.
// Recognizes the common switch idiom (bounded jump table of 32-bit offsets, as emitted by GCC
// and Clang for PIC code) when `jump_tables` is set.
Function build_function(const CodeSource& src, std::uint64_t entry, std::string name = {},
                        bool jump_tables = true);

// Intel syntax plus a symbol / string annotation for branch targets and rip-relative operands.
std::string annotate(const Instruction& insn, const Image* image);

// Graphviz DOT output for one function's CFG.
std::string to_dot(const Function& fn, const Image* image = nullptr);

// Discovers functions: symbols, unwind tables (.eh_frame / .pdata), the entry point, and direct
// call targets reached from them.
std::vector<Function> discover_functions(const Image& image, std::size_t limit = 100000);

using ElfCodeSource = ImageCodeSource;   // name kept from the ELF-only API

}  // namespace x64dis
