#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace x64dis {

struct ElfError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

struct Section {
    std::string name;
    std::uint64_t addr = 0, offset = 0, size = 0;
    std::uint32_t type = 0;
    std::uint64_t flags = 0;
    bool executable() const { return flags & 4; }
    bool allocated() const { return flags & 2; }
};

struct Symbol {
    std::string name;
    std::uint64_t addr = 0, size = 0;
    bool function = false;
};

// Read-only view of an x86-64 ELF file (executable, shared object or object file).
class ElfFile {
public:
    static ElfFile load(const std::string& path);
    explicit ElfFile(std::vector<std::uint8_t> data);

    std::uint64_t entry() const { return entry_; }
    bool pie() const { return type_ == 3; }
    const std::vector<Section>& sections() const { return sections_; }
    const Section* section(const std::string& name) const;
    const Section* section_at(std::uint64_t addr) const;

    // Function symbols from .symtab and .dynsym, plus synthesized "name@plt" entries.
    const std::vector<Symbol>& functions() const { return functions_; }
    std::optional<Symbol> function_at(std::uint64_t addr) const;     // exact start
    std::optional<Symbol> function_containing(std::uint64_t addr) const;
    std::optional<Symbol> find_function(const std::string& name) const;

    // Bytes mapped at a virtual address (from an allocated section with file contents).
    std::span<const std::uint8_t> bytes_at(std::uint64_t addr, std::uint64_t max_len) const;

    // Function ranges from the .eh_frame unwind tables (FDE pc_begin / pc_range). Present even in
    // stripped binaries, so it is the best source of function starts after the symbol tables.
    std::vector<Symbol> eh_frame_functions() const;

    // NUL-terminated printable string at a virtual address, if there is one.
    std::optional<std::string> string_at(std::uint64_t addr, std::size_t max_len = 64) const;

private:
    void parse();
    void parse_symbols(const Section& symtab);
    void parse_plt();

    std::vector<std::uint8_t> data_;
    std::uint64_t entry_ = 0;
    std::uint16_t type_ = 0;
    std::vector<Section> sections_;
    std::vector<Symbol> functions_;            // sorted by address, unique starts
    std::map<std::uint64_t, std::size_t> by_addr_;
};

}  // namespace x64dis
