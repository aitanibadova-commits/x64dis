#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace x64dis {

struct ImageError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

struct Section {
    std::string name;
    std::uint64_t addr = 0, offset = 0, size = 0;
    std::uint64_t file_size = 0;   // bytes present in the file (less than size for .bss-like data)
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

enum class Format { Elf, Pe };

// Read-only view of an x86-64 executable image: ELF (executable, shared object, object file)
// or PE32+ (Windows EXE / DLL). Addresses are virtual addresses as the program would see them
// at its preferred base.
class Image {
public:
    static Image load(const std::string& path);
    explicit Image(std::vector<std::uint8_t> data);

    Format format() const { return format_; }
    std::uint64_t entry() const { return entry_; }
    std::uint64_t image_base() const { return image_base_; }
    bool pie() const { return pie_; }
    const std::vector<Section>& sections() const { return sections_; }
    const Section* section(const std::string& name) const;
    const Section* section_at(std::uint64_t addr) const;

    // Function symbols (ELF .symtab/.dynsym, PE COFF symbols and exports) plus synthesized import
    // names: "name@plt" (ELF PLT stubs), "name@thunk" (PE jmp-through-IAT stubs) and
    // "name@iat" (PE import address table slots).
    const std::vector<Symbol>& functions() const { return functions_; }
    std::optional<Symbol> function_at(std::uint64_t addr) const;     // exact start
    std::optional<Symbol> function_containing(std::uint64_t addr) const;
    std::optional<Symbol> find_function(const std::string& name) const;

    // Bytes mapped at a virtual address (from an allocated section with file contents).
    std::span<const std::uint8_t> bytes_at(std::uint64_t addr, std::uint64_t max_len) const;

    // Function ranges from the unwind tables: ELF .eh_frame FDEs or PE .pdata RUNTIME_FUNCTION
    // entries. Present even in stripped binaries, so they are the best source of function starts
    // after the symbol tables.
    std::vector<Symbol> unwind_functions() const;
    std::vector<Symbol> eh_frame_functions() const { return unwind_functions(); }

    // Import naming helpers: is_import("CreateFileA@iat") == true, import_name(...) == "CreateFileA"
    static bool is_import(const std::string& name);
    static std::string import_name(const std::string& name);

    // NUL-terminated printable string at a virtual address, if there is one.
    std::optional<std::string> string_at(std::uint64_t addr, std::size_t max_len = 64) const;

private:
    void parse_elf();
    void parse_symbols(const Section& symtab);
    void parse_plt();
    void parse_pe();
    std::vector<Symbol> eh_frame() const;
    std::vector<Symbol> pdata() const;
    void finalize();

    std::vector<std::uint8_t> data_;
    Format format_ = Format::Elf;
    std::uint64_t entry_ = 0, image_base_ = 0;
    bool pie_ = false;
    std::vector<Section> sections_;
    std::vector<Symbol> functions_;            // sorted by address, unique starts
    std::map<std::uint64_t, std::size_t> by_addr_;
};

}  // namespace x64dis

namespace x64dis {
// Names kept for code written against the ELF-only API.
using ElfFile = Image;
using ElfError = ImageError;
}  // namespace x64dis
