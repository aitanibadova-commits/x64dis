// x64dis command-line front end.
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "x64dis/cfg.hpp"
#include "x64dis/decoder.hpp"
#include "x64dis/elf.hpp"

using namespace x64dis;

namespace {

void usage() {
    std::fputs(
        "usage: x64dis <command> [options]\n"
        "\n"
        "commands:\n"
        "  disasm <elf> [section|symbol]   linear-sweep disassembly (default: .text)\n"
        "  funcs  <elf>                    discovered functions with block/insn/complexity stats\n"
        "  cfg    <elf> <symbol|0xaddr>    control-flow graph as Graphviz DOT\n"
        "  sections <elf>                  section table\n"
        "  hex    <hex bytes> [address]    decode raw bytes, e.g. x64dis hex \"48 89 e5 c3\"\n"
        "  raw    <file> [address]         disassemble a flat binary (shellcode, firmware blob)\n"
        "  batch                           stdin lines \"<hex addr> <hex bytes>\" -> \"<len>\\t<text>\"\n"
        "\n"
        "options:\n"
        "  --bytes      show instruction bytes in disasm output\n"
        "  --no-tables  do not resolve switch jump tables when building CFGs\n",
        stderr);
}

std::string hex_bytes(const Instruction& i) {
    std::string s;
    char b[4];
    for (int k = 0; k < i.length; ++k) {
        std::snprintf(b, sizeof b, "%02x ", i.bytes[k]);
        s += b;
    }
    s.resize(std::max<std::size_t>(s.size(), 30), ' ');
    return s;
}

void print_listing(const std::uint8_t* data, std::size_t size, std::uint64_t base, bool bytes, const ElfFile* elf) {
    std::size_t off = 0;
    while (off < size) {
        const std::uint64_t addr = base + off;
        if (elf)
            if (auto sym = elf->function_at(addr)) std::printf("\n%016llx <%s>:\n", static_cast<unsigned long long>(addr), sym->name.c_str());
        Instruction i = decode(data + off, size - off, addr);
        std::printf("  %8llx:  ", static_cast<unsigned long long>(addr));
        if (bytes) std::fputs(hex_bytes(i).c_str(), stdout);
        std::puts(annotate(i, elf).c_str());
        off += i.length ? i.length : 1;
    }
}

std::uint64_t parse_addr(const std::string& s) { return std::stoull(s, nullptr, 0); }

int cmd_disasm(const std::vector<std::string>& args, bool bytes) {
    ElfFile elf = ElfFile::load(args.at(0));
    std::string what = args.size() > 1 ? args[1] : ".text";
    if (const Section* s = elf.section(what)) {
        auto b = elf.bytes_at(s->addr, s->size);
        print_listing(b.data(), b.size(), s->addr, bytes, &elf);
        return 0;
    }
    if (auto sym = elf.find_function(what)) {
        auto b = elf.bytes_at(sym->addr, sym->size ? sym->size : 256);
        print_listing(b.data(), b.size(), sym->addr, bytes, &elf);
        return 0;
    }
    std::fprintf(stderr, "x64dis: no section or function named '%s'\n", what.c_str());
    return 1;
}

int cmd_funcs(const std::vector<std::string>& args) {
    ElfFile elf = ElfFile::load(args.at(0));
    auto fns = discover_functions(elf);
    std::printf("%-18s %7s %7s %6s %6s  %s\n", "address", "blocks", "insns", "edges", "cc", "name");
    std::size_t total = 0;
    for (const auto& f : fns) {
        std::printf("0x%-16llx %7zu %7zu %6zu %6d  %s%s\n", static_cast<unsigned long long>(f.entry), f.blocks.size(),
                    f.instruction_count(), f.edge_count(), f.cyclomatic_complexity(), f.name.c_str(),
                    f.jump_table_targets.empty() ? "" : "  [switch]");
        total += f.instruction_count();
    }
    std::printf("\n%zu functions, %zu instructions\n", fns.size(), total);
    return 0;
}

int cmd_cfg(const std::vector<std::string>& args, bool tables) {
    ElfFile elf = ElfFile::load(args.at(0));
    const std::string& what = args.at(1);
    std::uint64_t addr = 0;
    std::string name = what;
    if (auto sym = elf.find_function(what)) addr = sym->addr;
    else if (what.rfind("0x", 0) == 0) addr = parse_addr(what);
    else {
        std::fprintf(stderr, "x64dis: unknown function '%s'\n", what.c_str());
        return 1;
    }
    ElfCodeSource src(elf);
    Function fn = build_function(src, addr, name, tables);
    std::fputs(to_dot(fn, &elf).c_str(), stdout);
    return 0;
}

int cmd_sections(const std::vector<std::string>& args) {
    ElfFile elf = ElfFile::load(args.at(0));
    std::printf("%-22s %-18s %-10s %-10s %s\n", "name", "address", "offset", "size", "flags");
    for (const auto& s : elf.sections()) {
        if (s.name.empty()) continue;
        std::printf("%-22s 0x%-16llx 0x%-8llx 0x%-8llx %s%s\n", s.name.c_str(), static_cast<unsigned long long>(s.addr),
                    static_cast<unsigned long long>(s.offset), static_cast<unsigned long long>(s.size),
                    s.allocated() ? "A" : "-", s.executable() ? "X" : "-");
    }
    std::printf("\nentry point: 0x%llx (%s)\n", static_cast<unsigned long long>(elf.entry()), elf.pie() ? "PIE" : "fixed address");
    return 0;
}

int cmd_hex(const std::vector<std::string>& args, bool bytes) {
    std::vector<std::uint8_t> data;
    std::string digits;
    for (char c : args.at(0))
        if (std::isxdigit(static_cast<unsigned char>(c))) digits += c;
    if (digits.size() % 2) {
        std::fputs("x64dis: odd number of hex digits\n", stderr);
        return 1;
    }
    for (std::size_t i = 0; i < digits.size(); i += 2) data.push_back(static_cast<std::uint8_t>(std::stoul(digits.substr(i, 2), nullptr, 16)));
    print_listing(data.data(), data.size(), args.size() > 1 ? parse_addr(args[1]) : 0, bytes, nullptr);
    return 0;
}

int cmd_raw(const std::vector<std::string>& args, bool bytes) {
    std::ifstream in(args.at(0), std::ios::binary);
    if (!in) {
        std::fprintf(stderr, "x64dis: cannot open %s\n", args[0].c_str());
        return 1;
    }
    std::vector<std::uint8_t> data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    print_listing(data.data(), data.size(), args.size() > 1 ? parse_addr(args[1]) : 0, bytes, nullptr);
    return 0;
}

// Used by tools/compare_objdump.py: one instruction per input line.
int cmd_batch() {
    std::string line;
    std::vector<std::uint8_t> data;
    while (std::getline(std::cin, line)) {
        auto sp = line.find(' ');
        if (sp == std::string::npos) continue;
        std::uint64_t addr = std::stoull(line.substr(0, sp), nullptr, 16);
        data.clear();
        for (std::size_t i = sp + 1; i + 1 < line.size(); i += 2)
            data.push_back(static_cast<std::uint8_t>(std::stoul(line.substr(i, 2), nullptr, 16)));
        Instruction insn = decode(data.data(), data.size(), addr);
        std::printf("%d\t%s\n", insn.length, format(insn).c_str());
    }
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::string> args;
    bool bytes = false, tables = true;
    for (int i = 1; i < argc; ++i) {
        if (!std::strcmp(argv[i], "--bytes")) bytes = true;
        else if (!std::strcmp(argv[i], "--no-tables")) tables = false;
        else if (!std::strcmp(argv[i], "-h") || !std::strcmp(argv[i], "--help")) { usage(); return 0; }
        else args.emplace_back(argv[i]);
    }
    if (args.empty()) {
        usage();
        return 2;
    }
    const std::string cmd = args.front();
    args.erase(args.begin());
    try {
        if (cmd == "disasm" && !args.empty()) return cmd_disasm(args, bytes);
        if (cmd == "funcs" && !args.empty()) return cmd_funcs(args);
        if (cmd == "cfg" && args.size() >= 2) return cmd_cfg(args, tables);
        if (cmd == "sections" && !args.empty()) return cmd_sections(args);
        if (cmd == "hex" && !args.empty()) return cmd_hex(args, bytes);
        if (cmd == "raw" && !args.empty()) return cmd_raw(args, bytes);
        if (cmd == "batch") return cmd_batch();
    } catch (const std::exception& e) {
        std::fprintf(stderr, "x64dis: %s\n", e.what());
        return 1;
    }
    usage();
    return 2;
}
