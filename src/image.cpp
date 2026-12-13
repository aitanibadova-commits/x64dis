#include "x64dis/image.hpp"

#include "x64dis/decoder.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>
#include <iterator>

namespace x64dis {
namespace {

constexpr std::uint32_t SHT_SYMTAB = 2, SHT_NOBITS = 8, SHT_DYNSYM = 11;
constexpr std::uint8_t STT_FUNC = 2, STT_GNU_IFUNC = 10;

}  // namespace

Image Image::load(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw ImageError("cannot open " + path);
    in.seekg(0, std::ios::end);
    std::vector<std::uint8_t> data(static_cast<std::size_t>(in.tellg()));
    in.seekg(0);
    in.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size()));
    return Image(std::move(data));
}

Image::Image(std::vector<std::uint8_t> data) : data_(std::move(data)) {
    if (data_.size() >= 2 && data_[0] == 'M' && data_[1] == 'Z') {
        format_ = Format::Pe;
        parse_pe();
    } else {
        parse_elf();
    }
    finalize();
}

bool Image::is_import(const std::string& n) { return n.ends_with("@plt") || n.ends_with("@thunk") || n.ends_with("@iat"); }

std::string Image::import_name(const std::string& n) {
    if (!is_import(n)) return n;
    return n.substr(0, n.rfind('@'));
}

namespace {
struct Reader {
    const std::vector<std::uint8_t>& d;
    std::uint64_t u(std::uint64_t off, unsigned n) const {
        if (off > d.size() || d.size() - off < n) throw ImageError("truncated ELF file");
        std::uint64_t v = 0;
        for (unsigned i = 0; i < n; ++i) v |= std::uint64_t(d[off + i]) << (8 * i);
        return v;
    }
    std::string cstr(std::uint64_t off) const {
        std::string s;
        while (off < d.size() && d[off] && s.size() < 1024) s.push_back(static_cast<char>(d[off++]));
        return s;
    }
};
}  // namespace

void Image::parse_elf() {
    Reader r{data_};
    if (data_.size() < 64 || data_[0] != 0x7f || data_[1] != 'E' || data_[2] != 'L' || data_[3] != 'F')
        throw ImageError("not an ELF file");
    if (data_[4] != 2 || data_[5] != 1) throw ImageError("only 64-bit little-endian ELF is supported");
    if (r.u(18, 2) != 62) throw ImageError("not an x86-64 binary");
    pie_ = r.u(16, 2) == 3;
    entry_ = r.u(24, 8);
    std::uint64_t shoff = r.u(40, 8), shentsize = r.u(58, 2), shnum = r.u(60, 2), shstrndx = r.u(62, 2);
    if (shnum > 4096 || (shnum && shentsize < 64)) throw ImageError("bad section header table");

    std::vector<std::uint32_t> name_offsets;
    for (std::uint64_t i = 0; i < shnum; ++i) {
        std::uint64_t o = shoff + i * shentsize;
        Section s;
        name_offsets.push_back(static_cast<std::uint32_t>(r.u(o, 4)));
        s.type = static_cast<std::uint32_t>(r.u(o + 4, 4));
        s.flags = r.u(o + 8, 8);
        s.addr = r.u(o + 16, 8);
        s.offset = r.u(o + 24, 8);
        s.size = r.u(o + 32, 8);
        s.file_size = s.type == SHT_NOBITS ? 0 : s.size;
        sections_.push_back(s);
    }
    if (shstrndx < sections_.size()) {
        for (std::size_t i = 0; i < sections_.size(); ++i)
            sections_[i].name = r.cstr(sections_[shstrndx].offset + name_offsets[i]);
    }

    for (const auto& s : sections_)
        if (s.type == SHT_SYMTAB || s.type == SHT_DYNSYM) parse_symbols(s);
    parse_plt();
}

void Image::finalize() {
    // keep one symbol per address, preferring named non-PLT symbols with a size
    std::sort(functions_.begin(), functions_.end(), [](const Symbol& a, const Symbol& b) {
        if (a.addr != b.addr) return a.addr < b.addr;
        if ((a.size > 0) != (b.size > 0)) return a.size > 0;
        return a.name.size() < b.name.size();
    });
    functions_.erase(std::unique(functions_.begin(), functions_.end(),
                                 [](const Symbol& a, const Symbol& b) { return a.addr == b.addr; }),
                     functions_.end());
    for (std::size_t i = 0; i < functions_.size(); ++i) by_addr_[functions_[i].addr] = i;
}

void Image::parse_symbols(const Section& symtab) {
    Reader r{data_};
    std::uint32_t link = 0;
    // sh_link is not kept in Section; read it again from the header table
    for (std::size_t i = 0; i < sections_.size(); ++i) {
        if (&sections_[i] == &symtab) {
            std::uint64_t shoff = r.u(40, 8), shentsize = r.u(58, 2);
            link = static_cast<std::uint32_t>(r.u(shoff + i * shentsize + 40, 4));
        }
    }
    if (link >= sections_.size()) return;
    const std::uint64_t strtab = sections_[link].offset;
    for (std::uint64_t o = symtab.offset + 24; o + 24 <= symtab.offset + symtab.size; o += 24) {
        std::uint32_t name = static_cast<std::uint32_t>(r.u(o, 4));
        std::uint8_t info = static_cast<std::uint8_t>(r.u(o + 4, 1));
        std::uint16_t shndx = static_cast<std::uint16_t>(r.u(o + 6, 2));
        std::uint64_t value = r.u(o + 8, 8), size = r.u(o + 16, 8);
        std::uint8_t type = info & 0xf;
        if ((type != STT_FUNC && type != STT_GNU_IFUNC) || shndx == 0 || value == 0) continue;
        Symbol s{r.cstr(strtab + name), value, size, true};
        if (auto at = s.name.find('@'); at != std::string::npos) s.name.resize(at);
        functions_.push_back(std::move(s));
    }
}

// PLT stubs carry no symbols. Each stub jumps through a GOT slot (jmp qword ptr [rip+X]); the
// slot's relocation (JUMP_SLOT in .rela.plt, GLOB_DAT in .rela.dyn for .plt.got) names the target.
// This covers .plt (lazy binding, no IBT), .plt.sec (IBT) and .plt.got alike.
void Image::parse_plt() {
    Reader r{data_};
    const Section* dynsym = section(".dynsym");
    const Section* dynstr = section(".dynstr");
    if (!dynsym || !dynstr) return;
    std::map<std::uint64_t, std::string> got_names;
    for (const char* rel : {".rela.plt", ".rela.dyn"}) {
        const Section* rela = section(rel);
        if (!rela) continue;
        for (std::uint64_t o = rela->offset; o + 24 <= rela->offset + rela->size; o += 24) {
            std::uint64_t where = r.u(o, 8), info = r.u(o + 8, 8);
            std::uint32_t type = static_cast<std::uint32_t>(info), sym = static_cast<std::uint32_t>(info >> 32);
            if ((type != 7 && type != 6) || sym == 0) continue;   // JUMP_SLOT, GLOB_DAT
            std::uint64_t ent = dynsym->offset + sym * 24ull;
            if (ent + 24 > dynsym->offset + dynsym->size) continue;
            std::string name = r.cstr(dynstr->offset + r.u(ent, 4));
            if (auto at = name.find('@'); at != std::string::npos) name.resize(at);
            if (!name.empty()) got_names[where] = name;
        }
    }
    if (got_names.empty()) return;
    for (const char* plt_name : {".plt", ".plt.sec", ".plt.got"}) {
        const Section* plt = section(plt_name);
        if (!plt || plt->type == SHT_NOBITS || plt->offset + plt->size > data_.size()) continue;
        const std::uint8_t* code = data_.data() + plt->offset;
        std::uint64_t off = 0;
        while (off < plt->size) {
            Instruction i = decode(code + off, plt->size - off, plt->addr + off);
            if (i.mnemonic == "jmp" && i.op_count == 1 && i.ops[0].kind == OpKind::Mem && i.ops[0].mem.base.cls == RegClass::Rip) {
                if (auto it = got_names.find(i.ops[0].target); it != got_names.end()) {
                    std::uint64_t start = i.address;
                    // the stub starts at a preceding endbr64 / bnd prefix, if any
                    if (off >= 4 && std::memcmp(code + off - 4, "\xf3\x0f\x1e\xfa", 4) == 0) start -= 4;
                    functions_.push_back({it->second + "@plt", start, 16, true});
                }
            }
            off += i.length ? i.length : 1;
        }
    }
}

namespace {
// DWARF pointer encodings (DW_EH_PE_*) used by .eh_frame.
struct EhReader {
    const std::vector<std::uint8_t>& d;
    std::uint64_t pos, end;
    bool ok = true;
    std::uint64_t u(unsigned n) {
        if (pos + n > end) { ok = false; pos = end; return 0; }
        std::uint64_t v = 0;
        for (unsigned i = 0; i < n; ++i) v |= std::uint64_t(d[pos + i]) << (8 * i);
        pos += n;
        return v;
    }
    std::uint64_t uleb() {
        std::uint64_t v = 0;
        for (int shift = 0; pos < end && shift < 64; shift += 7) {
            std::uint8_t b = d[pos++];
            v |= std::uint64_t(b & 0x7f) << shift;
            if (!(b & 0x80)) return v;
        }
        ok = false;
        return v;
    }
    std::int64_t sleb() {
        std::int64_t v = 0;
        int shift = 0;
        std::uint8_t b = 0;
        do {
            if (pos >= end) { ok = false; return v; }
            b = d[pos++];
            v |= std::int64_t(b & 0x7f) << shift;
            shift += 7;
        } while ((b & 0x80) && shift < 64);
        if (shift < 64 && (b & 0x40)) v |= -(std::int64_t(1) << shift);
        return v;
    }
    // `vaddr_of_pos` maps a file offset in the section to its virtual address (for pcrel)
    std::uint64_t encoded(std::uint8_t enc, std::uint64_t section_vaddr, std::uint64_t section_off) {
        if (enc == 0xff) return 0;
        const std::uint64_t here = section_vaddr + (pos - section_off);
        std::uint64_t v = 0;
        switch (enc & 0x0f) {
            case 0x00: v = u(8); break;
            case 0x01: v = uleb(); break;
            case 0x02: v = u(2); break;
            case 0x03: v = u(4); break;
            case 0x04: v = u(8); break;
            case 0x09: v = static_cast<std::uint64_t>(sleb()); break;
            case 0x0a: v = static_cast<std::uint64_t>(static_cast<std::int16_t>(u(2))); break;
            case 0x0b: v = static_cast<std::uint64_t>(static_cast<std::int32_t>(u(4))); break;
            case 0x0c: v = u(8); break;
            default: ok = false; return 0;
        }
        if ((enc & 0x70) == 0x10) v += here;   // pcrel
        return v;
    }
};
}  // namespace

std::vector<Symbol> Image::unwind_functions() const { return format_ == Format::Pe ? pdata() : eh_frame(); }

std::vector<Symbol> Image::eh_frame() const {
    std::vector<Symbol> out;
    const Section* eh = section(".eh_frame");
    if (!eh || eh->type == SHT_NOBITS || eh->offset + eh->size > data_.size()) return out;
    const std::uint64_t start = eh->offset, end = eh->offset + eh->size;
    std::map<std::uint64_t, std::uint8_t> cie_encoding;   // CIE file offset -> FDE pointer encoding
    std::uint64_t pos = start;
    while (pos + 4 <= end) {
        EhReader r{data_, pos, end};
        std::uint64_t len = r.u(4);
        if (len == 0) break;                       // terminator
        bool is64 = len == 0xffffffff;
        if (is64) len = r.u(8);
        const std::uint64_t body = r.pos;
        const std::uint64_t next = body + len;
        if (!r.ok || next > end || next <= pos) break;
        r.end = next;
        const std::uint64_t id_pos = r.pos;
        const std::uint64_t id = r.u(is64 ? 8 : 4);
        if (id == 0) {
            // CIE: version, augmentation, code/data alignment, return register, augmentation data
            std::uint8_t version = static_cast<std::uint8_t>(r.u(1));
            std::string aug;
            while (r.pos < r.end && data_[r.pos]) aug.push_back(static_cast<char>(data_[r.pos++]));
            ++r.pos;
            r.uleb();
            r.sleb();
            if (version == 1) r.u(1); else r.uleb();
            std::uint8_t fde_enc = 0;   // absptr
            if (!aug.empty() && aug[0] == 'z') {
                r.uleb();
                for (std::size_t k = 1; k < aug.size() && r.ok; ++k) {
                    switch (aug[k]) {
                        case 'R': fde_enc = static_cast<std::uint8_t>(r.u(1)); break;
                        case 'L': r.u(1); break;
                        case 'P': { std::uint8_t pe = static_cast<std::uint8_t>(r.u(1)); r.encoded(pe & 0x7f, eh->addr, start); break; }
                        case 'S': case 'B': break;
                        default: k = aug.size(); break;
                    }
                }
            }
            if (r.ok) cie_encoding[pos] = fde_enc;
        } else {
            // FDE: the CIE pointer is relative to its own position
            const std::uint64_t cie = id_pos - id;
            auto it = cie_encoding.find(cie);
            if (it != cie_encoding.end()) {
                std::uint8_t enc = it->second;
                std::uint64_t begin = r.encoded(enc, eh->addr, start);
                std::uint64_t range = r.encoded(enc & 0x0f, eh->addr, start);
                if (r.ok && begin && range) out.push_back({"", begin, range, true});
            }
        }
        pos = next;
    }
    return out;
}

const Section* Image::section(const std::string& name) const {
    for (const auto& s : sections_)
        if (s.name == name) return &s;
    return nullptr;
}

const Section* Image::section_at(std::uint64_t addr) const {
    for (const auto& s : sections_)
        if (s.allocated() && addr >= s.addr && addr < s.addr + s.size) return &s;
    return nullptr;
}

std::optional<Symbol> Image::function_at(std::uint64_t addr) const {
    auto it = by_addr_.find(addr);
    if (it == by_addr_.end()) return std::nullopt;
    return functions_[it->second];
}

std::optional<Symbol> Image::function_containing(std::uint64_t addr) const {
    auto it = by_addr_.upper_bound(addr);
    if (it == by_addr_.begin()) return std::nullopt;
    --it;
    const Symbol& s = functions_[it->second];
    if (s.size && addr >= s.addr + s.size) return std::nullopt;
    return s;
}

std::optional<Symbol> Image::find_function(const std::string& name) const {
    for (const auto& s : functions_)
        if (s.name == name) return s;
    return std::nullopt;
}

std::span<const std::uint8_t> Image::bytes_at(std::uint64_t addr, std::uint64_t max_len) const {
    const Section* s = section_at(addr);
    if (!s || addr - s->addr >= s->file_size) return {};
    std::uint64_t off = s->offset + (addr - s->addr);
    std::uint64_t avail = s->file_size - (addr - s->addr);
    if (off > data_.size()) return {};
    avail = std::min({avail, max_len, static_cast<std::uint64_t>(data_.size() - off)});
    return {data_.data() + off, static_cast<std::size_t>(avail)};
}

std::optional<std::string> Image::string_at(std::uint64_t addr, std::size_t max_len) const {
    auto b = bytes_at(addr, max_len + 1);
    std::string s;
    for (auto c : b) {
        if (c == 0) break;
        if (c == '\n') { s += "\\n"; continue; }
        if (c == '\t') { s += "\\t"; continue; }
        if (c < 0x20 || c > 0x7e) return std::nullopt;
        s.push_back(static_cast<char>(c));
    }
    // require a few real characters so that integer tables are not shown as strings
    std::size_t letters = 0;
    for (char c : s) letters += std::isalnum(static_cast<unsigned char>(c)) || c == ' ' ? 1 : 0;
    if (s.size() < 4 || letters < 3 || s.size() > max_len) return std::nullopt;
    return s;
}

}  // namespace x64dis
