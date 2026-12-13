// PE32+ (x86-64 Windows) images: sections, COFF symbols, exports, imports and .pdata.
#include <algorithm>
#include <cstring>
#include <map>

#include "x64dis/image.hpp"

namespace x64dis {
namespace {

struct Rd {
    const std::vector<std::uint8_t>& d;
    std::uint64_t u(std::uint64_t off, unsigned n) const {
        if (off > d.size() || d.size() - off < n) throw ImageError("truncated PE file");
        std::uint64_t v = 0;
        for (unsigned i = 0; i < n; ++i) v |= std::uint64_t(d[off + i]) << (8 * i);
        return v;
    }
    std::string cstr(std::uint64_t off, std::size_t max = 512) const {
        std::string s;
        while (off < d.size() && d[off] && s.size() < max) s.push_back(static_cast<char>(d[off++]));
        return s;
    }
};

constexpr std::uint32_t kScnExecute = 0x20000000, kScnWrite = 0x80000000, kScnCode = 0x00000020;

}  // namespace

void Image::parse_pe() {
    Rd r{data_};
    const std::uint64_t pe = r.u(0x3c, 4);
    if (r.u(pe, 4) != 0x00004550) throw ImageError("no PE signature");
    if (r.u(pe + 4, 2) != 0x8664) throw ImageError("only x86-64 (PE32+) images are supported");
    const std::uint64_t nsec = r.u(pe + 6, 2), symtab = r.u(pe + 12, 4), nsyms = r.u(pe + 16, 4), optsize = r.u(pe + 20, 2);
    const std::uint64_t opt = pe + 24;
    if (r.u(opt, 2) != 0x20b) throw ImageError("not a PE32+ optional header");
    image_base_ = r.u(opt + 24, 8);
    const std::uint64_t entry_rva = r.u(opt + 16, 4);
    entry_ = entry_rva ? image_base_ + entry_rva : 0;
    pie_ = r.u(opt + 70, 2) & 0x40;   // IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
    const std::uint64_t ndirs = std::min<std::uint64_t>(r.u(opt + 108, 4), 16);
    auto dir = [&](unsigned i) -> std::pair<std::uint64_t, std::uint64_t> {
        if (i >= ndirs) return {0, 0};
        return {r.u(opt + 112 + 8ull * i, 4), r.u(opt + 116 + 8ull * i, 4)};
    };
    const std::uint64_t strtab = symtab ? symtab + nsyms * 18 : 0;

    if (nsec > 96) throw ImageError("too many sections");
    for (std::uint64_t i = 0; i < nsec; ++i) {
        const std::uint64_t s = opt + optsize + 40 * i;
        Section sec;
        sec.name = r.cstr(s, 8);
        if (sec.name.starts_with("/") && strtab) sec.name = r.cstr(strtab + std::strtoull(sec.name.c_str() + 1, nullptr, 10), 256);
        const std::uint64_t vsize = r.u(s + 8, 4), va = r.u(s + 12, 4), rawsize = r.u(s + 16, 4), rawptr = r.u(s + 20, 4);
        const std::uint64_t ch = r.u(s + 36, 4);
        sec.addr = image_base_ + va;
        sec.size = std::max(vsize, rawsize);
        sec.offset = rawptr;
        sec.file_size = std::min(rawsize, vsize ? vsize : rawsize);
        if (rawptr >= data_.size()) sec.file_size = 0;
        else sec.file_size = std::min<std::uint64_t>(sec.file_size, data_.size() - rawptr);
        sec.flags = 2 | ((ch & (kScnExecute | kScnCode)) ? 4 : 0) | ((ch & kScnWrite) ? 1 : 0);
        sections_.push_back(sec);
    }
    auto rva_off = [&](std::uint64_t rva) -> std::uint64_t {
        for (const auto& s : sections_)
            if (image_base_ + rva >= s.addr && image_base_ + rva < s.addr + s.file_size) return s.offset + (image_base_ + rva - s.addr);
        throw ImageError("RVA outside the file");
    };
    auto exec_rva = [&](std::uint64_t rva) {
        const Section* s = section_at(image_base_ + rva);
        return s && s->executable();
    };

    // COFF symbol table (kept by MinGW unless stripped)
    if (symtab && nsyms < 1'000'000) {
        for (std::uint64_t i = 0; i < nsyms; ++i) {
            const std::uint64_t e = symtab + 18 * i;
            if (e + 18 > data_.size()) break;
            std::string name = r.u(e, 4) == 0 ? r.cstr(strtab + r.u(e + 4, 4), 256) : r.cstr(e, 8);
            const std::uint64_t value = r.u(e + 8, 4);
            const auto sectnum = static_cast<std::int16_t>(r.u(e + 12, 2));
            const std::uint64_t type = r.u(e + 14, 2), storage = r.u(e + 16, 1), aux = r.u(e + 17, 1);
            i += aux;
            if (sectnum <= 0 || static_cast<std::size_t>(sectnum) > sections_.size()) continue;
            const Section& sec = sections_[static_cast<std::size_t>(sectnum) - 1];
            if (!sec.executable() || name.empty() || name[0] == '.' || name.starts_with("__imp_")) continue;
            if ((type >> 4) != 2 && storage != 2 && storage != 3) continue;
            functions_.push_back({name, sec.addr + value, 0, true});
        }
    }

    // exports
    if (const auto [rva, size] = dir(0); rva && size) {
        try {
            const std::uint64_t e = rva_off(rva);
            const std::uint64_t nnames = std::min<std::uint64_t>(r.u(e + 24, 4), 100000);
            const std::uint64_t funcs = r.u(e + 28, 4), names = r.u(e + 32, 4), ords = r.u(e + 36, 4);
            for (std::uint64_t k = 0; k < nnames; ++k) {
                const std::string name = r.cstr(rva_off(r.u(rva_off(names) + 4 * k, 4)));
                const std::uint64_t ord = r.u(rva_off(ords) + 2 * k, 2);
                const std::uint64_t frva = r.u(rva_off(funcs) + 4 * ord, 4);
                if (frva >= rva && frva < rva + size) continue;   // forwarded export
                if (exec_rva(frva)) functions_.push_back({name, image_base_ + frva, 0, true});
            }
        } catch (const ImageError&) {
        }
    }

    // imports: name every IAT slot ("name@iat") and every jmp-through-IAT stub ("name@thunk")
    std::map<std::uint64_t, std::string> iat;
    if (const auto [rva, size] = dir(1); rva) {
        try {
            std::uint64_t d = rva_off(rva);
            for (int i = 0; i < 1024; ++i, d += 20) {
                const std::uint64_t ilt = r.u(d, 4), name = r.u(d + 12, 4), ft = r.u(d + 16, 4);
                if (!ilt && !name && !ft) break;
                const std::uint64_t thunks = rva_off(ilt ? ilt : ft);
                for (std::uint64_t k = 0; k < 8192; ++k) {
                    const std::uint64_t t = r.u(thunks + 8 * k, 8);
                    if (!t) break;
                    std::string fn = (t >> 63) ? "ord" + std::to_string(t & 0xffff) : r.cstr(rva_off(t & 0x7fffffff) + 2, 256);
                    iat[image_base_ + ft + 8 * k] = fn;
                }
            }
        } catch (const ImageError&) {
        }
    }
    for (const auto& [slot, fn] : iat) functions_.push_back({fn + "@iat", slot, 8, false});
    for (const auto& s : sections_) {
        if (!s.executable() || s.file_size < 6) continue;
        const std::uint8_t* p = data_.data() + s.offset;
        for (std::uint64_t k = 0; k + 6 <= s.file_size; ++k) {
            if (p[k] != 0xff || p[k + 1] != 0x25) continue;   // jmp qword ptr [rip+disp32]
            const auto disp = static_cast<std::int32_t>(p[k + 2] | (p[k + 3] << 8) | (p[k + 4] << 16) | (std::uint32_t(p[k + 5]) << 24));
            const std::uint64_t target = s.addr + k + 6 + static_cast<std::uint64_t>(static_cast<std::int64_t>(disp));
            auto it = iat.find(target);
            if (it != iat.end()) functions_.push_back({it->second + "@thunk", s.addr + k, 6, true});
        }
    }
}

// .pdata: RUNTIME_FUNCTION {BeginAddress, EndAddress, UnwindInfo}. Entries whose unwind info is
// chained (UNW_FLAG_CHAININFO) describe a part of another function and are skipped.
std::vector<Symbol> Image::pdata() const {
    std::vector<Symbol> out;
    Rd r{data_};
    try {
        const std::uint64_t pe = r.u(0x3c, 4), opt = pe + 24;
        if (r.u(opt + 108, 4) <= 3) return out;
        const std::uint64_t rva = r.u(opt + 112 + 24, 4), size = r.u(opt + 116 + 24, 4);
        if (!rva) return out;
        const Section* s = section_at(image_base_ + rva);
        if (!s) return out;
        const std::uint64_t off = s->offset + (image_base_ + rva - s->addr);
        for (std::uint64_t k = 0; k + 12 <= size && k < 12ull * 1'000'000; k += 12) {
            const std::uint64_t begin = r.u(off + k, 4), end = r.u(off + k + 4, 4), unwind = r.u(off + k + 8, 4);
            if (!begin || end <= begin) continue;
            const Section* us = section_at(image_base_ + unwind);
            if (us && image_base_ + unwind - us->addr < us->file_size) {
                const std::uint64_t flags = r.u(us->offset + (image_base_ + unwind - us->addr), 1) >> 3;
                if (flags & 4) continue;
            }
            out.push_back({"", image_base_ + begin, end - begin, true});
        }
    } catch (const ImageError&) {
    }
    return out;
}

}  // namespace x64dis
