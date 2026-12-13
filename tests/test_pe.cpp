// Windows PE32+ support, on examples/dispatch.c built with MinGW-w64 (with and without symbols).
#include <algorithm>
#include <string>

#include "test.hpp"
#include "x64dis/cfg.hpp"

#ifdef X64DIS_PE_FIXTURES
using namespace x64dis;

namespace {
const std::string kDir = X64DIS_PE_FIXTURES;
}

TEST(pe_headers_and_sections) {
    Image img = Image::load(kDir + "/dispatch.exe");
    CHECK(img.format() == Format::Pe);
    CHECK_EQ(img.image_base(), 0x140000000ull);
    const Section* text = img.section(".text");
    CHECK(text != nullptr);
    if (text) {
        CHECK(text->executable());
        CHECK(img.entry() >= text->addr && img.entry() < text->addr + text->size);
    }
    const Section* bss = img.section(".bss");
    if (bss) CHECK(img.bytes_at(bss->addr, 16).empty());   // no file data behind .bss
}

TEST(pe_symbols_imports_and_thunks) {
    Image img = Image::load(kDir + "/dispatch.exe");
    CHECK(img.find_function("run").has_value());
    CHECK(img.find_function("main").has_value());
    // every import gets an IAT slot name and calls go through jmp [rip+slot] thunks
    bool iat = false, thunk = false;
    for (const auto& s : img.functions()) {
        iat |= s.name.ends_with("@iat");
        thunk |= s.name.ends_with("@thunk");
    }
    CHECK(iat);
    CHECK(thunk);
    CHECK(Image::is_import("printf@thunk") && Image::import_name("printf@thunk") == "printf");
    CHECK(!Image::is_import("printf"));
}

TEST(pdata_gives_function_starts_in_stripped_pe) {
    Image full = Image::load(kDir + "/dispatch.exe");
    Image stripped = Image::load(kDir + "/dispatch-stripped.exe");
    CHECK(!stripped.find_function("run").has_value());   // really stripped
    const auto run = full.find_function("run");
    CHECK(run.has_value());
    const auto starts = stripped.unwind_functions();
    CHECK(starts.size() > 20);
    if (run) CHECK(std::any_of(starts.begin(), starts.end(), [&](const Symbol& s) { return s.addr == run->addr; }));
    // discovery finds the same functions with or without symbols
    CHECK_EQ(discover_functions(stripped).size(), discover_functions(full).size());
}

TEST(pe_jump_table_and_noreturn) {
    Image img = Image::load(kDir + "/dispatch.exe");
    ImageCodeSource src(img);
    const auto run = img.find_function("run");
    const auto die = img.find_function("die");
    CHECK(run && die);
    if (!run || !die) return;
    Function f = build_function(src, run->addr, "run");
    CHECK(f.jump_table_targets.size() >= 9);   // the interpreter's 9-way switch
    CHECK(src.is_noreturn(die->addr));           // die() ends in exit() through an import thunk
    Function d = build_function(src, die->addr, "die");
    for (const auto& [_, b] : d.blocks) CHECK(!b.returns);
}

TEST(pe_annotations_name_imports) {
    Image img = Image::load(kDir + "/dispatch-stripped.exe");
    bool named = false;
    for (const auto& f : discover_functions(img))
        for (const auto& [_, b] : f.blocks)
            for (const auto& i : b.insns)
                if (i.flow == Flow::Call && annotate(i, &img).find("@thunk>") != std::string::npos) named = true;
    CHECK(named);
}
#endif

#ifdef X64DIS_PE_FIXTURES
#include <fstream>
#include <iterator>
#include <random>

// Corrupted PE files must either load or throw ImageError: never crash or read out of bounds.
TEST(pe_loader_survives_corruption) {
    std::ifstream in(kDir + "/dispatch.exe", std::ios::binary);
    const std::vector<std::uint8_t> original{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    std::mt19937_64 rng(42);
    int loaded = 0;
    for (int iter = 0; iter < 400; ++iter) {
        auto d = original;
        // corrupt the headers, where the structure lives
        for (int k = 0; k < 6; ++k) d[rng() % 0x400] = static_cast<std::uint8_t>(rng());
        if (rng() % 4 == 0) d.resize(rng() % d.size());
        try {
            Image img(d);
            (void)discover_functions(img, 200);
            ++loaded;
        } catch (const ImageError&) {
        }
    }
    CHECK(loaded > 0);
}
#endif
