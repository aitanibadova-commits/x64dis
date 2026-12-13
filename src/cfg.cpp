#include "x64dis/cfg.hpp"

#include <algorithm>
#include <cstdio>
#include <deque>
#include <functional>
#include <unordered_set>

namespace x64dis {

std::size_t Function::instruction_count() const {
    std::size_t n = 0;
    for (const auto& [_, b] : blocks) n += b.insns.size();
    return n;
}

std::size_t Function::edge_count() const {
    std::size_t n = 0;
    for (const auto& [_, b] : blocks) n += b.successors.size();
    return n;
}

std::span<const std::uint8_t> ImageCodeSource::code_at(std::uint64_t addr) const {
    const Section* s = elf_.section_at(addr);
    if (!s || !s->executable()) return {};
    return elf_.bytes_at(addr, 15);
}

bool ImageCodeSource::read_i32(std::uint64_t addr, std::int32_t& out) const {
    auto b = elf_.bytes_at(addr, 4);
    if (b.size() < 4) return false;
    out = static_cast<std::int32_t>(std::uint32_t(b[0]) | std::uint32_t(b[1]) << 8 | std::uint32_t(b[2]) << 16 | std::uint32_t(b[3]) << 24);
    return true;
}

bool ImageCodeSource::is_noreturn(std::uint64_t target) const {
    static const std::unordered_set<std::string> kNoReturn = {
        "exit", "_exit", "_Exit", "abort", "__stack_chk_fail", "__assert_fail", "__cxa_throw",
        "__cxa_rethrow", "__cxa_bad_cast", "__cxa_bad_typeid", "__cxa_throw_bad_array_new_length",
        "_Unwind_Resume", "err", "errx", "verr", "verrx", "longjmp", "siglongjmp", "__longjmp_chk",
        "__fortify_fail", "__chk_fail", "pthread_exit", "quick_exit", "__libc_start_main",
        "_ZSt9terminatev", "_ZSt17__throw_bad_allocv", "_ZSt20__throw_length_errorPKc",
        "_ZSt24__throw_out_of_range_fmtPKcz", "_ZSt19__throw_logic_errorPKc",
        "_ZSt20__throw_out_of_rangePKc", "_ZSt25__throw_bad_function_callv",
        "_ZSt16__throw_bad_castv", "_ZSt28__throw_bad_array_new_lengthv",
        // Windows
        "ExitProcess", "ExitThread", "FatalExit", "FatalAppExitA", "FatalAppExitW", "RtlExitUserProcess",
        "__report_gsfailure", "_invalid_parameter_noinfo_noreturn", "_CxxThrowException", "__fastfail"};
    auto sym = elf_.function_at(target);
    if (sym) {
        const bool plt = Image::is_import(sym->name);
        const std::string name = Image::import_name(sym->name);
        if (kNoReturn.count(name)) return true;
        if (plt) return false;   // an import we know nothing about
    }
    if (auto it = noreturn_cache_.find(target); it != noreturn_cache_.end()) return it->second == 1;
    if (code_at(target).empty() || noreturn_cache_.size() > 200000) return false;
    noreturn_cache_[target] = 2;
    Function f = build_function(*this, target, {}, true);
    bool returns = f.blocks.empty() || f.has_indirect_jump;   // be conservative with tail calls
    for (const auto& [_, b] : f.blocks) {
        if (b.returns) returns = true;
        const Instruction& last = b.insns.back();
        // a tail jump to another function: assume it returns
        if (last.flow == Flow::Jump && last.branch_target() && !f.blocks.count(last.branch_target())) returns = true;
    }
    noreturn_cache_[target] = returns ? 0 : 1;
    return !returns;
}

namespace {

struct Builder {
    const CodeSource& src;
    bool jump_tables;
    std::map<std::uint64_t, Instruction> insns;      // every decoded instruction
    std::set<std::uint64_t> leaders;
    std::map<std::uint64_t, std::vector<std::uint64_t>> succ;   // edges from the *last* insn address
    Function fn;

    bool decode_at(std::uint64_t addr, Instruction& out) {
        auto bytes = src.code_at(addr);
        if (bytes.empty()) return false;
        out = decode(bytes.data(), bytes.size(), addr);
        return out.valid();
    }

    // Matches the switch-table idiom of GCC and Clang PIC code and returns the case targets:
    //
    //   cmp   idx, N ; ja default         bound check
    //   lea   B, [rip+table]              may be hoisted into an earlier block (loops)
    //   movsxd O, dword ptr [B+idx*4]     32-bit offsets relative to the table
    //   add   T, B / add T, O             T = B + O
    //   jmp   T
    std::vector<std::uint64_t> jump_table(const std::vector<std::uint64_t>& path, const Instruction& jmp) {
        if (!jump_tables || jmp.op_count != 1 || jmp.ops[0].kind != OpKind::Reg) return {};
        const Reg target = full_reg(jmp.ops[0].reg);
        const Instruction* add = nullptr;
        const Instruction* load = nullptr;
        std::int64_t bound = -1;
        // walk back through contiguous decoded code: the bound check usually sits in the
        // fall-through predecessor block (cmp; ja default), not in the jmp's own block
        std::vector<const Instruction*> back;
        for (auto it = insns.find(jmp.address); it != insns.begin() && back.size() < 16;) {
            auto prev = std::prev(it);
            if (prev->first + prev->second.length != it->first) break;
            back.push_back(&prev->second);
            it = prev;
        }
        (void)path;
        for (const Instruction* ip : back) {
            const Instruction& i = *ip;
            if (!add && i.mnemonic == "add" && i.op_count == 2 && i.ops[0].kind == OpKind::Reg && i.ops[1].kind == OpKind::Reg &&
                full_reg(i.ops[0].reg) == target)
                add = &i;
            else if (add && !load && (i.mnemonic == "movsxd" || (i.mnemonic == "mov" && i.ops[0].kind == OpKind::Reg && i.ops[0].reg.cls == RegClass::Gpr32)) &&
                     i.op_count == 2 && i.ops[1].kind == OpKind::Mem && i.ops[1].mem.scale == 4)
                load = &i;
            else if (i.mnemonic == "cmp" && i.op_count == 2 && i.ops[1].kind == OpKind::Imm && bound < 0)
                bound = i.ops[1].imm;
        }
        if (!add || !load || bound < 0 || bound > 4096 || !load->ops[1].mem.base.valid()) return {};
        const Reg base = full_reg(load->ops[1].mem.base);
        const Reg off = full_reg(load->ops[0].reg);
        const Reg a = full_reg(add->ops[0].reg), b = full_reg(add->ops[1].reg);
        if (!((a == base && b == off) || (a == off && b == base))) return {};

        // the table address: the nearest preceding "lea base, [rip+X]" among decoded code
        std::uint64_t table = 0;
        for (auto it = insns.lower_bound(jmp.address); it != insns.begin();) {
            --it;
            const Instruction& i = it->second;
            if (i.mnemonic == "lea" && i.op_count == 2 && i.ops[0].kind == OpKind::Reg && full_reg(i.ops[0].reg) == base &&
                i.ops[1].kind == OpKind::Mem && i.ops[1].mem.base.cls == RegClass::Rip) {
                table = i.ops[1].target;
                break;
            }
        }
        if (!table) return {};
        // GCC/Clang: the base is the table, entries are signed offsets from it.
        // MSVC: the base is the image base (__ImageBase), the table sits at base+disp and its
        // entries are unsigned RVAs: mov ecx, dword ptr [rdx+rax*4+table_rva].
        const bool rva_entries = load->mnemonic == "mov";
        const std::uint64_t base_value = table;
        table += static_cast<std::uint64_t>(load->ops[1].mem.disp);
        std::vector<std::uint64_t> targets;
        for (std::int64_t k = 0; k <= bound; ++k) {
            std::int32_t entry = 0;
            if (!read_table_(table + static_cast<std::uint64_t>(k) * 4, entry)) return {};
            const std::uint64_t t = rva_entries ? base_value + static_cast<std::uint32_t>(entry)
                                                : base_value + static_cast<std::uint64_t>(static_cast<std::int64_t>(entry));
            if (src.code_at(t).empty()) return {};
            targets.push_back(t);
        }
        return targets;
    }

    std::function<bool(std::uint64_t, std::int32_t&)> read_table_;

    void explore(std::uint64_t entry) {
        // Work list of (start address, instruction path leading to it within its block)
        std::deque<std::uint64_t> work{entry};
        leaders.insert(entry);
        std::set<std::uint64_t> started;
        while (!work.empty()) {
            std::uint64_t pc = work.front();
            work.pop_front();
            if (!started.insert(pc).second) continue;
            std::vector<std::uint64_t> path;
            for (std::size_t guard = 0; guard < 100000; ++guard) {
                if (insns.count(pc) && path.empty()) break;   // already decoded: it is a leader now, nothing new
                if (insns.count(pc)) {
                    // ran into code already decoded: this address starts a block
                    leaders.insert(pc);
                    succ[path.back()].push_back(pc);
                    break;
                }
                Instruction i;
                if (!decode_at(pc, i)) break;
                insns[pc] = i;
                path.push_back(pc);
                const std::uint64_t next = pc + i.length;
                auto add_edge = [&](std::uint64_t to) {
                    succ[pc].push_back(to);
                    leaders.insert(to);
                    work.push_back(to);
                };
                bool stop = false;
                switch (i.flow) {
                    case Flow::Jump:
                        if (std::uint64_t t = i.branch_target()) {
                            add_edge(t);
                        } else {
                            fn.has_indirect_jump = true;
                            for (std::uint64_t t2 : jump_table(path, i)) {
                                fn.jump_table_targets.insert(t2);
                                add_edge(t2);
                            }
                        }
                        stop = true;
                        break;
                    case Flow::CondJump:
                        if (std::uint64_t t = i.branch_target()) add_edge(t);
                        add_edge(next);
                        stop = true;
                        break;
                    case Flow::Call:
                        if (std::uint64_t t = i.branch_target()) {
                            fn.callees.insert(t);
                            if (src.is_noreturn(t)) { stop = true; break; }
                        } else if (i.op_count == 1 && i.ops[0].kind == OpKind::Mem && i.ops[0].mem.base.cls == RegClass::Rip &&
                                   src.is_noreturn(i.ops[0].target)) {
                            stop = true;   // call through an import slot of a no-return function (PE)
                        }
                        break;
                    case Flow::Ret:
                    case Flow::Stop:
                    case Flow::Invalid:
                        stop = true;
                        break;
                    default:
                        break;
                }
                if (stop) break;
                pc = next;
                if (leaders.count(pc)) {
                    succ[path.back()].push_back(pc);
                    work.push_back(pc);
                    break;
                }
            }
        }
    }

    void split() {
        // Walk the decoded instructions in address order and cut at leaders and after
        // block-ending instructions.
        BasicBlock* cur = nullptr;
        std::uint64_t expected = 0;
        for (auto& [addr, insn] : insns) {
            if (!cur || leaders.count(addr) || addr != expected) {
                if (cur && addr == expected && cur->successors.empty() && !cur->returns) cur->successors.push_back(addr);
                cur = &fn.blocks[addr];
                cur->start = addr;
            }
            cur->insns.push_back(insn);
            cur->end = addr + insn.length;
            expected = cur->end;
            if (auto it = succ.find(addr); it != succ.end()) {
                for (auto t : it->second)
                    if (std::find(cur->successors.begin(), cur->successors.end(), t) == cur->successors.end())
                        cur->successors.push_back(t);
            }
            const bool ends = insn.flow == Flow::Jump || insn.flow == Flow::CondJump || insn.flow == Flow::Ret ||
                              insn.flow == Flow::Stop || insn.flow == Flow::Invalid ||
                              (insn.flow == Flow::Call && insn.branch_target() && src.is_noreturn(insn.branch_target())) ||
                              (insn.flow == Flow::Call && !insn.branch_target() && insn.op_count == 1 && insn.ops[0].kind == OpKind::Mem &&
                               insn.ops[0].mem.base.cls == RegClass::Rip && src.is_noreturn(insn.ops[0].target));
            if (insn.flow == Flow::Ret) cur->returns = true;
            if (ends) cur = nullptr;
        }
        // drop edges to addresses that never became blocks (undecodable targets)
        for (auto& [_, b] : fn.blocks)
            std::erase_if(b.successors, [&](std::uint64_t t) { return !fn.blocks.count(t); });
    }
};

}  // namespace

Function build_function(const CodeSource& src, std::uint64_t entry, std::string name, bool jump_tables) {
    Builder b{src, jump_tables, {}, {}, {}, {}, {}};
    b.fn.entry = entry;
    b.fn.name = std::move(name);
    b.read_table_ = [&src](std::uint64_t addr, std::int32_t& out) {
        auto* e = dynamic_cast<const ImageCodeSource*>(&src);
        if (!e) return false;
        return e->read_i32(addr, out);
    };
    b.explore(entry);
    b.split();
    return std::move(b.fn);
}

namespace {
std::string dot_escape(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (c == '"' || c == '\\' || c == '{' || c == '}' || c == '<' || c == '>' || c == '|') out += '\\';
        out += c;
    }
    return out;
}

std::string hex(std::uint64_t v) {
    char buf[24];
    std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(v));
    return buf;
}
}  // namespace

std::string annotate(const Instruction& insn, const Image* elf) {
    std::string s = format(insn);
    if (!elf) return s;
    for (int k = 0; k < insn.op_count; ++k) {
        const Operand& o = insn.ops[k];
        if (o.kind == OpKind::Rel || (o.kind == OpKind::Mem && o.target)) {
            if (auto sym = elf->function_at(o.target)) return s + "  <" + sym->name + ">";
            if (o.kind == OpKind::Mem)
                if (auto str = elf->string_at(o.target, 48)) return s + "  ; \"" + *str + "\"";
        }
    }
    return s;
}

std::string to_dot(const Function& fn, const Image* elf) {
    std::string out = "digraph \"" + dot_escape(fn.name.empty() ? hex(fn.entry) : fn.name) + "\" {\n";
    out += "  graph [nodesep=0.5, ranksep=0.45];\n";
    out += "  node [shape=box, fontname=\"monospace\", fontsize=10, style=filled, fillcolor=\"#f7f7f7\"];\n";
    out += "  edge [fontname=\"monospace\", fontsize=9];\n";
    for (const auto& [addr, b] : fn.blocks) {
        std::string label = hex(addr) + ":\\l";
        for (const auto& i : b.insns) label += dot_escape(annotate(i, elf)) + "\\l";
        std::string color = addr == fn.entry ? "#d8ecff" : b.returns ? "#e6f5e1" : "#f7f7f7";
        out += "  b" + hex(addr) + " [label=\"" + label + "\", fillcolor=\"" + color + "\"];\n";
    }
    for (const auto& [addr, b] : fn.blocks) {
        const Instruction& last = b.insns.back();
        for (auto t : b.successors) {
            std::string attr;
            if (last.flow == Flow::CondJump) attr = t == last.branch_target() ? " [color=\"#2a9d3a\", xlabel=\"T\"]" : " [color=\"#d03b3b\", xlabel=\"F\"]";
            else if (last.flow == Flow::Jump && !last.branch_target()) attr = " [style=dashed, color=\"#7a5cc7\"]";
            out += "  b" + hex(addr) + " -> b" + hex(t) + attr + ";\n";
        }
    }
    out += "}\n";
    return out;
}

std::vector<Function> discover_functions(const Image& elf, std::size_t limit) {
    ImageCodeSource src(elf);
    std::map<std::uint64_t, std::string> todo;
    for (const auto& s : elf.functions())
        if (s.function && !Image::is_import(s.name)) todo.emplace(s.addr, s.name);
    if (elf.entry() && !src.code_at(elf.entry()).empty()) todo.emplace(elf.entry(), "_start");
    for (const auto& f : elf.eh_frame_functions())
        if (!src.code_at(f.addr).empty()) todo.emplace(f.addr, "sub_" + hex(f.addr).substr(2));

    std::vector<Function> out;
    std::set<std::uint64_t> done;
    std::deque<std::pair<std::uint64_t, std::string>> work(todo.begin(), todo.end());
    while (!work.empty() && out.size() < limit) {
        auto [addr, name] = work.front();
        work.pop_front();
        if (!done.insert(addr).second) continue;
        if (src.code_at(addr).empty()) continue;
        Function fn = build_function(src, addr, name);
        if (fn.blocks.empty()) continue;
        for (auto c : fn.callees) {
            if (done.count(c)) continue;
            auto sym = elf.function_at(c);
            if (sym && Image::is_import(sym->name)) continue;
            work.emplace_back(c, sym ? sym->name : "sub_" + hex(c).substr(2));
        }
        out.push_back(std::move(fn));
    }
    std::sort(out.begin(), out.end(), [](const Function& a, const Function& b) { return a.entry < b.entry; });
    return out;
}

}  // namespace x64dis
