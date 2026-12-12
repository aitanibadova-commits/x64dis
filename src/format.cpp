#include <cstdio>

#include "x64dis/decoder.hpp"

namespace x64dis {
namespace {

std::string hex(std::uint64_t v) {
    char buf[24];
    std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(v));
    return buf;
}

std::string_view size_name(std::uint8_t size) {
    switch (size) {
        case 1: return "byte ptr ";
        case 2: return "word ptr ";
        case 4: return "dword ptr ";
        case 6: return "fword ptr ";
        case 8: return "qword ptr ";
        case 10: return "tbyte ptr ";
        case 16: return "xmmword ptr ";
        case 32: return "ymmword ptr ";
        case 64: return "zmmword ptr ";
        default: return "";
    }
}

std::string format_mem(const Operand& o) {
    std::string s(size_name(o.size));
    if (!o.mem.base.valid() && !o.mem.index.valid() && !o.mem.riz) {
        // absolute address: objdump style "ds:0x8", "fs:0x28"
        s += o.mem.seg.valid() ? reg_name(o.mem.seg) : "ds";
        s += ':';
        s += hex(static_cast<std::uint64_t>(o.mem.disp));
        return s;
    }
    if (o.mem.seg.valid()) {
        s += reg_name(o.mem.seg);
        s += ':';
    }
    s += '[';
    bool any = false;
    if (o.mem.base.valid()) {
        s += reg_name(o.mem.base);
        any = true;
    }
    if (o.mem.index.valid()) {
        if (any) s += '+';
        s += reg_name(o.mem.index);
        s += '*';
        s += static_cast<char>('0' + o.mem.scale);
        any = true;
    }
    if (o.mem.riz) {
        if (any) s += '+';
        s += "riz*";
        s += static_cast<char>('0' + o.mem.scale);
        any = true;
    }
    if (o.mem.disp != 0 || o.mem.disp_size || !any) {
        if (!any) {
            s += hex(static_cast<std::uint64_t>(o.mem.disp));
        } else if (o.mem.disp < 0) {
            s += '-';
            s += hex(static_cast<std::uint64_t>(-o.mem.disp));
        } else {
            s += '+';
            s += hex(static_cast<std::uint64_t>(o.mem.disp));
        }
    }
    s += ']';
    return s;
}

std::string format_operand(const Operand& o) {
    switch (o.kind) {
        case OpKind::None: return "";
        case OpKind::Reg:
            if (o.reg.cls == RegClass::St && o.reg.num == 0 && o.size == 0) return "st";
            return std::string(reg_name(o.reg));
        case OpKind::Mem: return format_mem(o);
        case OpKind::Rel: return hex(o.target);
        case OpKind::Imm: {
            // show immediates the way objdump does: masked to the operand size
            std::uint64_t v = static_cast<std::uint64_t>(o.imm);
            if (o.size == 0) return std::to_string(o.imm);
            if (o.size < 8) v &= (1ULL << (8 * o.size)) - 1;
            return hex(v);
        }
    }
    return "";
}

}  // namespace

std::string format(const Instruction& insn) {
    std::string s;
    if (insn.lock) s += "lock ";
    if (insn.rep) s += "rep ";
    const bool branch = insn.flow == Flow::Jump || insn.flow == Flow::CondJump || insn.flow == Flow::Call || insn.flow == Flow::Ret;
    if (insn.repne) s += branch ? "bnd " : "repne ";
    s += insn.mnemonic;
    for (int i = 0; i < insn.op_count; ++i) {
        s += i ? ", " : " ";
        s += format_operand(insn.ops[i]);
        if (i == 0 && insn.mask.valid()) {
            s += '{';
            s += reg_name(insn.mask);
            s += '}';
        }
        if (i == 0 && insn.zeroing) s += "{z}";
        if (insn.broadcast && insn.ops[i].kind == OpKind::Mem) s += "{1to" + std::to_string(insn.broadcast) + "}";
    }
    if (insn.rounding >= 0) {
        static constexpr const char* kRc[5] = {"{rn-sae}", "{rd-sae}", "{ru-sae}", "{rz-sae}", "{sae}"};
        s += ", ";
        s += kRc[insn.rounding];
    }
    return s;
}

}  // namespace x64dis
