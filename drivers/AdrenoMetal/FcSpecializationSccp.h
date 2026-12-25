// SPDX-License-Identifier: BSD-2-Clause-Patent
// Standalone C++17 reference implementation and verifier of the pointer-lattice SCCP
// Function-Constant specialization pass (matching scripts/route_a_native_metal/nativemetal-a650-macos.patch)
// and canonical MTLFunctionConstantValues cache-key normalization for air-cache.nmpack.
// Zero Apple shader blobs or proprietary AIR inputs; operates purely on synthetic IR graphs.
#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace tb371fc_fc_spec {

enum class LatticeKind : uint8_t { Top = 0, Const = 1, Bottom = 2 };

struct SccpVal {
    LatticeKind kind = LatticeKind::Top;
    uint64_t val = 0;
    uint32_t bit_size = 32;
};

struct SccpPtr {
    LatticeKind kind = LatticeKind::Top;
    uint32_t gvid = UINT32_MAX;
    uint64_t byte_off = 0;
    uint32_t pointee_tid = 0;
};

enum class TypeKind : uint8_t { Void = 0, Int, Ptr, Struct, Array };

struct IrType {
    TypeKind kind = TypeKind::Void;
    uint32_t bit_width = 0;
    uint32_t elem_tid = 0;
    uint64_t count = 0;
    std::vector<uint32_t> fields;
};

struct IrGlobal {
    uint32_t id = 0;
    uint32_t value_tid = 0;
    uint32_t addr_space = 0; // 2 == Metal constant address space
    bool is_const = false;
    bool is_fc = false;
    uint32_t fc_index = 0;
    std::vector<uint8_t> init_bytes; // static-init or constant initializer bytes
};

enum class OpKind : uint8_t {
    ConstInt = 0,
    Gep,
    Load,
    Store,
    CastPtr,
    SelectInt,
    SelectPtr,
    PhiInt,
    PhiPtr,
    CmpEq,
    CmpNe,
    And,
    Or,
    Call,
    BrUncond,
    BrCond,
    Ret,
    Work // opaque ALU/texture work instruction representing shader cost
};

struct PhiIn {
    uint32_t bb = 0;
    uint32_t vid = 0;
};

struct IrInst {
    OpKind op = OpKind::Work;
    uint32_t vid = 0;
    uint32_t tid = 0;
    uint32_t aux_tid = 0; // GEP source elem type
    uint64_t imm = 0;     // ConstInt value or Work cost weight
    bool is_volatile = false;
    std::vector<uint32_t> args;
    std::vector<PhiIn> phi;
    uint32_t callee_fn = UINT32_MAX; // for OpKind::Call into internal helper
    uint32_t bb_true = 0;
    uint32_t bb_false = 0;
};

struct IrBlock {
    std::vector<IrInst> insts;
};

struct IrFunction {
    std::string name;
    std::vector<uint32_t> param_vids;
    std::vector<uint32_t> param_tids;
    std::vector<IrBlock> blocks;
};

struct IrModule {
    std::vector<IrType> types;
    std::unordered_map<uint32_t, IrGlobal> globals;
    std::vector<IrFunction> functions;
    std::unordered_map<uint32_t, std::vector<uint8_t>> fc_values;

    uint32_t type_align(uint32_t tid) const {
        if (tid >= types.size()) return 1;
        const IrType &t = types[tid];
        if (t.kind == TypeKind::Int) return std::max<uint32_t>(1, (t.bit_width + 7u) / 8u);
        if (t.kind == TypeKind::Ptr) return 8;
        if (t.kind == TypeKind::Array) return type_align(t.elem_tid);
        if (t.kind == TypeKind::Struct) {
            uint32_t a = 1;
            for (uint32_t f : t.fields) a = std::max(a, type_align(f));
            return a;
        }
        return 1;
    }

    uint32_t type_size(uint32_t tid) const {
        if (tid >= types.size()) return 0;
        const IrType &t = types[tid];
        if (t.kind == TypeKind::Int) return std::max<uint32_t>(1, (t.bit_width + 7u) / 8u);
        if (t.kind == TypeKind::Ptr) return 8;
        if (t.kind == TypeKind::Array) {
            const uint32_t esz = type_size(t.elem_tid);
            const uint32_t eal = type_align(t.elem_tid);
            const uint32_t stride = (eal > 1) ? ((esz + eal - 1u) & ~(eal - 1u)) : esz;
            return static_cast<uint32_t>(stride * t.count);
        }
        if (t.kind == TypeKind::Struct) {
            uint32_t off = 0, ma = 1;
            for (uint32_t f : t.fields) {
                const uint32_t fa = type_align(f);
                ma = std::max(ma, fa);
                off = (off + fa - 1u) & ~(fa - 1u);
                off += type_size(f);
            }
            return (off + ma - 1u) & ~(ma - 1u);
        }
        return 0;
    }

    uint32_t struct_field_offset(uint32_t tid, uint32_t idx) const {
        if (tid >= types.size() || types[tid].kind != TypeKind::Struct) return 0;
        uint32_t off = 0;
        for (uint32_t i = 0; i < types[tid].fields.size(); ++i) {
            const uint32_t f = types[tid].fields[i];
            const uint32_t fa = type_align(f);
            off = (off + fa - 1u) & ~(fa - 1u);
            if (i == idx) return off;
            off += type_size(f);
        }
        return off;
    }
};

struct SccpOptions {
    bool track_nonzero_gep = true;
    bool track_ptr_select_phi = true;
    bool preserve_const_addrspace_calls = true;
    bool seed_helper_ptr_args = true;
};

struct SccpStats {
    uint32_t total_bbs = 0;
    uint32_t live_bbs = 0;
    uint64_t total_work = 0;
    uint64_t live_work = 0;
    uint32_t inlined_calls_live = 0;
    bool converged = false;
};

static inline uint64_t mask_bits(uint32_t bs) {
    if (bs >= 64u) return ~uint64_t(0);
    return bs ? ((uint64_t(1) << bs) - 1u) : 0u;
}

static inline SccpVal meet_val(const SccpVal &a, const SccpVal &b) {
    if (a.kind == LatticeKind::Top) return b;
    if (b.kind == LatticeKind::Top) return a;
    if (a.kind == LatticeKind::Bottom || b.kind == LatticeKind::Bottom) {
        return SccpVal{LatticeKind::Bottom, 0, a.bit_size};
    }
    if (a.val == b.val && a.bit_size == b.bit_size) return a;
    return SccpVal{LatticeKind::Bottom, 0, a.bit_size};
}

static inline SccpPtr meet_ptr(const SccpPtr &a, const SccpPtr &b) {
    if (a.kind == LatticeKind::Top) return b;
    if (b.kind == LatticeKind::Top) return a;
    if (a.kind == LatticeKind::Bottom || b.kind == LatticeKind::Bottom) {
        return SccpPtr{LatticeKind::Bottom, UINT32_MAX, 0, 0};
    }
    if (a.gvid == b.gvid && a.byte_off == b.byte_off) {
        return SccpPtr{LatticeKind::Const, a.gvid, a.byte_off, a.pointee_tid ? a.pointee_tid : b.pointee_tid};
    }
    return SccpPtr{LatticeKind::Bottom, UINT32_MAX, 0, 0};
}

inline SccpStats run_sccp_specialize(
    const IrModule &mod,
    uint32_t fn_idx,
    const SccpOptions &opts,
    const std::unordered_map<uint32_t, SccpVal> &seed_vals = {},
    const std::unordered_map<uint32_t, SccpPtr> &seed_ptrs = {},
    uint32_t inline_depth = 0) {
    SccpStats stats{};
    if (fn_idx >= mod.functions.size()) return stats;
    const IrFunction &fn = mod.functions[fn_idx];
    const uint32_t nbb = static_cast<uint32_t>(fn.blocks.size());
    stats.total_bbs = nbb;

    std::unordered_set<uint32_t> def_vids;
    for (uint32_t bi = 0; bi < nbb; ++bi) {
        for (const auto &inst : fn.blocks[bi].insts) {
            if (inst.vid != 0) def_vids.insert(inst.vid);
            if (inst.op == OpKind::Work) stats.total_work += inst.imm ? inst.imm : 1;
            else if (inst.op == OpKind::Call && inst.callee_fn < mod.functions.size() && inline_depth < 8) {
                const auto sub = run_sccp_specialize(mod, inst.callee_fn, SccpOptions{false, false, false, false}, {}, {}, inline_depth + 1);
                stats.total_work += sub.total_work;
                stats.total_bbs += sub.total_bbs;
            }
        }
    }

    auto int_bits = [&](uint32_t tid) -> uint32_t {
        if (tid >= mod.types.size() || mod.types[tid].kind != TypeKind::Int) return 0;
        return mod.types[tid].bit_width;
    };

    // Sound mutation pre-analysis
    std::unordered_map<uint32_t, std::unordered_set<uint32_t>> pre_gptr;
    auto collect_g = [&](uint32_t vid, std::unordered_set<uint32_t> &dst) {
        if (mod.globals.count(vid)) dst.insert(vid);
        if (auto it = seed_ptrs.find(vid); it != seed_ptrs.end() && it->second.kind == LatticeKind::Const) {
            dst.insert(it->second.gvid);
        }
        if (auto it = pre_gptr.find(vid); it != pre_gptr.end()) {
            dst.insert(it->second.begin(), it->second.end());
        }
    };
    for (int pass = 0; pass < 4; ++pass) {
        bool ch = false;
        for (uint32_t bi = 0; bi < nbb; ++bi) {
            for (const auto &inst : fn.blocks[bi].insts) {
                if (!inst.vid) continue;
                std::unordered_set<uint32_t> tmp;
                if ((inst.op == OpKind::Gep || inst.op == OpKind::CastPtr) && !inst.args.empty()) {
                    collect_g(inst.args[0], tmp);
                } else if (inst.op == OpKind::SelectPtr && inst.args.size() >= 3) {
                    collect_g(inst.args[1], tmp);
                    collect_g(inst.args[2], tmp);
                } else if (inst.op == OpKind::PhiPtr) {
                    for (const auto &p : inst.phi) collect_g(p.vid, tmp);
                }
                if (!tmp.empty()) {
                    auto &dst = pre_gptr[inst.vid];
                    const size_t before = dst.size();
                    dst.insert(tmp.begin(), tmp.end());
                    if (dst.size() != before) ch = true;
                }
            }
        }
        if (!ch) break;
    }

    std::unordered_set<uint32_t> mutated_globals;
    auto mark_mut = [&](uint32_t vid, bool from_call) {
        std::unordered_set<uint32_t> cand;
        collect_g(vid, cand);
        for (uint32_t g : cand) {
            if (from_call && opts.preserve_const_addrspace_calls) {
                if (auto it = mod.globals.find(g); it != mod.globals.end() && (it->second.is_const || it->second.addr_space == 2u)) {
                    continue;
                }
            }
            mutated_globals.insert(g);
        }
    };
    for (uint32_t bi = 0; bi < nbb; ++bi) {
        for (const auto &inst : fn.blocks[bi].insts) {
            if (inst.op == OpKind::Store && !inst.args.empty()) {
                mark_mut(inst.args[0], false);
            } else if (inst.op == OpKind::Call) {
                for (uint32_t op : inst.args) mark_mut(op, true);
            }
        }
    }

    std::unordered_map<uint32_t, SccpVal> vals = seed_vals;
    std::unordered_map<uint32_t, SccpPtr> ptrs = seed_ptrs;
    for (size_t i = 0; i < fn.param_vids.size(); ++i) {
        const uint32_t pv = fn.param_vids[i];
        if (!vals.count(pv)) vals[pv] = SccpVal{LatticeKind::Bottom, 0, 32};
        if (!ptrs.count(pv)) ptrs[pv] = SccpPtr{LatticeKind::Bottom, UINT32_MAX, 0, 0};
    }

    auto get_val = [&](uint32_t vid) -> SccpVal {
        if (auto it = vals.find(vid); it != vals.end()) return it->second;
        return def_vids.count(vid) ? SccpVal{LatticeKind::Top, 0, 32} : SccpVal{LatticeKind::Bottom, 0, 32};
    };
    auto get_ptr = [&](uint32_t vid) -> SccpPtr {
        if (auto it = mod.globals.find(vid); it != mod.globals.end()) {
            return SccpPtr{LatticeKind::Const, vid, 0u, it->second.value_tid};
        }
        if (auto it = ptrs.find(vid); it != ptrs.end()) return it->second;
        return def_vids.count(vid) ? SccpPtr{LatticeKind::Top, UINT32_MAX, 0, 0}
                                   : SccpPtr{LatticeKind::Bottom, UINT32_MAX, 0, 0};
    };
    auto upd_val = [&](uint32_t vid, const SccpVal &nv) -> bool {
        if (!vid || nv.kind == LatticeKind::Top) return false;
        auto it = vals.find(vid);
        if (it == vals.end()) { vals.emplace(vid, nv); return true; }
        const SccpVal m = meet_val(it->second, nv);
        if (m.kind != it->second.kind || m.val != it->second.val || m.bit_size != it->second.bit_size) {
            it->second = m;
            return true;
        }
        return false;
    };
    auto upd_ptr = [&](uint32_t vid, const SccpPtr &np) -> bool {
        if (!vid || np.kind == LatticeKind::Top) return false;
        auto it = ptrs.find(vid);
        if (it == ptrs.end()) { ptrs.emplace(vid, np); return true; }
        const SccpPtr m = meet_ptr(it->second, np);
        if (m.kind != it->second.kind || m.gvid != it->second.gvid || m.byte_off != it->second.byte_off) {
            it->second = m;
            return true;
        }
        return false;
    };

    auto eval_global_load = [&](uint32_t gvid, uint64_t byte_off, uint32_t dst_tid, SccpVal &out) -> bool {
        const uint32_t bs = int_bits(dst_tid);
        if (!bs || bs > 64) return false;
        const uint32_t nbytes = (bs == 1u) ? 1u : std::max<uint32_t>(1u, (bs + 7u) / 8u);
        if (byte_off > UINT64_MAX - nbytes) return false;
        auto git = mod.globals.find(gvid);
        if (git == mod.globals.end()) return false;
        const IrGlobal &g = git->second;
        const std::vector<uint8_t> *buf = nullptr;
        if (g.is_fc) {
            auto fcit = mod.fc_values.find(g.fc_index);
            if (fcit != mod.fc_values.end()) buf = &fcit->second;
            else if (byte_off == 0) {
                out = SccpVal{LatticeKind::Const, 0u, bs};
                return true;
            } else {
                return false;
            }
        } else {
            if (mutated_globals.count(gvid) || (!g.is_const && g.addr_space != 2u)) return false;
            buf = &g.init_bytes;
        }
        if (!buf || byte_off + nbytes > buf->size()) return false;
        uint64_t raw = 0;
        std::memcpy(&raw, buf->data() + byte_off, nbytes);
        const uint64_t v = (bs == 1u) ? ((raw & 0xFFu) ? 1u : 0u) : (raw & mask_bits(bs));
        out = SccpVal{LatticeKind::Const, v, bs};
        return true;
    };

    std::vector<uint8_t> bb_exec(nbb, 0);
    std::set<std::pair<uint32_t, uint32_t>> exec_edges;
    if (nbb > 0) bb_exec[0] = 1;
    auto mark_edge = [&](uint32_t u, uint32_t v) -> bool {
        if (v >= nbb) return false;
        bool ch = exec_edges.insert({u, v}).second;
        if (!bb_exec[v]) { bb_exec[v] = 1; ch = true; }
        return ch;
    };

    for (size_t iter = 0; iter < 1024; ++iter) {
        bool changed = false;
        for (uint32_t bi = 0; bi < nbb; ++bi) {
            if (!bb_exec[bi]) continue;
            for (const auto &inst : fn.blocks[bi].insts) {
                switch (inst.op) {
                    case OpKind::ConstInt: {
                        const uint32_t bs = int_bits(inst.tid);
                        if (bs) changed |= upd_val(inst.vid, SccpVal{LatticeKind::Const, inst.imm & mask_bits(bs), bs});
                        break;
                    }
                    case OpKind::CastPtr: {
                        if (!inst.args.empty()) {
                            const SccpPtr bp = get_ptr(inst.args[0]);
                            if (bp.kind != LatticeKind::Top) changed |= upd_ptr(inst.vid, bp);
                        }
                        break;
                    }
                    case OpKind::Gep: {
                        if (inst.args.empty()) break;
                        const SccpPtr base = get_ptr(inst.args[0]);
                        if (base.kind == LatticeKind::Top) break;
                        if (base.kind == LatticeKind::Bottom) {
                            changed |= upd_ptr(inst.vid, SccpPtr{LatticeKind::Bottom, UINT32_MAX, 0, 0});
                            break;
                        }
                        bool any_top = false, any_bot = false, all_zero = true;
                        std::vector<int64_t> idxs;
                        for (size_t i = 1; i < inst.args.size(); ++i) {
                            const SccpVal iv = get_val(inst.args[i]);
                            if (iv.kind == LatticeKind::Top) { any_top = true; break; }
                            if (iv.kind == LatticeKind::Bottom) { any_bot = true; break; }
                            if (iv.val != 0) all_zero = false;
                            idxs.push_back(static_cast<int64_t>(iv.val));
                        }
                        if (any_top) break;
                        if (any_bot || (!opts.track_nonzero_gep && !all_zero)) {
                            changed |= upd_ptr(inst.vid, SccpPtr{LatticeKind::Bottom, UINT32_MAX, 0, 0});
                            break;
                        }
                        uint64_t off = base.byte_off;
                        uint32_t cur_tid = inst.aux_tid ? inst.aux_tid : base.pointee_tid;
                        bool ok = true;
                        for (size_t i = 0; i < idxs.size() && ok; ++i) {
                            const int64_t idx = idxs[i];
                            if (i == 0) {
                                if (idx != 0) {
                                    const uint32_t st = mod.type_size(cur_tid);
                                    if (!st || idx < 0) ok = false;
                                    else off += static_cast<uint64_t>(idx) * st;
                                }
                            } else if (cur_tid < mod.types.size()) {
                                const IrType &ct = mod.types[cur_tid];
                                if (ct.kind == TypeKind::Struct && idx >= 0 && static_cast<size_t>(idx) < ct.fields.size()) {
                                    off += mod.struct_field_offset(cur_tid, static_cast<uint32_t>(idx));
                                    cur_tid = ct.fields[static_cast<size_t>(idx)];
                                } else if (ct.kind == TypeKind::Array && idx >= 0 &&
                                           (ct.count == 0 || static_cast<uint64_t>(idx) < ct.count)) {
                                    const uint32_t esz = mod.type_size(ct.elem_tid);
                                    const uint32_t eal = mod.type_align(ct.elem_tid);
                                    const uint32_t st = (eal > 1) ? ((esz + eal - 1u) & ~(eal - 1u)) : esz;
                                    off += static_cast<uint64_t>(idx) * st;
                                    cur_tid = ct.elem_tid;
                                } else {
                                    ok = false;
                                }
                            } else {
                                ok = false;
                            }
                        }
                        changed |= upd_ptr(inst.vid, ok ? SccpPtr{LatticeKind::Const, base.gvid, off, cur_tid}
                                                        : SccpPtr{LatticeKind::Bottom, UINT32_MAX, 0, 0});
                        break;
                    }
                    case OpKind::Load: {
                        if (inst.tid < mod.types.size() && mod.types[inst.tid].kind == TypeKind::Ptr) {
                            changed |= upd_ptr(inst.vid, SccpPtr{LatticeKind::Bottom, UINT32_MAX, 0, 0});
                            changed |= upd_val(inst.vid, SccpVal{LatticeKind::Bottom, 0, 32});
                            break;
                        }
                        if (inst.is_volatile || inst.args.empty()) {
                            changed |= upd_val(inst.vid, SccpVal{LatticeKind::Bottom, 0, 32});
                            break;
                        }
                        const SccpPtr p = get_ptr(inst.args[0]);
                        if (p.kind == LatticeKind::Top) break;
                        SccpVal lv{LatticeKind::Bottom, 0, 32};
                        if (p.kind == LatticeKind::Const) {
                            (void)eval_global_load(p.gvid, p.byte_off, inst.tid, lv);
                        }
                        changed |= upd_val(inst.vid, lv);
                        break;
                    }
                    case OpKind::SelectPtr: {
                        if (!opts.track_ptr_select_phi || inst.args.size() < 3) {
                            changed |= upd_ptr(inst.vid, SccpPtr{LatticeKind::Bottom, UINT32_MAX, 0, 0});
                            break;
                        }
                        const SccpVal cv = get_val(inst.args[0]);
                        if (cv.kind == LatticeKind::Top) break;
                        if (cv.kind == LatticeKind::Const) {
                            changed |= upd_ptr(inst.vid, get_ptr((cv.val & 1u) ? inst.args[1] : inst.args[2]));
                        } else {
                            changed |= upd_ptr(inst.vid, meet_ptr(get_ptr(inst.args[1]), get_ptr(inst.args[2])));
                        }
                        break;
                    }
                    case OpKind::PhiPtr: {
                        if (!opts.track_ptr_select_phi) {
                            changed |= upd_ptr(inst.vid, SccpPtr{LatticeKind::Bottom, UINT32_MAX, 0, 0});
                            break;
                        }
                        SccpPtr acc{LatticeKind::Top, UINT32_MAX, 0, 0};
                        for (const auto &in : inst.phi) {
                            if (exec_edges.count({in.bb, bi})) acc = meet_ptr(acc, get_ptr(in.vid));
                        }
                        changed |= upd_ptr(inst.vid, acc);
                        break;
                    }
                    case OpKind::SelectInt: {
                        const uint32_t bs = int_bits(inst.tid);
                        if (!bs || inst.args.size() < 3) {
                            changed |= upd_val(inst.vid, SccpVal{LatticeKind::Bottom, 0, 32});
                            break;
                        }
                        const SccpVal cv = get_val(inst.args[0]);
                        if (cv.kind == LatticeKind::Top) break;
                        if (cv.kind == LatticeKind::Const) {
                            changed |= upd_val(inst.vid, get_val((cv.val & 1u) ? inst.args[1] : inst.args[2]));
                        } else {
                            changed |= upd_val(inst.vid, meet_val(get_val(inst.args[1]), get_val(inst.args[2])));
                        }
                        break;
                    }
                    case OpKind::PhiInt: {
                        const uint32_t bs = int_bits(inst.tid);
                        SccpVal acc{LatticeKind::Top, 0, bs ? bs : 32};
                        for (const auto &in : inst.phi) {
                            if (exec_edges.count({in.bb, bi})) acc = meet_val(acc, get_val(in.vid));
                        }
                        changed |= upd_val(inst.vid, acc);
                        break;
                    }
                    case OpKind::CmpEq:
                    case OpKind::CmpNe: {
                        const SccpVal a = get_val(inst.args[0]), b = get_val(inst.args[1]);
                        if (a.kind == LatticeKind::Bottom || b.kind == LatticeKind::Bottom) {
                            changed |= upd_val(inst.vid, SccpVal{LatticeKind::Bottom, 0, 1});
                        } else if (a.kind == LatticeKind::Const && b.kind == LatticeKind::Const) {
                            const bool eq = (a.val == b.val);
                            changed |= upd_val(inst.vid, SccpVal{LatticeKind::Const, (inst.op == OpKind::CmpEq ? eq : !eq) ? 1u : 0u, 1});
                        }
                        break;
                    }
                    case OpKind::And:
                    case OpKind::Or: {
                        const uint32_t bs = int_bits(inst.tid);
                        const uint64_t m = mask_bits(bs);
                        const SccpVal a = get_val(inst.args[0]), b = get_val(inst.args[1]);
                        if (inst.op == OpKind::And &&
                            ((a.kind == LatticeKind::Const && (a.val & m) == 0) ||
                             (b.kind == LatticeKind::Const && (b.val & m) == 0))) {
                            changed |= upd_val(inst.vid, SccpVal{LatticeKind::Const, 0, bs});
                        } else if (inst.op == OpKind::Or &&
                                   ((a.kind == LatticeKind::Const && (a.val & m) == m) ||
                                    (b.kind == LatticeKind::Const && (b.val & m) == m))) {
                            changed |= upd_val(inst.vid, SccpVal{LatticeKind::Const, m, bs});
                        } else if (a.kind == LatticeKind::Bottom || b.kind == LatticeKind::Bottom) {
                            changed |= upd_val(inst.vid, SccpVal{LatticeKind::Bottom, 0, bs});
                        } else if (a.kind == LatticeKind::Const && b.kind == LatticeKind::Const) {
                            const uint64_t r = (inst.op == OpKind::And) ? (a.val & b.val) : (a.val | b.val);
                            changed |= upd_val(inst.vid, SccpVal{LatticeKind::Const, r & m, bs});
                        }
                        break;
                    }
                    case OpKind::BrUncond:
                        changed |= mark_edge(bi, inst.bb_true);
                        break;
                    case OpKind::BrCond: {
                        const SccpVal cv = get_val(inst.args[0]);
                        if (cv.kind == LatticeKind::Const) {
                            changed |= mark_edge(bi, (cv.val & 1u) ? inst.bb_true : inst.bb_false);
                        } else if (cv.kind == LatticeKind::Bottom) {
                            changed |= mark_edge(bi, inst.bb_true);
                            changed |= mark_edge(bi, inst.bb_false);
                        }
                        break;
                    }
                    case OpKind::Call:
                    case OpKind::Work:
                        if (inst.vid) {
                            changed |= upd_val(inst.vid, SccpVal{LatticeKind::Bottom, 0, 32});
                            changed |= upd_ptr(inst.vid, SccpPtr{LatticeKind::Bottom, UINT32_MAX, 0, 0});
                        }
                        break;
                    default:
                        break;
                }
            }
        }
        if (!changed) {
            stats.converged = true;
            break;
        }
    }

    for (uint32_t bi = 0; bi < nbb; ++bi) {
        if (!bb_exec[bi]) continue;
        stats.live_bbs++;
        for (const auto &inst : fn.blocks[bi].insts) {
            if (inst.op == OpKind::Work) {
                stats.live_work += inst.imm ? inst.imm : 1;
            } else if (inst.op == OpKind::Call && inst.callee_fn < mod.functions.size() && inline_depth < 8) {
                stats.inlined_calls_live++;
                const IrFunction &callee = mod.functions[inst.callee_fn];
                std::unordered_map<uint32_t, SccpVal> sub_vals;
                std::unordered_map<uint32_t, SccpPtr> sub_ptrs;
                for (size_t ai = 0; ai < inst.args.size() && ai < callee.param_vids.size(); ++ai) {
                    const uint32_t pvid = callee.param_vids[ai];
                    sub_vals[pvid] = get_val(inst.args[ai]);
                    if (opts.seed_helper_ptr_args) {
                        sub_ptrs[pvid] = get_ptr(inst.args[ai]);
                    } else {
                        sub_ptrs[pvid] = SccpPtr{LatticeKind::Bottom, UINT32_MAX, 0, 0};
                    }
                }
                const SccpStats sub = run_sccp_specialize(mod, inst.callee_fn, opts, sub_vals, sub_ptrs, inline_depth + 1);
                stats.live_bbs += sub.live_bbs;
                stats.live_work += sub.live_work;
            }
        }
    }
    return stats;
}

// Canonical MTLFunctionConstantValues key normalization (matches NativeAdrenoMetalV2 nm_v2_extract_fc_values):
// - Named constants resolve via declared function-constant dictionary;
// - Indexed constants override named constants for the same declared index;
// - Undeclared indices are ignored (preventing cache-key misses when one MTLFunctionConstantValues is shared);
// - Output is strictly ordered by FC index for deterministic air-cache.nmpack hashing.
struct FcDecl {
    uint32_t index = 0;
    std::string name;
    uint32_t data_type = 0;
};

struct FcEntry {
    uint32_t index = 0;
    uint32_t data_type = 0;
    std::vector<uint8_t> data;
    bool operator==(const FcEntry &o) const {
        return index == o.index && data_type == o.data_type && data == o.data;
    }
};

struct FcBindingInput {
    bool by_name = false;
    std::string name;
    uint32_t index = 0;
    uint32_t data_type = 0;
    std::vector<uint8_t> data;
};

inline std::vector<FcEntry> canonicalize_fc_bindings(
    const std::vector<FcDecl> &decls,
    const std::vector<FcBindingInput> &inputs) {
    std::unordered_map<std::string, uint32_t> name_to_idx;
    std::unordered_set<uint32_t> valid_indices;
    for (const auto &d : decls) {
        valid_indices.insert(d.index);
        if (!d.name.empty()) name_to_idx[d.name] = d.index;
    }
    std::map<uint32_t, FcEntry> by_idx;
    // Named first
    for (const auto &in : inputs) {
        if (!in.by_name) continue;
        auto it = name_to_idx.find(in.name);
        if (it == name_to_idx.end()) continue;
        by_idx[it->second] = FcEntry{it->second, in.data_type, in.data};
    }
    // Indexed second (overrides named per Apple Metal specification)
    for (const auto &in : inputs) {
        if (in.by_name) continue;
        if (!valid_indices.count(in.index)) continue;
        by_idx[in.index] = FcEntry{in.index, in.data_type, in.data};
    }
    std::vector<FcEntry> out;
    out.reserve(by_idx.size());
    for (auto &kv : by_idx) out.push_back(std::move(kv.second));
    return out;
}

inline uint64_t fnv1a_fc_fingerprint(const std::string &fn_name, const std::vector<FcEntry> &entries) {
    uint64_t h = 14695981039346656037ULL;
    auto mix = [&](const void *p, size_t n) {
        const auto *b = static_cast<const uint8_t *>(p);
        for (size_t i = 0; i < n; ++i) { h ^= b[i]; h *= 1099511628211ULL; }
    };
    mix(fn_name.data(), fn_name.size());
    uint8_t sep = 0xFF;
    mix(&sep, 1);
    for (const auto &e : entries) {
        mix(&e.index, sizeof(e.index));
        mix(&e.data_type, sizeof(e.data_type));
        const uint32_t sz = static_cast<uint32_t>(e.data.size());
        mix(&sz, sizeof(sz));
        if (!e.data.empty()) mix(e.data.data(), e.data.size());
    }
    return h;
}

} // namespace tb371fc_fc_spec
