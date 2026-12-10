// SPDX-License-Identifier: MIT
// Per-function AIR -> IR3 probe: each entry compiles in a forked child, so a
// Mesa exit() or crash is recorded for that function instead of ending the run.
#include "air_to_nir/air_to_nir_cabi.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <vector>
#include <sys/wait.h>
#include <unistd.h>
#include <time.h>

struct Rec { int32_t status; int32_t fc; uint64_t bytes; uint32_t flags; char err[200]; };

static double now() { timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

int main(int argc, char **argv) {
    if (argc < 3) { std::fprintf(stderr, "usage: probe <metallib> <chip-hex>\n"); return 2; }
    std::ifstream f(argv[1], std::ios::binary);
    std::vector<uint8_t> blob((std::istreambuf_iterator<char>(f)), {});
    const uint32_t chip = (uint32_t)std::strtoul(argv[2], nullptr, 0);
    NmAirFunctionDesc *fns = nullptr; uint32_t n = 0;
    NmAirStatus ls = nm_air_metallib_list_functions(blob.data(), blob.size(), 0, &fns, &n);
    if (ls != NM_AIR_OK) { std::printf("{\"list_status\":%d}\n", (int)ls); return 0; }
    NmAirFuncConstValue zero[64]{};
    for (uint32_t k = 0; k < 64; ++k) { zero[k].index = k; zero[k].type = NM_AIR_FC_UINT32; zero[k].size = 16; }
    for (uint32_t i = 0; i < n; ++i) {
        const NmAirFunctionDesc &d = fns[i];
        if (d.bitcode_size == 0 || (d.stage != NM_AIR_STAGE_VERTEX && d.stage != NM_AIR_STAGE_FRAGMENT &&
                                    d.stage != NM_AIR_STAGE_COMPUTE)) {
            continue;
        }
        int p[2]; if (pipe(p)) return 3;
        const double t0 = now();
        pid_t pid = fork();
        if (pid == 0) {
            close(p[0]);
            Rec r{}; NmAirCompiler *c = nullptr;
            if (nm_air_compiler_create(chip, &c) != NM_AIR_OK) { r.status = 999; (void)!write(p[1], &r, sizeof r); _exit(0); }
            NmAirCompileRequest q{};
            q.metallib_bytes = blob.data(); q.metallib_size = blob.size(); q.function_name = d.name;
            q.flags = NM_AIR_FLAG_ALLOW_FP16 | NM_AIR_FLAG_BINDLESS | NM_AIR_FLAG_SINGLE_SAMPLE;
            NmAirCompiledShader sh{};
            NmAirStatus st = nm_air_compile(c, &q, &sh);
            if (st == NM_AIR_ERR_MISSING_REQUIRED_FC) {
                nm_air_shader_free(&sh); std::memset(&sh, 0, sizeof sh);
                q.func_constants = zero; q.func_constant_count = 64; r.fc = 1;
                st = nm_air_compile(c, &q, &sh);
            }
            r.status = st; r.bytes = sh.ir3_byte_count; r.flags = sh.reflection.flags;
            if (sh.error_detail_utf8) std::snprintf(r.err, sizeof r.err, "%s", sh.error_detail_utf8);
            (void)!write(p[1], &r, sizeof r);
            _exit(0);
        }
        close(p[1]);
        Rec r{}; ssize_t got = read(p[0], &r, sizeof r); close(p[0]);
        int ws = 0; waitpid(pid, &ws, 0);
        for (char *c = r.err; *c; ++c) if (*c == '"' || *c == '\\' || (unsigned char)*c < 0x20) *c = ' ';
        const char *stage = d.stage == 0 ? "vertex" : d.stage == 1 ? "fragment" : "kernel";
        if (got != (ssize_t)sizeof r) {
            std::printf("{\"name\":\"%s\",\"stage\":\"%s\",\"result\":\"process_exit\",\"exit\":%d,\"signal\":%d,\"ms\":%.1f}\n",
                        d.name, stage, WIFEXITED(ws) ? WEXITSTATUS(ws) : -1, WIFSIGNALED(ws) ? WTERMSIG(ws) : 0, (now() - t0) * 1e3);
        } else {
            std::printf("{\"name\":\"%s\",\"stage\":\"%s\",\"result\":\"%s\",\"status\":%d,\"synthetic_fc\":%d,\"ir3_bytes\":%llu,\"refl_flags\":%u,\"error\":\"%s\",\"ms\":%.1f}\n",
                        d.name, stage, r.status == 0 ? "pass" : "reject", r.status, r.fc,
                        (unsigned long long)r.bytes, r.flags, r.err, (now() - t0) * 1e3);
        }
        std::fflush(stdout);
    }
    nm_air_metallib_free_functions(fns);
    return 0;
}
