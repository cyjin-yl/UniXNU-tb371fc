# macOS commpage FIFO 执行检查

该 probe 从固定公开 XNU 的完整 commpage_asm.s 提取两份 private try-lock、公共 enqueue/dequeue 与重试/backoff 代码，验证 macOS 普通 Armv8-A 编译修复。原文件及补丁 SHA-256 必须精确匹配，不能提交一个简化的同名函数代替被测源码。

    python3 scripts/route_a_macos_pfz_probe/run.py \
      --source "$PINNED_XNU/osfmk/arm/commpage/commpage_asm.s" \
      --patch patches/route-a-macos-pfz-armv8-trylock.patch \
      --output "$NEW_OUTPUT_DIRECTORY" \
      --clang clang-18 --lld ld.lld-18 --qemu qemu-system-aarch64

原始 CASA 函数在支持 LSE 的 Cortex-A76 模型上执行；单次 LDAXR/STXR 修复在不支持 LSE 的 Cortex-A57 模型上运行相同检查。第三组在 STXR 前有界注入 CLREX，覆盖丢失独占预留后的失败、公共外层重试和延迟抢占分支。

自写 guest 检查空队列、头尾变化、512 个节点的 FIFO 顺序与不重复返回、0 和 8 字节 link offset、数据 guard、已占锁的失败、private helper 的 NZCV/x15 保持，以及返回后的 exclusive monitor 清理。失败会令 guest 返回非零退出码；超时也会令执行器失败。

为在小型 ELF guest 中执行，probe 将 Mach-O 段/导出指令改成 ELF，采用普通 ARM64 的栈宏，并把 pfz_exit Mach trap 换成可计数的测试替身。原函数与修复函数使用相同适配。强制失败仅存在于第三份测试副本，不进入生产补丁。固定跳表与非 PFZ 源码保持检查另见 macOS 源码集成测试。

这不是实际 XNU 调度、EL0 页面权限、多核并发压力或设备执行验收。没有启动 Apple 用户空间。产物报告如实记录这些边界，以及被测源码、补丁、执行器、guest、适配后汇编和 ELF 摘要。实际记录见 [2026-12-04 回执](../../docs/evidence/route-a-macos-pfz-20261204.json)。
