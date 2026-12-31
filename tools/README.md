# sepolicy-diff / action.sh —— builtin KernelSU 动态策略差异工具

移植自 `wqhlgr/ksu-selinux-filter` v2.0.4，面向本机 **SukiSU builtin 内核**（非 LKM）的规则接口。仅移植用户态工具与操作脚本，不涉及内核模块加载。

## 工具用途

`sepolicy-diff` 是零依赖 freestanding 静态二进制（直接触发 aarch64/x86_64 Linux syscall，不链接 libc）。它对比出厂只读二进制策略
（`/{odm,vendor,system,system_ext,product}/etc/selinux/precompiled_sepolicy`、`/sepolicy`；本机为 `/odm/etc/selinux/precompiled_sepolicy`）
与内核实时策略 `/sys/fs/selinux/policy`，输出动态过滤规则：

- `CLEAR_ALL`：精确差异模式，清空动态表，仅屏蔽出厂策略中不存在的新增类型，保留 OEM 原生类型（如原厂 `su`）；
- `T:<type>`：屏蔽新增具体类型；
- `E:<s>,<t>,<tclass>,<perm_hex>`：屏蔽原生类型之间新增的权限位（含 attribute / `typeattribute` 展开）；
- `COMMIT`：原子提交当前规则表。

支持二进制策略格式 ver 20..34（含本机 ver 30、policyvers 33 与压缩 filename_trans）。找不到出厂策略时回退扫描 `/data/adb/modules/*/sepolicy.rule` 并保留 `system_server -> system_server : process execmem` 兜底规则。解析与输出协议与上游保持一致，仅把 `--apply` 注释示例中的 sysfs 路径更新为本机 builtin 接口。

## 构建

```sh
sh build.sh [输出目录]   # 在 tools/ 目录执行；默认输出到脚本所在目录
```

等效编译命令（与上游一致，需 LLVM `clang` + `ld.lld`）：

```sh
clang --target=aarch64-linux-gnu -fuse-ld=lld -nostdlib -static -Os \
  -ffreestanding -fno-builtin -fno-stack-protector \
  sepolicy_diff.c -o sepolicy-diff
```

产物为 arm64 静态可执行 `sepolicy-diff`，可放到模块目录 `bin/sepolicy-diff`。  
在 macOS 上系统自带 Apple clang 无 `ld.lld`，如仅做编译检查可用 `clang -c -Os -Wall -Wextra -ffreestanding -fno-builtin -fno-stack-protector sepolicy_diff.c -o sepolicy_diff.o`；完整链接需安装 LLVM（`brew install llvm` 并使用其 `clang`/`ld.lld`）。

## 与 builtin 内核的规则接口

- 规则 sysfs 参数：`/sys/module/kernelsu/parameters/rules`（`0600`，root 可写）。
- 读取摘要：`types=N edges=M version=V`（内核侧 `sf_rules_get` 仅输出此首行）。
- 写入协议：`sepolicy-diff --apply /sys/module/kernelsu/parameters/rules` 按行打包为 `<=3500B` 分块依次写入，内核侧解析换行分隔的 `CLEAR_ALL` / `T:` / `E:` / `COMMIT`，`COMMIT` 原子切换生效。
- 本机 SukiSU builtin 的 `selinux_hide` 是该规则引擎的唯一所有者，**不得关闭 KSU feature 4**，也不执行任何内核模块加载/卸载操作；静态 `backup_sepolicy` 兜底保持不变。
- 手动命令（root）：
  ```sh
  /data/adb/modules/<module>/bin/sepolicy-diff --apply /sys/module/kernelsu/parameters/rules
  cat /sys/module/kernelsu/parameters/rules | head -n 1
  ```

## action.sh 热开关

```sh
sh action.sh        # 或 on / sync：检查 rules 可写并执行 sepolicy-diff --apply
sh action.sh off    # 写入 CLEAR_ALL\nCOMMIT\n 暂停动态规则，保留静态 backup_sepolicy 兜底
```

脚本会检查 `/sys/module/kernelsu/parameters/rules` 是否存在且可写，结束时打印当前规则摘要，并更新 `module.prop` 描述栏。

## post-fs-data / service 同步时机（模块打包部署参考，本内核源码提交不含这两个脚本）

- **post-fs-data**：系统只读分区已挂载、`/odm/etc/selinux/precompiled_sepolicy` 与 `/sys/fs/selinux/policy` 可读，且 builtin `kernelsu` 参数已就绪后，立即执行一次 `sepolicy-diff --apply /sys/module/kernelsu/parameters/rules`；此阶段无需（也不应）加载任何内核模块。
- **service（late_start）**：立即再同步一次，覆盖自 `post-fs-data` 以来新增的策略；随后后台等待 `sys.boot_completed=1`，在 `+3s` 与 `+10s` 各复扫一次再退出（无常驻进程），兜住晚初始化的 Zygisk / LSPosed 等模块注入的 `sepolicy.rule`（本机共 5 个）。
- 若 `rules` 不可写或 `sepolicy-diff` 执行失败，保留现有静态 `backup_sepolicy` 兜底，不修改内核状态。

## 本机环境参考

Android 14 / kernel `5.10.209-android12-9` / `policyvers 33` / 二进制策略 ver 30；出厂策略 `/odm/etc/selinux/precompiled_sepolicy` 1296366 B，实时 `/sys/fs/selinux/policy` 1729886 B，5 个 `sepolicy.rule`。
