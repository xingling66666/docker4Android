[Telegram频道](https://t.me/docker4Android)
# Docker4Android

**一个 root 模块（KernelSU / Magisk），装上就能在「原厂 arm64 Android GKI 内核」上直接跑 Docker / 容器，以及 [Droidspaces](https://github.com/ravindu644/Droidspaces-OSS)——不用重编内核，也不用改手机防火墙。**

它把两件事打包在了一起：

1. **lkm4ctr 内核模块**（上游 by cyanmint，**本包内置的是打了本项目补丁的增强版，不是上游原版**）——给没有 `CONFIG_USER_NS` / `CONFIG_PID_NS` 的 Android 内核补齐真实 namespace，containerd / runc / dockerd 才有条件启动。⚠️ 上游原版其实**并不完全具备**这些能力，NET_NS/CGROUP_NS 只做记账、USER_NS 在真机上不可用；我们补了哪些见下面 **§1.1**。
2. **宿主网络看护（docker-fwd.sh）**——在不破坏 Android 自带防火墙的前提下，让 Docker 网桥里的容器能正常上网。

---

## 一、它到底解决了什么

在 Android 上跑 Docker 会遇到两道坎：

### 坎 1：内核缺 namespace
很多 Android GKI 内核 `CONFIG_USER_NS`、`CONFIG_PID_NS` 是关的，容器运行时一启动就报 namespace 相关的错。
→ **lkm4ctr** 用内核模块把 USER / PID / IPC / UTS / NET 等 namespace 能力补上，`unshare -Ur`、`unshare -n` 立刻可用。

### 坎 2：Docker 的转发流量被 netd 直接 DROP
Android 的网络守护进程 **netd** 在 `iptables` 的 `filter` 表里放了两类规则：

- `-A tetherctrl_FORWARD -j DROP` —— 防蹭网 / 热点共享，一刀切丢掉**所有转发**包；
- 两条 `-m bpf --object-pinned /sys/fs/bpf/netd_shared/prog_netd_skfilter_{allowlist,denylist}_xtbpf` —— 每-App 的 eBPF 防火墙，程序被「钉」在宿主 bpffs，**容器里看不到**。

于是：容器里的进程既过不了 `DROP`，容器里也**根本改不动**这张表（改 filter 表要整表回写，需要打开那些 pinned bpf 对象，容器里打不开 → 报 `bpf: failed to get bpf object`）。

### 本模块的做法
- 在**宿主**侧（能看到 bpf 对象的地方）**只往 `FORWARD` 链最前面插 ACCEPT**：`-i docker0 -j ACCEPT`、`-o docker0 -j ACCEPT`（对所有 `docker*` / `br-*` 网桥都做）。
- Docker 的包**在走到那条 `DROP` 之前就被放行**了，netd 的两条 bpf 规则**一根手指都不动**，手机安全策略保持完好。
- 再补上 `MASQUERADE`、策略路由（`ip rule`）、`ip_forward=1`，容器就能出网。
- netd 在开机 / 网络切换时会重写回 `DROP`，看护脚本每 **10 秒**检查一次，**自动补回**。

**没有**改内核、**没有**关防火墙、**没有**动别的 App 的联网策略。

---

### 1.1 ⚠️ 内置的 lkm4ctr 不是上游原版，有些能力是我们补的

本包 `kmi/lkm4ctr-*.ko` 是从 [cyanmint/lkm4ctr](https://github.com/cyanmint/lkm4ctr) 派生、**叠加了本项目补丁**后编译的，不是直接拿上游原版来用。上游原版在这几块其实只是「记账 / 共享」，并非真隔离，甚至还没实现：

| 能力 | 上游原版 lkm4ctr | 本包（我们补的） |
|---|---|---|
| **NET_NS** | `create_new_namespaces()` 里把 `CLONE_NEWNET` 从 flags 里屏蔽掉 → 只是共享同一个 `struct net`，`unshare -n` 拿不到独立网络（checker 报 STUB） | 不再屏蔽、把 flags 透传给内核真实 `copy_net_ns()` → 真正新建 `struct net`；配合 `__put_net()` 转发真实实现，`--network=none` 才是**真隔离** |
| **CGROUP_NS** | `vns_copy_cgroup_ns()` 直接 `get_cgroup_ns(old_ns)` 返回旧 ns（只记账，不是新 namespace） | 委托内核真实 `copy_cgroup_ns()` / `free_cgroup_ns()` → 真 cgroup namespace |
| **USER_NS** | vendored 实现在仓库里有，但**真机不可用**：`/proc/self/ns/user` 不存在、`init_user_ns.ns.ops==NULL`（`nsfs_evict()` 解引用会空指针崩溃） | 补 `/proc/self/ns/user` 的 procfs fallback + 给 `init_user_ns` 挂 `ns_ops`（卸载时清回 NULL）→ `unshare -U -r`、rootless 沙箱在 `CONFIG_USER_NS=n` 的 GKI 上才真正可用 |
| **CGROUP_PIDS** | GKI 默认 `CONFIG_CGROUP_PIDS=n`，没有 `pids.*` 文件和 `pids` 控制器，`docker run --pids-limit` 失败 | 运行时补全 cgroup v2 `pids` 控制器：`cgroup.controllers` 列出 `pids`，可写 `+pids`，补出 `pids.max/current/peak/events`，并在 fork/退出/迁移时做层级计数与 `-EAGAIN` 限流 |
| **CFS_BANDWIDTH** | GKI 默认 `CONFIG_CFS_BANDWIDTH=n`，没有 `cpu.max`，`docker run --cpus` 失败 | 运行时补出 `cpu.max` 并解析 `quota period` / `max`；按 10ms 采样 cgroup 子树任务 CPU 时间，超配额后用 freezer trap 暂停任务到下一周期 |

对应改动（相对上游）主要在：`vendor/kernel/nsproxy.c`、`vendor/kernel/cgroup/namespace.c`、`vendor/kernel/user_namespace.c`、`glue/vendor_kernel_compat.c`、`glue/vendor_kernel_procfs.c`、`glue/vendor_kernel_module.c`，以及 checker 与 QEMU 测试。USER_NS 的完整说明见 lkm4ctr 仓的 `docs/en/developer/USER_NS.md`。

### 1.2 CGROUP_PIDS / CFS_BANDWIDTH 的运行时补全

GKI 6.1 的 `gki_defconfig` 只有 `CONFIG_CGROUPS=y` / `CONFIG_CGROUP_SCHED=y`，没有 `CONFIG_CGROUP_PIDS` 和 `CONFIG_CFS_BANDWIDTH`。本模块新增 `lkm4ctr/glue/vendor_cgroup.c`，在 cgroup v2 上运行时补全这两项能力：

- **pids 控制器**：`cgroup.controllers` 对所有 cgroup 列出 `pids`；`cgroup.subtree_control` 接受 `+pids`/`-pids`（其余控制器照常交给内核）；新建的非 root cgroup 自动带 `pids.max`、`pids.current`、`pids.peak`、`pids.events`。计数器按层级累加（祖先 cgroup 的 `pids.current` 包含后代任务），写入 `pids.max` 后，超限的 fork 返回 `-EAGAIN`，并在 `pids.events` 里记 `max` 事件。任务退出（`cgroup_release`）和 `cgroup.procs` 迁移时同步扣减/转移计数。
- **CFS 带宽（`cpu.max`）**：新建的非 root cgroup 自动带 `cpu.max`，支持 `quota period`（微秒）和 `max`，校验范围与内核一致（period 1ms–1s；非 max 的 quota ≥1ms）。每 10ms 采样一次 cgroup 子树任务的累计 CPU 时间，消耗完 quota 后给子树任务挂上与 cgroup freezer 相同的 `JOBCTL_TRAP_FREEZE` 让任务睡眠，到下一个 period 再唤醒并重置 quota。
- **原生回退**：加载时会先探测 `pids_max_write` / `cpu_max_write` 符号；若内核本身已启用对应配置（或将来 GKI 打开了这两项），对应部分自动不接管，避免与原生控制器冲突。
- **适用范围**：只处理 cgroup v2（默认层级）；cgroup v1 与模块加载前就已存在的 cgroup 目录不会补出这些文件，但其中新建的子 cgroup 会正常补出。

> ⚠️ CPU 配额是采样 + freezer trap 的近似实现（10ms 粒度、进入不可中断内核路径的任务可能稍晚被停住），不是调度器原生 cfs_rq runtime 计费；`cpu.max.burst` 与 `cpu.stat` 的 `nr_throttled`/`throttled_usec` 字段暂未提供。`pids` 限制则是完整的层级计数与拦截。

> 所以：**只有本包内置的这个增强版 `.ko` 才有真 NET_NS / CGROUP_NS / USER_NS**；换成上游原版 `lkm4ctr.ko` 会退回「只记账 / USER_NS 不可用」。

---

## 二、目录结构

```
docker4android/
├── module.prop                     # 模块信息
├── customize.sh                    # 安装时脚本（设权限）
├── service.sh                      # 开机服务：加载 lkm4ctr + 启动网络看护
├── control.sh                      # lkm4ctr 控制（status/load/unload/autoload/checker…）
├── action.sh                       # 音量键菜单（切换自动加载）
├── docker-fwd.sh                   # ★宿主网络看护（核心）
├── supported_kmis.txt              # 本包支持的内核 KMI 列表（当前仅 android14-6.1）
├── bin/lkm4ctr_checker             # 用户态诊断工具
├── kmi/lkm4ctr-<kmi>-arm64.ko      # 预编译的 lkm4ctr 内核模块
├── tools/bootstrap-docker-in-distro.sh   # 在 Linux 发行版里一键装好 Docker 配置
├── copying.txt                     # 许可证
├── README.md
└── build.sh                        # 打包成可安装 zip
```

---

## 三、安装

### 前置条件
- 手机 **已 root**，推荐 **KernelSU**（Magisk 也可，只要能用 `su`）。
- 内核为 **arm64 Android GKI**，且 KMI 在 `supported_kmis.txt` 里（本包内置 **android14-6.1**）。
  - 查自己的 KMI：`adb shell su -c 'uname -r'`，形如 `6.1.138-android14-11-...` → KMI = **android14-6.1**。

### 步骤
1. 打包（或直接用现成的 `dist/docker4android-*.zip`）：
   ```sh
   sh build.sh
   ```
2. 在 KernelSU 管理器里：**模块 → 从本地安装 → 选 zip**。
   > 如果你之前装过 `lkm4ctr` 模块，可以保留（两者都加载会各查 `lsmod` 去重，不会冲突），也可以卸载后只用本模块。
3. **重启手机**。

开机后会自动：加载 `lkm4ctr.ko` → 启动 `docker-fwd.sh` 网络看护。

---

## 四、跑 Docker（需要一个 Linux 发行版）

本模块只负责**内核能力 + 宿主网络**这两块「底座」。真正跑 `dockerd` 还需要一个 Linux 用户态环境（例如 [Droidspaces](#五直接运行-droidspaces无需重编内核) / chroot 发行版 / 你自己搭的 Ubuntu）。

进入你的 Ubuntu/Debian 环境（root），一键装好并配置 Docker：

```sh
sh tools/bootstrap-docker-in-distro.sh
```

它会：
- `apt install docker.io docker-compose-v2 fuse-overlayfs`
- 写 `/etc/docker/daemon.json`：`"iptables": false, "ip6tables": false`（转发/NAT 交给本模块的宿主看护；容器内本来也改不了 netd 的 filter 表）
- 启动并设置开机自启

试一下：

```sh
docker run --rm alpine sh -c 'wget -qO- http://example.com | head -1'
# 期望输出： <!doctype html> ...  (Example Domain)
```

---

## 五、直接运行 Droidspaces（无需重编内核）

除了 Docker，本模块补齐的 namespace 能力也足以让 **[Droidspaces-OSS](https://github.com/ravindu644/Droidspaces-OSS)** 直接在**原厂 GKI 内核**上运行，不需要按它的内核配置指南重编内核。

Droidspaces 是一个类 LXC 的 Android/Linux 容器运行时，每个容器以 systemd / OpenRC 作为 PID 1 运行完整 Linux 发行版（Debian / Ubuntu / Alpine / Arch 等）。原厂内核通常缺少它需要的 namespace 选项，本模块在运行时把这些能力补上：

- 缺失 `CONFIG_USER_NS` / `CONFIG_PID_NS` → lkm4ctr 提供真实可用的 USER / PID namespace（含嵌套 userns、`/proc/<pid>/ns/{pid,user,ipc}` 链接）
- NET_NS / CGROUP_NS / IPC_NS / UTS_NS → 真实隔离，见 **§1.1**

### 用法
1. 安装本模块并重启（见「三、安装」）。
2. 按 Droidspaces 官方说明安装 APK / 后端（[Releases](https://github.com/ravindu644/Droidspaces-OSS/releases)），并授予 root。
3. 在 Droidspaces 里新建容器（Repository 选发行版 → 下载 → 安装）→ 启动。
4. 容器使用 user namespace 时，请确保开启沙箱（Allow Sandboxing），否则默认 seccomp 会拦截 `CLONE_NEWUSER`。

> 如果 Droidspaces 显示容器已启动但状态是 stopped，请使用 **v1.0.3 及以上**版本：它修复了模块加载前 `/proc/1/ns` 已被缓存导致 `/proc/1/ns/pid` 缺失的问题。

---

## 六、验证

**容器能否出网：**
```sh
docker run --rm alpine ping -c1 1.1.1.1
docker run --rm alpine wget -qO- http://example.com | head -1
```

**容器 pids / CPU 限制（CONFIG_CGROUP_PIDS / CONFIG_CFS_BANDWIDTH 补全）：**
```sh
# 应能在 cgroup.controllers 里看到 pids；容器 cgroup 下应出现 pids.max / cpu.max
cat /sys/fs/cgroup/cgroup.controllers
docker run --rm --pids-limit 20 --cpus 0.5 alpine sh -c 'cat /sys/fs/cgroup/pids.max /sys/fs/cgroup/cpu.max 2>/dev/null; echo ok'
docker run --rm --pids-limit 2 alpine sh -c 'sleep 30 & sleep 30 & wait'  # 第 2 个子进程应因 pids.max 受限失败
```
> 注：容器里的 `/sys/fs/cgroup` 需对应运行时挂载的 cgroup2；CPU 配额为采样近似，详见 §1.2。

**宿主侧规则是否就位（root）：**
```sh
su -c 'iptables -S FORWARD | head'
# 期望顶部有： -A FORWARD -i docker0 -j ACCEPT / -A FORWARD -o docker0 -j ACCEPT
su -c 'iptables -t nat -S POSTROUTING | grep MASQUERADE'
su -c 'cat /proc/sys/net/ipv4/ip_forward'      # 应为 1
su -c 'ip rule | grep -E "172\.17|docker0"'
tail -n 20 /data/adb/docker4android/watchdog.log
```

---

## 七、支持更多内核（KMI）

本包默认只内置了 **android14-6.1** 的 `.ko`。要支持别的 KMI：

1. 用 lkm4ctr 的 DDK 容器，按你的 KMI 编译出 `lkm4ctr-<kmi>-arm64.ko`；
2. 放进 `kmi/`；
3. 在 `supported_kmis.txt` 里加一行 `<kmi>`（如 `android15-6.6`）；
4. 重新 `sh build.sh`（会自动把 `kmi/*.ko` 打进包）。

`control.sh` 会按 `uname -r` 自动识别 KMI 并加载对应文件。

---

## 八、卸载 / 回退

- KernelSU 里禁用/卸载本模块 → 重启。
- 宿主上的残留（如需手动清）：
  ```sh
  su -c 'pkill -f docker-fwd.sh; rm -rf /data/adb/docker4android'
  su -c 'iptables -D FORWARD -i docker0 -j ACCEPT; iptables -D FORWARD -o docker0 -j ACCEPT'
  su -c 'iptables -t nat -D POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE'
  ```
- 卸载后手机防火墙恢复 netd 原生状态（本来也没被破坏）。

---

## 九、已知限制 / 注意

- **必须允许沙箱（USER_NS）**：Droidspaces 等运行时要开启「Allow Sandboxing」，其默认 seccomp 会拦 `CLONE_NEWUSER`。
- **仅 arm64 GKI**：只对列在 `supported_kmis.txt` 的内核生效。
- **容器默认 bridge 需要本模块**：如果你图省事用 `--network host`，不需要本模块也能联网，但**没有网络隔离**；要隔离又要出网，才需要这套。
- **netd 会周期重写**：看护每 10s 生效一次，所以极少数时刻（开机瞬间 / 切网瞬间）可能有几秒不通，之后自动恢复。
- **不改其它 App 的联网**：只在容器网桥接口维度 ACCEPT，netd 的每-App bpf 策略原样保留。
- **cgroup pids / cfs 补全仅限 cgroup v2**：模块加载前已存在的 cgroup 目录不会自动补出 `pids.*` / `cpu.max`；CPU 配额为 10ms 采样 + freezer trap 近似（`--cpus` 生效但精度有限），不支持 `cpu.max.burst` 与 `cpu.stat` 的 throttling 统计字段。详见 §1.2。

---

## 十、常见问题

- **`dockerd` 起不来 / 报 overlay2 相关错误**：Docker 默认存储驱动是 `overlay2`，部分 Android 的 /data 文件系统不支持。改用 `fuse-overlayfs`（bootstrap 脚本已装）或 `vfs`：
  ```json
  { "storage-driver": "fuse-overlayfs", "iptables": false, "ip6tables": false }
  ```
- **容器还是不通**：先在**宿主**确认上面「六、验证」里那几条规则在；再 `tail /data/adb/docker4android/watchdog.log` 看看护有没有在跑。
- **`iptables` 是 nft 版导致看护报错**：Android 一般是 legacy。若你的 ROM 特殊，把 `docker-fwd.sh` 里的 `iptables` 换成 `iptables-legacy` 再打包。
- **改了 `family`/KMI 不匹配**：`control.sh status` 会告诉你当前 KMI 与支持列表；不在列表就按「七」补 `.ko`。

## 十一、许可

本项目自有代码采用 **GNU Affero General Public License v3.0 or later（AGPL-3.0-or-later）**，完整文本见 [`LICENSE`](LICENSE)。

其中 lkm4ctr 归其原作者 **cyanmint**（https://github.com/cyanmint/lkm4ctr）；本包内置的 lkm4ctr 是在其基础上**由本项目补丁增强**的版本（真实 NET_NS/CGROUP_NS，以及让 USER_NS 在真机可用，详见 **§1.1** 与 lkm4ctr `docs/en/developer/USER_NS.md`），**并非上游原版**。内置的第三方/上游文件仍保留其原有许可证与版权声明，详见 `copying.txt`。本模块把增强后的 lkm4ctr 与宿主网络看护打包成开箱即用的发行版。
