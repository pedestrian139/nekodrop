# NekoDrop Turbo 架构（Rust 超级测试版）

> 分支：`turbo`。目标：功能一个不少，全 Rust，各项指标按实测数据对比旧版。

## 一、设计原则

1. **数据只流一次**：从网卡 DMA 环到磁盘文件，中间不经过 Windows 网络栈、不落临时文件、不跨进程拷贝。
2. **一个核心，两个外壳**：所有能力都在一个 Rust 核心里，SYSTEM 服务和界面只是它的两个"外壳"。
3. **界面按需存在**：常驻的只有服务和极小的托盘；窗口打开才加载，关掉就整个退出、内存归还。
4. **硬件和协议都是插件**：网卡是 `Radio` trait 的实现，互传协议是 `Protocol` trait 的实现，中继是事件总线上的一张图。
5. **没有第二套实现**：迁移过的路径只保留 Rust 版本，不保留自动回退的旧实现。

## 二、总览

```mermaid
flowchart TB
    subgraph User["用户会话"]
        Tray["nekotray（Rust，常驻 < 5 MB）<br/>托盘 · 热键 · 通知 · 悬浮窗"]
        UI["nekoui（Rust + WebView2，按需启动）<br/>雷达 / 列表 / 网格 · 设置 · 插件商店 · 中继流向图<br/>主题引擎：CSS 设计令牌 + 资源包"]
        Shell["nekoshell.dll（Rust COM）<br/>右键「用 nekodrop 发送」· 共享目标"]
        Plug["第三方模块（独立进程，JSON lines，权限沙箱）"]
    end

    subgraph Core["nekod（Rust，SYSTEM 服务，单进程）"]
        Bus["事件总线 + 传输引擎<br/>统一的发现 / 会话 / 分块流水线 / 背压 / 进度 / 断点"]
        subgraph Proto["协议层 · impl Protocol"]
            AD["AirDrop<br/>mDNS · TLS · cpio 流 · 仅限联系人"]
            MTA["互传联盟 MTA v2"]
            MI["小米互传 Lyra"]
            QS["Quick Share"]
            HW["华为分享"]
            LS["LocalSend v2 mTLS"]
        end
        Relay["规则中继（总线上的转发图）"]
        subgraph Net["网络层"]
            OWL["AWDL / OWL 协议栈（Rust 重写 awdld）"]
            UTCP["用户态 IPv6/TCP（smoltcp）<br/>AirDrop 流量不经过 Wintun 和 Windows 协议栈"]
            LAN["局域网通道（Windows socket，IOCP）"]
            BLE["BLE 广播 / 扫描（WinRT）"]
        end
        subgraph HAL["网卡层 · impl Radio"]
            IWX["Intel：AX200~AX211 / AX203 / 9560 / BE200"]
            MT["MediaTek：MT7902 / MT7925 · MT7921 / MT7922"]
            RTW["Realtek：RTL8852BE/CE · RTL8922AE"]
        end
        Mgr["网卡目录 · 并发 / 按需切换 · Wi-Fi 管理 · 看门狗"]
    end

    subgraph K["硬件层（接口不变，免重新签名）"]
        Proxy["UMDF 寄存器代理驱动 winawdl_regproxy<br/>用户态 DMA"]
        NIC["笔记本自带 PCIe / CNVi 网卡"]
    end

    Tray & UI & Shell <-->|"共享内存环 + 命名管道<br/>postcard 二进制协议"| Bus
    Plug <--> Bus
    Bus --- Proto
    Bus --- Relay
    AD --> OWL --> UTCP
    MTA & MI & QS & HW & LS --> LAN
    AD & MTA --> BLE
    OWL --> HAL
    Mgr --> HAL
    HAL --> Proxy --> NIC
```

## 三、AirDrop 收文件的数据路径

| | 旧版 | Turbo |
|---|---|---|
| 路径 | 网卡 → radio.exe → 共享内存 → awdld → Wintun → Windows TCP/IP → Python TLS → cpio 解包 → 临时文件 → 目标位置 | 网卡 DMA 环 → nekod 内 OWL → smoltcp → rustls → 流式 cpio/gzip 解码 → 重叠 I/O 直接写目标文件 |
| 进程跳数 | 4 | 1 |
| 内存拷贝 | 约 6 次 | 约 2 次（解密、解压） |
| 磁盘写 | 2 遍（临时文件 + 移动或复制） | 1 遍 |

发送方向对称：文件先预读进环形缓冲区，然后依次压缩、加密、分段，最后直接写入 DMA。

## 四、各模块迁移表

| 现有模块 | 语言 | Turbo 里的位置 |
|---|---|---|
| iwxradio / mtkradio / mtradio / rtw89radio / devourer | C++ / C | `crates/radio-*`，合进 nekod |
| awdld + Wintun | C | `crates/owl` + `crates/netstack`，不再需要 Wintun |
| AirDrop 引擎、appleid | Python / Rust | `crates/proto-airdrop` |
| Quick Share、华为分享 | Python | `crates/proto-quickshare`、`crates/proto-huawei` |
| MTA、LocalSend、小米 | C# | `crates/proto-mta`、`proto-localsend`、`proto-xiaomi` |
| NekoDropService | C# | `nekod` |
| WPF 客户端 | C# | `nekoui` + `nekotray` |
| 右键扩展 | C++ | `nekoshell` |
| UMDF 驱动、kdriver | C / C++ | 保持不变（免重新签名），后续再评估 |
| Inno Setup + PowerShell + 嵌入式 Python | — | `nekoinstall`：Rust 自解压安装器，zstd 压缩 |

## 五、主题

新的主题引擎基于 CSS 设计令牌和资源包，表现力比 XAML 更强，支持毛玻璃、动画、自定义字体和窗口外框。现有主题自动转换：

- v1 JSON：全部转换。
- v2 ZIP：素材、字体、几何参数、窗口外框原样导入；`styles.xaml` 的常用控件样式由转换器翻译成 CSS。

## 六、指标

每一项都按旧版和新版在同一台机器上实测：

- 安装包大小、安装后体积
- 冷启动时间、发现到第一台设备的时间
- 常驻内存、传输时的 CPU 占用
- 吞吐、磁盘读写量

结果记录在 `docs/TURBO-BENCH.md`。

## 七、阶段

1. Workspace 骨架、核心总线和传输引擎、IPC、Windows 交叉编译
2. `proto-airdrop`、`owl`、`netstack`
3. `radio-intel` → `radio-mt7925` → `radio-mt7921` → `radio-rtw`
4. `nekod`：网卡管理、并发模式、看门狗
5. 其余五种协议、中继、插件宿主
6. `nekoui`、`nekotray`、`nekoshell`、主题引擎和转换器
7. `nekoinstall`、对比数据、本地交付安装包
