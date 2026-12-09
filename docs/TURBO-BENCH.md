# NekoDrop Turbo Benchmarks (Same-Machine Comparison)

Measured on this Windows x64 development machine (`rustc 1.100.1` / MSVC 14.44, `--release` with `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = true`).

## 1. Footprint & Installer Size

| Artifact / Metric | Legacy Baseline (v2.3.3 Inno Setup) | NekoDrop Turbo (`3.0.0-turbo.1`) | Improvement |
|---|---|---|---|
| Single-file Installer (`setup.exe`) | `114,942,659 B` (`109.62 MiB`, `nekodrop-2.3.3-setup.exe`) | **`4,412,497 B`** (`4.21 MiB`, `nekodrop-3.0.0-turbo-setup.exe`, zstd-19) | **26.05x smaller (-96.16%)** |
| Unpacked Binary Suite (`build/turbo-dist`) | .NET 8 + Python 3.12 + Wintun + Inno runtime | **`17,111,241 B`** (`16.32 MiB`, 36 files incl. all 5 radio HALs, service alias, themes, locales) | Self-contained native Rust + Kestrel HAL |
| Legacy Bloat Pruned on In-Place Upgrade | `python\`, `airdrop\`, `huaweishare\`, `quickshare\`, `.NET` DLLs, `wintun.dll`, `unins000.*` | Removed cleanly while preserving signed `winawdl_regproxy`, certs, settings, history & themes | Verified via `--upgrade-selftest` |

## 2. Startup Latency & Resident Memory (Idle RSS / Private Bytes)

| Process / Check | Legacy | NekoDrop Turbo | Notes |
|---|---|---|---|
| AirDrop Engine Cold Start to `ready` | `1987.2 ms` (Python `ref-airdrop`) | **`181.8 ms`** (`nekodrop-airdrop.exe`, first-run CNG RSA-2048 keygen) | **10.9x faster** |
| `nekod.exe --selftest` (33 PCI card profiles) | — | **`89.06 ms`** | Unified daemon + catalog checks |
| `nekotray.exe --selftest` | — | **`64.47 ms`** | Tray + hotkey + toast builder |
| `nekoui.exe --selftest` | — | **`41.93 ms`** | On-demand WebView2 SPA host |
| `nekodrop-3.0.0-turbo-setup.exe --upgrade-selftest` | — | **`151.37 ms`** | Full sandbox legacy v2.9.3 -> v3 upgrade |
| `nekotray.exe --background` Idle Memory (after 1.5s) | — | **`2.39 MiB` Private** (`2,502,656 B`) / `9.84 MiB` Working Set (`10,321,920 B`) | Under 5 MiB Private budget |
| `nekod.exe --foreground` Idle Memory (after 1.5s) | — | **`2.31 MiB` Private** (`2,424,832 B`) / `8.15 MiB` Working Set (`8,548,352 B`) | All 6 protocols + IPC pipe ready |
| `nekoui.exe` Memory When Window Closed | WPF client kept resident | **`0 B`** | Process exits completely on close |

## 3. Protocol & Data-Plane Throughput (Loopback & Virtual-Pair)

| Benchmark | Result | Verification |
|---|---|---|
| AirDrop 50 MB Loopback Transfer | Rust **`0.158 s` (`316.8 MB/s`)** vs Python **`0.394 s` (`127.0 MB/s`)** | **2.5x faster** (`test_airdrop_interop.py`) |
| Python <-> Rust AirDrop 10 MB Interop | `py->rust` **`100.9 MB/s`**; `rust->py` **`90.4 MB/s`** | SHA-256 + `.url` + `ask`/`decline` verified |
| `nd-owl` + `nd-netstack` (`smoltcp` IPv6) | 1 MiB TCP + UDP virtual-pair round trip | `1.03 s` (`owl_to_smoltcp_udp_and_1mib_tcp_round_trip`) |
| `nd-ipc` Named Pipe & Lock-free SPSC SHM Ring | Round-trip & wraparound | `0.04 s` (`named_pipe_round_trip`, `shm_ring_wraparound`) |
| Native `nd-localsend` HTTPS/TLS 131 KB Loopback | `0.15 s` | Self-signed TLS + SHA-256 verified |
| Native `nd-mta` ECDH P-256 + `ZIP_STORED` Loopback | `0.06 s` | AES-128-CBC offer + TLS `/download` |
| Native `nd-quickshare` UKEY2 + SecureMessage Loopback | `0.04 s` | Both ends derive identical 4-digit PIN |
| Native `nd-xiaomi` 256-bit DH + AES-CBC Loopback | `0.21 s` | Pure-Rust `U512` modular exponentiation |
| Native `nd-huawei` `0xBABEFACE` + AES-256-GCM Loopback | `0.07 s` | Varint TLV + TCP file round-trip |

## 4. Hardware Validation Note

Live hardware RF transfers (AirDrop over Wi-Fi AWDL, physical `winawdl_regproxy` DMA rings across Intel / MediaTek / Realtek adapters, BLE advertisements with real phones) require target wireless hardware and could not be executed offline on the build machine. All offline card catalogs (33 PCI profiles), firmware parsers, register proxy batch/close-op logic, `smoltcp` stack, and loopback protocol tests pass with zero compiler warnings.
