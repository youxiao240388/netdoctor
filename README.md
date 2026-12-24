# netdoctor · 网络医生

**面向网络工程师和运维的 Windows 优先排障工具箱：桌面可视化操作台 + 命令行，一条命令分层体检，结论先行，留证据。**

`netdoctor doctor example.com` 会依次检查：本机网卡/网关 → DNS → ICMP → TCP 443 → HTTPS/TLS，输出中文结论，并可导出带时间戳、复现命令和原始结构数据的 Markdown 报告。

**v0.2 起主界面是桌面客户端**（Rust + egui，v0.2.1 起改为传统浅色主题：白底黑字）：双击 exe 打开可视化操作台，左侧切换「一键体检 / Ping 探测 / 端口探测 / DNS 查询 / HTTPS 证书 / 本机网络 / 报告记录」，结果带统计卡片、时延柱状图和中文结论，可以一键导出 Markdown 报告。原来的 CLI 子命令完整保留（探针代码与 GUI 完全共用），供脚本与自动化使用。

> 当前版本 **v0.2.1**，Windows 10/11 x64 优先。桌面客户端、ICMP、网卡功能仅支持 Windows；Linux/macOS 支持计划在后续版本加入。
>
> 只读诊断：不改系统网络配置、不做端口扫描、不抓包、不上传任何数据。

---

## 为什么做它

中文网工现场排障通常要在 `ipconfig`、`ping`、`nslookup`、`tracert`、`Test-NetConnection` 之间来回切，再把结果手抄成报告。现有 Rust 开源工具大多只解决单点：trippy 强在 traceroute，gping 强在 ping 图，dog 强在 DNS；netwatch 是重量级 TUI 监控。

netdoctor 先把最小闭环做出来：

- **分层体检**：`doctor` 一条命令把「本机 → DNS → ICMP → TCP → HTTPS」串起来，告诉你断在哪一层。
- **结论 + 证据**：首行中文结论，详情表格，`--report` 生成 Markdown 证据报告（时间、版本、命令、结构数据）。
- **Windows 免管理员**：ICMP 用系统 `IcmpSendEcho` API（`winping-rs`），不需要 Npcap、不需要管理员权限；TLS/DNS/HTTP 全部用 Rust 库，无 OpenSSL 依赖。
- **可脚本化**：所有命令支持 `--json`，退出码固定，适合批处理或接入工单。
- **桌面可视化操作台（v0.2 新增）**：不用记命令；表单输入、点按钮，实时看结论、表格和图表，一键导出报告。界面与 CLI 使用同一套探针。

## 桌面客户端（可视化操作台）

解压 Release 压缩包后，**双击 `netdoctor.exe`**（不带参数）就会打开「netdoctor · 网络医生」可视化窗口；也可以在终端里运行 `netdoctor gui`。窗口里有 8 个页面：

- **一键体检**：填目标 + 端口 + 次数，点击「开始体检」。结果先给「正常 / 注意 / 异常」结论和一句话摘要，下面逐项列出本机网络、DNS、ICMP、TCP、HTTPS 的详细结果；每项可展开查看原始 JSON。完成后点「导出 Markdown 报告」保存到 `%USERPROFILE%\Documents\netdoctor\reports\`，点「打开报告目录」直接打开文件夹。
- **Ping 探测**：输入主机、次数、超时、间隔、地址族；结果有统计卡片、逐次 RTT 柱状图和逐次表格。
- **端口探测**：TCP 端口连通性；同样有成功率、握手时延统计和柱状图。
- **DNS 查询**：选择记录类型（A/AAAA/CNAME/MX/TXT/NS/SOA/PTR），可留空服务器使用系统 DNS；结果显示服务器、耗时和记录值。
- **HTTPS 证书**：输入 URL 或主机名；显示状态码、耗时、TLS 校验结果，以及证书主体、颁发者、有效期、剩余天数（快过期/已过期会高亮）和 SAN。
- **本机网络**：活动网卡、IPv4/IPv6、子网、网关、DNS、MAC；可刷新。
- **报告记录**：列出已经导出的报告，点击可应用内预览、打开所在文件夹。
- **关于**：版本、边界与仓库链接。

![一键体检 - 注意（证书快到期的提醒）](docs/screenshots/v0.2.1-doctor.png)

![Ping 探测 - 统计卡片、RTT 柱状图与逐次采样](docs/screenshots/v0.2.1-ping.png)

![HTTPS 证书 - 状态、校验结果与证书详情](docs/screenshots/v0.2.1-https.png)

更多截图见 [docs/screenshots](docs/screenshots)（Ping、端口、DNS、HTTPS、一键体检）。

> GUI 里的探测也是**直连、不走系统代理**；`doctor` 仍按 HTTPS 443 设计，测数据库等非 HTTPS 端口请用「端口探测」。

## 安装

从 [Releases](https://github.com/youxiao240388/netdoctor/releases) 下载 `netdoctor-x86_64-pc-windows-msvc.zip`，解压后**双击 `netdoctor.exe` 就是可视化客户端**。如果要在命令行里随手使用 `netdoctor`，再把解压目录加入 PATH：

```powershell
Expand-Archive .\netdoctor-x86_64-pc-windows-msvc.zip -DestinationPath .\netdoctor
# 当前窗口临时加入 PATH：
$env:Path = "$PWD\netdoctor;$env:Path"
netdoctor --version
```

想永久使用：把解压目录加入「系统属性 → 环境变量 → 用户变量 Path」，或复制到 `$env:USERPROFILE\bin` 并保证它在 PATH 中。

校验下载（Release 同时附带 `.sha256` 文件）：

```powershell
Get-FileHash .\netdoctor-x86_64-pc-windows-msvc.zip -Algorithm SHA256
```

v0.2.1 的 exe 未做代码签名，首次运行可能看到 SmartScreen「未知发布者」提示；请先核对 SHA-256。若提示缺少 `VCRUNTIME140.dll`，安装微软的 [Visual C++ Redistributable (x64)](https://aka.ms/vc14/vc_redist.x64.exe)。

也欢迎从源码构建（需要 Rust 1.88+）：

```powershell
git clone https://github.com/youxiao240388/netdoctor.git
cd netdoctor
cargo build --release
.\target\release\netdoctor.exe --help
```

## 快速开始

桌面客户端：双击 `netdoctor.exe`；或在终端输入 `netdoctor gui`。  
命令行（与 GUI 等价）：

```powershell
# 一键分层体检（最常用）
netdoctor doctor example.com

# 带报告导出
netdoctor doctor www.baidu.com --count 3 --report .\netdoctor-report.md

# 连续 ICMP：看丢包、时延、抖动
netdoctor ping 223.5.5.5 -c 5
netdoctor ping example.com -c 10 --interval-ms 500

# TCP 端口连通与握手时延
netdoctor tcp example.com 443 -c 4
netdoctor tcp 10.0.0.10 3306 -c 3 --timeout-ms 1000

# DNS 查询：指定类型/指定服务器
netdoctor dns example.com -t A
netdoctor dns example.com -t MX --server 223.5.5.5
netdoctor dns example.com -t TXT

# HTTPS / TLS 证书
netdoctor https https://example.com
netdoctor https example.com --json

# 本机网络快照
netdoctor iface
```

完整参数请查看 `netdoctor <命令> --help`。

## 命令

| 命令 | 作用 | 关键参数 |
| --- | --- | --- |
| `gui` | 打开可视化操作台（不带参数启动时默认进入） | — |
| `doctor <target>` | 一键分层体检，可生成 Markdown 报告 | `--port 443`、`-n/--count 3`、`--timeout-ms 2000`、`--report FILE.md`、`--json` |
| `ping <host>` | ICMP 连续探测，统计 min/avg/max、丢包、抖动 | `-c/--count 4`、`--timeout-ms 1000`、`--interval-ms 300`、`-4`、`-6`、`--json` |
| `tcp <host> <port>` | TCP 端口连通性与握手时延 | `-c/--count 4`、`--timeout-ms 2000`、`--interval-ms 300`、`-4`、`-6`、`--json` |
| `dns <name>` | DNS 查询（系统 DNS 或指定服务器） | `-t/--type A`（A/AAAA/CNAME/MX/TXT/NS/SOA/PTR）、`--server IP`、`--timeout-ms 5000`、`--json` |
| `https <url-or-host>` | HTTPS 状态码、耗时、证书详情 | `--timeout-ms 10000`、`--json` |
| `iface` | 本机活动网卡、地址、网关、DNS、MAC | `--json` |
| `version` | 显示版本 | — |

### 退出码

| 退出码 | 含义 |
| --- | --- |
| `0` | `doctor`：无硬失败（可以是全部正常，或只有 ICMP 不通/证书快过期等提醒）。`ping`/`tcp`：至少一次成功。`dns`：解析成功。`https`：请求成功且状态码 < 500。 |
| `1` | `doctor`：存在异常（DNS 解析失败、TCP 不可达、HTTPS 失败或 5xx）。`ping`/`tcp`：全部失败。`dns`：解析失败。`https`：请求失败或 5xx。 |
| `2` | 参数错误或运行时错误（如无法读取系统 DNS 配置）。 |

## `doctor` 的判定规则

| 检查项 | 结果 | 整体判定 |
| --- | --- | --- |
| DNS 解析失败（A 和 AAAA 都没拿到 IP） | 异常，后续步骤跳过 | 退出码 1 |
| TCP 端口全部连接失败 | 异常，HTTPS 跳过 | 退出码 1 |
| HTTPS 请求失败 / TLS 握手失败 | 异常 | 退出码 1 |
| HTTPS 返回 5xx | 异常（链路可达，服务端错误） | 退出码 1 |
| HTTPS 返回 4xx | 注意（网络/TLS 通，检查路径或鉴权） | 退出码 0 |
| 证书剩余 ≤ 30 天 | 注意（提醒续期） | 退出码 0 |
| ICMP 全部超时但 HTTPS 成功 | 注意，不算业务故障（ICMP 可能被限禁） | 退出码 0 |
| ICMP 部分丢包 | 注意 | 退出码 0 |

`doctor` 的结论只做「层」的归因（DNS / TCP / HTTPS 层），不会把建议当成确定根因。例如 TCP 超时可能是策略拦截、也可能不是——报告里保留证据与提示。

### 注意（假阴性）场景

- **禁 ping**：很多目标/中间设备禁 ICMP。只要 DNS、TCP、HTTPS 正常，不会把整体判为异常。
- **代理**：`https`/`doctor` 的 HTTPS 请求**显式不走系统代理**（`no_proxy()`），避免把 Clash 等代理的 TLS 问题误判成目标链路问题。如果你正在用代理访问该目标，请以关闭代理后的结果为准。
- **DNS 污染/劫持**：`doctor` 只使用系统 DNS 配置；如果怀疑解析被改，可先用 `netdoctor dns <域名> --server 223.5.5.5` 与系统结果对比。
- **证书校验**：HTTPS 请求使用系统/平台证书验证；独立的证书详情探测使用系统根证书 + Mozilla 根证书。内网自签 CA 场景请确保系统已信任。

## `--json` 输出

- 结果是稳定的 JSON 对象，字段为 `snake_case`；后续版本只新增字段，不改已有字段含义。
- `doctor --json` 的主要字段：`tool`、`version`、`started_at`、`finished_at`、`hostname`、`os`、`target`、`port`、`count`、`timeout_ms`、`status`（`pass`/`warn`/`fail`）、`conclusion`、`steps[]`、`report_file`。
- 每个 `steps[]` 含 `id`（`local`/`dns`/`ping`/`tcp`/`https`）、`title`、`status`（`pass`/`warn`/`fail`/`skip`）、`summary`、`elapsed_ms`、`detail`。
- `ping --json`：`target`、`address`、`sent`、`received`、`loss_percent`、`min_ms`、`avg_ms`、`max_ms`、`jitter_ms`、`samples[]`。
- `tcp --json`：`target`、`address`、`port`、`sent`、`connected`、`success_percent`、`min_ms`、`avg_ms`、`max_ms`、`jitter_ms`、`attempts[]`。
- `dns --json`：`query`、`record_type`、`servers`、`elapsed_ms`、`success`、`answers`、`error`。
- `https --json`：`url`、`final_url`、`status`、`http_version`、`total_ms`、`tls_verified`、`tls_error`、`handshake_ms`、`cert{subject,issuer,valid_from,valid_until,days_remaining,dns_names,serial}`、`error`。
- `iface --json`：`adapters[]`（`name`、`description`、`kind`、`mac`、`ipv4`、`ipv6`、`prefixes`、`gateways`、`dns_servers`、`ipv4_metric`）。
- 抖动 `jitter_ms` 的定义：相邻成功样本差值绝对值的平均值（毫秒）；只有一个成功样本时为 `null`。

## Markdown 报告

`netdoctor doctor <target> --report out.md` 会生成单文件报告，包含：

1. 生成时间、工具版本、本机名、目标与复现命令；
2. 结论（正常 / 注意 / 异常 + 一句话）；
3. 检查明细表；
4. 每个步骤的 JSON 详情（答案、时延样本、证书等证据）。

报告默认包含本机名、网卡地址/MAC、DNS 服务器等信息。**发给甲方/外部前请先检查是否需要删改。**

查看示例（示意数据）：[docs/example-report.md](docs/example-report.md)。

## 已知限制（v0.2.1）

- **Windows 优先**：桌面操作台（`gui`）、`ping` 与 `iface` 仅支持 Windows；`dns`/`tcp`/`https`/`doctor` 的核心路径也按 Windows 验证。Linux/macOS 未测试、未发布。
- **需要 Rust 1.88+**（hickory-dns 的要求），开发机实测 1.101。
- 不做 traceroute/MTR（Windows 免管理员方案未验证，放到后续版本评估）；不做 TUI、Web 界面、守护进程、历史趋势。桌面 GUI 就是上面的可视化操作台。
- 不做端口扫描（只测试你显式指定的单个 `host:port`），不做抓包、不修改系统配置、不做弱口令/爆破。
- `dns --server` 只支持单个 IPv4/IPv6 地址，暂无多 DNS 对比、DoH/DoT。
- HTTPS 暂不支持自定义代理、自签证书跳过校验、客户端证书；默认按 URL 请求一次（最多跟随 8 次重定向）。
- GUI 为深色主题、中文界面；报告默认保存到 `%USERPROFILE%\Documents\netdoctor\reports`（可用「打开报告目录」查看）。
- 只有中文输出；JSON 字段名是英文。v0.2 只发 Windows x64 MSVC 包。
- 报告里只有观测结果，不是法律/合规意义上的第三方网络鉴定。

## 开发（VS Code）

1. 安装 Rust stable（`rustup`）和 VS Code + **rust-analyzer** 扩展（仓库 `.vscode/extensions.json` 已推荐）。
2. 在仓库根目录用 VS Code 打开：`code .`
3. 常用命令：

```powershell
cargo run -- --help
cargo run -- doctor www.baidu.com
cargo fmt --all
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo build --release
```

依赖全部选纯 Rust（rustls + ring、hickory-dns、reqwest 等），本地构建不需要 OpenSSL、Perl、NASM 或 cmake；Windows 上只需要 MSVC 工具链。

目录：

```text
src/
  main.rs     入口、tokio runtime、rustls provider
  cli.rs      clap 子命令与参数
  commands.rs 子命令分发
  gui.rs      egui/eframe 可视化操作台（后台线程跑探针，channel 回传结果）
  doctor.rs   分层体检、结论、Markdown 报告
  ping.rs …   ping / tcp / dns / https / local 各探针
  stats.rs    时延/抖动统计
  model.rs    Step/Status 公共模型
tests/cli_smoke.rs  黑盒 CLI 测试
```

## 版本与发布

- 每个交付版本一个独立 Git tag + GitHub Release，历史版本永久保留、可单独下载。
- 按用户约定：**新增核心功能升「大版本」（MINOR），优化/修复升「小版本」（PATCH）**；1.0 起视为稳定契约。
- 当前：v0.2.1（桌面可视化操作台）。之前：v0.1.0（CLI 首个 MVP）。之后可能的方向（不代表承诺）：多 DNS 对比、traceroute/MTR、代理环境感知、Linux 支持。见 [CHANGELOG.md](CHANGELOG.md)。

## 许可

MIT © 2026 youxiao240388

## 参考与致谢

调研阶段参考了这些开源项目的思路与边界（不复制其代码）：[trippy](https://github.com/fujiapple852/trippy)、[netwatch](https://github.com/matthart1983/netwatch)、[netdia](https://github.com/shellrow/netdia)、[netdiag](https://github.com/kevinelliott/netdiag)、[rust-netutils](https://github.com/mr-aybee/rust-netutils)、[netoolfy](https://github.com/Ye-Shaiyoe/netoolfy)、[gping](https://github.com/orf/gping)、[dog](https://github.com/ogham/dog)、[tcping-rs](https://github.com/oksyd/tcping-rs)。

依赖：[clap](https://github.com/clap-rs/clap)、[tokio](https://tokio.rs)、[reqwest](https://github.com/seanmonstar/reqwest)、[rustls](https://github.com/rustls/rustls)、[hickory-dns](https://github.com/hickory-dns/hickory-dns)、[x509-parser](https://github.com/rusticata/x509-parser)、[winping-rs](https://github.com/MikeRomaniuk/winping-rs)、[ipconfig](https://github.com/liranringel/ipconfig)、[comfy-table](https://github.com/Nukesor/comfy-table)。
