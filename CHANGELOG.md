# 更新日志

所有重要变更都记录在这里。格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本遵循语义化版本思路：新增核心功能升 MINOR（本项目的「大版本」），优化/修复升 PATCH（「小版本」），破坏性变更才升 MAJOR。

## [0.2.1] - 2026-12-25

界面改为传统浅色主题，去掉深色背景与霓虹高亮。

### 变更

- **GUI 浅色主题**：整体改为白底黑字。主背景为很浅的灰白，侧栏、卡片、输入框为白色；文字为近黑色，辅助文字为深灰；边框为浅灰；主按钮和选中项为传统蓝色强高亮 + 白字。
- 同步适配所有组件：统计卡片、时延柱状图、状态标签（正常/注意/异常）、错误提示、JSON 查看区、报告预览、输入控件与滚动条。
- 文档与截图更新为浅色界面（`docs/screenshots/v0.2.1-*.png`）。

### 未变

- 功能、CLI 参数、JSON 字段、报告格式与 v0.2.0 相同；测试保持不变（6 单元 + 8 黑盒 CLI）。

## [0.2.0] - 2026-12-24

**桌面可视化操作台**（`netdoctor` 客户端）。Windows 10/11 x64。

### 新增

- **桌面客户端 / 可视化操作台**（基于纯 Rust 的 `eframe`/`egui`）：
  - 不带参数双击 `netdoctor.exe` 直接打开 GUI；命令行可用 `netdoctor gui`（`netdoctor` 无参数同样进入）。
  - 左侧 8 个页面：**一键体检、Ping 探测、端口探测、DNS 查询、HTTPS 证书、本机网络、报告记录、关于**。
  - 探测在后台线程运行（自有 tokio current_thread runtime），界面不卡；结果通过 channel 回传并重绘。
  - **一键体检**：中文结论条 + 逐项结果卡片 + 状态标签 + 可展开详情 + 「查看 JSON 原始数据 / 复制 JSON」；「导出 Markdown 报告」保存到 `%USERPROFILE%\Documents\netdoctor\reports\`；「打开报告目录」。
  - **Ping / 端口**：统计卡片、连续时延柱状图（带平均值参考线）、逐次结果表。
  - **DNS / HTTPS**：记录列表；TLS 状态、证书主体/颁发者/有效期/剩余天数/SAN/序列号，证书快到期或已过期会高亮。
  - **报告记录**：列出已导出的报告、应用内预览、打开所在文件夹。
  - 深色主题、中文字体自动从系统加载；失败/空输入有中文提示。
- **JSON 输出**：`doctor --json` 新增 `count`/`timeout_ms` 字段（记录本次体检参数）。
- 开发辅助：`NETDOCTOR_SCREENSHOT=<png>`（可配合 `NETDOCTOR_SCREENSHOT_TAB`、`NETDOCTOR_SCREENSHOT_TARGET`）用于渲染并保存界面截图（README 的截图即由此生成）。

### 变更

- `netdoctor`（不带参数）从打印帮助改为打开可视化操作台；CLI 用法不变：`netdoctor --help` 仍可查看全部子命令。
- 重构：`doctor::diagnose` 与 `doctor::write_report` 公开为库函数，GUI 与 CLI 共用同一套探针/报告逻辑。
- README 增加桌面客户端说明与界面截图；`docs/screenshots/` 增加 6 张 v0.2.0 界面截图。

### 修复

- 无（v0.1.0 的所有探针与测试保持不变并通过）。

### 已知限制

- GUI 仅 Windows 测试并发布；Linux/macOS 未测。
- GUI 未做系统托盘、开机自启、历史趋势曲线、配置持久化；每次重启应用后输入不会自动记住。
- 无代码签名；首次运行可能 SmartScreen 提示。

## [0.1.0] - 2026-12-24

首个可用版本（MVP）。Windows 10/11 x64。

### 新增

- **`netdoctor doctor <target>` 分层体检**：本机网络快照 → DNS（A/AAAA）→ ICMP → TCP 端口 → HTTPS/TLS 顺序检查；输出中文结论与状态（正常 / 注意 / 异常 / 跳过）；支持 `--json` 和 `--report FILE.md`。
- **`netdoctor ping <host>`**：Windows 下用系统 `IcmpSendEcho` API（`winping-rs`），**无需管理员权限、无需安装 Npcap**；支持 IPv4/IPv6（`-4`/`-6`）、连续次数、超时、间隔；输出 min/avg/max、丢包率、抖动与逐次样本。
- **`netdoctor tcp <host> <port>`**：TCP 握手连通性与时延统计（成功率、min/avg/max、抖动），同样支持 IPv4/IPv6。
- **`netdoctor dns <name>`**：基于 hickory-resolver，支持 A/AAAA/CNAME/MX/TXT/NS/SOA/PTR、`--server IP` 指定 DNS 服务器、查询耗时与超时；Windows 下默认读取系统 DNS 配置。
- **`netdoctor https <url-or-host>`**：HTTPS 状态码、HTTP 版本、最终 URL、请求耗时；独立 TLS 握手提取证书主体、颁发者、有效期、剩余天数、SAN、序列号；当证书校验失败（如过期）时仍会尝试取回证书详情用于提示。
- **`netdoctor iface`**：活动网卡（排除回环）、IPv4/IPv6 地址、前缀、网关、DNS 服务器、MAC、接口类型、IPv4 度量值；Windows 通过 `ipconfig` crate 读取系统 API，避免解析 `ipconfig` 文本的编码问题。
- **Markdown 报告**：单文件，含时间、版本、主机、目标、复现命令、结论、明细表、每步 JSON 详情。
- **JSON 输出**：所有探针支持 `--json`，字段稳定；退出码约定 0 正常/提醒，1 异常，2 参数或运行时错误。
- **工程化**：Rust 2024 edition、tokio 当前线程 runtime、rustls + ring（不依赖 OpenSSL/cmake/nasm）；单元测试（时延统计）+ 黑盒 CLI 测试；GitHub Actions CI（Windows：fmt/clippy/test）；打 tag 自动发布 Release 的流水线（Windows x64 MSVC，zip + sha256）。

### 已知限制

- v0.1 仅发布 Windows x64；`ping` 与 `iface` 仅支持 Windows。
- 不做 traceroute/MTR、TUI、端口扫描、抓包、系统配置修改；`dns --server` 仅单服务器、无 DoH/DoT。
- HTTPS 默认禁用系统代理（避免代理问题误判为链路问题），暂不支持自定义代理或跳过证书校验。
- 未签名 exe，首次运行可能出现 SmartScreen 提示。

### 备注

- 项目名 `netdoctor` 在发布前检查过：GitHub 用户仓库与 crates.io 均无同名占用。
- 调研与选型资料保存在工作区 `toolkit-research/`（不随产品仓库发布）；核心结论：不做 trippy/netwatch 等单点强项的重复轮子，聚焦「一条命令分层体检 + 中文结论 + 报告」。
