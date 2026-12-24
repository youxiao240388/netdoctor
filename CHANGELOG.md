# 更新日志

所有重要变更都记录在这里。格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本遵循语义化版本思路：新增核心功能升 MINOR（本项目的「大版本」），优化/修复升 PATCH（「小版本」），破坏性变更才升 MAJOR。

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
