# netdoctor 网络体检报告（示例）

> 这是**示意报告**：主机名、IP、域名和数值均已替换为占位数据，用来说明 `netdoctor doctor <target> --report FILE.md` 的产出结构。真实报告由程序生成。

- 生成时间：2026-12-24T21:30:00+08:00
- 工具版本：netdoctor 0.2.0
- 本机：WORKSTATION · windows x86_64
- 目标：example.com:443
- 复现命令：`netdoctor doctor example.com --port 443 --count 3 --timeout-ms 2000`

## 结论

**正常** — 正常：example.com 的 DNS、TCP 443 与 HTTPS 检查均通过。

## 检查明细

| 检查项 | 状态 | 耗时(ms) | 说明 |
| --- | --- | ---: | --- |
| 本机网络 | 正常 | 8.2 | 活动网卡 1 张；网关 192.168.1.1；DNS 192.168.1.1 |
| DNS 解析 | 正常 | 12.4 | A 解析到 203.0.113.10（11.8 ms） |
| ICMP 探测 | 正常 | 420.1 | 收到 3/3，avg 21.30 ms |
| TCP 端口 | 正常 | 510.3 | TCP 443 可达，握手 avg 20.10 ms |
| HTTPS 探测 | 正常 | 180.7 | HTTPS 200 · 证书剩余 88 天 · 总耗时 120 ms |

## 各步骤详情

### 1. 本机网络 — 正常

活动网卡 1 张；网关 192.168.1.1；DNS 192.168.1.1

```json
{
  "adapters": [
    {
      "name": "WLAN",
      "kind": "Wi-Fi",
      "ipv4": ["192.168.1.100"],
      "ipv6": ["fe80::1"],
      "prefixes": ["192.168.1.0/24"],
      "gateways": ["192.168.1.1"],
      "dns_servers": ["192.168.1.1"],
      "mac": "AA:BB:CC:DD:EE:FF",
      "ipv4_metric": 25
    }
  ]
}
```

### 2. DNS 解析 — 正常

A 解析到 203.0.113.10（11.8 ms）

```json
{
  "attempts": [
    {
      "query": "example.com",
      "record_type": "A",
      "servers": ["192.168.1.1"],
      "elapsed_ms": 11.8,
      "success": true,
      "answers": ["203.0.113.10"],
      "error": null
    }
  ]
}
```

### 3. ICMP 探测 — 正常

收到 3/3，avg 21.30 ms

```json
{
  "target": "example.com",
  "address": "203.0.113.10",
  "sent": 3,
  "received": 3,
  "loss_percent": 0.0,
  "min_ms": 20.1,
  "avg_ms": 21.3,
  "max_ms": 22.8,
  "jitter_ms": 1.1,
  "samples": []
}
```

### 4. TCP 端口 — 正常

TCP 443 可达，握手 avg 20.10 ms

```json
{
  "target": "203.0.113.10",
  "address": "203.0.113.10",
  "port": 443,
  "sent": 3,
  "connected": 3,
  "success_percent": 100.0,
  "min_ms": 19.4,
  "avg_ms": 20.1,
  "max_ms": 20.9,
  "jitter_ms": 0.6,
  "attempts": []
}
```

### 5. HTTPS 探测 — 正常

HTTPS 200 · 证书剩余 88 天 · 总耗时 120 ms

```json
{
  "url": "https://example.com/",
  "final_url": "https://example.com/",
  "status": 200,
  "http_version": "HTTP/1.1",
  "total_ms": 120.4,
  "tls_verified": true,
  "tls_error": null,
  "handshake_ms": 35.2,
  "cert": {
    "subject": "CN=example.com",
    "issuer": "CN=Example CA",
    "valid_from": "Mon, 01 Sep 2026 00:00:00 +0000",
    "valid_until": "Wed, 31 Mar 2027 00:00:00 +0000",
    "days_remaining": 88,
    "dns_names": ["example.com", "www.example.com"],
    "serial": "01:02:03:04"
  },
  "error": null
}
```

---

*由 netdoctor 生成。本报告只记录用户指定的目标与当时的观测结果，不构成对第三方网络的扫描或修改。*
