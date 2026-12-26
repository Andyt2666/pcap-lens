# pcap-lens

**Zero-dependency PCAP / PCAPNG binary forensic dissector, TCP flow & congestion analyzer, TLS JA3/JA3S/JA4 fingerprinter, DNS anomaly detector, and SARIF/HTML reporter.**

**零依赖 PCAP / PCAPNG 二进制网络抓包取证解析器：支持 L2–L7 协议深度解剖、TCP 流重组与拥塞/重传诊断、TLS JA3/JA3S/JA4 指纹提取、DNS 隧道/熵值检测、跨抓包基线比对与 SARIF/HTML 交互式报告。**

---

## Motivation / 项目动机

When investigating production network incidents, latency regressions, or suspicious outbound traffic, engineers often cannot install Wireshark/tshark or compiled `libpcap` extensions inside minimal containers, air-gapped hosts, or CI pipelines.

**`pcap-lens`** parses classic `.pcap` (microsecond/nanosecond, little/big-endian), modern `.pcapng` (SHB/IDB/EPB/SPB/ISB/NRB), and gzip-compressed `.pcap.gz` / `.pcapng.gz` captures **purely in Python's standard library** — turning raw packet bytes into actionable TCP health telemetry, cryptographic posture findings, DNS tunneling signals, and self-contained interactive HTML5/SVG forensic dashboards.

在排查线上网络故障、延迟抖动或可疑外联流量时，生产容器、离线隔离环境或 CI 流水线中往往无法安装 Wireshark/tshark 或编译型 `libpcap` 扩展。`pcap-lens` 完全基于 Python 标准库实现，无需任何第三方运行时依赖，即可对二进制抓包文件进行全栈取证审计并生成结构化报告。

---

## Key Features / 核心功能

- **Pure-Python Binary Capture Reader & Synthetic Writer**
  - **PCAP**: Little-endian & big-endian, microsecond (`0xA1B2C3D4`) & nanosecond (`0xA1B23C4D`) precision.
  - **PCAPNG**: Section Header Block (SHB), Interface Description Block (IDB with `if_tsresol`), Enhanced Packet Block (EPB), Simple Packet Block (SPB), Interface Statistics Block (ISB drop counts), and Name Resolution Block (NRB).
  - Transparent gzip support (`.pcap.gz`, `.pcapng.gz`) and truncated-stream resilience.
  - Built-in synthetic packet builder & `demo` generator for reproducible test fixtures.
- **L2–L7 Protocol Dissection**
  - **L2**: Ethernet II, stacked 802.1Q / 802.1ad QinQ VLAN tags, Linux SLL v1/v2, BSD Loopback/Null, Raw IP.
  - **L3**: IPv4 (options, fragmentation, DSCP/ECN, RFC 1071 checksum verification), IPv6 (extension header chain walking), ARP (request/reply & gratuitous ARP detection).
  - **L4**: TCP (MSS, Window Scale, SACK Permitted, Timestamps, pseudo-header checksum), UDP, ICMP / ICMPv6.
  - **DNS**: RFC 1035 wire parser with cycle-safe pointer compression, QTYPE/RCODE decoding, subdomain Shannon entropy, max label length, NXDOMAIN rate, and amplification ratio.
  - **TLS**: ClientHello & ServerHello dissector with GREASE filtering, SNI, ALPN, supported groups/versions, **JA3**, **JA3S**, and **JA4** fingerprinting, plus deprecated TLS (`SSLv3`/`1.0`/`1.1`) and weak cipher (`RC4`/`3DES`/`NULL`) auditing.
  - **HTTP/1.x**: Request/response parsing over reassembled TCP streams, detecting cleartext `Authorization`, `X-API-Key`, sensitive query parameters, and insecure `Set-Cookie`.
- **TCP Flow Engine & Anomaly Analytics**
  - Bidirectional 5-tuple aggregation with automatic SYN/SYN-ACK orientation, TCP state machine, handshake RTT (p50/p95/max), retransmissions, out-of-order segment reassembly, duplicate ACKs, and zero-window receiver stalls.
  - MAD (Median Absolute Deviation) microburst detector across time buckets.
  - Security audit rules (`PCAP-NET-001` ARP spoofing, `PCAP-NET-002` SYN port scan, `PCAP-HTTP-001` cleartext secrets, `PCAP-TLS-*`, `PCAP-DNS-*`, `PCAP-TCP-*`).
- **Cross-Capture Diff & Rich Reporters**
  - `diff` command compares a baseline capture against an incident capture (new endpoints, new JA3/JA4/SNIs, new DNS domains, RTT/retransmission regressions, new vs resolved findings).
  - Outputs: ANSI Terminal, JSON, **SARIF 2.1.0**, and **offline interactive HTML5/SVG dashboard** (with microburst chart and live flow search).

---

## Architecture & Directory Structure / 目录结构

```text
pcap-lens/
├── environment.yml              # Conda environment definition (Python 3.13 + pytest)
├── pyproject.toml               # PEP 621 package metadata & `pcap-lens` CLI entrypoint
├── LICENSE                      # MIT License
├── README.md
├── src/
│   └── pcap_lens/
│       ├── __init__.py          # Public Python API exports
│       ├── __main__.py          # `python -m pcap_lens` entrypoint
│       ├── models.py            # Typed dataclasses (PacketRecord, FlowRecord, Finding, Reports)
│       ├── reader.py            # Binary PCAP / PCAPNG / gzip streaming reader
│       ├── writer.py            # Synthetic PCAP/PCAPNG writer & demo capture builder
│       ├── dissectors/
│       │   ├── __init__.py      # L2 -> L3 -> L4 -> L7 packet dissection pipeline
│       │   ├── link.py          # Ethernet II, VLAN/QinQ, Linux SLL/SLL2, Loopback, Raw IP
│       │   ├── network.py       # IPv4, IPv6 extension headers, ARP
│       │   ├── transport.py     # TCP options/checksums, UDP, ICMP/ICMPv6
│       │   ├── dns.py           # RFC 1035 DNS parser + entropy/tunneling metrics
│       │   ├── tls.py           # TLS handshake parser + JA3/JA3S/JA4 fingerprinter
│       │   └── http.py          # HTTP/1.x parser + cleartext credential scanner
│       ├── flows.py             # Bidirectional 5-tuple tracker & OOO TCP stream reassembler
│       ├── analytics.py         # Microburst MAD detector & forensic rule engine
│       ├── diff.py              # Baseline vs incident capture comparator
│       ├── reporters.py         # Terminal, JSON, SARIF 2.1.0, and HTML5/SVG dashboard
│       └── cli.py               # Subcommands: inspect, flows, audit, dns, tls, diff, demo
└── tests/
    ├── test_reader_writer.py
    ├── test_dissectors.py
    ├── test_flows.py
    ├── test_analytics.py
    ├── test_diff_reporters.py
    └── test_cli.py
```

---

## Installation & Quick Start / 安装与快速开始

### Option 1: Conda Environment (Recommended / 推荐)

```bash
git clone https://github.com/Andyt2666/pcap-lens.git
cd pcap-lens
conda env create -f environment.yml
conda activate pcap-lens
```

### Option 2: Standard `pip` / Editable Install

```bash
pip install -e .
```

Or run directly with zero installation from source (`PYTHONPATH=src`):

```bash
python -m pcap_lens --help
```

---

## Usage Examples / 使用示例

### 1. Generate a Multi-Scenario Demo Capture / 生成演示抓包文件

```bash
pcap-lens demo sample.pcapng --pcapng
```

### 2. Full Forensic Inspection & HTML Dashboard / 全量取证与交互式 HTML 报告

```bash
# Terminal overview
pcap-lens inspect sample.pcapng

# Export self-contained interactive HTML5/SVG forensic dashboard
pcap-lens inspect sample.pcapng --format html --out report.html
```

### 3. Security & Performance Audit (with CI Gate) / 安全审计与 SARIF 导出

```bash
# Print findings >= MEDIUM and exit with code 2 if CRITICAL findings exist
pcap-lens audit sample.pcapng --min-severity MEDIUM --fail-on CRITICAL

# Export SARIF 2.1.0 for GitHub Code Scanning
pcap-lens audit sample.pcapng --format sarif --out pcap-lens.sarif
```

### 4. Inspect Flows, TLS Fingerprints & DNS Anomalies / 流表、TLS 指纹与 DNS 异常

```bash
# Filter TLS flows
pcap-lens flows sample.pcapng --proto TLS

# Inspect JA3 / JA3S / JA4 fingerprints and deprecated ciphers
pcap-lens tls sample.pcapng

# Inspect DNS queries, RCODEs, and subdomain Shannon entropy
pcap-lens dns sample.pcapng
```

### 5. Cross-Capture Regression & Drift Diff / 跨抓包基线比对

```bash
pcap-lens diff baseline.pcapng incident.pcapng
```

### 6. Python Library API / Python 库调用

```python
from pcap_lens import analyze_capture, diff_reports

report = analyze_capture("sample.pcapng")
print(f"Packets: {report.packet_count}, Flows: {len(report.flows)}")
for finding in report.findings:
    print(f"[{finding.severity.value}] {finding.rule_id}: {finding.title}")
```

---

## Testing / 运行测试

```bash
pytest -v
```

On Windows with Anaconda Python (`I:\Anaconda\python.exe`):

```powershell
I:\Anaconda\python.exe -m pytest -v
```

---

## License / 开源协议

MIT License © 2026 [Andyt2666](LICENSE)
