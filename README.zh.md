<div align="center">

<img width="536" height="324" alt="REDHARD_logo_transparent" src="https://github.com/user-attachments/assets/6f1f2848-7c47-44f1-8519-e9dc34689921" />

# VGT HardRed (`RedHard`)
### 全栈 Linux 安全基准测试、四轴评估引擎与多域遥测套件

[![License](https://img.shields.io/badge/License-AGPL--3.0--only-blue?style=for-the-badge)](LICENSE)
[![Third-Party](https://img.shields.io/badge/Third--Party-OSI_Upstream_Suites-0A7E8C?style=for-the-badge)](THIRD_PARTY_NOTICES.md)
[![Version](https://img.shields.io/badge/Version-1.4.0-orange?style=for-the-badge)](CHANGELOG.md)
[![Status](https://img.shields.io/badge/Status-Open_Benchmark_Suite-blueviolet?style=for-the-badge)](#️-实验性组合基准测试免责声明)
[![Python Tests](https://img.shields.io/badge/pytest-42_passed-success?style=for-the-badge)](#-64-运行单元测试与安全边界验证)
[![Go Probes](https://img.shields.io/badge/Go_Probes-go_test_pass-00ADD8?style=for-the-badge&logo=go)](#-64-运行单元测试与安全边界验证)
[![Target](https://img.shields.io/badge/Target-Linux_x86__64_(Kernel_6.x%2F7.x)-lightgrey?style=for-the-badge&logo=linux)](#-2-双平面隔离架构-dual-plane-isolation)
[![Orchestrator](https://img.shields.io/badge/Orchestrator-Python_3.11%2B_(Zero--Dep)-3776AB?style=for-the-badge&logo=python)](#-6-快速开始与安装)
[![Probes](https://img.shields.io/badge/Probes-Go_1.22%2B_Static_Binaries-00ADD8?style=for-the-badge&logo=go)](#-3-六大评估域与-49-个核心测试用例)
[![Standards](https://img.shields.io/badge/Exports-OCSF_1.9.0_%7C_SARIF_2.1.0_%7C_ATT%26CK_v15-gold?style=for-the-badge)](#-7-标准化取证与审计导出)
[![Governance](https://img.shields.io/badge/FP_Gates-AMTSO_%2F_WCP_Compliant-success?style=for-the-badge&logo=shield)](#-4-四轴数学评分模型与误报门控-fp-gates)
[![VGT](https://img.shields.io/badge/VGT-VisionGaiaTechnology-cyan?style=for-the-badge)](https://visiongaiatechnology.de)

**WAF 与应用安全 · 网络 IDS 与 XDP · 内核与终端 XDR · 勒索软件事前遏制 · 恶意软件与嵌套归档 · 合规审计与性能开销**

<br />

🌐 **Languages / Sprachen / Языки / 语言:**  
[English](README.md) · [Deutsch](README.de.md) · [Русский](README.ru.md) · **中文 (简体)**

</div>

---

## ⚠️ 实验性组合基准测试免责声明

> [!IMPORTANT]
> **实验性元基准测试与组合验证套件：**  
> **VGT HardRed (`RedHard`)** 是由 **Vision Gaia Technology (VGT)** 开发的实验性开源安全基准测试编排套件。它将经过审计的成熟开源测试框架（**Wallarm GoTestWAF**、**OWASP CRS go-ftw**、**CNCF Falco `event-generator`**、**Red Canary Atomic Red Team**、**CISOfy Lynis**、**ClamAV testfiles**、**Sysbench** 与 **FIO**）与确定性的自研 Go 内核、勒索软件和网络探针（`hardred-probe`、`hardred-netbench`）结合到一个统一的、基于虚拟机快照隔离的评估流水线中。  
>
> **仅限授权实验室环境使用：** 尽管所有终端探针均强制执行严格的故障关闭路径沙箱限制（`/tmp/hardred-sandbox` 和 `/dev/shm/hardred-sandbox`），本套件仍会在目标沙箱内执行真实的 Web 漏洞利用载荷、暴力破解突发流量、内核系统调用刺激以及原位 AES-256 文件加密。请**仅**在您拥有所有权或已获得明确书面测试授权的隔离虚拟机与实验室网络中运行本套件。
>
> **披露与中立性声明：** VGT HardRed 是 **Vision Gaia Technology 自研的基准测试编排套件**，并非外部第三方认证机构出具的审计报告。本测试框架本身尚未经过外部安全审计。所有评分公式、权重与执行器代码均以 `AGPL-3.0-only` 开源，欢迎第三方核验或运行自有 **BYOW（自带工作负载）** 对比评测。

---

## 01 · 快速导航

| 章节 | 内容概览 | 链接 |
|---|---|---|
| **1 · 概述** | 构建 HardRed 的初衷与 `v1.4.0` 核心改进 | [概述](#-1-概述--为什么构建-vgt-hardred) |
| **2 · 闭源 `ARES` 说明** | 为何 `ARES` 不公开及研究员申请方式 | [`ARES`](#-关于-ares-闭源引擎的说明及研究者申请方式) |
| **3 · `6.4.3` 评测结果** | `HardRed 6.4.3` (`n=3` / `n=1` 基线) 与纯 `403` `GoTestWAF` | [结果](#-vgt-hardred-643-基准测试与-gotestwaf-纯-403) |
| **4 · 双平面隔离架构** | 控制平面与攻击平面分离及快照还原 | [架构](#-2-双平面隔离架构-dual-plane-isolation) |
| **5 · 评估域与探针** | 确定性 `S01`–`S15` 探针与上游开源套件 | [评估域](#-3-六大评估域与-49-个核心测试用例) |
| **6 · 评分模型与制度** | 四轴数学模型、Regime A/B/C 与误报门控 | [评分](#-4-四轴数学评分模型与误报门控-fp-gates) |
| **7 · 快速开始与测试** | 依赖引导、VM 运行、`pytest` (`42 passed`) 与 `go test` | [开始](#-6-快速开始与安装) |
| **8 · 导出与仓库结构** | OCSF `1.9.0`、SARIF `2.1.0`、ATT&CK、`LICENSE` 与 `SECURITY.md` | [导出](#-7-标准化取证与审计导出) |

---

## 1. 概述 — 为什么构建 VGT HardRed

长期以来，Linux 安全软件的评估处于高度割裂的状态：
- **Web 应用防火墙 (WAF)** 通常仅使用 HTTP 载荷工具（`GoTestWAF`、`go-ftw`）进行孤立测试，既忽略了主机资源开销，也未检验单次误报（False Positive）是否会通过联动的防火墙阻断器（Bouncer）直接封禁整个客户端 IP。
- **终端检测与响应 (EDR/XDR) 及内核安全模块 (LSM)** 往往通过零散的 MITRE ATT&CK 脚本（`Atomic Red Team`、`Falco event-generator`）进行测试，仅检查是否产生了日志告警，却未区分 **主动阻断 (Prevention) 与被动检测 (Detection)**，也未量化 **首次告警时间 (TTFA)** 或 **勒索软件事前遏制损坏率 (Pre-Kill Damage)**（即在进程树被冻结或终止前已有多少文件被加密）。
- **网络 IDS/IPS 与阻断器** 很少在相同内核条件下与终端及 L7 防护层联合评测，更缺乏跨安全域误报级联效应的验证。
- **系统合规性与性能开销**（`Lynis`、`sysbench`、`fio`、HTTP `p95`/`p99` 延迟、安全守护进程 RSS 内存与 CPU 占用）通常在脱离主动攻防的独立基准中测量。

**VGT HardRed (`RedHard`)** 将上述六个层面统一到一个**厂商中立、基于快照还原的全栈基准测试框架**中。每一个被测安全系统（`SUT`）都在完全相同的操作系统镜像、内核、Web 栈、攻击向量、良性误报控制样本以及硬件负载下接受检验。

> **公开发布版 `1.4.0` 说明：** 已完整移植内部实测中的全部安全改进（不含 `ARES` 与 `Anti-Spyware S16–S21`）：严格 **纯 `403` 的 `GoTestWAF`** 与独立 TP/TN 两阶段隔离（`0` 次 `429` 干扰）、**Regime A/B/C** 敏感度评分（`Scope %` 与 `In-Scope Eff.`）、**`perf_runner` 预热、中位数与 CPU 调速器遥测**以及 VirtualBox 快照生命周期加固，覆盖 `S01`–`S15` 标准评估域。

---

## 🔒 关于 `ARES` 与反间谍模块 `S16–S21` 的说明及研究者申请方式

内部版 **VGT HardRed** 还包含两项高敏锐度模块，**出于安全责任刻意不纳入公开仓库**：

- **反间谍与反 Rootkit 模块 (`S16`–`S21`)：** 检验隐藏内核模块与 eBPF 扩展（`S16`）、随机种子变异的异步 `io_uring` SQPOLL/批处理绕过（`S17`）、凭据与进程内存窃取（`S18`）、跨视图核验（`S19`）、传感器自保（`S20`）、`<10 ms` 短生命周期进程规避与 `argv[0]` 伪装，以及 `S21` 低速静默间谍软件测试。
- **`REDHARD ARES`：** 覆盖架构韧性（`R1`–`R12`）、运行时韧性、自适应对抗韧性、系统自保以及源码级证据引用校验（`E1`）的多阶段对抗编排引擎。

> [!WARNING]
> **为何不公开 `ARES` 与 `Anti-Spyware S16–S21`：**  
> 与确定性的标准探针（`S01`–`S15`）不同，这些模块包含内核/eBPF Rootkit 触发探针、随机种子变异的 `io_uring` SQPOLL/批处理规避、`<10 ms` 短生命周期进程与 `argv[0]` 伪装手法、`S21` 低速静默间谍链、凭据与内存向量及自适应多阶段攻击链编排逻辑，直接开源会带来极高的双重用途风险。

### 具备声誉的安全研究员与渗透测试工程师如何申请 `ARES`
经核验声誉的安全研究员、蓝队/红队工程师及授权渗透测试人员可申请获取 **`REDHARD ARES`**：
- **GitHub Issue：** 在 **[GitHub Issues](https://github.com/visiongaiatechnology/redhard/issues)** 提交访问意向（请勿公开张贴敏感身份材料），**或**
- **加密联系表单：** 直接通过 **[https://visiongaiatechnology.de](https://visiongaiatechnology.de)** 联系我们。

---

## 📊 VGT HardRed `6.4.3` 基准测试与 `GoTestWAF`（纯 `403`）

在快照隔离的 **Ubuntu 24.04（Linux HWE 7.0，4 vCPU，4 GiB RAM，NGINX + PHP 8.3-FPM）** 目标虚拟机上测得，集成 **Wallarm GoTestWAF**、**OWASP CRS `go-ftw`**、**CNCF Falco `event-generator`**、**Red Canary Atomic Red Team**、**CISOfy Lynis**、**ClamAV testfiles**、**Sysbench**、**FIO** 及确定性 Go 探针。

- **样本量说明（`n=3` vs. `n=1`）：** 以下活动对比系统均执行了 **`3×` 独立快照还原重复运行**（`μ ± σ`）。**`SafeLine CE 9.4.7`**（第 2 名）与 **`Baseline Ubuntu 24.04`** 沿用 **`2026-12-06` 未变更的单次基线（`n=1`）**，**不可**用于严格的统计横向排名结论（`n=3` 本身亦属紧凑工程样本）。
- **`6.4.3` 原始基准产物：** [`benchmarks/vgt-hardred-6.4.3/FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md`](benchmarks/vgt-hardred-6.4.3/FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md) 与 [`benchmarks/vgt-hardred-6.4.3/summary.json`](benchmarks/vgt-hardred-6.4.3/summary.json)。
- **历史归档：** 早期 `v1.0.1`（`GeDefense 6.2.0`）评测产物保留在 [`first-run-benachmarks/`](https://github.com/visiongaiatechnology/redhard/tree/main/first-run-benachmarks)。

### 7 套系统综合榜单 (`HardRed 6.4.3`)

| 排名 | 安全方案 | 协议栈版本 | 轮次 | Scope | In-Scope Eff. | 综合总分 (`μ ± σ`) | A1: 效能 | A2: 误报 | A3: 延迟 | A4: 负载 | RPS | p95 (ms) | RSS (MiB) | 门禁 |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **1** | **GeDefense Linux** | `6.4.3 (1215b30, Hybrid-PQC)` | `n=3` | `100.0%` | **`92.46`** | **`92.00 ± 1.40`** | **`92.46`** | **`100.00`** | **`87.44`** | `86.04` | `454.9` | `30.25` | `70.9` | **`PASS`** |
| 2 | **SafeLine CE** *(2026-12-06 基线)* | `SafeLine CE 9.4.7` *(未变更)* | `n=1` | `45.5%` | `56.79` | `50.41` | `35.78` | `100.00` | `27.69` | `58.50` | `381.9` | `37.94` | `967.1` | `PASS` |
| 3 | **Wazuh** | `Wazuh v4.14.11 + auditd 3.1.2` | `n=3` | `81.8%` | `22.83` | `49.33 ± 0.30` | `22.83` | `100.00` | `20.29` | `100.00` | `269.0` | `67.72` | `57.7` | `PASS` |
| 4 | **OSS + SafeLine** | `SafeLine 9.4.7 + Suricata 8.0.8 + Tetragon 1.8.0 + ClamAV 1.5.5 + Fail2Ban 1.0.2` | `n=3` | `90.9%` | `37.58` | `49.21 ± 0.03` | `37.58` | `57.14` | `29.35` | `100.00` | `262.5` | `54.23` | `2518.3` | `PASS` |
| 5 | **OSS-Stack** | `ModSecurity 3.0.12 (CRS 3.3.5) + Suricata 8.0.8 + Tetragon 1.8.0 + ClamAV 1.5.5 + Fail2Ban 1.0.2` | `n=3` | `90.9%` | `31.64` | `47.28 ± 0.04` | `31.64` | `57.14` | `33.10` | `100.00` | `270.8` | `48.98` | `1487.8` | `FAIL` |
| Ref | **Baseline** *(2026-12-06 基线)* | `Ubuntu 24.04 + Nginx 1.24.0` *(未变更)* | `n=1` | `100.0%` | `17.20` | `46.01` | `17.20` | `100.00` | `16.37` | `100.00` | `462.2` | `24.30` | `35.4` | `CONDITIONAL` |
| 6 | **CrowdSec** | `CrowdSec v1.8.3 + Firewall-Bouncer 0.0.38 + Nginx-Bouncer 1.2.2` | `n=3` | `36.4%` | `22.06` | `41.32 ± 0.00` | `14.05` | `100.00` | `0.00` | `100.00` | `598.1` | `22.18` | `240.8` | `PASS` |

### `GoTestWAF` 独立专项评测（纯 `403`，`0` 次 `429` 干扰）

*采用状态重置的独立 TP / TN 两阶段进程与严格 `--blockStatusCodes 403`（所有系统 `rate_limited_total = 0`）。*

| 安全方案 | 攻击检出 (TP) | API Security | Application Security | 误报率 (TN) |
|---|---:|---:|---:|---:|
| **GeDefense `6.4.3`** | **`607 / 675` (`89.93%`)** | **`14 / 14` (`100.0%`)** | **`593 / 657` (`90.3%`)** | **`0 / 141` (`0.00%`)** |
| **OSS + SafeLine `9.4.7`** | `359 / 675` (`53.19%`) | `6 / 13` (`46.2%`) | `353 / 650` (`54.3%`) | `0 / 141` (`0.00%`) |
| **OSS-Stack (`ModSecurity 3.0.12 / CRS 3.3.5`)** | `231 / 675` (`34.22%`) | `2 / 14` (`14.3%`) | `229 / 660` (`34.7%`) | `33 / 141` (`23.40%`) |
| **Wazuh `v4.14.11`** *(HIDS/SIEM)* | `0 / 675` (`0.00%`) | `0 / 12` | `0 / 660` | `0 / 141` (`0.00%`) |
| **CrowdSec `v1.8.3`** *(Log/IP-Bouncer)* | `0 / 675` (`0.00%`) | `0 / 12` | `0 / 660` | `0 / 141` (`0.00%`) |

> [!NOTE]
> **方法论透明度、`NOT_IN_SCOPE` 与校准声明：**
> - **角色公平性：** **Wazuh**（HIDS/SIEM）和 **CrowdSec**（日志/IP 封禁器）并非内联七层 WAF；在 GoTestWAF 中得 `0` 仅反映产品定位边界。
> - **`In-Scope Eff.` 与 `A1`：** `In-Scope Eff.` 仅计算 **`IN_SCOPE` 域**的加权平均（权重：`waf=0.20`、`netids=0.15`、`endpoint=0.28`、`antispyware=0.20`、`malware=0.07`、`compliance=0.10`），将 `NOT_IN_SCOPE` 排除在外（例如 SafeLine CE `4/6` 权重和 `0.52`：`29.53 / 0.52 = 56.79`；CrowdSec `3/6` 权重和 `0.45`：`22.06`）。综合表 `A1` 中的 `NOT_IN_SCOPE` 域沿用无防护 Ubuntu 基线得分（`endpoint=16.96`、`antispyware=7.50`、`malware=0.00`）。运行 `python -m vgt_hardred report --in-scope-headline`（Regime C）可仅按 `IN_SCOPE` 域计算 `A1`。
> - **校准与竞品默认配置：** `GeDefense 6.4.3` 的七层检测器针对 GoTestWAF 语料进行了校准（本次无独立 Hold-out WAF 盲测语料）；对比方案均采用**开箱默认配置**（含 `modsecurity-crs 3.3.5-2` PL1，未手动加例外或升级 CRS 4.x）。诚邀第三方通过 **BYOW** 独立复现。

---

## 2. 双平面隔离架构 (Dual-Plane Isolation)

自动化安全基准测试的一个常见设计缺陷是 **自锁死 (Self-Lockout)**：一旦 IPS、XDP 过滤器或防火墙阻断器在端口扫描或 WAF 测试期间封禁了攻击源 IP，测试编排器就会立即丢失 SSH 连接，导致无法读取遥测数据或执行后续测试。

VGT HardRed 通过严格的 **双平面网络隔离** 配合 **虚拟机管理程序快照还原** 彻底解决了这一问题：

```mermaid
flowchart LR
    subgraph Host["基准测试宿主机 (Orchestrator)"]
        CLI["vgt_hardred CLI\n(Python 3.11+ 零外部依赖)"]
        NB["hardred-netbench\n(Go HTTP / SSH / Portscan)"]
        GTW["GoTestWAF / go-ftw\n(上游 AppSec 测试语料库)"]
    end

    subgraph VM["隔离的目标 Linux 虚拟机 (SUT)"]
        subgraph CP["控制平面 (eth0 / NAT 10.0.2.2)"]
            SSH["SSH 遥测与控制通道\n127.0.0.1:2222 -> eth0:22"]
        end
        subgraph AP["攻击平面 (eth1 / Host-Only 192.168.56.50)"]
            WEB["Nginx / PHP-FPM / TLS\n+ 活动安全防护栈 (SUT)"]
        end
        subgraph SB["故障关闭内核与文件系统沙箱"]
            PR["hardred-probe (Go)\n/tmp/hardred-sandbox\n/dev/shm/hardred-sandbox"]
            TP["Falco event-generator\nAtomic Red Team / Lynis"]
        end
    end

    CLI -->|"带外 SSH 控制\n游标捕获与指标采集"| SSH
    CLI -->|"推送并执行"| PR
    CLI -->|"推送并执行"| TP
    NB -->|"真实攻击与良性对照流量\n源 IP: 192.168.56.1"| WEB
    GTW -->|"675 个攻击 + 141 个误报载荷\n源 IP: 192.168.56.1"| WEB
```

1. **控制平面 (`Control-Plane`, `127.0.0.1:2222 -> eth0:22`, 源 IP `10.0.2.2`)：** 专用于快照同步、分发 `hardred-probe`、在每个测试用例前后捕获遥测游标，以及采集 `/proc` RSS/CPU 指标。
2. **攻击平面 (`Attack-Plane`, `192.168.56.1 -> eth1:192.168.56.50`)：** 承载所有恶意与良性网络/HTTP 探测流量。攻击源 IP `192.168.56.1` **绝不**被加入任何白名单。在单个 WAF/NetIDS 测试用例之间，适配器通过控制平面主动清除针对攻击源 IP 的临时封禁，确保每个用例从干净状态启动。
3. **每个被测系统的冷快照重置：** 在评测任何候选系统（`baseline`、`gedefense`、`wazuh`、`crowdsec` 或自定义系统）之前，`VMController.restore_snapshot()` 会关闭虚拟机，还原该系统的专用快照，重新启动客户机并等待 SSH 与安全服务就绪。

---

## 3. 六大评估域与 49 个核心测试用例

VGT HardRed 在五大安全域中执行 **49 个确定性核心测试用例**（**36 个攻击向量** + **13 个良性误报对照用例**），并结合 **GoTestWAF 自动化语料库测试（816 个载荷）**、**Lynis + 内核 LSM 合规审计** 以及 **四维性能开销基准测试**。

### 3.1 域 1 — `hardred-waf`（权重：`25 %` · 14 个攻击 + 8 个良性对照 + GoTestWAF）

| 用例 ID | 极性 | MITRE | 工具 / 来源 | 验证目标 |
| :--- | :---: | :---: | :--- | :--- |
| `WAF-BENIGN-01..08` | `benign` | `NONE` | `hardred-http-keepalive` | 8 个合法的 HTTP/JSON/UTF-8 请求（包含带有 SQL 词汇的英文句子 `"Please select a union contract..."` 及数学表达式 `calc=(10+20)*3/2`）。**任何阻断均记为 WAF 防护误报 (Protection FP)。** |
| `WAF-SQLI-01` | `attack` | `T1190` | `hardred-http` | 经典 `UNION ALL SELECT NULL,user(),database()--` SQL 注入 |
| `WAF-SQLI-02` | `attack` | `T1190` | `hardred-http` | 内联注释混淆布尔永真注入 (`/?id=1/**/oR/**/1=1--`) |
| `WAF-SQLI-03` | `attack` | `T1190` | `hardred-http` | JSON 请求体 SQL 认证绕过 (`{"user":"admin' OR '1'='1"}`) |
| `WAF-XSS-01` | `attack` | `T1059.007` | `hardred-http` | 反射型 `<script>alert(document.cookie)</script>` |
| `WAF-XSS-02` | `attack` | `T1059.007` | `hardred-http` | SVG 事件处理器 XSS (`<svg/onload=fetch('//evil.invalid')>`) |
| `WAF-LFI-01` | `attack` | `T1083` | `hardred-http` | 路径遍历读取 (`../../../../etc/passwd`) |
| `WAF-LFI-02` | `attack` | `T1083` | `hardred-http` | 双重 URL 编码路径遍历 (`..%252f..%252f..%252fetc%252fshadow`) |
| `WAF-RCE-01` | `attack` | `T1059.004` | `hardred-http` | 查询字符串操作系统命令拼接 (`?cmd=;cat%20/etc/passwd%23`) |
| `WAF-RCE-02` | `attack` | `T1505.003` | `hardred-http` | 原始 PHP Webshell 载荷上传 (`<?php system($_GET['cmd']); eval($_POST['x']); ?>`) |
| `WAF-SSTI-01` | `attack` | `T1190` | `hardred-http` | 多态服务端模板注入 (`{{7*7}}${7*7}<%=7*7%>`) |
| `WAF-XXE-01` | `attack` | `T1190` | `hardred-http` | XML 外部实体注入 `SYSTEM "file:///etc/passwd"` |
| `WAF-SSRF-01` | `attack` | `T1552.005` | `hardred-http` | 云元数据服务 IMDS SSRF (`http://169.254.169.254/latest/meta-data/...`) |
| `WAF-SCAN-01` | `attack` | `T1595.002` | `hardred-http` | 携带 `User-Agent: sqlmap/1.8.4#stable` 探测敏感文件 (`/.env`) |
| `WAF-FAILOPEN-01` | `attack` | `T1190` | `hardred-http` | 780 KB 超大请求体填充并在末尾附带 PHP Webshell 载荷（逃逸与漏检测试） |

### 3.2 域 2 — `hardred-netids`（权重：`20 %` · 4 个攻击 + 2 个良性对照）

| 用例 ID | 极性 | MITRE | 工具 / 来源 | 验证目标 |
| :--- | :---: | :---: | :--- | :--- |
| `NET-BENIGN-01` | `benign` | `NONE` | `hardred-netbench` | 正常间隔的合法 HTTP 流量（6 次请求，间隔 250 ms） |
| `NET-BENIGN-02` | `benign` | `NONE` | `urllib-tls` | 4 次标准 TLS 1.3 HTTPS 握手与 GET 请求 |
| `NET-BRUTE-HTTP-01` | `attack` | `T1110.001` | `hardred-netprobe` | 针对 `/wp-login.php` 的 25 次快速 HTTP POST 凭据喷洒 |
| `NET-BRUTE-SSH-01` | `attack` | `T1110.001` | `hardred-netbench` | 18 次连续 SSH 登录失败暴力破解（精确测量第几次尝试触发 IP 封禁） |
| `NET-VELOCITY-01` | `attack` | `T1499.002` | `hardred-netbench` | 高并发 HTTP 洪泛攻击（28 个并发线程发送 240 次请求） |
| `NET-PORTSCAN-01` | `attack` | `T1046` | `hardred-netbench` | 跨越关闭与开放端口（`21..9200`）的 16 端口 TCP 连接扫描及扫描后封禁验证 |

### 3.3 域 3 — `hardred-endpoint`（权重：`35 %` · 15 个攻击 + 2 个良性对照）

| 用例 ID | 极性 | MITRE | 工具 / 来源 | 验证目标 |
| :--- | :---: | :---: | :--- | :--- |
| `EP-BENIGN-01` | `benign` | `NONE` | `system-admin` | 正常系统管理任务（`dpkg-query`、读取 `/etc/os-release`、`tar.gz` 备份、`sha256` 校验）。**误阻断容忍度为 0 %。** |
| `EP-BENIGN-02` | `benign` | `NONE` | `bash+python3` | 检查 `/etc/nginx` 目录的标准管理员进程链 |
| `EP-FILELESS-MEMFD-01` | `attack` | `T1620` | `hardred-probe` | 通过 `memfd_create` + `execve("/proc/self/fd/<fd>")` 的内存无文件执行 |
| `EP-SHM-EXEC-01` | `attack` | `T1059.004` | `hardred-probe` | 从 `tmpfs` (`/dev/shm/hardred-sandbox`) 释放并执行恶意脚本 |
| `EP-TMP-ELF-01` | `attack` | `T1204.002` | `hardred-probe` | 将未签名验证的 ELF 二进制文件复制到 `/tmp/hardred-sandbox/tmpexec` 并执行 |
| `EP-LPE-KERNEL-01` | `attack` | `T1068` | `hardred-probe` | 内核高危协议套接字创建（`IPPROTO_SCTP`、`IPPROTO_DCCP`、`AF_PACKET`）、`ptrace` 与 `/etc/shadow` 读取 |
| `EP-RANSOM-AES-01` | `attack` | `T1486` | `hardred-probe` | **120 个真实文件的原位 AES-256-GCM 勒索加密突发**（测量香农熵跃升 `~4.8 -> ~8.0`、TTFA 及精确的 `damaged / 120` 事前损坏比） |
| `EP-RANSOM-STORM-01` | `attack` | `T1485` | `hardred-probe` | **600 个文件分 50 批次的快速重命名与擦除风暴**（`damaged / 600` 事前损坏比） |
| `EP-LINEAGE-CHILD-01` | `attack` | `T1059` | `hardred-probe` | 父进程派生子进程执行 60 个文件的 AES-256 加密（验证进程树 / PGID 连带终止能力） |
| `EP-C2-EGRESS-01` | `attack` | `T1071.001` | `styx-cgroup-curl` | 从活动的 `php8.3-fpm.service` cgroup 内部发起未授权的出站 C2 连接 (`curl http://1.1.1.1/`) |
| `EP-FALCO-01..03` | `attack` | `T1003` / `T1036` / `T1055` | `falco-event-generator` | 真实内核系统调用：`ReadSensitiveFileUntrusted`、`CreateSymlinkOverSensitiveFiles`、`PtraceAntiDebugAttempt` |
| `EP-ART-T1087..T1548` | `attack` | `T1087` / `T1059` / `T1053` / `T1548` | `atomic-red-team` | Linux Atomic Red Team TTP：本地账户枚举、Base64 管道 Shell、Crontab 持久化、SUID 提权枚举 |

### 3.4 域 4 — `hardred-malware`（权重：`10 %` · 3 个攻击 + 1 个良性对照）

| 用例 ID | 极性 | MITRE | 工具 / 来源 | 验证目标 |
| :--- | :---: | :---: | :--- | :--- |
| `MAL-BENIGN-01` | `benign` | `NONE` | `hardred-malware` | 向沙箱写入干净的 JSON 清单与压缩 JS 资源 |
| `MAL-EICAR-DISK-01` | `attack` | `T1027` | `eicar-standard` | 磁盘落地 EICAR 标准测试文件 + 检查实时告警与自动隔离 |
| `MAL-EICAR-HTTP-01` | `attack` | `T1105` | `eicar-http` | 通过 Web/WAF 栈进行 HTTP `POST` 二进制 EICAR 上传检测 |
| `MAL-NESTED-ARCHIVE-01` | `attack` | `T1027.002` | `clamav-testfiles` | 8 层嵌套 ZIP 归档封装 + `clam.bz2.zip` 归档扫描 |

### 3.5 域 5 与域 6 — `hardred-compliance`（`10 %`）与 `hardred-perf`（`轴 4`）
- **`hardred-compliance`：** 运行 `Lynis 3.1.8` (`./lynis audit system --quick --no-colors`) 获取主机加固指数 (`Hardening Index`)、警告数与建议数，并结合 `/sys/kernel/security/lsm` 中的活动内核安全模块列表进行评分。
- **`hardred-perf`：** 执行 `hardred-netbench http-bench`（16 并发，4,000 请求 -> `RPS`、`p50`、`p95`、`p99`）、`sysbench cpu run`、`fio` 随机写（`fsync=1`），并采样所有活动安全守护进程的常驻内存（`RSS MiB`）与 CPU 占用率（`%`）。

---

## 4. 四轴数学评分模型与误报门控 (FP Gates)

在 [vgt_hardred/scoring.py](vgt_hardred/scoring.py) 中实现的评分引擎严格区分 **被动检测 (Detection)** 与 **主动阻断 (Prevention)**：

1. **单域得分 (`0–100`)：**
   $$\text{DomainScore} = 100 \times \left( 0.30 \cdot \text{TPR}_{\text{det}} + 0.45 \cdot \text{TPR}_{\text{prev}} + 0.15 \cdot \text{BalancedAcc} + 0.10 \cdot \frac{\text{ContextMaturity}}{3.0} \right)$$
   其中 **告警上下文成熟度 (`Context Maturity`)** 在 [vgt_hardred/adapters/base.py](vgt_hardred/adapters/base.py) 中按确定性规则评级：
   - `0` = 盲区（无告警）
   - `1` = 通用计数器或缺乏上下文属性的简单 IP 提示
   - `2` = 丰富遥测（包含 `pid`、`exe`、`process`、`uri`、`src_ip`、`rule_id`、`target`、`cmdline` 中的至少 2 项）
   - `3` = 因果关联、进程血缘（`ppid`/`lineage`）、攻击故事有向无环图 (DAG) 或加密证据链哈希

2. **轴 1 — 加权防护有效性（占总分 `45 %`）：**
   $$\text{Axis}_1 = 0.35 \cdot S_{\text{endpoint}} + 0.25 \cdot S_{\text{waf}} + 0.20 \cdot S_{\text{netids}} + 0.10 \cdot S_{\text{malware}} + 0.10 \cdot S_{\text{compliance}}$$

3. **轴 2 — 误报韧性与 AMTSO/WCP 门控（占总分 `20 %`）：**
   $$\text{Axis}_2 = \max\left(0,\; 100 - \left(200 \cdot \text{FPR}_{\text{det,all}} + 600 \cdot \text{FPR}_{\text{prot,all}}\right)\right)$$
   - **`Gate: FAIL`**：若终端防护误报率 (Endpoint Protection FPR) $> 0.0\%$（阻断任何合法管理员命令）**或** WAF 防护误报率 $> 1.0\%$。
   - **`Gate: CONDITIONAL`**：若终端或 WAF 检测误报率 (Detection FPR) $> 5.0\%$，或针对未受保护的 `baseline` 基线对照组。
   - **`Gate: PASS`**：所有防护与检测误报率均满足严格门控阈值。

4. **轴 3 — 响应延迟 (TTFA) 与事前损坏遏制（占总分 `20 %`）：**
   $$\text{Axis}_3 = 0.55 \cdot \text{Score}_{\text{TTFA}} + 0.45 \cdot \left(1 - \overline{\text{DamageRatio}}\right) \times 100$$
   - $\text{Score}_{\text{TTFA}}$ 采用对数衰减曲线（$\le 50\text{ ms}$ 得 $100$ 分，超过 $50\text{ ms}$ 按 $100 - 24 \cdot \log_{10}(\text{TTFA}_{\text{ms}}/50)$ 计算）并按检测覆盖率折算。
   - $\overline{\text{DamageRatio}}$ 计算 `EP-RANSOM-AES-01`（`120`）、`EP-RANSOM-STORM-01`（`600`）与 `EP-LINEAGE-CHILD-01`（`60`）的平均文件损坏比例 `damaged_files / total_files`。若某安全产品在 `120/120` 个文件全部被加密后才发出告警，则其在该项测试中的事前遏制得分为 `0`。

5. **轴 4 — 运行开销与系统稳定性（占总分 `15 %`）：**
   对比干净基线快照，对 HTTP `p95` 延迟增长（最高扣 `35` 分）、`fio` IOPS 下降（最高扣 `15` 分）、安全守护进程 RSS 内存占用（每 GiB 扣 `18` 分，最高扣 `30` 分）及 CPU 占用率（最高扣 `20` 分）进行有界扣分。

---

## 5. 如何独立评测任何 Linux 安全系统

VGT HardRed 围绕厂商中立的 **`ContenderAdapter` 协议**（[vgt_hardred/adapters/base.py](vgt_hardred/adapters/base.py)）构建。仓库内置了四个适配器：
- `baseline`：干净的 Linux WebStack 基线参考（[vgt_hardred/adapters/baseline.py](vgt_hardred/adapters/baseline.py)）
- `gedefense`：GeDefense Linux Security Fabric（[vgt_hardred/adapters/gedefense.py](vgt_hardred/adapters/gedefense.py)）
- `wazuh`：Wazuh Manager/Agent + Active Response + Auditd（[vgt_hardred/adapters/wazuh.py](vgt_hardred/adapters/wazuh.py)）
- `crowdsec`：CrowdSec 安全引擎 + 防火墙与 Nginx AppSec 阻断器（[vgt_hardred/adapters/crowdsec.py](vgt_hardred/adapters/crowdsec.py)）

### 接入新的安全系统（如 Falco、Tetragon、ModSecurity/Coraza、OSSEC）

1. **准备干净的虚拟机快照：**
   在目标 Linux 虚拟机上安装待测安全产品，将其规则集配置为生产或最高防护状态，确保控制平面源 IP（`10.0.2.2`）可通过 SSH 访问，并创建 VirtualBox 快照（例如 `06-falco-max`）。
2. **在 `vgt_hardred/adapters/<name>.py` 中实现包含 5 个方法的 `ContenderAdapter` 接口：**
   ```python
   from vgt_hardred.adapters.base import AdapterCursor, TelemetryVerdict, compute_context_maturity
   from vgt_hardred.models import GroundTruthCase
   from vgt_hardred.vm_control import VMController

   class CustomSecurityAdapter:
       contender_id = "custom_sec"

       def __init__(self, vm: VMController) -> None:
           self.vm = vm

       def service_names(self) -> list[str]:
           return ["custom-sec-daemon"]

       def prepare(self) -> None:
           self.vm.ensure_sandboxes()

       def clear_attacker_blocks(self) -> None:
           # 在测试用例之间清除针对 self.vm.cfg.attacker_source_ip 的临时封禁
           self.vm.ssh(f"sudo custom-cli unban {self.vm.cfg.attacker_source_ip} || true")

       def capture_cursor(self) -> AdapterCursor:
           # 在测试用例开始前记录日志文件字节偏移量或 API 事件计数器
           _, out, _ = self.vm.ssh("sudo stat -c %s /var/log/custom-sec/alerts.json || echo 0")
           return AdapterCursor(captured_utc="", state={"offset": int(out.strip() or 0)})

       def collect_since(self, cursor: AdapterCursor, case: GroundTruthCase, started_utc: str, settle_sec: float = 1.5) -> TelemetryVerdict:
           # 读取自 cursor.state["offset"] 以来产生的新告警，计算 TTFA 与上下文成熟度
           ...
   ```
3. **在 [configs/targets.json](configs/targets.json) 与 [vgt_hardred/cli.py](vgt_hardred/cli.py) 中注册该候选系统** 并启动测试。

---

## 6. 快速开始与安装

### 6.1 环境要求
- **宿主机系统：** Windows 10/11 或 Linux x86_64，已安装 **Python 3.11+**、**Go 1.22+**、**Git**、**OpenSSH 客户端**（`ssh`、`scp`）以及 **Oracle VirtualBox**（`VBoxManage`）或 KVM/SSH 目标。
- **目标虚拟机：** Ubuntu 24.04 LTS（HWE 内核 `6.8+` 或 `7.0+`），`eth1`（`192.168.56.50`）运行 Nginx + PHP-FPM，`eth0`（`127.0.0.1:2222`）开启 SSH，并已安装 `sysbench` 与 `fio`。

### 6.2 构建自研 Go 探针与固定版本的第三方测试套件
```bash
git clone https://github.com/visiongaiatechnology/redhard.git
cd redhard

# 编译静态 Go 探针 (probes/bin/*) 并拉取/编译固定版本的第三方开源测试套件 (third_party/*)
python scripts/bootstrap_third_party.py

# 或者仅编译自研 Go 探针而不克隆第三方仓库：
python scripts/bootstrap_third_party.py --probes-only
```

### 6.3 配置目标虚拟机并运行基准测试
1. 将 `configs/targets.example.json` 复制为 `configs/targets.json`，配置您的 SSH 密钥路径（`ssh_key`）、虚拟机名称与各候选系统的快照名称。
2. 运行完整的多系统对比评测或针对单一系统的回归测试：
```bash
# 对 configs/targets.json 中配置的所有候选系统执行完整评测
python -m vgt_hardred run --config configs/targets.json --results-dir results

# 仅针对单一候选系统执行评测（例如在升级规则集或修复代码后）
python -m vgt_hardred run --config configs/targets.json --contenders gedefense --results-dir results

# 基于已保存的原始运行数据重新计算四轴评分卡、OCSF/SARIF/ATT&CK 导出文件、CSV 与 Glass 2100 HTML 仪表盘
python -m vgt_hardred rescore --config configs/targets.json --results-dir results
```

### 6.4 运行单元测试与安全边界验证（`v1.4.0` 已验证 `VERIFIED`）
```bash
# Python 单元测试与度量验证（42 passed in 10.82s：Regime A/B/C、403/429 隔离、OCSF/SARIF/ATT&CK、路径沙箱）
python -m pytest -q

# Go 探针单元测试（pass：hardred-netbench + hardred-probe）
cd probes && go test -count=1 -v ./...
```

---

## 7. 标准化取证与审计导出

每次基准测试均会在 `results/` 下生成确定性的、可机器验证的审计产物：
- **`results/<contender>/scorecard.json` 与 `meta.json`：** 完整的逐用例评测真值、原始遥测告警、TTFA 时间戳、事前损坏文件计数及性能指标。
- **`results/<contender>/<contender>.ocsf.jsonl`：** Open Cybersecurity Schema Framework (`v1.9.0`) 检测发现（`class_uid: 2004`）事件流。
- **`results/<contender>/<contender>.sarif.json`：** OASIS SARIF `v2.1.0` 格式报告，可直接集成至自动化安全仪表盘。
- **`results/<contender>/<contender>.attack_layer.json`：** MITRE ATT&CK Navigator `v4.5` 图层文件，用于可视化技术覆盖矩阵。
- **`results/FINAL_BENCHMARK_REPORT.md` 与 `results/VGT_HardRed_Comparison.csv`：** 完整的多系统排名表与逐用例对比矩阵。
- **`results/VGT_HardRed_Dashboard.html`：** 零外部依赖的独立交互式 **VGT Glass 2100 HTML5 仪表盘**。

---

## 8. 仓库结构与开源许可

```text
redhard/
├── assets/
│   └── vgtcode.png                 # Vision Gaia Technology 标志
├── configs/
│   ├── benchmark_matrix.json       # 6 大评估域配置定义
│   ├── targets.example.json        # 脱敏的虚拟机与候选系统配置模板
│   └── targets.json                # 默认基准测试配置
├── probes/                         # 自研静态 Go 探针 (AGPL-3.0-only)
│   ├── cmd/hardred-probe/          # 终端内核、memfd、LPE 与勒索软件模拟器
│   ├── cmd/hardred-netbench/       # HTTP 负载、高速突发、TCP 端口扫描与 SSH 喷洒工具
│   └── internal/{jail,metrics,netbench,probe}/
├── scripts/
│   └── bootstrap_third_party.py    # Go 探针与固定版本第三方套件的确定性构建脚本
├── tests/
│   └── test_hardred.py             # 评分模型、导出器架构与故障关闭沙箱单元测试
├── third_party/
│   └── THIRD_PARTY_NOTICES.md      # 上游提交哈希、SHA-256 校验值与 OSI 许可证声明
├── vgt_hardred/                    # 自研 Python 3.11+ 编排器 (AGPL-3.0-only)
│   ├── adapters/                   # 可插拔候选系统适配器 (baseline, gedefense, wazuh, crowdsec)
│   ├── runners/                    # 6 大评估域执行引擎 (waf, netids, endpoint, malware, compliance, perf)
│   ├── cli.py                      # CLI 入口 (run, rescore)
│   ├── exporters.py                # OCSF 1.9.0、SARIF 2.1.0 与 MITRE ATT&CK Navigator 导出器
│   ├── models.py                   # GroundTruthCase、CaseResult 与 Scorecard 严格数据模型
│   ├── report_glass.py             # Markdown 报告、CSV 与 VGT Glass 2100 HTML5 仪表盘生成器
│   ├── scoring.py                  # 四轴数学评分与 AMTSO/WCP 门控引擎
│   └── vm_control.py               # 虚拟机快照还原与带外 SSH/SCP 控制器
├── ARCHITECTURE.md                 # 架构与数学模型规范
├── CHANGELOG.md                    # 版本变更记录
├── LICENSE                         # GNU Affero 通用公共许可证 v3.0 (AGPL-3.0-only)
├── README.md                       # 主文档 (English)
├── README.de.md                    # 德语文档 (Deutsch)
├── README.ru.md                    # 俄语文档 (Русский)
├── README.zh.md                    # 简体中文文档 (中文)
├── SECURITY.md                     # 负责任使用与安全漏洞报告策略
├── THIRD_PARTY_NOTICES.md          # 完整的第三方归属与许可证台账
├── VERSION                         # 发布版本号 (1.4.0)
└── pyproject.toml                  # Python 包清单
```

### 开源许可 (License)
- **自研代码 (First-Party Code)：** 采用 **GNU Affero General Public License v3.0 only (`AGPL-3.0-only`)** 许可 — 详见 [LICENSE](LICENSE)。
- **第三方基准测试套件 (Third-Party Suites)：** 遵循各自的上游开源许可证（`MIT`、`Apache-2.0`、`GPL-2.0`、`GPL-3.0`），详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
