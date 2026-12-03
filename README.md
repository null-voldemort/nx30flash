<div align="center">

# 🛰️ nx30flash
### **Probe. Verify. Upgrade.**

[![Python](https://img.shields.io/badge/Python-3.9+-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Protocol](https://img.shields.io/badge/Protocol-SSH%20%7C%20Telnet-6C63FF)](#supported-protocols)
[![License](https://img.shields.io/badge/License-MIT-22C55E)](#license)
[![Platform](https://img.shields.io/badge/Platform-H3C_NX30-EC4899)](https://github.com/null-voldemort/nx30flash)

**A focused toolkit for probing and upgrading H3C NX30 routers — from a single device to a controlled deployment.**

[Installation](#-installation) ·
[Quick start](#-quick-start) ·
[Configuration](#-configuration) ·
[Usage](#-usage) ·
[Upgrade flow](#-upgrade-flow)

</div>

---

## ✨ What it does

<table>
<tr>
<td width="33%" valign="top">

### 🔍 Probe
Inspect router details and firmware images before making changes.

</td>
<td width="33%" valign="top">

### 🧪 Preflight
Validate an upgrade against a host list without flashing devices.

</td>
<td width="33%" valign="top">

### 🚀 Upgrade
Connect, download, verify, flash, reboot, and confirm the active slot.

</td>
</tr>
</table>

> The first router acts as a canary. If it fails, deployment stops automatically unless `--keep-going` is enabled.

---

## 📦 Installation

```bash
git clone https://github.com/null-voldemort/nx30flash.git
cd nx30flash
pip install .
```

> **Python 3.9+** is required.

### SSH support

```bash
pip install ".[ssh]"
```

### Development environment

```bash
pip install -e ".[ssh,dev]"
ruff check .
pytest
```

---

## ⚙️ Configuration

Create your local configuration:

```bash
cp .env.example .env
```

nx30flash asks for any required value that was left empty.

| Variable | Description | Default |
|:---|:---|:---|
| `H3C_SSH_USER` | Router username | Asked when needed |
| `H3C_SSH_PASS` | Router password | Asked when needed |
| `H3C_SSH_PORT` | Router shell port | `99` |
| `H3C_SSH_PROTO` | `auto`, `ssh`, or `telnet` | `auto` |
| `H3C_IMAGE` | Firmware image, local path, or URL | None |
| `H3C_URL` | URL supplied to routers for downloading | Local PC serves the file |

Place firmware files here:

```text
firmware/
```

---

## ⚡ Quick start

### Open the interactive menu

```bash
nx30flash
```

### Analyze a firmware image

```bash
nx30flash probe --image firmware/NX30.bin
```

### Probe a router

```bash
nx30flash probe --host 10.0.0.1
```

> Router probes are read-only.

### Run an upgrade preflight

```bash
nx30flash upgrade \
  --image firmware/NX30.bin \
  --hosts-file hosts.txt
```

### Flash the routers

```bash
nx30flash upgrade \
  --image firmware/NX30.bin \
  --hosts-file hosts.txt \
  --go \
  --yes
```

Use `--yes` to skip the final confirmation prompt.

---

## 🧭 Usage

<details>
<details open>
<summary><strong>Probe options</strong></summary>

```bash
nx30flash probe -h
```

</details>

<details>
<summary><strong>Upgrade options</strong></summary>

```bash
nx30flash upgrade -h
```

</details>

---

## 🔄 Upgrade flow

```mermaid
flowchart LR
    A[Connect] --> B[Preflight]
    B --> C[Download]
    C --> D[Verify]
    D --> E[Start Flash]
    E --> F[Go Down]
    F --> G[Flash & Boot]
    G --> H[Check Slot]

    style A fill:#ede9fe,stroke:#7c3aed,color:#3b0764
    style B fill:#dbeafe,stroke:#2563eb,color:#1e3a8a
    style C fill:#cffafe,stroke:#0891b2,color:#164e63
    style D fill:#ccfbf1,stroke:#0d9488,color:#134e4a
    style E fill:#dcfce7,stroke:#16a34a,color:#14532d
    style F fill:#fef9c3,stroke:#ca8a04,color:#713f12
    style G fill:#ffedd5,stroke:#ea580c,color:#7c2d12
    style H fill:#ffe4e6,stroke:#e11d48,color:#881337
```

| Stage | Purpose |
|:---|:---|
| **Connect** | Establish a Telnet or SSH session |
| **Preflight** | Validate the upgrade plan |
| **Download** | Transfer the image to the router |
| **Verify** | Confirm the downloaded firmware |
| **Start flash** | Begin the flash process |
| **Go down** | Gracefully stop router services |
| **Flash and boot** | Install firmware and reboot |
| **Check slot** | Confirm the resulting active slot |

---

## 📊 Deployment behavior

<div align="center">

| Scenario | Behavior |
|:---|:---|
| 🟢 Preflight passes | Upgrade can proceed |
| 🟡 Canary succeeds | Remaining routers continue |
| 🔴 Canary fails | Deployment stops |
| 🔵 `--keep-going` | Failures do not stop later routers |
| 🟣 Already upgraded | Recorded in `upgrade_state.json` |

</div>

The first router is always treated as a canary.

---

## 🗂️ Generated files

| File or directory | Purpose |
|:---|:---|
| `upgrade_results_*.csv` | Per-router upgrade results |
| `logs/` | Command traces for each run |
| `probe_<host>_*.txt` | Saved router probe reports |
| `upgrade_state.json` | Tracks routers already upgraded per image |
| `firmware/` | Suggested location for firmware images |

---

## 🛡️ Supported protocols

| Protocol | Status | Requirement |
|:---|:---:|:---|
| SSH | ✅ | `pip install ".[ssh]"` |
| Telnet | ✅ | Built-in |
| Auto detect | ✅ | `H3C_SSH_PROTO=auto` |

---

## 📄 License

<div align="center">

Licensed under the [MIT License](LICENSE).

**Built for controlled H3C NX30 firmware deployments.**

</div>
