<div align="center">

<img src="assets/hero-banner.jpg" alt="ProtonVPN-CLI-Windows Hero Banner" width="840" />

# 🛡️ ProtonVPN-CLI-Windows
### Native Rust Command-Line Client for Proton VPN on Windows

[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078d4?style=flat-square)](#quickstart)
[![Language](https://img.shields.io/badge/Built%20With-Rust-f97316?style=flat-square)](#quickstart)
[![Protocol](https://img.shields.io/badge/Protocol-WireGuard%20%E2%80%A2%20Local%20Agent-a78bfa?style=flat-square)](#features)
[![Tests](https://img.shields.io/badge/Tests-7%2F7%20Passing-2ea44f?style=flat-square)](#verification)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-yellow.svg?style=flat-square)](#license)

<p align="center">
  <b>A 1:1 Rust port of the official Linux Proton VPN CLI built natively for Windows.</b><br>
  Pure-Rust SRP-6a authentication, Windows Credential Manager storage, native WireGuard tunnel service, Local Agent mTLS, and GUI tunnel awareness.
</p>

[Features](#-features) • [Quickstart](#-quickstart) • [Commands](#-commands) • [Project Structure](#-project-structure) • [Verification](#-verification) • [License](#-license)

</div>

---

## ✨ Features

- **1:1 Linux CLI Parity (`protoncli`)**: Mirrors the official `ProtonVPN/proton-vpn-cli` command set, flags (`--country`, `--city`, `--p2p`, `-sc`/`--securecore`, `--tor`, `--random`), tables, and tier-aware settings.
- **Pure-Rust Proton Auth & Crypto**: Implements Proton SRP-6a (`PMHash` + `bcrypt`), RFC-4880 Ed25519 PGP clearsigned modulus verification, Browser Human Verification, 2FA (TOTP / recovery codes), and Ed25519 → X25519 key derivation — with secrets persisted in **Windows Credential Manager**.
- **Native Windows WireGuard Service**: Uses `wireguard.exe /installtunnelservice` when installed, or automatically runs a native Windows SCM service (`WireGuardTunnel$ProtonCLI`) backed by `tunnel.dll` (auto-detected next to `protoncli.exe` or from an existing Proton VPN / WireGuard installation).
- **Local Agent mTLS & Standard Kill Switch**: Connects to Proton's Local Agent (`10.2.0.1:65432`) over mTLS with Proton's embedded Root/Intermediate CA to apply NetShield, VPN Accelerator (Split TCP), Moderate NAT, and Port Forwarding — paired with a dedicated Windows Defender Firewall rule group (`ProtonCLI_KillSwitch`).
- **Desktop GUI Awareness (GUI → CLI)**: Detects active tunnels from the official Proton VPN Windows desktop app (`ProTUN`, `ProtonVPN WireGuard`, `ProtonVPN`) via `GetAdaptersAddresses`, enriches `protoncli status` with live exit IP / server lookup, and warns before creating conflicting routes.

---

## 🚀 Quickstart

### Prerequisites
- [Rust toolchain](https://rustup.rs/) (`cargo`) on Windows 10/11
- [WireGuard for Windows](https://www.wireguard.com/install/) **or** an existing Proton VPN Windows installation (for `tunnel.dll` / `wireguard.dll`)

### Clone & Build
```powershell
git clone https://github.com/LabV3/ProtonVPN-CLI-Windows.git
cd ProtonVPN-CLI-Windows
.\build.bat
```

`build.bat` compiles the optimized release binary to `build\protoncli.exe` and automatically installs a copy to `%USERPROFILE%\.cargo\bin\protoncli.exe` so `protoncli` is immediately available in your `PATH`.

### First Connection
```powershell
# Sign in (works in a normal terminal)
protoncli signin you@proton.me

# Connect / Disconnect (run PowerShell as Administrator)
protoncli connect --country DE
protoncli status
protoncli disconnect
```

---

## ⌨️ Commands

| Command | Description |
| :--- | :--- |
| `protoncli signin <USERNAME> [--totp]` | Sign in via SRP-6a (supports Browser Human Verification & 2FA) |
| `protoncli signout` | Disconnect if active, revoke session, and clear local credentials |
| `protoncli info` | Display the signed-in Proton account |
| `protoncli connect [SERVER_NAME]` | Connect to fastest server, specific server (`DE#12`), `--country`, `--city`, `--p2p`, `-sc`/`--securecore`, `--tor`, or `--random` |
| `protoncli disconnect` | Tear down the active `protoncli` WireGuard tunnel and remove kill switch rules |
| `protoncli reconnect [-s\|-i]` | Reconnect in the same country (default), `-s`/`--same-server` (same server, new IP), or `-i`/`--same-ip` (exact same IP) |
| `protoncli status` | Show live connection status (including active Proton VPN desktop GUI tunnels) |
| `protoncli servers` | Print link to the full Proton VPN server directory |
| `protoncli countries list` | List all countries with available Proton VPN servers |
| `protoncli cities list <COUNTRY>` | List cities and supported features (`P2P`, `Secure Core`, `Tor`) in a country |
| `protoncli config list` | Display all current settings and subscription tier availability |
| `protoncli config set <setting> <value>` | Update a setting (paid features push live to Local Agent when connected) |

<details>
<summary><b>All <code>protoncli config set</code> Options & Windows Notes</b></summary>

```powershell
protoncli config set netshield <off|malware-only|malware-ads-trackers>
protoncli config set kill-switch <off|standard>
protoncli config set port-forwarding <off|on>
protoncli config set custom-dns <off|on> [--dns 1.1.1.1,8.8.8.8]
protoncli config set vpn-accelerator <off|on>
protoncli config set moderate-nat <off|on>
protoncli config set ipv6 <off|on>
protoncli config set anonymous-crash-reports <off|on>
```

- **Administrator Privileges**: `protoncli connect` and `protoncli disconnect` require an elevated terminal (Run as Administrator) to manage the Windows WireGuard service and Firewall Kill Switch rules. All account, listing, config, and `status` commands run without elevation.
- **Storage Locations**:
  - Secrets (`UID`, tokens, Ed25519 private key): **Windows Credential Manager** (`ProtonCLI`)
  - Settings & cache: `%LOCALAPPDATA%\Proton\VPN-CLI\`
  - Temporary tunnel config (SYSTEM + Administrators ACL only): `%ProgramData%\ProtonCLI\ProtonCLI.conf`

</details>

---

## 📁 Project Structure

```text
ProtonVPN-CLI-Windows/
├── build.bat                 # Release build script -> build\protoncli.exe + PATH install
├── Cargo.toml                # Crate manifest (bin: protoncli)
├── assets/
│   └── hero-banner.jpg       # 2K Liquid Glass hero banner (2720 × 1530)
└── src/
    ├── main.rs               # Entry point, CLI bootstrap, hidden SCM service dispatch
    ├── cli.rs                # 1:1 Clap command & flag definitions
    ├── controller.rs         # Core session, server selection, connect/disconnect orchestration
    ├── api/                  # Async Proton REST API client & server/location models
    ├── crypto/               # Pure-Rust SRP-6a, RFC-4880 Ed25519 PGP verifier, Ed25519->X25519 keys
    ├── local_agent/          # Proton Local Agent mTLS client (10.2.0.1:65432)
    ├── storage/              # Windows Credential Manager store, settings & cache state
    ├── tunnel/               # Windows WireGuard SCM/tunnel.dll service, Firewall Kill Switch, GUI detector
    └── commands/             # account, server, location, and config command handlers
```

---

## ✅ Verification

```powershell
cargo test
```

- **7 / 7 tests passing** with **0 compiler warnings**:
  - Byte-for-byte **SRP-6a** golden vector verified against `ProtonVPN/python-proton-core` (`A`, `M`, and `ServerProof`)
  - **RFC-4880 Ed25519 PGP clearsign** verification against a live `vpn-api.proton.me/auth/info` modulus (plus tamper-rejection test)
  - **Ed25519 → X25519** key derivation and PKCS#8 PEM compatibility with `rustls`
  - `tabulate(tablefmt="simple")` table formatting tests

---

## 📜 License

GPL-3.0-or-later — Maintained by [LabV3](https://github.com/LabV3).
