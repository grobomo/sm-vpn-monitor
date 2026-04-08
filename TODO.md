# sm-vpn-monitor — TODO

Standalone VPN monitoring crate extracted from system-monitor.
Detects VPN clients, checks tunnel status, verifies connectivity.

## Setup
- [ ] T001: Initial crate — Cargo.toml, lib.rs, main.rs, publish.json, gitignore
- [ ] T002: Extract vpn_monitor.rs from system-monitor as lib.rs
- [ ] T003: Standalone CLI binary (sm-vpn-monitor, --json flag)
- [ ] T004: Update system-monitor to depend on this crate via git
