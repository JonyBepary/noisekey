# OpenSK-BLE Companion Hub — Cross-Platform Architecture Specification (v2)

> [!NOTE]
> **Status:** Draft v2 (security & platform-hardened). Builds on verified firmware `v1.1` (`ble-passkey/`).

---

## 1. Product Goal & Explicit Threat Model

Turn a bare, buttonless **nRF52840 Pro Micro** into a portable hardware Passkey + TOTP + Post-Quantum (`ML-DSA-44`) authenticator managed by one **Companion Hub** across **Linux/NixOS, macOS, Windows 11, Android, and iOS**.

### Security Boundaries (Honest Scope)
1. **Protocol Non-Exportability (Key Storage vs. Commissioning):**
   - Signing private keys (`ES256`, `ES384`, `Ed25519`, `ML-DSA-44`) and stored OATH secrets are **never exported** over normal CTAP/BLE/USB protocols.
   - *BIP39 Exception (Opt-In Commissioning):* If the user runs `backup seed-new` or `backup seed-restore`, the 24-word mnemonic is generated/entered on the commissioning host and the derived 32-byte recovery seed transiently exists in host RAM during provisioning.
   - *Physical-Attacker Boundary (v1 UF2 Hardware):* The current `v1.1` firmware retains the Adafruit UF2 bootloader (`0x000F_4000..0x0010_0000`) with `NrfDebug::NotConfigured` (`APPROTECT` unlocked). Although `CURRENT.UF2` only reads `0x0000_1000..0x000A_D000` (below `KV_STORE` at `0x000D_0000..0x000E_A000`), an attacker with physical possession can read flash via SWD or flash a dumper UF2 via double-tap `RST`. Physical tamper resistance is deferred to a future hardware revision (locked `APPROTECT` + signed `embassy-boot` + Secure Element).
2. **User Presence Boundary (Buttonless v1):**
   - Without a physical button on the nRF52840, the dongle cannot cryptographically verify OS biometrics. Hardware provides **key non-exportability**; the Companion Hub OS provides **user presence**. A root-compromised Hub OS can authorize signatures while the dongle is within BLE range.
   - To raise the bar against userland malware and synthetic input (e.g., X11 fake clicks), the pairing static key is sealed inside the **OS hardware-backed keystore** (see §3.1) and high-privilege approvals invoke the **OS-native authentication agent** (`polkit`/`fprintd`, Apple LocalAuthentication, Android `BiometricPrompt` + `CryptoObject`, Windows Hello), not an unprotected in-app button click.
3. **Origin-Binding Boundary (Local vs. Remote):**
   - **Local OS/Browser Path:** Full phishing-resistant WebAuthn origin binding — the local OS/browser computes `rpIdHash` and `clientDataHash`.
   - **Optional Remote FIDO Path:** The Hub **cannot** verify that the remote browser's real URL matches the `rpId` or `clientDataHash` sent by the remote host. Phishing resistance for remote requests degrades to **trusting the remote host's OS/browser**. The Hub always parses `rpId` and `user.name` directly from the raw `ctap2_cbor` bytes (never trusting peer-supplied summary strings) and binds approval to `SHA-256(ctap2_cbor)`.
4. **Single Canonical Protocol Core:**
   - All protocol crypto (`Noise_XXhfs`, `SPAKE2+`, `BIP39` KDF, Tier-2 AEAD backup, `ML-DSA-44` verification, CTAP2 CBOR parsing) lives once in Rust (`companion-proto` + `companion-core`) and is shared across desktop, daemon, and mobile targets via Rust/UniFFI.

---

## 2. System Architecture

```mermaid
flowchart TB
    subgraph HW["nRF52840 Pro Micro (Firmware v1.1 / v1.2 Multi-Peer)"]
        BLE["BLE GATT (Noise_XXhfs + SPAKE2+)"]
        USB["USB CTAPHID (TOFU / Direct HID)"]
        OSK["OpenSK CTAP 2.1 + ML-DSA-44 + OATH + KV Flash"]
        BLE --> OSK
        USB --> OSK
    end

    subgraph HUB["Device A: Dongle-Attached Hub (Linux / macOS / Win11 / Android Foreground)"]
        CORE_A["companion-core (Protocol + Approval Engine + Keystore Trait)"]
        SVC_A["Local Session Owner (opensk-bled / Win Named Pipe / On-Demand Mobile)"]
        UI_A["GUI & OS Auth (craft-ui Desktop / Kotlin Compose / SwiftUI + OS Biometrics)"]
        UI_A --> SVC_A
        SVC_A --> CORE_A
    end

    subgraph REMOTE["Device B: Optional Remote FIDO Client (Tailscale / WireGuard / LAN)"]
        CORE_B["companion-core (Remote Client Mode)"]
        BRIDGE_B["Local Bridge (/dev/uhid / OS Passkey Provider / Optional MV3 Ext)"]
        BRIDGE_B --> CORE_B
    end

    CORE_A <-->|"Local BLE Noise_XXhfs"| BLE
    CORE_A <-->|"USB TOFU / Direct HID"| USB
    CORE_B <-->|"Optional E2EE Remote FIDO TCP (Noise_XXhfs)"| CORE_A
```

---

## 3. Core Subsystems & Security Contracts

### 3.1 `crates/companion-core` (Toolkit-Independent Shared Rust Library)
`companion-core` has **zero dependency on `craft-*` or any UI toolkit** so the UI layer remains fully swappable.

- **Pluggable Storage & Keystore Traits (`SecretStore`, `FileStore`):**
  - The host static X25519 pairing secret is **never stored as plaintext JSON** in production.
  - Platform adapters implement `SecretStore`:
    - **Android:** Android Keystore (`StrongBox`/TEE) key gated by `BiometricPrompt` (`CryptoObject`).
    - **iOS / macOS:** Keychain + Secure Enclave (`SecAccessControl` with `.biometryCurrentSet` / `.userPresence`).
    - **Windows:** Windows Credential Manager / DPAPI + Windows Hello key protection.
    - **Linux / NixOS:** `org.freedesktop.secrets` (Secret Service / GNOME Keyring / KWallet) or TPM2 seal, with an explicit headless-only passphrase-encrypted file fallback (`Argon2id` + `ChaCha20-Poly1305`).
  - Desktop builds may plug `craft-atomic` into `FileStore` for crash-safe non-secret config/audit writes; mobile uses OS app containers/App Groups.
- **BLE Session Management & Multi-Device Handoff:**
  - **Idle-Release Policy (Immediate, works on v1.1 firmware):** After an operation completes, the BLE connection closes after a configurable idle timeout (default **20 s**) so a paired phone and laptop do not starve each other over the single BLE slot.
  - **Firmware v1.2 Multi-Peer Upgrade (M1/M4):** Extend firmware KV storage from 1 pinned peer to up to **4 pinned peer X25519 keys** (and optionally `peripheral_count(2)` in `nrf-sdc`) so multiple personal devices coexist without re-pairing.
- **Measured BLE / ML-KEM-768 Latency Budget:**
  - Hardware-measured on nRF52840 Pro Micro (`v1.1`): cold BLE connect + `Noise_XXhfs` (`1,249 B` + `1,179 B` chunked over 180 B ATT writes) = **~2.5–3.0 s**; warm RPC = **< 150 ms**; `ML-DSA-44` sign = **~1.2 s**.
  - Target budgets: cold connect + handshake **≤ 4.0 s**, warm CTAP2 op **≤ 500 ms**, total signing op **≤ 6.0 s** (well inside WebAuthn 30–120 s timeouts), with `CTAPHID_KEEPALIVE` emitted every 100 ms during reconnect and approval waits.
- **Concurrency & Non-Blocking Approval:**
  - Human approval runs **outside** the BLE transport mutex so pending approvals never head-of-line block TOTP reads, status queries, or connection health checks.
  - Full CTAPHID channel state machine: per-CID tracking, `CTAPHID_CANCEL (0x91)` aborting in-flight approval prompts, and `CTAPHID_ERROR (BUSY = 0x06)` when a second signing transaction overlaps an active one.
- **UniFFI Bindings (`companion-core-uniffi`):** Exposes typed async/callback interfaces for Kotlin (Android) and Swift (iOS/macOS).

### 3.2 Platform Session Ownership (All 5 OSes)
| Platform | Session Owner | IPC / Process Model | OS Passkey Integration |
| --- | --- | --- | --- |
| **Linux / NixOS** | `opensk-bled` user daemon | Unix socket (`$XDG_RUNTIME_DIR/opensk-ble.sock`, `0600`) + `SO_PEERCRED` | Virtual `/dev/uhid` FIDO2 device |
| **Windows 11 (24H2+)** | `opensk-bled` user service/tray daemon | Local Named Pipe (`\\.\pipe\opensk-ble-<SID>`, DACL restricted to current user) | Windows 11 Passkey Provider Plugin API (COM/WinRT) + Windows Hello |
| **macOS (14+)** | On-demand BLE connect/release (no shared live BLE socket across sandboxed extension) | Shared App Group + Keychain (`SecAccessControl`) | `ASCredentialProviderViewController` (`ASPasskeyCredentialRequest`, **macOS 14+**) + Touch ID |
| **iOS (17+)** | On-demand BLE connect/release | Shared App Group + Keychain (`SecAccessControl`) | `ASCredentialProviderViewController` + Face ID / Touch ID |
| **Android (14+)** | On-demand BLE in `CredentialProviderService`; foreground service only during active Hub session | Shared Android Keystore + encrypted local store | `CredentialProviderService` + `BiometricPrompt` |

### 3.3 Local IPC Authorization Policy (`opensk-bled`)
Because a `0600` socket / user Named Pipe is reachable by any same-user process, every IPC method is classified by privilege tier (and logged with `SO_PEERCRED` PID/exe path):
- **Tier 0 (Read-Only Metadata, no prompt):** `GetStatus`, `GetDongleInfo`, `ListOathNames`, `ListPairedPeers`, `GetAuditLog`.
- **Tier 1 (Presence/UV-Gated, OS-auth + approval prompt required):** `MakeCredential`, `GetAssertion`, `OathComputeCode` (or unlocked Vault session window), `OathAdd`, `OathDelete`, `CredMgmtDelete`, `ClientPinOp`, `BackupExport`, `BackupImport`, `SetRecoverySeed`, `ArmSpake2`, `Reset`.

### 3.4 `crates/companion-gui` (`storytold/craft-libs` Desktop App)
Built on `craft-ui` (`egui`/`eframe`), `craft-settings`, `craft-atomic`, `craft-platform`, and `craft-quit` (pinned by exact Git commit SHA + committed `Cargo.lock`):
- **Approval Flow (Wayland / macOS / Windows compliant):**
  - Never relies on window focus-stealing (blocked on Wayland, macOS, Windows).
  - Emits an OS desktop notification (`xdg-desktop-portal` / `org.freedesktop.Notifications` with `xdg-activation` token on Linux/Wayland, UserNotifications on macOS, Toast on Windows) and triggers the **OS-native authentication prompt** (`polkit`/`fprintd` on Linux, LocalAuthentication on macOS, Windows Hello on Windows) which the OS compositor natively brings to focus.
- **Management Views:**
  1. **Overview & Audit:** BLE/USB state, firmware version, AAGUID, PIN retries, `alwaysUv`, audit history.
  2. **Passkeys (`credMgmt`):** List & delete discoverable credentials + `ML-DSA-44` (`-48`) test/status.
  3. **Authenticator (OATH):** Live 30s countdown TOTP codes, bounded clipboard copy (`craft-platform`), enroll via `otpauth://` URI or QR image/webcam.
  4. **Pairing & Optional Remote FIDO:** USB TOFU, SPAKE2+ QR (`opensk-pair://ble`), Remote FIDO toggle, bind interface picker, paired remote peers + revoke.
  5. **Recovery & Backup:** BIP39 24-word setup/restore wizard + native file picker (`craft-platform`) for Tier-2 AEAD backup export/import.
  6. **Security:** PIN set/change, `alwaysUv` toggle.

### 3.5 Optional Remote FIDO Protocol (Tailscale / WireGuard / LAN)
- **Disabled by default.** When enabled, binds only to an explicitly chosen interface/IP (e.g., Tailscale `100.x.y.z` or loopback) — **never `0.0.0.0` by default**.
- **Transport:** Double-authenticated `Noise_XXhfs` over TCP (`Remote Peer ↔ Hub` pinned via one-time QR SPAKE2+ pairing; `Hub ↔ nRF52840` over local BLE). Zero cloud relay servers.
- **Strict Remote Command Allowlist:**
  - **Allowed:** `GetInfo (0x04)`, `MakeCredential (0x01)`, `GetAssertion (0x02)`, `GetNextAssertion (0x08)`, `Selection (0x0B)`.
  - **Forbidden remotely:** `Reset (0x07)`, `ClientPIN (0x06)` (never expose PIN to remote host), `CredentialManagement (0x0A)`, `AuthenticatorConfig (0x0D)`, `BackupExport`/`BackupImport`/`SetRecoverySeed`, `ArmSpake2`, and `OATH` mutations.
  - **`alwaysUv` Interaction:** When `alwaysUv` is disabled on the dongle, Hub OS-auth approval satisfies presence; when `alwaysUv` is enabled, remote requests either require Hub-side PIN unlock (if supported) or are rejected rather than prompting for PIN on the untrusted remote host.
- **Approval Binding:** Hub parses `rpId` and `user.name` directly from the received `ctap2_cbor` bytes (no peer-supplied `summary` field), computes `req_hash = SHA-256(ctap2_cbor)`, prompts on the Hub (`[Remote Peer Name] → [Parsed rpId]`), and signs only those exact bytes.
- **Hub Platform Scope:** Always-on Remote FIDO Hub targets Desktop/Home Linux/macOS/Windows hosts, plus Android in explicit **active foreground Hub mode** (battery-exempt foreground service). iOS is a local BLE Passkey Provider and optional Remote FIDO *Client* (or foreground-only Hub while open), not an always-on background TCP server.

### 3.6 QR Schemes (Zero-Cloud, Apple-Compatible)
1. **`otpauth://totp/...`** — Enroll hardware TOTP accounts onto the nRF52840.
2. **`opensk-pair://ble?v=1&did=<8hex>&code=<16base32>`** — One-time BLE SPAKE2+ commissioning:
   - **Device Matching (CoreBluetooth-safe):** Matches by **GATT Service UUID + 4-byte `did`** advertised in scan response / manufacturer data — never relies on raw BLE MAC addresses (hidden by iOS/macOS CoreBluetooth).
   - **Code Hygiene:** Minimum **80 bits entropy** (16 base32 chars), **5-minute firmware TTL expiry**, **5-attempt persistent lockout**, and **single-use burn-on-success**.
3. **`opensk-pair://remote?v=1&addr=<ip:port>&pub=<64hex>&code=<16base32>`** — One-time SPAKE2+ peer pairing for Remote FIDO.
4. *(Explicitly Excluded — YAGNI / Zero-Cloud):* Standard `FIDO:/...` hybrid/caBLE QR is excluded because OSes handle it natively and it depends on third-party cloud tunnel servers.

### 3.7 Linux / NixOS Deployment & USB IDs
- **NixOS Module (`flake.nix`):** Declares both required scopes cleanly:
  - System level: `hardware.bluetooth.enable`, `services.udev.extraRules` (`/dev/uhid` `uaccess` + `plugdev`, HID rules).
  - User level: `systemd.user.services.opensk-bled` (runs in user session with `$XDG_RUNTIME_DIR/opensk-ble.sock` and BlueZ D-Bus access).
- **Ubuntu/Debian/Arch:** `deploy/install-linux.sh` (repo-relative).
- **USB VID/PID Note:** `18D1:0239` / `18D1:023A` (Google OpenSK VID) is strictly for personal/dev builds; any public distribution must use a registered VID/PID (e.g., `pid.codes` `1209:xxxx` for open-source hardware).

### 3.8 Optional Manifest V3 Browser Extension (M6)
- Scoped strictly for: (1) **1-click hardware TOTP autofill**, (2) **restricted/containerized browser environments**, and (3) **experimental `ML-DSA-44` (`-48`) WebAuthn testing**.
- **Security Controls:** Native Messaging host manifest restricts callers via `allowed_origins` (Chrome) / `allowed_extensions` (Firefox). TOTP autofill and WebAuthn shim enforce strict tab-origin (`sender.tab.url` / `sender.origin`) exact-origin / eTLD+1 matching in the background service worker to prevent lookalike-domain phishing.

---

## 4. Dependency-Ordered Milestone Roadmap

| Milestone | Scope | Concrete Acceptance Criteria |
| --- | --- | --- |
| **M1: `companion-core` + `opensk-bled` + Firmware v1.2 Multi-Peer + NixOS Flake** | Extract toolkit-free `companion-core` (`SecretStore` OS keystore, idle-release BLE, non-blocking approval state machine, CTAPHID `CANCEL`/`BUSY`, CTAP2 PIN/`credMgmt` client); add `opensk-bled` IPC daemon with privilege-tiered authz + `SO_PEERCRED`; add 4-peer table + 5-min SPAKE2+ TTL + `did` adv data to firmware v1.2; add `flake.nix`. | 1) Concurrent CLI (`info`, `oath`) + `/dev/uhid` WebAuthn succeed without stopping daemon; 2) BLE disconnect mid-request auto-recovers within budget; 3) Laptop suspend/resume recovers cleanly; 4) `CTAPHID_CANCEL` aborts pending approval; 5) Unapproved IPC `backup export` / `sign` is rejected; 6) Idle BLE releases within 20 s so a 2nd device can connect; 7) Pairing secret stored in OS Secret Service (not plaintext JSON). |
| **M2: `craft-libs` Desktop GUI Hub (`companion-gui`)** | Pure-Rust desktop app (`craft-ui`, `craft-settings`, `craft-atomic`, `craft-platform`, `craft-quit`) connecting to `opensk-bled` (Linux) / local `companion-core` (macOS/Win). Includes Wayland/OS-notification + OS-auth approval flow, live OATH + `otpauth://` QR, Passkey/PIN manager, SPAKE2+ QR generator, BIP39/Tier-2 backup wizard. *(Note: on macOS/Windows, M2 provides key management/TOTP/backup; OS browser signing arrives in M5/M6.)* | 1) Native Linux app approves `WebAuthn.io` via OS notification + `polkit` auth (no focus-stealing assumption, no `zenity`); 2) Live TOTP codes + `otpauth://` QR enroll works; 3) Tier-2 backup exports/imports via native file picker; 4) Passkeys listed/deleted via `credMgmt`. |
| **M3: Optional Remote FIDO (Tailscale / WireGuard / LAN)** | Add `Noise_XXhfs` TCP Remote FIDO Hub + Client (disabled by default, explicit bind IP, strict command allowlist, Hub CBOR parsing + `SHA-256` approval binding, `opensk-pair://remote` QR pairing) wired into `opensk-bled` and `companion-gui`. | 1) Remote Linux Client logs into `WebAuthn.io` via Hub PC over Tailscale/LAN; 2) Hub displays parsed `rpId` + remote peer name and requires OS-auth approval; 3) Denying on Hub returns `CTAP2_ERR_OPERATION_DENIED` with zero BLE traffic to nRF52840; 4) Remote `Reset` / `ClientPIN` / `BackupExport` are hard-rejected by Hub. |
| **M4: UniFFI + Android 14+ Mobile Hub** | Add `companion-core-uniffi` (Kotlin) + Android app (`CredentialProviderService`, Android Keystore + `BiometricPrompt` `CryptoObject`, CameraX QR scanner for `otpauth://` + `opensk-pair://`, on-demand BLE + explicit foreground Remote FIDO Hub mode). | 1) Android Chrome signs into `WebAuthn.io` via nRF52840 over BLE (coexisting with laptop via idle-release / multi-peer); 2) Camera scans `otpauth://` QR directly to nRF52840; 3) Android foreground Hub approves & signs a remote Linux laptop login over Tailscale. |
| **M5: macOS (14+) / iOS (17+) / Windows 11 (24H2+) OS Passkey Providers** | Swift `ASCredentialProviderViewController` (`ASPasskeyCredentialRequest`, App Group + Keychain, CoreBluetooth `did`-based discovery, on-demand BLE) for macOS 14+ & iOS 17+; Windows 11 Passkey Plugin API + Named Pipe daemon + Windows Hello. | Native Safari/Chrome/Edge passkey pickers on macOS 14+, iOS 17+, and Windows 11 complete `WebAuthn.io` registration & login using the nRF52840 with Touch ID / Face ID / Windows Hello. |
| **M6: Optional Manifest V3 Browser Extension** | Thin MV3 extension (Chrome/Firefox) talking to local daemon via Native Messaging (`allowed_origins`/`allowed_extensions` locked) for origin-checked TOTP autofill, restricted browser environments, and experimental `ML-DSA-44` (`-48`) WebAuthn testing. | Extension autofills hardware TOTP only on exact matching origins (rejects lookalike domains), passes `allowed_origins` Native Messaging check, and completes `-48` PQ test flow. |
