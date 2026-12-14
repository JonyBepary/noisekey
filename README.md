# NoiseKey

**NoiseKey** is a wireless FIDO2 / WebAuthn Passkey, Hardware TOTP, and Post-Quantum (`ML-DSA-44`, COSE `-48`) authenticator firmware for the bare **nRF52840 Pro Micro (`nice!nano`, `QIAAD0`)** with zero external wiring — paired with a pure-Rust cross-platform Companion Daemon, CLI, and **NoiseKey Hub** Desktop GUI.

Built on OpenSK's CTAP2 core over an authenticated **`Noise_XXhfs` (X25519 + ML-KEM-768)** BLE GATT channel.

## Highlights

- **Buttonless nRF52840 Pro Micro Firmware (`firmware-promicro`):**
  - Runs over BLE GATT (`nrf-sdc` + `nrf-mpsl` + `trouble-host`) using an authenticated **`Noise_XXhfs` (X25519 + ML-KEM-768)** hybrid post-quantum channel.
  - Up to **4 pinned companion peers** stored in wear-leveled `sequential-storage` flash, plus CoreBluetooth-safe 4-byte Device ID (`DID`) advertising data.
  - **USB TOFU** primary pairing and **80-bit single-use BLE SPAKE2+** fallback commissioning (5-minute TTL).
  - Supports **FIDO2 / CTAP 2.1** (`MakeCredential`, `GetAssertion`, `ClientPIN`, `credMgmt`, `alwaysUv`), **RFC 6238 TOTP / RFC 4226 HOTP**, **FIPS 204 ML-DSA-44 (`COSE -48`)** passkeys, and **Tier-2 ChaCha20-Poly1305 encrypted state backups** backed by a 24-word BIP39 seed.
  - **Formally verified state boundary (`core-fsm` + `proofs/BleAuth.lean`):** `#![no_std]`, `#![forbid(unsafe_code)]` finite state machine proving `ble_auth_requires_authenticated_session`.
- **Local Hub Daemon (`opensk-bled`):**
  - Exposes a virtual Linux **`/dev/uhid`** CTAPHID security key (works out-of-the-box in Chrome, Firefox, `ssh-sk`, and `pam_u2f`).
  - Stores the host static `Noise_XXhfs` key in the **OS keyring** (`org.freedesktop.secrets` / GNOME Keyring / KWallet) instead of plaintext JSON.
  - Auto-releases the BLE slot after 20 s idle and reconnects transparently on demand.
  - Serves a `0600` Unix-domain IPC socket (`$XDG_RUNTIME_DIR/opensk-ble.sock`) with `SO_PEERCRED` verification, Polkit `auth_self` OS approval prompts, and an append-only JSONL audit trail.
- **NoiseKey Hub Desktop App (`opensk-ble-hub`):**
  - Pure-Rust desktop GUI built with `craft-libs` (`egui`/`wgpu`) and Lucide icons, styled with a WCAG AA+/AAA **Sanzo Wada** Dark (*Kuro-Sumi*) and Light (*Warm Washi*) color system.
  - Manage daemon & nRF52840 telemetry, hardware TOTP (`otpauth://` URI + QR image import), discoverable passkeys (`credMgmt` with COSE algorithm & `credProtect` badges), ML-DSA-44 self-tests, Pinned Peers & SPAKE2+ QR commissioning, atomic `0600` encrypted backups / BIP39 seeds, and FIDO2 PIN / `alwaysUv` policies.

## Workspace Layout

| Path | Description |
| --- | --- |
| [`crates/core-fsm`](crates/core-fsm) | `#![no_std]` `#![forbid(unsafe_code)]` FIDO2 + BLE-auth state machine |
| [`crates/companion-proto`](crates/companion-proto) | `Noise_XXhfs` (X25519 + ML-KEM-768), BLE chunking, SPAKE2+, ML-DSA-44, BIP39 & AEAD backup framing |
| [`crates/oath-openpgp`](crates/oath-openpgp) | Hardware RFC 4226 HOTP / RFC 6238 TOTP engine |
| [`crates/firmware-promicro`](crates/firmware-promicro) | Embassy + `nrf-sdc` + `trouble-host` + OpenSK firmware for nRF52840 Pro Micro (`thumbv7em-none-eabihf`) |
| [`crates/companion-core`](crates/companion-core) | Toolkit-free Rust core: BLE transport, OS keyring store, CTAP2 ClientPIN/`credMgmt`, `otpauth://` & IPC protocol |
| [`crates/opensk-bled`](crates/opensk-bled) | Local `/dev/uhid` virtual FIDO2 bridge daemon + Unix socket IPC + Polkit approval gate |
| [`crates/companion-bridge`](crates/companion-bridge) | Thin CLI client for pairing, status, TOTP, ML-DSA-44 test, and backups |
| [`crates/companion-gui`](crates/companion-gui) | Pure-Rust `opensk-ble-hub` desktop application |
| [`proofs/BleAuth.lean`](proofs/BleAuth.lean) | Lean 4 theorem proving BLE signing requires an authenticated pinned session & UV compliance |
| [`deploy/`](deploy) | Linux udev rules, Polkit policy, systemd user service, desktop entry, and installer |
| [`flake.nix`](flake.nix) | Nix package and NixOS module (`services.opensk-ble`) |

## Quick Start (Linux)

### 1. Run Workspace Tests
```bash
cargo test --workspace --exclude firmware-promicro
```

### 2. Build Host Binaries (Daemon, CLI, Desktop Hub)
```bash
cargo build --release -p opensk-bled -p companion-bridge
cargo build --profile release-desktop -p companion-gui
```

### 3. Build Firmware for nRF52840 Pro Micro (`nice!nano` UF2)
```bash
rustup target add thumbv7em-none-eabihf
cargo build --release -p firmware-promicro --target thumbv7em-none-eabihf
```
Convert the compiled ELF (`target/thumbv7em-none-eabihf/release/firmware-promicro`) to `.bin` / `.uf2` (base address `0x00001000` for stock Adafruit UF2 bootloader) and drag-and-drop onto `NICENANO`.

### 4. Pair over USB & Install Linux Integration
```bash
# Plug in the nRF52840 Pro Micro via USB once for USB TOFU pairing:
./target/release/companion-bridge pair-usb

# Install udev rules (/dev/uhid), Polkit auth_self policy, systemd user service, and desktop launcher:
bash ./deploy/install-linux.sh

# Launch the Desktop Companion Hub:
./target/release-desktop/opensk-ble-hub
```

### NixOS / Nix Flake
```bash
nix build .#opensk-ble
```
Or import `nixosModules.default` from `flake.nix` and enable `services.opensk-ble.enable = true;`.

## Security Notes

- **App-Authorized Presence (`PresenceMode::AppAuthorized`):** Because the bare Pro Micro has no external physical button, user presence is authorized by the paired Companion Host (Polkit `auth_self` / OS biometrics) over an authenticated `Noise_XXhfs` BLE session. Unpaired BLE scanners cannot trigger signatures, and private keys never leave the nRF52840; however, a fully compromised paired host OS can request signatures while the board is within BLE range.
- **Development Bootloader:** Stock UF2 bootloaders leave `APPROTECT` unlocked for SWD flashing; lock `APPROTECT` / migrate to a signed `embassy-boot-nrf` bootloader for physical-attacker hardening.

## License

Licensed under the [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0).
