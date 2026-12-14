//! Toolkit-free shared Rust core for OpenSK-BLE Companion Hub.

extern crate alloc;

pub mod approval;
pub mod ctap2;
pub mod ipc_types;
pub mod keystore;
pub mod otpauth;
pub mod transport;
pub mod usb;

#[cfg(test)]
mod tests {
    use super::approval::parse_ctap2_summary;
    use super::ipc_types::{IpcRequest, PrivilegeTier};
    use super::keystore::{
        DEFAULT_SECRET_ID, MemorySecretStore, SecretStore, load_or_migrate_pairing,
    };

    #[test]
    fn legacy_plaintext_pairing_migrates_to_keystore_and_strips_secret() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "opensk-ble-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let path = tmp_dir.join("pairing.json");

        let legacy_secret = "11".repeat(32);
        let legacy_json = format!(
            r#"{{
                "host_static_secret_hex": "{legacy_secret}",
                "host_static_pub_hex": "{}",
                "dongle_static_pub_hex": "{}",
                "dongle_ble_addr": "AA:BB:CC:DD:EE:FF"
            }}"#,
            "22".repeat(32),
            "33".repeat(32),
        );
        std::fs::write(&path, &legacy_json).unwrap();

        let store = MemorySecretStore::default();
        let loaded = load_or_migrate_pairing(&path, &store).unwrap();
        assert_eq!(loaded.host_secret(), [0x11u8; 32]);
        assert_eq!(store.get_secret(DEFAULT_SECRET_ID).unwrap(), Some([0x11u8; 32]));

        // On-disk JSON MUST NOT contain plaintext host_static_secret_hex anymore!
        let rewritten = std::fs::read_to_string(&path).unwrap();
        assert!(
            !rewritten.contains("host_static_secret_hex"),
            "plaintext secret leaked in {rewritten}"
        );
        assert!(!rewritten.contains(&legacy_secret));

        // Subsequent load reads from SecretStore cleanly
        let loaded2 = load_or_migrate_pairing(&path, &store).unwrap();
        assert_eq!(loaded2.host_secret(), [0x11u8; 32]);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn ctap2_summary_parses_make_credential_and_get_assertion() {
        // MakeCredential CBOR map: { 2: { "id": "github.com" }, 3: { "name": "alice@example.com" } }
        let rp = sk_cbor::Value::map(vec![(
            sk_cbor::Value::text_string("id".into()),
            sk_cbor::Value::text_string("github.com".into()),
        )]);
        let user = sk_cbor::Value::map(vec![(
            sk_cbor::Value::text_string("name".into()),
            sk_cbor::Value::text_string("alice@example.com".into()),
        )]);
        let map = sk_cbor::Value::map(vec![
            (sk_cbor::Value::unsigned(2), rp),
            (sk_cbor::Value::unsigned(3), user),
        ]);
        let mut payload = vec![0x01];
        sk_cbor::write(map, &mut payload).unwrap();

        let s = parse_ctap2_summary(&payload);
        assert!(s.requires_approval);
        assert_eq!(s.rp_id.as_deref(), Some("github.com"));
        assert_eq!(s.user_name.as_deref(), Some("alice@example.com"));

        // GetAssertion CBOR map: { 1: "webauthn.io" }
        let ga = sk_cbor::Value::map(vec![(
            sk_cbor::Value::unsigned(1),
            sk_cbor::Value::text_string("webauthn.io".into()),
        )]);
        let mut ga_payload = vec![0x02];
        sk_cbor::write(ga, &mut ga_payload).unwrap();
        let s2 = parse_ctap2_summary(&ga_payload);
        assert!(s2.requires_approval);
        assert_eq!(s2.rp_id.as_deref(), Some("webauthn.io"));
    }

    #[test]
    fn ipc_privilege_tiers_gate_sensitive_commands() {
        assert_eq!(IpcRequest::Status.tier(), PrivilegeTier::Tier0ReadOnly);
        assert_eq!(IpcRequest::DongleInfo.tier(), PrivilegeTier::Tier0ReadOnly);
        assert_eq!(IpcRequest::OathList.tier(), PrivilegeTier::Tier0ReadOnly);
        assert_eq!(
            IpcRequest::Ctap2Cbor {
                cbor_hex: "04".into()
            }
            .tier(),
            PrivilegeTier::Tier0ReadOnly
        );
        assert_eq!(
            IpcRequest::Ctap2Cbor {
                cbor_hex: "01a0".into()
            }
            .tier(),
            PrivilegeTier::Tier1Privileged
        );
        assert_eq!(
            IpcRequest::BackupExport.tier(),
            PrivilegeTier::Tier1Privileged
        );
        assert_eq!(
            IpcRequest::OathCode {
                name: "gh".into(),
                period: 30
            }
            .tier(),
            PrivilegeTier::Tier1Privileged
        );
    }

    #[test]
    fn otpauth_uri_and_ble_pairing_qr_roundtrip() {
        use super::otpauth::{
            build_ble_pairing_uri, decode_base32, generate_spake2_code_80bit,
            parse_ble_pairing_uri, parse_otpauth_uri,
        };

        let acc = parse_otpauth_uri(
            "otpauth://totp/GitHub:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6&period=30&algorithm=SHA1",
        )
        .unwrap();
        assert_eq!(acc.name, "GitHub:alice@example.com");
        assert_eq!(acc.digits, 6);
        assert_eq!(acc.period, 30);
        assert!(!acc.sha256);
        assert_eq!(acc.secret, decode_base32("JBSWY3DPEHPK3PXP").unwrap());

        let acc2 = parse_otpauth_uri(
            "otpauth://totp/bob?secret=GEZDGNBVGY3TQOJQ&issuer=Acme&digits=8&algorithm=SHA256",
        )
        .unwrap();
        assert_eq!(acc2.name, "Acme:bob");
        assert_eq!(acc2.digits, 8);
        assert!(acc2.sha256);

        let code = generate_spake2_code_80bit();
        assert_eq!(code.len(), 19); // XXXX-XXXX-XXXX-XXXX
        let did = [0x17, 0x6b, 0x88, 0x29];
        let uri = build_ble_pairing_uri(&did, &code);
        assert!(uri.starts_with("opensk-pair://ble?v=1&did=176b8829&code="));
        let (parsed_did, parsed_code) = parse_ble_pairing_uri(&uri).unwrap();
        assert_eq!(parsed_did, did);
        assert_eq!(parsed_code.len(), 16);
    }

    #[test]
    fn ctap2_parse_get_info_security_extracts_flags() {
        use super::ctap2::parse_get_info_security;
        let opts = sk_cbor::Value::map(vec![
            (
                sk_cbor::Value::text_string("clientPin".into()),
                sk_cbor::cbor_bool!(true),
            ),
            (
                sk_cbor::Value::text_string("alwaysUv".into()),
                sk_cbor::cbor_bool!(true),
            ),
        ]);
        let info = sk_cbor::Value::map(vec![
            (sk_cbor::Value::unsigned(4), opts),
            (sk_cbor::Value::unsigned(0x0D), sk_cbor::Value::unsigned(6)),
        ]);
        let mut raw = vec![0x00];
        sk_cbor::write(info, &mut raw).unwrap();
        let (pin_set, always_uv, min_len) = parse_get_info_security(&raw).unwrap();
        assert!(pin_set);
        assert!(always_uv);
        assert_eq!(min_len, Some(6));
    }
}
