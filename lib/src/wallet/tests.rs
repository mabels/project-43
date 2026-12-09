#[cfg(test)]
mod wallet_tests {
    use crate::sync_store::{object_store::mem::MemObjectStore, ChainStore, KeyRef};
    use crate::wallet::{
        content_fingerprint, ChainName, Fido2Key, SshKey, Wallet, WalletPayload, YubikeyFidoRef,
        YubikeyGpgRef,
    };
    use serde_bytes::ByteBuf;
    use std::sync::Arc;

    fn root_key() -> Vec<u8> {
        vec![0x42u8; 32]
    }

    fn key_ref() -> KeyRef {
        KeyRef::Direct {
            gate_key_id: ByteBuf::from(vec![0u8; 6]),
        }
    }

    fn wallet() -> Wallet {
        let store = ChainStore::new(Arc::new(MemObjectStore::new()));
        Wallet { store }
    }

    fn yubikey_ref(fp: &str) -> WalletPayload {
        WalletPayload::YubikeyGpgRef(YubikeyGpgRef {
            version: 1,
            card_fingerprint: fp.into(),
            label: "test yubikey".into(),
            pin: "123456".into(),
            auth_pubkey_wire: None,
            enabled: true,
        })
    }

    #[test]
    fn put_and_get_yubikey_ref() {
        let w = wallet();
        let payload = yubikey_ref("0006:17684870");
        w.put(
            "0006:17684870",
            "yubikey-gpg",
            &payload,
            &root_key(),
            key_ref(),
            "test",
        )
        .unwrap();
        let result = w
            .get("0006:17684870", "yubikey-gpg", &root_key())
            .unwrap()
            .unwrap();
        if let WalletPayload::YubikeyGpgRef(r) = result {
            assert_eq!(r.label, "test yubikey");
            assert_eq!(r.pin, "123456");
        } else {
            panic!("wrong payload kind");
        }
    }

    #[test]
    fn put_and_get_ssh_key() {
        let w = wallet();
        let payload = WalletPayload::SshKey(SshKey {
            version: 1,
            private_key: ByteBuf::from(vec![0xAAu8; 64]),
            comment: "meno@macbook".into(),
            enabled: true,
        });
        // chain_name_for falls back to comment → sanitised "meno_macbook"
        w.put(
            "meno_macbook",
            "ssh-key",
            &payload,
            &root_key(),
            key_ref(),
            "test",
        )
        .unwrap();
        let result = w
            .get("meno_macbook", "ssh-key", &root_key())
            .unwrap()
            .unwrap();
        if let WalletPayload::SshKey(k) = result {
            assert_eq!(k.comment, "meno@macbook");
        } else {
            panic!("wrong payload kind");
        }
    }

    #[test]
    fn get_missing_returns_none() {
        let w = wallet();
        assert!(w.get("fp1", "yubikey-gpg", &root_key()).unwrap().is_none());
    }

    #[test]
    fn delete_makes_get_return_none() {
        let w = wallet();
        w.put(
            "0006:17684870",
            "yubikey-gpg",
            &yubikey_ref("0006:17684870"),
            &root_key(),
            key_ref(),
            "test",
        )
        .unwrap();
        w.delete(
            "0006:17684870",
            "yubikey-gpg",
            &root_key(),
            key_ref(),
            "test",
        )
        .unwrap();
        assert!(w
            .get("0006:17684870", "yubikey-gpg", &root_key())
            .unwrap()
            .is_none());
    }

    #[test]
    fn list_returns_all_entries() {
        let w = wallet();
        w.put(
            "0006:17684870",
            "yubikey-gpg",
            &yubikey_ref("0006:17684870"),
            &root_key(),
            key_ref(),
            "t",
        )
        .unwrap();
        // comment="" → fallback uses SHA-256 of key bytes prefix
        w.put(
            "meno_macbook", // unused by new wallet — chain_name_for derives from payload
            "ssh-key",
            &WalletPayload::SshKey(SshKey {
                version: 1,
                private_key: ByteBuf::from(vec![0u8; 32]),
                comment: "meno_macbook".into(),
                enabled: true,
            }),
            &root_key(),
            key_ref(),
            "t",
        )
        .unwrap();
        let mut list: Vec<String> = w
            .list_with_ids(&root_key())
            .unwrap()
            .iter()
            .map(|(c, _)| format!("{}-{}", c.fingerprint, c.kind))
            .collect();
        list.sort();
        assert_eq!(
            list,
            vec!["0006_17684870-yubikey-gpg", "meno_macbook-ssh-key"]
        );
    }

    #[test]
    fn chain_name_normalises_colon() {
        let cn = ChainName::new("0006:17684870", "yubikey-gpg");
        assert_eq!(cn.fingerprint, "0006_17684870");
        assert_eq!(cn.to_chain_ref().name, "0006_17684870-yubikey-gpg");
    }

    #[test]
    fn payload_cbor_round_trip() {
        let orig = yubikey_ref("fp1");
        let bytes = orig.to_cbor().unwrap();
        let restored = WalletPayload::from_cbor(&bytes).unwrap();
        assert_eq!(restored.kind(), "yubikey-gpg");
    }

    #[test]
    fn key_order_sorts_entries_and_hides_metadata_chain() {
        let w = wallet();
        let rk = root_key();
        w.put(
            "0006:17684870",
            "yubikey-gpg",
            &yubikey_ref("0006:17684870"),
            &rk,
            key_ref(),
            "t",
        )
        .unwrap();
        w.put(
            "meno_macbook",
            "ssh-key",
            &WalletPayload::SshKey(SshKey {
                version: 1,
                private_key: ByteBuf::from(vec![0u8; 32]),
                comment: "meno_macbook".into(),
                enabled: true,
            }),
            &rk,
            key_ref(),
            "t",
        )
        .unwrap();

        // Default order is lexicographical by fingerprint: 0006_... before meno_macbook.
        let default_names: Vec<String> = w
            .list_with_ids(&rk)
            .unwrap()
            .into_iter()
            .map(|(c, _)| format!("{}-{}", c.fingerprint, c.kind))
            .collect();
        assert_eq!(
            default_names,
            vec!["0006_17684870-yubikey-gpg", "meno_macbook-ssh-key"]
        );

        // Reverse via set_key_order (also include a nonexistent stale entry to ensure it's ignored).
        w.set_key_order(
            vec![
                "meno_macbook-ssh-key".into(),
                "deleted-ssh-key".into(),
                "0006_17684870-yubikey-gpg".into(),
            ],
            &rk,
            key_ref(),
            "t",
        )
        .unwrap();

        assert_eq!(
            w.get_key_order(&rk).unwrap(),
            vec![
                "meno_macbook-ssh-key",
                "deleted-ssh-key",
                "0006_17684870-yubikey-gpg",
            ]
        );

        // list_with_ids must honour the custom order and NOT include default-key-order.
        let ordered_names: Vec<String> = w
            .list_with_ids(&rk)
            .unwrap()
            .into_iter()
            .map(|(c, _)| format!("{}-{}", c.fingerprint, c.kind))
            .collect();
        assert_eq!(
            ordered_names,
            vec!["meno_macbook-ssh-key", "0006_17684870-yubikey-gpg"]
        );

        // Adding a new unordered entry appends it after the ordered entries.
        w.put(
            "0001:00000001",
            "yubikey-gpg",
            &yubikey_ref("0001:00000001"),
            &rk,
            key_ref(),
            "t",
        )
        .unwrap();
        let with_new: Vec<String> = w
            .list_with_ids(&rk)
            .unwrap()
            .into_iter()
            .map(|(c, _)| format!("{}-{}", c.fingerprint, c.kind))
            .collect();
        assert_eq!(
            with_new,
            vec![
                "meno_macbook-ssh-key",
                "0006_17684870-yubikey-gpg",
                "0001_00000001-yubikey-gpg",
            ]
        );
    }

    #[test]
    fn legacy_yubikey_ref_tag_still_deserialises() {
        // Entries written before the kind rename used the `yubikey-ref` tag.
        let legacy = serde_json::json!({
            "kind": "yubikey-ref",
            "payload": {
                "version": 1,
                "card_fingerprint": "0006:17684870",
                "label": "legacy",
                "pin": "123456",
                "auth_pubkey_wire": null
            }
        });
        let mut buf = Vec::new();
        ciborium::into_writer(&legacy, &mut buf).unwrap();
        let restored = WalletPayload::from_cbor(&buf).unwrap();
        assert_eq!(restored.kind(), "yubikey-gpg");
        if let WalletPayload::YubikeyGpgRef(r) = restored {
            assert_eq!(r.label, "legacy");
        } else {
            panic!("wrong payload kind");
        }
    }

    #[test]
    fn put_and_get_fido2_key() {
        // Mirror `wallet_add_software_fido2`: the same fingerprint component
        // the add path passes must round-trip through `chain_name_for`.
        let public_key = b"sk-ssh-ed25519-wire-placeholder".to_vec();
        let fp = content_fingerprint(&public_key);
        let payload = WalletPayload::Fido2Key(Fido2Key {
            version: 1,
            application: "ssh:".into(),
            credential_id: ByteBuf::from(vec![7u8; 32]),
            ed25519_seed: ByteBuf::from(vec![9u8; 32]),
            public_key: ByteBuf::from(public_key.clone()),
            comment: "software fido".into(),
            enabled: true,
        });

        let w = wallet();
        w.put(&fp, "fido2-key", &payload, &root_key(), key_ref(), "test")
            .unwrap();

        let result = w
            .get(&fp, "fido2-key", &root_key())
            .unwrap()
            .expect("fido2 entry present");
        if let WalletPayload::Fido2Key(k) = result {
            assert_eq!(k.comment, "software fido");
            assert_eq!(&*k.public_key, &public_key[..]);
        } else {
            panic!("wrong payload kind");
        }

        let listed: Vec<String> = w
            .list_with_ids(&root_key())
            .unwrap()
            .into_iter()
            .map(|(c, _)| format!("{}-{}", c.fingerprint, c.kind))
            .collect();
        assert_eq!(listed, vec![format!("{fp}-fido2-key")]);
    }

    #[test]
    fn put_and_get_yubikey_fido_credential_stores_pin() {
        // The FIDO2 PIN is stored in the payload just like `YubikeyGpgRef.pin`;
        // `Wallet::put` seals it with the same gate-key root key.
        let public_key = b"sk-ecdsa-wire-placeholder".to_vec();
        let payload = WalletPayload::YubikeyFido(YubikeyFidoRef {
            version: 1,
            card_fingerprint: "0006:17684870".into(),
            label: "work fido".into(),
            pin: "654321".into(),
            credential_id: Some(ByteBuf::from(vec![3u8; 16])),
            application: Some("ssh:".into()),
            public_key: Some(ByteBuf::from(public_key.clone())),
            fido_path: None,
            enabled: true,
        });
        let fp = match &payload {
            WalletPayload::YubikeyFido(r) => r.chain_component(),
            _ => unreachable!(),
        };

        let w = wallet();
        w.put(
            &fp,
            "yubikey-fido",
            &payload,
            &root_key(),
            key_ref(),
            "test",
        )
        .unwrap();

        let got = w
            .get(&fp, "yubikey-fido", &root_key())
            .unwrap()
            .expect("yubikey-fido entry present");
        match got {
            WalletPayload::YubikeyFido(r) => {
                assert_eq!(r.pin, "654321");
                assert_eq!(r.application.as_deref(), Some("ssh:"));
                assert_eq!(
                    r.credential_id.as_ref().map(|b| b.to_vec()),
                    Some(vec![3u8; 16])
                );
            }
            _ => panic!("wrong payload kind"),
        }
    }
}
