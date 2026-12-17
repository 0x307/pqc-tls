//! C-1 / C-2 unit tests: strict serde, file validation, key/cert matching, kx groups, URL
//! policy, path root, DEV-ONLY markers.

#[path = "support/watchdog.rs"]
mod watchdog;

mod common;

use std::path::{Path, PathBuf};

use pqc_tls::rustls::NamedGroup;
use pqc_tls::{
    check_nats_url, check_no_dev_marker, kx_group_names, EndpointError, KeyExchange, PathRoot,
    Profile, TlsClientConfig, TlsError, TlsFile, DEV_ONLY_MARKER,
};
use common::{client_files, tls_config, write, Ca, LEAF_NOT_AFTER_UNIX};

fn setup() -> (tempfile::TempDir, TlsClientConfig) {
    let d = tempfile::tempdir().unwrap();
    let ca = Ca::new("server-ca");
    let f = client_files(d.path(), "t", &ca, &ca);
    let cfg = tls_config(&f, "localhost", KeyExchange::PqOnly);
    (d, cfg)
}

// ---------------------------------------------------------------- serde

const TOML_OK: &str = r#"
ca_file = "/etc/aethel/public/ca/server-ca.pem"
cert_file = "/run/secrets/aethel/node/tls/tls.crt"
key_file = "/run/secrets/aethel/node/tls/tls.key"
server_name = "nats.aethel.example"
"#;

#[test]
fn serde_toml_defaults() {
    let _w = watchdog::arm(watchdog::UNIT);
    let c: TlsClientConfig = toml::from_str(TOML_OK).unwrap();
    assert!(c.handshake_first);
    assert_eq!(c.key_exchange, KeyExchange::PqOnly);
    assert_eq!(c.server_name, "nats.aethel.example");
    let c: TlsClientConfig = toml::from_str(&format!(
        "{TOML_OK}handshake_first = false\nkey_exchange = \"pq_only\"\n"
    ))
    .unwrap();
    assert!(!c.handshake_first);
    assert_eq!(c.key_exchange, KeyExchange::PqOnly);
}

#[test]
fn serde_toml_rejects_unknown_and_bad_values() {
    let _w = watchdog::arm(watchdog::UNIT);
    for extra in [
        "insecure_skip_verify = true\n",
        "system_roots = true\n",
        "key_exchange = \"classical\"\n",
        "key_exchange = \"PqOnly\"\n",
        "handshake_first = \"yes\"\n",
    ] {
        assert!(
            toml::from_str::<TlsClientConfig>(&format!("{TOML_OK}{extra}")).is_err(),
            "{extra}"
        );
    }
    // every path + server_name is mandatory
    for drop in ["ca_file", "cert_file", "key_file", "server_name"] {
        let t: String = TOML_OK
            .lines()
            .filter(|l| !l.starts_with(drop))
            .map(|l| format!("{l}\n"))
            .collect();
        assert!(toml::from_str::<TlsClientConfig>(&t).is_err(), "{drop}");
    }
}

#[test]
fn serde_json_roundtrip_and_unknown_rejected() {
    let _w = watchdog::arm(watchdog::UNIT);
    let j = r#"{"ca_file":"/a","cert_file":"/b","key_file":"/c","server_name":"localhost"}"#;
    let c: TlsClientConfig = serde_json::from_str(j).unwrap();
    assert!(c.handshake_first);
    assert_eq!(c.key_exchange, KeyExchange::PqOnly);
    let back: TlsClientConfig = serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
    assert_eq!(back, c);
    let s = serde_json::to_string(&c).unwrap();
    assert!(s.contains("\"key_exchange\":\"pq_only\""), "{s}");
    let j2 = r#"{"ca_file":"/a","cert_file":"/b","key_file":"/c","server_name":"localhost","key_exchange":"pq_only"}"#;
    assert_eq!(
        serde_json::from_str::<TlsClientConfig>(j2)
            .unwrap()
            .key_exchange,
        KeyExchange::PqOnly
    );
    let bad = r#"{"ca_file":"/a","cert_file":"/b","key_file":"/c","server_name":"localhost","verify":false}"#;
    assert!(serde_json::from_str::<TlsClientConfig>(bad).is_err());
}

// ---------------------------------------------------------------- validate / build

#[test]
fn valid_config_validates_and_builds_tls13_only() {
    let _w = watchdog::arm(watchdog::UNIT);
    let (_d, cfg) = setup();
    cfg.validate().unwrap();
    let a = cfg.build().unwrap();
    let b = cfg.build().unwrap();
    assert!(!std::sync::Arc::ptr_eq(&a, &b), "a fresh config per call");
    assert!(a.alpn_protocols.is_empty());
    assert!(a.client_auth_cert_resolver.has_certs());
    let groups: Vec<NamedGroup> = a
        .crypto_provider()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(groups, vec![NamedGroup::X25519MLKEM768]);
    let suites: Vec<_> = a
        .crypto_provider()
        .cipher_suites
        .iter()
        .map(|suite| suite.suite())
        .collect();
    assert_eq!(suites.len(), 2);
    assert!(suites.contains(&pqc_tls::rustls::CipherSuite::TLS13_AES_256_GCM_SHA384));
    assert!(suites.contains(&pqc_tls::rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256));
    assert!(a
        .crypto_provider()
        .cipher_suites
        .iter()
        .all(|s| s.version().version == pqc_tls::rustls::ProtocolVersion::TLSv1_3));
    assert_eq!(cfg.cert_not_after_unix().unwrap(), LEAF_NOT_AFTER_UNIX);
    assert_eq!(
        pqc_tls::cert_not_after_unix(&cfg.cert_file).unwrap(),
        LEAF_NOT_AFTER_UNIX
    );
}

#[test]
fn pq_only_offers_only_the_hybrid_group() {
    let _w = watchdog::arm(watchdog::UNIT);
    assert_eq!(
        kx_group_names(KeyExchange::PqOnly),
        vec![NamedGroup::X25519MLKEM768]
    );
    let (_d, mut cfg) = setup();
    cfg.key_exchange = KeyExchange::PqOnly;
    let c = cfg.build().unwrap();
    let groups: Vec<NamedGroup> = c
        .crypto_provider()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(groups, vec![NamedGroup::X25519MLKEM768]);
}

#[test]
fn empty_fields_refused() {
    let _w = watchdog::arm(watchdog::UNIT);
    let (_d, cfg) = setup();
    for (f, name) in [
        (
            TlsClientConfig {
                ca_file: PathBuf::new(),
                ..cfg.clone()
            },
            "ca_file",
        ),
        (
            TlsClientConfig {
                cert_file: PathBuf::new(),
                ..cfg.clone()
            },
            "cert_file",
        ),
        (
            TlsClientConfig {
                key_file: PathBuf::new(),
                ..cfg.clone()
            },
            "key_file",
        ),
        (
            TlsClientConfig {
                server_name: String::new(),
                ..cfg.clone()
            },
            "server_name",
        ),
    ] {
        match f.validate() {
            Err(TlsError::EmptyField(n)) => assert_eq!(n, name),
            other => panic!("{name}: {other:?}"),
        }
    }
}

#[test]
fn server_name_syntax() {
    let _w = watchdog::arm(watchdog::UNIT);
    let (_d, cfg) = setup();
    for ok in ["localhost", "nats.aethel.example", "127.0.0.1", "::1"] {
        let c = TlsClientConfig {
            server_name: ok.into(),
            ..cfg.clone()
        };
        c.server_name().unwrap_or_else(|e| panic!("{ok}: {e}"));
    }
    let long = format!("{}.example", "a".repeat(250));
    for bad in [
        "bad name",
        "a..b",
        "[::1]",
        "-x.example",
        "x.example\n",
        "nats://host",
        long.as_str(),
    ] {
        let c = TlsClientConfig {
            server_name: bad.into(),
            ..cfg.clone()
        };
        assert!(
            matches!(c.validate(), Err(TlsError::InvalidServerName(_))),
            "{bad:?}"
        );
    }
}

#[test]
fn missing_file_and_directory_refused() {
    let _w = watchdog::arm(watchdog::UNIT);
    let (d, cfg) = setup();
    let c = TlsClientConfig {
        ca_file: d.path().join("nope.pem"),
        ..cfg.clone()
    };
    assert!(matches!(
        c.validate(),
        Err(TlsError::Read {
            file: TlsFile::Ca,
            ..
        })
    ));
    let c = TlsClientConfig {
        cert_file: d.path().to_path_buf(),
        ..cfg.clone()
    };
    assert!(matches!(
        c.validate(),
        Err(TlsError::Read {
            file: TlsFile::Cert,
            ..
        })
    ));
    let c = TlsClientConfig {
        key_file: d.path().join("missing.key"),
        ..cfg
    };
    assert!(c.validate().is_err());
}

#[test]
fn empty_ca_and_key_in_public_files_refused() {
    let _w = watchdog::arm(watchdog::UNIT);
    let (d, cfg) = setup();
    let empty = write(d.path(), "empty.pem", "no pem here\n");
    let c = TlsClientConfig {
        ca_file: empty.clone(),
        ..cfg.clone()
    };
    assert!(matches!(
        c.validate(),
        Err(TlsError::Pem {
            file: TlsFile::Ca,
            ..
        })
    ));
    let c = TlsClientConfig {
        cert_file: empty,
        ..cfg.clone()
    };
    assert!(matches!(
        c.validate(),
        Err(TlsError::Pem {
            file: TlsFile::Cert,
            ..
        })
    ));
    // a private key inside the (public) CA bundle
    let key = std::fs::read_to_string(&cfg.key_file).unwrap();
    let ca = std::fs::read_to_string(&cfg.ca_file).unwrap();
    let leaky = write(d.path(), "leaky-ca.pem", &format!("{ca}{key}"));
    let c = TlsClientConfig {
        ca_file: leaky,
        ..cfg.clone()
    };
    let e = c.validate().unwrap_err();
    assert!(
        matches!(
            e,
            TlsError::Pem {
                file: TlsFile::Ca,
                ..
            }
        ),
        "{e}"
    );
    assert!(
        !e.to_string().contains("PRIVATE"),
        "no key material in errors"
    );
}

#[test]
fn key_file_must_hold_exactly_one_key() {
    let _w = watchdog::arm(watchdog::UNIT);
    let (d, cfg) = setup();
    let key = std::fs::read_to_string(&cfg.key_file).unwrap();
    let cert = std::fs::read_to_string(&cfg.cert_file).unwrap();
    for (name, content) in [
        ("two.key", format!("{key}{key}")),
        ("none.key", "nothing\n".to_string()),
        ("with-cert.key", format!("{key}{cert}")),
        (
            "broken.key",
            "-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n".to_string(),
        ),
    ] {
        let p = write(d.path(), name, &content);
        let c = TlsClientConfig {
            key_file: p,
            ..cfg.clone()
        };
        let e = c.validate().unwrap_err();
        assert!(
            matches!(
                e,
                TlsError::Pem {
                    file: TlsFile::Key,
                    ..
                }
            ),
            "{name}: {e}"
        );
        let s = e.to_string();
        assert!(!s.contains("MII") && !s.contains("!!!!"), "{name}: {s}");
    }
}

/// R-TLS-6 / V1-20: through the public API on Windows, a key file with an Everyone:R ACE is
/// refused under the production profile (and by the profile-less, strict entry points), while
/// the dev profile warns and continues; an owner-only file is accepted by all of them.
#[cfg(windows)]
#[test]
fn windows_key_acl_is_enforced_per_profile() {
    let _w = watchdog::arm(watchdog::UNIT);
    let (d, cfg) = setup();
    let key = std::fs::read_to_string(&cfg.key_file).unwrap();

    // owner-only: accepted everywhere
    let ok = write(d.path(), "owner-only.key", &key);
    let good = TlsClientConfig {
        key_file: ok,
        ..cfg.clone()
    };
    good.validate_for(Profile::Production).unwrap();
    good.validate_for(Profile::Dev).unwrap();
    good.validate().unwrap();
    good.build_client_config_with_resolver_for(Profile::Production)
        .unwrap();

    // Everyone:R
    let open = write(d.path(), "everyone.key", &key);
    common::grant(&open, "*S-1-1-0:R");
    let bad = TlsClientConfig {
        key_file: open,
        ..cfg
    };
    for r in [
        bad.validate_for(Profile::Production),
        bad.validate(), // strict by default: no profile, no leniency
        bad.build().map(|_| ()),
        bad.build_client_config().map(|_| ()),
    ] {
        match r {
            Err(TlsError::KeyPermissions { reason, .. }) => {
                assert!(reason.contains("production targets Linux"), "{reason}");
                assert!(reason.contains("S-1-1-0"), "{reason}");
            }
            other => panic!("expected KeyPermissions, got {other:?}"),
        }
    }
    // dev: warns (once per path) and continues
    bad.validate_for(Profile::Dev).unwrap();
    bad.validate_for(Profile::Dev).unwrap();
    bad.build_client_config_with_resolver_for(Profile::Dev)
        .unwrap();
}

#[test]
fn cert_key_mismatch_refused() {
    let _w = watchdog::arm(watchdog::UNIT);
    let (d, cfg) = setup();
    let other = Ca::new("other");
    let (_c, other_key) = other.leaf("x", &[], false);
    let p = write(d.path(), "other.key", &other_key);
    let c = TlsClientConfig { key_file: p, ..cfg };
    assert!(matches!(c.validate(), Err(TlsError::KeyMismatch { .. })));
}

#[test]
fn oversized_file_refused() {
    let _w = watchdog::arm(watchdog::UNIT);
    let (d, cfg) = setup();
    let ca = std::fs::read_to_string(&cfg.ca_file).unwrap();
    let big = format!("{ca}{}", "#".repeat(1024 * 1024 + 1));
    let p = write(d.path(), "big.pem", &big);
    let c = TlsClientConfig { ca_file: p, ..cfg };
    match c.validate() {
        Err(TlsError::Read { reason, .. }) => assert!(reason.contains("1 MiB"), "{reason}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn parent_dir_paths_refused() {
    let _w = watchdog::arm(watchdog::UNIT);
    let (d, cfg) = setup();
    let sneaky = d.path().join("sub").join("..").join("t-ca.pem");
    let c = TlsClientConfig {
        ca_file: sneaky,
        ..cfg
    };
    assert!(matches!(c.validate(), Err(TlsError::BadPath { .. })));
}

#[test]
fn build_rereads_rotated_files() {
    let _w = watchdog::arm(watchdog::UNIT);
    let (d, cfg) = setup();
    cfg.build().unwrap();
    // rotate the key to a non-matching one: the next build must see it
    let (_c, k2) = Ca::new("rot").leaf("y", &[], false);
    write(d.path(), "t-client.key", &k2);
    assert!(matches!(cfg.build(), Err(TlsError::KeyMismatch { .. })));
}

// ---------------------------------------------------------------- path root / marker

#[test]
fn with_path_root_maps_all_three_files() {
    let _w = watchdog::arm(watchdog::UNIT);
    let c: TlsClientConfig = toml::from_str(TOML_OK).unwrap();
    let m = c.with_path_root(&PathRoot::new("/tmp/check"));
    assert_eq!(
        m.ca_file,
        Path::new("/tmp/check/etc/aethel/public/ca/server-ca.pem")
    );
    assert_eq!(
        m.cert_file,
        Path::new("/tmp/check/run/secrets/aethel/node/tls/tls.crt")
    );
    assert_eq!(
        m.key_file,
        Path::new("/tmp/check/run/secrets/aethel/node/tls/tls.key")
    );
    assert_eq!(m.server_name, c.server_name);
    assert_eq!(c.with_path_root(&PathRoot::none()), c);
    // `..` is never rewritten under the root and is then refused by validate()
    let evil = TlsClientConfig {
        key_file: "/run/secrets/aethel/../../../etc/shadow".into(),
        ..c
    };
    let m = evil.with_path_root(&PathRoot::new("/tmp/check"));
    assert_eq!(m.key_file, evil.key_file);
    assert!(matches!(m.validate(), Err(TlsError::BadPath { .. })));
    assert!(PathRoot::new("/tmp/check").try_map(&evil.key_file).is_err());
}

#[test]
fn dev_marker_detected_for_config_paths() {
    let _w = watchdog::arm(watchdog::UNIT);
    let (d, cfg) = setup();
    check_no_dev_marker(&cfg.paths()).unwrap();
    std::fs::write(
        d.path().join(DEV_ONLY_MARKER),
        b"generated by aethel-provision dev init\n",
    )
    .unwrap();
    assert!(matches!(
        check_no_dev_marker(&cfg.paths()),
        Err(TlsError::DevMarker(_))
    ));
}

// ---------------------------------------------------------------- URL policy

fn tls() -> TlsClientConfig {
    toml::from_str(TOML_OK).unwrap()
}

#[test]
fn url_tls_scheme_rules() {
    let _w = watchdog::arm(watchdog::UNIT);
    let t = tls();
    let p = check_nats_url(
        "tls://nats.aethel.example:4222",
        Some(&t),
        false,
        Profile::Production,
    )
    .unwrap();
    assert!(p.scheme_tls && !p.loopback);
    assert_eq!((p.host.as_str(), p.port), ("nats.aethel.example", 4222));
    let p = check_nats_url("tls://127.0.0.1:4222", Some(&t), false, Profile::Production).unwrap();
    assert!(p.loopback);
    let p = check_nats_url("tls://[::1]:4222", Some(&t), false, Profile::Dev).unwrap();
    assert_eq!(p.host, "::1");
    assert_eq!(p.url(), "tls://[::1]:4222");
    assert!(matches!(
        p.transport(Some(&t)),
        Ok(pqc_tls::NatsTransport::Tls(_))
    ));
    assert_eq!(
        check_nats_url("tls://nats.aethel.example:4222", None, true, Profile::Dev),
        Err(EndpointError::TlsSchemeWithoutTls)
    );
}

#[test]
fn url_plaintext_rules() {
    let _w = watchdog::arm(watchdog::UNIT);
    let t = tls();
    // loopback + flag + dev: accepted
    for u in [
        "nats://127.0.0.1:4222",
        "nats://localhost:4222",
        "nats://[::1]:4222",
        "nats://127.1.2.3:1",
    ] {
        let p = check_nats_url(u, None, true, Profile::Dev).unwrap_or_else(|e| panic!("{u}: {e}"));
        assert!(!p.scheme_tls && p.loopback, "{u}");
    }
    // without the flag
    assert_eq!(
        check_nats_url("nats://127.0.0.1:4222", None, false, Profile::Dev),
        Err(EndpointError::PlaintextLoopbackNotAllowed)
    );
    // production refuses plaintext even on loopback with the flag
    assert_eq!(
        check_nats_url("nats://127.0.0.1:4222", None, true, Profile::Production),
        Err(EndpointError::PlaintextInProduction)
    );
    // non-loopback plaintext: always refused, every flag combination
    for u in [
        "nats://10.0.0.5:4222",
        "nats://nats.aethel.example:4222",
        "nats://[2001:db8::1]:4222",
        "nats://0.0.0.0:4222",
        "nats://[::ffff:127.0.0.1]:4222",
        "nats://localhost.evil.example:4222",
    ] {
        for allow in [false, true] {
            for prof in [Profile::Dev, Profile::Production] {
                assert_eq!(
                    check_nats_url(u, None, allow, prof),
                    Err(EndpointError::PlaintextNonLoopback),
                    "{u} {allow} {prof:?}"
                );
            }
        }
    }
    // nats:// with a TLS section is ambiguous
    assert_eq!(
        check_nats_url("nats://127.0.0.1:4222", Some(&t), true, Profile::Dev),
        Err(EndpointError::PlaintextWithTls)
    );
}

#[test]
fn url_embedded_credentials_always_refused() {
    let _w = watchdog::arm(watchdog::UNIT);
    let t = tls();
    for u in [
        "nats://user:pass@127.0.0.1:4222",
        "nats://token@127.0.0.1:4222",
        "tls://user:pass@nats.aethel.example:4222",
        "tls://@nats.aethel.example:4222",
        "tls://u:p@[::1]:4222/x",
    ] {
        for tls in [None, Some(&t)] {
            let e = check_nats_url(u, tls, true, Profile::Dev).unwrap_err();
            assert_eq!(e, EndpointError::EmbeddedCredentials, "{u}");
            let s = e.to_string();
            assert!(
                !s.contains("user:") && !s.contains("token@") && !s.contains("u:p"),
                "url must not be echoed: {s}"
            );
        }
    }
}

#[test]
fn url_syntax_rules() {
    let _w = watchdog::arm(watchdog::UNIT);
    let t = tls();
    let chk = |u: &str| check_nats_url(u, Some(&t), true, Profile::Dev);
    assert_eq!(chk(""), Err(EndpointError::Empty));
    assert_eq!(
        chk(&format!("tls://{}:1", "a".repeat(3000))),
        Err(EndpointError::TooLong)
    );
    for u in [
        "http://h:1",
        "TLS://h:1",
        "ws://h:1",
        "h:4222",
        "tls:/h:1",
        "tls//h:1",
    ] {
        assert_eq!(chk(u), Err(EndpointError::BadScheme), "{u}");
    }
    for u in [
        "tls://h:4222/",
        "tls://h:4222/path",
        "tls://h:4222?x=1",
        "tls://h:4222#f",
    ] {
        assert_eq!(chk(u), Err(EndpointError::PathQueryFragment), "{u}");
    }
    for u in ["tls://h", "tls://[::1]", "tls://h:"] {
        assert_eq!(chk(u), Err(EndpointError::MissingPort), "{u}");
    }
    for u in [
        "tls://h:0",
        "tls://h:65536",
        "tls://h:+1",
        "tls://h:04222",
        "tls://h:42a",
        "tls://h:999999",
    ] {
        assert_eq!(chk(u), Err(EndpointError::BadPort), "{u}");
    }
    for u in [
        "tls://::1:4222",
        "tls://[::1:4222",
        "tls://::1]:4222",
        "tls://[127.0.0.1]:4222",
        "tls://[::1]x:4222",
        "tls://:4222",
        "tls://a..b:4222",
        "tls://-a.example:4222",
        "tls://a-.example:4222",
        "tls://a_b.example:4222",
        "tls://h.example.:4222",
        "tls://256.0.0.1:4222",
        "tls://1.2.3:4222",
        "tls://01.2.3.4:4222",
        "tls://a.123:4222",
        "tls://[fe80::1%25eth0]:4222",
        "tls://a,b:4222",
        "tls://h\\x:4222",
    ] {
        assert!(
            matches!(chk(u), Err(EndpointError::BadHost(_))),
            "{u}: {:?}",
            chk(u)
        );
    }
    for u in ["tls://h :4222", "tls://h\t:1", "tls://hé:1", " tls://h:1"] {
        assert_eq!(chk(u), Err(EndpointError::IllegalCharacters), "{u:?}");
    }
    let long_label = format!("tls://{}.example:4222", "a".repeat(64));
    assert!(matches!(chk(&long_label), Err(EndpointError::BadHost(_))));
    assert!(chk("tls://nats-0.aethel-nats-headless.aethel.svc:4222").is_ok());
    assert!(chk("tls://NATS.Example:65535").is_ok());
}

#[test]
fn production_rejects_classical_fallback_and_pre_tls_greetings() {
    let (_dir, mut tls) = setup();
    tls.key_exchange = KeyExchange::PqPreferred;
    for cfg in [
        tls.clone(),
        TlsClientConfig {
            handshake_first: false,
            key_exchange: KeyExchange::PqOnly,
            ..tls
        },
    ] {
        assert!(matches!(
            check_nats_url(
                "tls://localhost:4222",
                Some(&cfg),
                false,
                Profile::Production
            ),
            Err(EndpointError::ProductionHandshakePolicy)
        ));
        assert!(matches!(
            cfg.build(),
            Err(TlsError::ProductionHandshakePolicy)
        ));
        assert!(cfg.build_for(Profile::Dev).is_ok());
    }
}
