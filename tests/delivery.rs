//! Destination delivery is part of the chain operation: clones may share
//! one emitter only when file order and signed prev/bseq order agree.

use std::sync::{Arc, Barrier};

use serde_json::json;
use siros_set::{uris, Destination, Emitter};

fn signer() -> (Arc<dyn kryptering::Signer>, kryptering::SoftwareVerifier) {
    use kryptering::{
        EcCurve, HashAlgorithm, SignatureAlgorithm, SoftwareSigner, SoftwareVerifier,
    };

    let jwk = jose_rs::jwk::generate_ec("P-256").expect("keygen");
    let signing_key = jose_rs::jwk::jwk_to_signature_key(
        &jwk,
        jose_rs::JwsAlgorithm::ES256,
        jose_rs::jwk::JwkOp::Sign,
    )
    .expect("private key");
    let verifying_key = jose_rs::jwk::jwk_to_signature_key(
        &jwk,
        jose_rs::JwsAlgorithm::ES256,
        jose_rs::jwk::JwkOp::Verify,
    )
    .expect("public key");
    let algorithm = SignatureAlgorithm::Ecdsa(EcCurve::P256, HashAlgorithm::Sha256);
    (
        Arc::new(SoftwareSigner::new(algorithm, signing_key).expect("signer")),
        SoftwareVerifier::new(algorithm, verifying_key).expect("verifier"),
    )
}

#[test]
fn concurrent_clones_deliver_in_chain_order() {
    const THREADS: usize = 8;
    const PER_THREAD: usize = 8;

    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("audit.jsonl");
    let (signer, verifier) = signer();
    let emitter = Emitter::new(
        signer,
        "https://issuer.example.org",
        "audit-key-1",
        Destination::parse(&format!("file://{}", path.display())).expect("destination"),
    );
    let barrier = Arc::new(Barrier::new(THREADS));
    let mut workers = Vec::new();
    for worker in 0..THREADS {
        let emitter = emitter.clone();
        let barrier = barrier.clone();
        workers.push(std::thread::spawn(move || {
            barrier.wait();
            for record in 0..PER_THREAD {
                emitter
                    .emit(
                        uris::CREDENTIAL_ISSUED,
                        json!({"worker": worker, "record": record}),
                    )
                    .expect("delivery succeeds");
            }
        }));
    }
    for worker in workers {
        worker.join().expect("worker completes");
    }

    let content = std::fs::read_to_string(path).expect("audit log");
    let mut previous_jws: Option<String> = None;
    for (index, line) in content.lines().enumerate() {
        let line: serde_json::Value = serde_json::from_str(line).expect("secevent JSON");
        let jws = line["jws"].as_str().expect("compact JWS");
        let record = siros_set::parse_and_verify(jws, &|input, signature| {
            kryptering::Verifier::verify(&verifier, input, signature).expect("verification runs")
        })
        .expect("signature and record verify");
        assert_eq!(record.bseq, index as u64, "file order is bseq order");
        let expected_prev = previous_jws
            .as_deref()
            .map(|jws| siros_set::sha256_hex(jws.as_bytes()))
            .unwrap_or_default();
        assert_eq!(record.prev, expected_prev, "file order is prev order");
        previous_jws = Some(jws.to_owned());
    }
    assert_eq!(content.lines().count(), THREADS * PER_THREAD);
}

#[test]
fn a_failed_delivery_is_retried_before_the_next_record() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("audit.jsonl");
    let (signer, verifier) = signer();
    let emitter = Emitter::new(
        signer,
        "https://issuer.example.org",
        "audit-key-1",
        Destination::parse(&format!("file://{}", path.display())).expect("destination"),
    );
    emitter
        .emit(uris::STATUS_ALLOCATED, json!({"record": 0}))
        .expect("first delivery");

    let before_outage = std::fs::read_to_string(&path).expect("preserve the first log");
    std::fs::remove_file(&path).expect("remove the first log");
    std::fs::create_dir(&path).expect("make the destination unopenable");
    emitter
        .emit(uris::CREDENTIAL_ISSUED, json!({"record": 1}))
        .expect_err("the outage is surfaced");

    std::fs::remove_dir(&path).expect("restore the destination parent");
    std::fs::write(&path, before_outage).expect("restore the pre-outage log");
    emitter
        .emit(uris::CREDENTIAL_FAILED, json!({"record": 2}))
        .expect("recovery delivers the pending line, then the new one");

    let content = std::fs::read_to_string(path).expect("audit log");
    let expected = [
        uris::STATUS_ALLOCATED,
        uris::CREDENTIAL_ISSUED,
        uris::CREDENTIAL_FAILED,
    ];
    let mut previous_jws: Option<String> = None;
    for (index, (line, uri)) in content.lines().zip(expected).enumerate() {
        let line: serde_json::Value = serde_json::from_str(line).expect("secevent JSON");
        let jws = line["jws"].as_str().expect("compact JWS");
        let record = siros_set::parse_and_verify(jws, &|input, signature| {
            kryptering::Verifier::verify(&verifier, input, signature).expect("verification runs")
        })
        .expect("signature and record verify");
        assert_eq!(record.bseq, index as u64);
        assert_eq!(
            record.payload["events"].as_object().unwrap()[uri]["record"],
            index
        );
        let expected_prev = previous_jws
            .as_deref()
            .map(|jws| siros_set::sha256_hex(jws.as_bytes()))
            .unwrap_or_default();
        assert_eq!(record.prev, expected_prev);
        previous_jws = Some(jws.to_owned());
    }
    assert_eq!(content.lines().count(), 3);
}

#[test]
fn retry_pending_delivers_without_a_new_record() {
    // A failing destination parks the line; retry_pending drives recovery
    // on its own schedule — WITHOUT signing or admitting a new record.
    let dir = tempfile::tempdir().expect("tmpdir");
    let sub = dir.path().join("audit");
    std::fs::create_dir(&sub).expect("mkdir");
    let path = sub.join("set.log");
    let dest = Destination::parse(&format!("file://{}", path.display())).expect("destination");
    let (signer, _) = signer();
    let emitter = Emitter::new(signer, "https://flow.siros.org", "k", dest);

    // The destination's directory disappears: the emission signs, parks the
    // line as pending, and the delivery error returns.
    std::fs::remove_dir_all(&sub).expect("rmdir");
    assert!(emitter
        .emit(uris::FLOW_TRANSITIONED, serde_json::json!({"flow": "f-1"}))
        .is_err());

    // retry_pending with the destination still down: the error returns and
    // the line STAYS queued.
    assert!(emitter.retry_pending().is_err());

    // The destination recovers: the pending line delivers alone — no new
    // record is signed (the file receives exactly one line).
    std::fs::create_dir(&sub).expect("mkdir back");
    assert!(
        emitter.retry_pending().expect("retry"),
        "a pending line existed and delivered"
    );
    assert!(
        !emitter.retry_pending().expect("clean retry"),
        "nothing pending after the recovery"
    );
    let delivered = std::fs::read_to_string(&path).expect("read");
    assert_eq!(delivered.lines().count(), 1);
    assert!(delivered.contains("urn:siros:audit:flow:transitioned"));

    // The chain continues from the recovered line's prev: the next
    // emission links against the delivered record's JWS.
    emitter
        .emit(uris::FLOW_TRANSITIONED, serde_json::json!({"flow": "f-2"}))
        .expect("emit after recovery");
    let content = std::fs::read_to_string(&path).expect("read");
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 2);
    let first_jws: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    let second: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(
        second["prev"].as_str().unwrap(),
        siros_set::sha256_hex(first_jws["jws"].as_str().unwrap().as_bytes())
    );
}
