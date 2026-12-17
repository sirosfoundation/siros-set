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
