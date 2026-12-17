fn soft_signer_from_jwk(jwk: &serde_json::Value) -> Box<dyn kryptering::Signer> {
    use kryptering::software::SoftwareSigner;
    let key = jose_rs::jwk::jwk_to_signature_key(
        jwk,
        jose_rs::JwsAlgorithm::ES256,
        jose_rs::jwk::JwkOp::Sign,
    ).expect("jwk converts");
    Box::new(SoftwareSigner::new(
        kryptering::SignatureAlgorithm::Ecdsa(
            kryptering::algorithm::Curve::P256,
            kryptering::HashAlgorithm::Sha256),
        key).expect("signer"))
}
