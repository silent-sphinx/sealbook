//! HTTP surface shared by every route: the blanket security headers and the
//! self-describing crypto profile endpoint.

use axum::http::header;
use axum::middleware::Next;
use axum::response::Response;
use axum::Json;
use serde::Serialize;

use sealbook_crypto::opaque::OPAQUE_KSF;
use sealbook_crypto::{PHRASE_SCHEME, XWING_CIPHERSUITE};
use sealbook_protocol::PROTOCOL_VERSION;

#[derive(Serialize)]
pub(crate) struct CryptoProfile {
    protocol: &'static str,
    server_version: &'static str,
    tls_version: &'static str,
    tls_kx_preferred: &'static str,
    tls_kx_pq_required: bool,
    hpke_ciphersuite: &'static str,
    signature_algorithms: [&'static str; 2],
    object_aead: &'static str,
    phrase_recovery_scheme: &'static str,
    opaque_ksf: &'static str,
    /// Whether the server withholds the OPAQUE credential response until the
    /// device has proved possession of its keys.
    opaque_requires_device_proof: bool,
}

pub(crate) async fn crypto_profile() -> Json<CryptoProfile> {
    Json(CryptoProfile {
        protocol: PROTOCOL_VERSION,
        server_version: env!("CARGO_PKG_VERSION"),
        tls_version: "TLS1.3",
        tls_kx_preferred: "X25519MLKEM768",
        tls_kx_pq_required: true,
        hpke_ciphersuite: XWING_CIPHERSUITE,
        signature_algorithms: ["ML-DSA-65", "Ed25519"],
        object_aead: "XChaCha20-Poly1305-256",
        phrase_recovery_scheme: PHRASE_SCHEME,
        opaque_ksf: OPAQUE_KSF,
        opaque_requires_device_proof: true,
    })
}

pub(crate) async fn security_headers(request: axum::extract::Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, "no-cache".parse().unwrap());
    headers.insert("x-content-type-options", "nosniff".parse().unwrap());
    headers.insert("x-frame-options", "DENY".parse().unwrap());
    headers.insert(
        "referrer-policy",
        "strict-origin-when-cross-origin".parse().unwrap(),
    );
    headers.insert(
        "strict-transport-security",
        "max-age=31536000; includeSubDomains".parse().unwrap(),
    );
    headers.insert("cross-origin-opener-policy", "same-origin".parse().unwrap());
    headers.insert(
        "cross-origin-resource-policy",
        "same-origin".parse().unwrap(),
    );
    headers.insert(
        "content-security-policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self';"
            .parse()
            .unwrap(),
    );
    response
}
