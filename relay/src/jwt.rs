//! The two JSON Web Tokens the relay makes: ES256 for APNs and RS256 for
//! Google's token endpoint. Both keys come as PKCS#8 PEM files.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, RsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING, RSA_PKCS1_SHA256,
};
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    #[error("not a PEM \"PRIVATE KEY\" (PKCS#8) block")]
    NotPem,
    #[error("the key is not a {0} PKCS#8 key the relay can use: {1}")]
    Rejected(&'static str, String),
}

/// The DER inside the first `-----BEGIN PRIVATE KEY-----` block.
pub fn pkcs8_from_pem(pem: &str) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    const BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
    const END: &str = "-----END PRIVATE KEY-----";
    let start = pem.find(BEGIN).ok_or(KeyError::NotPem)? + BEGIN.len();
    let len = pem[start..].find(END).ok_or(KeyError::NotPem)?;
    let b64: Zeroizing<String> = Zeroizing::new(
        pem[start..start + len]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect(),
    );
    STANDARD
        .decode(b64.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| KeyError::NotPem)
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// `base64url(header) "." base64url(claims)`.
fn signing_input(header: &serde_json::Value, claims: &serde_json::Value) -> String {
    format!(
        "{}.{}",
        b64(header.to_string().as_bytes()),
        b64(claims.to_string().as_bytes())
    )
}

/// An ES256 (P-256, SHA-256) signing key.
pub struct Es256Key {
    pair: EcdsaKeyPair,
    rng: SystemRandom,
}

impl std::fmt::Debug for Es256Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Es256Key(<redacted>)")
    }
}

impl Es256Key {
    pub fn from_pem(pem: &str) -> Result<Self, KeyError> {
        let der = pkcs8_from_pem(pem)?;
        let rng = SystemRandom::new();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der, &rng)
            .map_err(|e| KeyError::Rejected("P-256", e.to_string()))?;
        Ok(Es256Key { pair, rng })
    }

    /// A signed token. The signature is JWS's `r ‖ s`, which is what ring's
    /// fixed-length encoding gives.
    pub fn token(
        &self,
        header: &serde_json::Value,
        claims: &serde_json::Value,
    ) -> Result<String, ring::error::Unspecified> {
        let input = signing_input(header, claims);
        let sig = self.pair.sign(&self.rng, input.as_bytes())?;
        Ok(format!("{input}.{}", b64(sig.as_ref())))
    }
}

/// An RS256 (RSASSA-PKCS1-v1_5, SHA-256) signing key.
pub struct Rs256Key {
    pair: RsaKeyPair,
    rng: SystemRandom,
}

impl std::fmt::Debug for Rs256Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Rs256Key(<redacted>)")
    }
}

impl Rs256Key {
    pub fn from_pem(pem: &str) -> Result<Self, KeyError> {
        let der = pkcs8_from_pem(pem)?;
        let pair =
            RsaKeyPair::from_pkcs8(&der).map_err(|e| KeyError::Rejected("RSA", e.to_string()))?;
        Ok(Rs256Key {
            pair,
            rng: SystemRandom::new(),
        })
    }

    pub fn token(
        &self,
        header: &serde_json::Value,
        claims: &serde_json::Value,
    ) -> Result<String, ring::error::Unspecified> {
        let input = signing_input(header, claims);
        let mut sig = vec![0u8; self.pair.public().modulus_len()];
        self.pair
            .sign(&RSA_PKCS1_SHA256, &self.rng, input.as_bytes(), &mut sig)?;
        Ok(format!("{input}.{}", b64(&sig)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED};

    fn pem(der: &[u8]) -> String {
        let body = STANDARD.encode(der);
        let lines: Vec<&str> = body
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            lines.join("\n")
        )
    }

    #[test]
    fn es256_tokens_verify() {
        let rng = SystemRandom::new();
        let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key = Es256Key::from_pem(&pem(der.as_ref())).unwrap();
        let t = key
            .token(
                &serde_json::json!({"alg": "ES256", "kid": "K"}),
                &serde_json::json!({"iss": "T", "iat": 1}),
            )
            .unwrap();
        let (input, sig) = t.rsplit_once('.').unwrap();
        let sig = URL_SAFE_NO_PAD.decode(sig).unwrap();
        assert_eq!(sig.len(), 64);
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key.pair.public_key().as_ref())
            .verify(input.as_bytes(), &sig)
            .unwrap();
        assert_eq!(format!("{key:?}"), "Es256Key(<redacted>)");
    }

    #[test]
    fn bad_pem_is_refused() {
        assert_eq!(pkcs8_from_pem("hello").unwrap_err(), KeyError::NotPem);
        assert_eq!(
            pkcs8_from_pem("-----BEGIN PRIVATE KEY-----\n!!\n-----END PRIVATE KEY-----")
                .unwrap_err(),
            KeyError::NotPem
        );
        let junk = pem(b"not a key");
        assert!(matches!(
            Es256Key::from_pem(&junk),
            Err(KeyError::Rejected(..))
        ));
        assert!(matches!(
            Rs256Key::from_pem(&junk),
            Err(KeyError::Rejected(..))
        ));
    }
}
