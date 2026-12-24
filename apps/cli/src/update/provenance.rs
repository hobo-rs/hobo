//! Verify GitHub's public Sigstore bundles locally. Never trust a digest or a
//! signing identity supplied by the API without verifying the signed statement.
use anyhow::{Context, Result, bail, ensure};
use reqwest::{StatusCode, blocking::Client, redirect::Policy};
use serde::Deserialize;
use sigstore_verify::{
    IdentityMatcher, VerificationPolicy, Verifier,
    trust_root::{SIGSTORE_PRODUCTION_TRUSTED_ROOT, TrustedRoot},
    types::{Artifact, Bundle, Sha256Hash, SignatureContent, Statement},
};
use std::{io::Read, time::Duration};

const REPO: &str = "https://github.com/hobo-rs/hobo";
const ISSUER: &str = "https://token.actions.githubusercontent.com";
const MAX_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Deserialize)]
struct Response {
    attestations: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    bundle: serde_json::Value,
}

fn check_status(status: StatusCode, limited: bool) -> Result<()> {
    match status {
        StatusCode::OK => Ok(()),
        StatusCode::TOO_MANY_REQUESTS => {
            bail!("GitHub attestation rate limit reached. Retry later.")
        }
        StatusCode::FORBIDDEN if limited => {
            bail!("GitHub attestation rate limit reached. Retry later.")
        }
        StatusCode::NOT_FOUND => bail!("No public build attestation found for this archive."),
        _ => bail!(
            "GitHub attestation request failed (HTTP {}). Retry later.",
            status.as_u16()
        ),
    }
}

pub fn verify_archive(tag: &str, archive: &str, digest: &str) -> Result<()> {
    let version = super::parse_version(tag)?;
    ensure!(tag == format!("v{version}"), "Invalid release tag");
    let hash = Sha256Hash::from_hex(digest).context("Invalid archive SHA-256")?;
    let response = Client::builder()
        .https_only(true)
        .redirect(Policy::none())
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("hobo/", env!("CARGO_PKG_VERSION")))
        .build()?
        .get(format!(
            "https://api.github.com/repos/hobo-rs/hobo/attestations/sha256:{digest}"
        ))
        .header("Accept", "application/vnd.github+json")
        .send()
        .context(
            "Cannot reach api.github.com for build verification. Check the network or proxy.",
        )?;
    check_status(
        response.status(),
        response
            .headers()
            .get("x-ratelimit-remaining")
            .is_some_and(|v| v == "0"),
    )?;
    let mut bytes = Vec::new();
    response
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("Cannot read GitHub build attestations. Retry later.")?;
    verify_response(&bytes, tag, archive, hash)
}

fn verify_response(bytes: &[u8], tag: &str, archive: &str, hash: Sha256Hash) -> Result<()> {
    ensure!(
        bytes.len() as u64 <= MAX_BYTES,
        "GitHub attestation response is too large."
    );
    let response: Response =
        serde_json::from_slice(bytes).context("Invalid GitHub attestation response.")?;
    ensure!(
        !response.attestations.is_empty(),
        "No public build attestation found for {archive}."
    );
    let root = TrustedRoot::from_json(SIGSTORE_PRODUCTION_TRUSTED_ROOT)
        .context("Invalid built-in Sigstore trust root.")?;
    let verifier = Verifier::new(&root).context("Cannot initialize Sigstore verification.")?;
    let git_ref = format!("refs/tags/{tag}");
    let identity = format!("{REPO}/.github/workflows/release.yaml@{git_ref}");
    let policy = VerificationPolicy::new(IdentityMatcher::Uri(identity), ISSUER);
    // Several workflows can attest to the same bytes. Only a complete match
    // from the tagged release workflow authorizes installation.
    for entry in response.attestations {
        let Ok(bundle) = serde_json::from_value::<Bundle>(entry.bundle) else {
            continue;
        };
        let SignatureContent::DsseEnvelope(envelope) = &bundle.content else {
            continue;
        };
        let Ok(result) = verifier.verify(Artifact::from_digest(hash), &bundle, &policy) else {
            continue;
        };
        let Some(cert) = result.certificate() else {
            continue;
        };
        let claims = &cert.ci_claims;
        if claims.source_repository_uri.as_deref() != Some(REPO)
            || claims.source_repository_ref.as_deref() != Some(&git_ref)
            || claims.build_trigger.as_deref() != Some("push")
        {
            continue;
        }
        let statement: Statement = serde_json::from_slice(envelope.payload.as_bytes())
            .context("Invalid signed build statement.")?;
        let mut matching = statement.subject.iter().filter(|s| s.name == archive);
        if statement.type_ == "https://in-toto.io/Statement/v1"
            && statement.predicate_type == "https://slsa.dev/provenance/v1"
            && matching
                .next()
                .is_some_and(|s| s.digest.sha256 == Some(hash))
            && matching.next().is_none()
        {
            return Ok(());
        }
    }
    bail!(
        "No valid Sigstore attestation for {archive} from hobo-rs/hobo release.yaml at {tag}. Installation stopped."
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    // Public release proof only, without the API's expiring download URLs.
    const PROOF: &str = include_str!("../../tests/fixtures/v0.1.3.sigstore.json");
    const ARCHIVE: &str = "hobo-windows-arm64.zip";
    const SHA: &str = "f035438cac0774f269643baf260712d21ae04e843a12e859d0d5a1254e18cd98";
    fn response(bundle: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({"attestations":[{"bundle":{}},{"bundle":bundle}]})).unwrap()
    }

    #[test]
    fn public_release_binds_the_tag_filename_and_digest() {
        let bytes = response(serde_json::from_str(PROOF).unwrap());
        let hash = Sha256Hash::from_hex(SHA).unwrap();
        verify_response(&bytes, "v0.1.3", ARCHIVE, hash).unwrap();
        assert!(verify_response(&bytes, "v0.1.4", ARCHIVE, hash).is_err());
        assert!(verify_response(&bytes, "v0.1.3", "hobo-windows-x64.zip", hash).is_err());
        assert!(
            verify_response(
                &bytes,
                "v0.1.3",
                ARCHIVE,
                Sha256Hash::from_hex(&"0".repeat(64)).unwrap()
            )
            .is_err()
        );
    }

    #[test]
    fn signed_assets_for_all_six_platforms_are_supported() {
        let proof: Value = serde_json::from_str(PROOF).unwrap();
        let bytes = response(proof.clone());
        let bundle: Bundle = serde_json::from_value(proof).unwrap();
        let SignatureContent::DsseEnvelope(envelope) = bundle.content else {
            panic!("expected DSSE")
        };
        let statement: Statement = serde_json::from_slice(envelope.payload.as_bytes()).unwrap();
        for os in ["linux", "macos", "windows"] {
            for arch in ["x64", "arm64"] {
                let ext = if os == "windows" { "zip" } else { "tar.gz" };
                let name = format!("hobo-{os}-{arch}.{ext}");
                let hash = statement
                    .subject
                    .iter()
                    .find(|s| s.name == name)
                    .unwrap()
                    .digest
                    .sha256
                    .unwrap();
                verify_response(&bytes, "v0.1.3", &name, hash).unwrap();
            }
        }
    }

    #[test]
    fn missing_or_corrupt_proof_never_authorizes_an_install() {
        let hash = Sha256Hash::from_hex(SHA).unwrap();
        for body in [
            b"not json".as_slice(),
            br#"{"attestations":[]}"#,
            &vec![0; MAX_BYTES as usize + 1],
        ] {
            assert!(verify_response(body, "v0.1.3", ARCHIVE, hash).is_err());
        }
        let mut proof: Value = serde_json::from_str(PROOF).unwrap();
        proof["dsseEnvelope"]["signatures"][0]["sig"] = json!("AAAA");
        assert!(verify_response(&response(proof), "v0.1.3", ARCHIVE, hash).is_err());
    }

    #[test]
    fn server_errors_are_actionable() {
        for (status, limited, reason) in [
            (403, true, "rate limit"),
            (403, false, "403"),
            (429, false, "rate limit"),
            (404, false, "No public"),
            (502, false, "502"),
        ] {
            assert!(
                check_status(StatusCode::from_u16(status).unwrap(), limited)
                    .unwrap_err()
                    .to_string()
                    .contains(reason)
            );
        }
    }
}
