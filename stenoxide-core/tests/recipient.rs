//! End-to-end tests of embedding into a photograph for a recipient's public
//! key.
//!
//! Compiled only with the `pqc` feature, as the mode itself is.
//!
//! Extraction reads nothing but least significant bits, so a round trip alone
//! says nothing about how the samples were changed. The tests below look.

#![cfg(feature = "pqc")]

mod support;

use std::path::Path;

use stenoxide_core::cost::hill::HillCostProvider;
use stenoxide_core::crypto::aead::XChaCha20Poly1305Cipher;
use stenoxide_core::crypto::kdf::Argon2Kdf;
use stenoxide_core::crypto::kem::Identity;
use stenoxide_core::pipeline::EmbedPipeline;
use tempfile::TempDir;
use zeroize::Zeroizing;

/// The message every test below carries.
const MESSAGE: &[u8] = b"for the holder of one key and nobody else";

/// A pipeline that is production-grade in everything except its key deriver.
fn test_pipeline() -> EmbedPipeline<Argon2Kdf, XChaCha20Poly1305Cipher, HillCostProvider> {
    EmbedPipeline::new(
        Argon2Kdf::low_cost_for_tests(),
        XChaCha20Poly1305Cipher::new(),
        HillCostProvider::new(),
    )
}

/// Embeds [`MESSAGE`] into `cover` for a fresh identity and reads it back.
fn embed_and_recover(cover: &Path, stego: &Path) {
    let identity = Identity::generate().expect("an identity");

    test_pipeline()
        .embed_for_recipient(
            cover,
            Zeroizing::new(MESSAGE.to_vec()),
            &identity.recipient(),
            None,
            stego,
        )
        .expect("embedding for a recipient must succeed");

    let (recovered, _report) = test_pipeline()
        .extract_with_identity(stego, &identity, None)
        .expect("the recipient must read the message back");

    assert_eq!(recovered.as_slice(), MESSAGE);
}

/// A change moves a sample by one level, in either direction.
///
/// Plain LSB replacement only ever raises even values and lowers odd ones,
/// which is the asymmetry RS analysis and sample pair analysis measure and the
/// reason the password path never does it. About half of the changes of a `±1`
/// operator go against that rule; none of a replacement's do.
#[test]
fn changes_are_not_lsb_replacement() {
    let directory = TempDir::new().expect("temporary directory");
    let cover = support::textured_cover();
    let stego = directory.path().join("stego.png");

    embed_and_recover(&cover, &stego);

    let before = image::open(&cover).expect("the cover decodes").into_rgb8();
    let after = image::open(&stego).expect("the stego decodes").into_rgb8();

    let (mut replacement_like, mut opposite) = (0usize, 0usize);
    for (&old, &new) in before.as_raw().iter().zip(after.as_raw()) {
        if old == new {
            continue;
        }

        assert_eq!(old.abs_diff(new), 1, "a sample moved from {old} to {new}");

        if (old % 2 == 0) == (new > old) {
            replacement_like += 1;
        } else {
            opposite += 1;
        }
    }

    let changes = replacement_like + opposite;
    assert!(
        opposite > changes / 3 && replacement_like > changes / 3,
        "of {changes} changes, {opposite} went against LSB replacement"
    );
}
