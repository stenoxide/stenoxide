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

/// Only the carrier sample of a pixel changes, and the pixels that carry are
/// spread over the whole container.
///
/// The positions the coder visits are pixel indices. Read as byte offsets they
/// land in every channel of the first third of the image, away from the cost
/// each position was priced at.
#[test]
fn changes_stay_in_the_carrier_sample_and_reach_the_whole_image() {
    let directory = TempDir::new().expect("temporary directory");
    let cover = support::textured_cover();
    let stego = directory.path().join("stego.png");

    embed_and_recover(&cover, &stego);

    let before = image::open(&cover).expect("the cover decodes").into_rgb8();
    let after = image::open(&stego).expect("the stego decodes").into_rgb8();

    let mut per_channel = [0usize; 3];
    let mut last_changed_row = 0;
    for (x, y, old) in before.enumerate_pixels() {
        let new = after.get_pixel(x, y);
        for (channel, count) in per_channel.iter_mut().enumerate() {
            if old.0[channel] != new.0[channel] {
                *count += 1;
                last_changed_row = last_changed_row.max(y);
            }
        }
    }

    assert_eq!(
        per_channel[1..],
        [0, 0],
        "changes per channel: {per_channel:?}"
    );
    assert!(per_channel[0] > 0);
    assert!(
        last_changed_row > before.height() * 9 / 10,
        "the last changed row is {last_changed_row} of {}",
        before.height()
    );
}

/// Extraction reads the carrier sample of each pixel and nothing else.
///
/// Every other sample of the stego image has its low bit flipped before it is
/// read back, which must make no difference.
#[test]
fn extraction_reads_only_the_carrier_samples() {
    let directory = TempDir::new().expect("temporary directory");
    let stego = directory.path().join("stego.png");
    let identity = Identity::generate().expect("an identity");

    test_pipeline()
        .embed_for_recipient(
            &support::textured_cover(),
            Zeroizing::new(MESSAGE.to_vec()),
            &identity.recipient(),
            None,
            &stego,
        )
        .expect("embedding for a recipient must succeed");

    let mut pixels = image::open(&stego).expect("the stego decodes").into_rgb8();
    for pixel in pixels.pixels_mut() {
        pixel.0[1] ^= 1;
        pixel.0[2] ^= 1;
    }
    pixels.save(&stego).expect("the altered stego is writable");

    let (recovered, _report) = test_pipeline()
        .extract_with_identity(&stego, &identity, None)
        .expect("the recipient must read the message back");

    assert_eq!(recovered.as_slice(), MESSAGE);
}

/// An alpha channel is never written to.
#[test]
fn an_rgba_container_keeps_its_other_channels() {
    let directory = TempDir::new().expect("temporary directory");
    let cover = directory.path().join("cover.png");
    let stego = directory.path().join("stego.png");
    image::open(support::textured_cover())
        .expect("the cover decodes")
        .into_rgba8()
        .save(&cover)
        .expect("the rgba cover is writable");

    embed_and_recover(&cover, &stego);

    let before = image::open(&cover).expect("the cover decodes").into_rgba8();
    let after = image::open(&stego).expect("the stego decodes").into_rgba8();
    for (old, new) in before.pixels().zip(after.pixels()) {
        assert_eq!(old.0[1..], new.0[1..]);
        assert!(old.0[0].abs_diff(new.0[0]) <= 1);
    }
}

/// On a 16-bit container a change is one level of the 16-bit sample.
#[test]
fn a_sixteen_bit_container_changes_by_one_level() {
    let directory = TempDir::new().expect("temporary directory");
    let cover = directory.path().join("cover.png");
    let stego = directory.path().join("stego.png");
    image::open(support::textured_cover())
        .expect("the cover decodes")
        .into_rgb16()
        .save(&cover)
        .expect("the 16-bit cover is writable");

    embed_and_recover(&cover, &stego);

    let before = image::open(&cover).expect("the cover decodes").into_rgb16();
    let after = image::open(&stego).expect("the stego decodes").into_rgb16();
    for (old, new) in before.pixels().zip(after.pixels()) {
        assert_eq!(old.0[1..], new.0[1..]);
        assert!(
            old.0[0].abs_diff(new.0[0]) <= 1,
            "a sample moved from {} to {}",
            old.0[0],
            new.0[0]
        );
    }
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
