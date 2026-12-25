//! End-to-end tests of a payload shared across containers under a threshold.
//!
//! # Cost policy
//!
//! As in the rest of the suite, the key deriver is the cheap one: a set of five
//! containers costs five Argon2id derivations on the way in and as many as the
//! threshold on the way out, and at the production cost that is a test nobody
//! would run. Everything else — the cipher, the cost model, the coder, the PNG
//! writer — is exactly what a release build uses.
//!
//! # What is being tested here rather than in the unit suite
//!
//! The scheme itself, its field arithmetic and its published vectors are pinned
//! where it lives. What these tests are for is the claim a *user* makes: that
//! any `k` of the photographs on their disk read the message back, that fewer
//! than `k` read nothing, and that the two kinds of split can be told apart by
//! the program rather than by the person holding the files.

mod support;

use std::path::{Path, PathBuf};

use stenoxide_core::cost::hill::HillCostProvider;
use stenoxide_core::crypto::aead::XChaCha20Poly1305Cipher;
use stenoxide_core::crypto::kdf::Argon2Kdf;
use stenoxide_core::pipeline::{EmbedPipeline, PipelineError};
use stenoxide_core::stego::sizer::SizerError;
use stenoxide_core::test_support;
use tempfile::TempDir;
use zeroize::Zeroizing;

/// The password every test below hides under.
const PASSWORD: &[u8] = "any three of these five photographs".as_bytes();

/// A pipeline that is production-grade in everything except its key deriver.
fn test_pipeline() -> EmbedPipeline<Argon2Kdf, XChaCha20Poly1305Cipher, HillCostProvider> {
    EmbedPipeline::new(
        Argon2Kdf::low_cost_for_tests(),
        XChaCha20Poly1305Cipher::new(),
        HillCostProvider::new(),
    )
}

/// Wraps a byte slice the way the pipeline's API demands.
fn secret(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(bytes.to_vec())
}

/// Seeds the distinct covers are drawn from.
const COVER_SEEDS: [u64; 5] = [337, 1_000, 2_500, 4_100, 6_400];

/// A set of `count` distinct containers, and the directory holding them.
fn container_set(count: usize) -> (TempDir, Vec<PathBuf>) {
    let directory = TempDir::new().expect("temporary directory");

    let covers = (0..count)
        .map(|index| {
            let path = directory.path().join(format!("cover-{index}.png"));
            test_support::write_stable_cover(&path, COVER_SEEDS[index % COVER_SEEDS.len()]);
            path
        })
        .collect();

    (directory, covers)
}

/// The output paths of a set, inside the directory that owns them.
fn output_set(directory: &Path, count: usize) -> Vec<PathBuf> {
    (0..count)
        .map(|index| directory.join(format!("out-{index}.png")))
        .collect()
}

/// Pairs covers with destinations, the shape the embedding entry points take.
fn pairs(covers: &[PathBuf], outputs: &[PathBuf]) -> Vec<(PathBuf, PathBuf)> {
    covers
        .iter()
        .cloned()
        .zip(outputs.iter().cloned())
        .collect()
}

/// Any `k` of `n` photographs recover the message.
///
/// The property the whole feature exists to provide, at the sizes a user is
/// likely to reach for, and with several different subsets of each — "any `k`"
/// is a claim about all of them, so one subset would not be evidence.
#[test]
fn any_k_of_n_photographs_recover_the_message() {
    for (k, n) in [(2usize, 3usize), (3, 4)] {
        let (directory, covers) = container_set(n);
        let outputs = output_set(directory.path(), n);
        let set = pairs(&covers, &outputs);

        let message = format!(
            "any {k} of these {n} photographs, and {} may be lost",
            n - k
        );

        let reports = test_pipeline()
            .embed_threshold(&set, k, secret(message.as_bytes()), secret(PASSWORD))
            .unwrap_or_else(|error| panic!("a {k} of {n} threshold must embed: {error}"));

        assert_eq!(reports.len(), n, "one report per container");

        // The first `k`, the last `k`, and every one of them.
        let first: Vec<PathBuf> = outputs[..k].to_vec();
        let last: Vec<PathBuf> = outputs[n - k..].to_vec();

        for (name, subset) in [
            ("the first", first),
            ("the last", last),
            ("all", outputs.clone()),
        ] {
            let (recovered, _report) = test_pipeline()
                .extract_threshold(&subset, secret(PASSWORD))
                .unwrap_or_else(|error| panic!("{name} {k} of {n} must extract: {error}"));

            assert_eq!(recovered.as_slice(), message.as_bytes(), "{name} {k}/{n}");
        }
    }
}

/// The order the stego images are passed in does not matter.
#[test]
fn the_order_the_stego_images_are_given_in_is_irrelevant() {
    let (directory, covers) = container_set(4);
    let outputs = output_set(directory.path(), 4);
    let set = pairs(&covers, &outputs);

    let message = b"which share this is travels inside the ciphertext, never outside it";

    test_pipeline()
        .embed_threshold(&set, 2, secret(message), secret(PASSWORD))
        .expect("a 2 of 4 threshold must embed");

    // Two of the four, in the two possible orders, and then a different two.
    for order in [
        vec![outputs[0].clone(), outputs[3].clone()],
        vec![outputs[3].clone(), outputs[0].clone()],
        vec![outputs[2].clone(), outputs[1].clone()],
    ] {
        let (recovered, _report) = test_pipeline()
            .extract_threshold(&order, secret(PASSWORD))
            .expect("any two extract, whatever order they arrive in");

        assert_eq!(recovered.as_slice(), message.as_slice());
    }
}

/// One image short of the threshold recovers nothing, and says nothing.
///
/// The refusal is the same sentence every other extraction failure produces:
/// telling the holder that one more image would do it would tell whoever
/// intercepted this one how many they are looking for.
#[test]
fn one_short_of_the_threshold_recovers_nothing() {
    let (directory, covers) = container_set(4);
    let outputs = output_set(directory.path(), 4);
    let set = pairs(&covers, &outputs);

    test_pipeline()
        .embed_threshold(&set, 3, secret(b"three of four"), secret(PASSWORD))
        .expect("a 3 of 4 threshold must embed");

    let short: Vec<PathBuf> = outputs[..2].to_vec();
    let error = test_pipeline()
        .extract_threshold(&short, secret(PASSWORD))
        .map(|_| ())
        .expect_err("two of three must not be enough");

    // The same failure a wrong password produces, and no other.
    let wrong_password = test_pipeline()
        .extract_threshold(&outputs, secret(b"not the passphrase at all"))
        .map(|_| ())
        .expect_err("a wrong password must fail");

    assert_eq!(error.to_string(), wrong_password.to_string());
}

/// A threshold set reads back through the ordinary entry point.
///
/// Which of the two splits a set of images carries is decided by the version
/// tag inside them, not by the user: `extract_set` reads both, so nobody has to
/// remember which scheme was used — or admit it to whoever asks.
#[test]
fn a_threshold_set_reads_through_the_ordinary_entry_point() {
    let (directory, covers) = container_set(3);
    let outputs = output_set(directory.path(), 3);
    let set = pairs(&covers, &outputs);

    let message = b"the reader works out which kind of split this is";

    test_pipeline()
        .embed_threshold(&set, 2, secret(message), secret(PASSWORD))
        .expect("a 2 of 3 threshold must embed");

    let two: Vec<PathBuf> = outputs[..2].to_vec();
    let (recovered, _report) = test_pipeline()
        .extract_set(&two, secret(PASSWORD))
        .expect("the ordinary reader must recognise a threshold set");

    assert_eq!(recovered.as_slice(), message.as_slice());
}

/// The fragmented path is untouched by any of this.
///
/// The set that needs every one of its members still needs every one of them,
/// and still reads back through both entry points.
#[test]
fn the_fragmented_path_is_unchanged() {
    let (directory, covers) = container_set(3);
    let outputs = output_set(directory.path(), 3);
    let set = pairs(&covers, &outputs);

    let message = b"every one of these three is needed";

    test_pipeline()
        .embed_set(&set, secret(message), secret(PASSWORD))
        .expect("a fragmented set of three must embed");

    let (recovered, _report) = test_pipeline()
        .extract_set(&outputs, secret(PASSWORD))
        .expect("a complete fragmented set extracts");
    assert_eq!(recovered.as_slice(), message.as_slice());

    // And a piece missing is still a message that does not come back.
    let short: Vec<PathBuf> = outputs[..2].to_vec();
    assert!(test_pipeline()
        .extract_set(&short, secret(PASSWORD))
        .is_err());
}

/// Parameters that are not a threshold are refused before a file is opened.
#[test]
fn parameters_that_are_not_a_threshold_are_refused() {
    let (directory, covers) = container_set(3);
    let outputs = output_set(directory.path(), 3);
    let set = pairs(&covers, &outputs);

    for threshold in [0usize, 1, 4] {
        let error = test_pipeline()
            .embed_threshold(
                &set,
                threshold,
                secret(b"nothing to hide here"),
                secret(PASSWORD),
            )
            .map(|_| ())
            .expect_err("a threshold of {threshold} out of three is not a threshold");

        assert!(
            matches!(error, PipelineError::MalformedThreshold { .. }),
            "threshold {threshold}: {error:?}"
        );
    }

    // Nothing was written: the parameters are judged before any container is
    // read, so a refused call leaves no half-finished set behind.
    for output in &outputs {
        assert!(
            !output.exists(),
            "{} must not have been written",
            output.display()
        );
    }
}

/// A payload that fits when fragmented can be refused under a threshold, and
/// the refusal explains the difference.
///
/// The most important point of friction in the whole feature: almost everybody
/// expects three photographs to hold three times as much, and under a threshold
/// they hold as much as the smallest one. The message names both figures rather
/// than leaving the user to work out where their capacity went.
#[test]
fn a_payload_that_fits_fragmented_is_refused_with_an_explanation() {
    let (directory, covers) = container_set(3);
    let outputs = output_set(directory.path(), 3);
    let set = pairs(&covers, &outputs);

    // Incompressible, so that its compressed length is its length: the capacity
    // figures the pipeline quotes are of the compressed payload.
    let mut state = 0x5DEE_CE66_D3A1_1379u64;
    let payload: Vec<u8> = (0..24_000)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) as u8
        })
        .collect();

    // It fits across the three when fragmented.
    test_pipeline()
        .embed_set(&set, secret(&payload), secret(PASSWORD))
        .expect("the payload must fit across three containers when fragmented");

    // And is refused under a threshold, which needs it to fit in every one.
    let error = test_pipeline()
        .embed_threshold(&set, 2, secret(&payload), secret(PASSWORD))
        .map(|_| ())
        .expect_err("a threshold must refuse a payload larger than one container");

    match error {
        PipelineError::ThresholdPayloadTooLarge {
            payload: quoted,
            available,
            fragmented,
            ..
        } => {
            assert!(quoted > available, "{quoted} must exceed {available}");
            assert!(
                fragmented > available,
                "the fragmented figure must be the larger one: {fragmented} against {available}"
            );

            // And the sentence says why, in terms the user can act on.
            let message = error.to_string();
            assert!(
                message.contains("does not add up the containers"),
                "{message}"
            );
            assert!(message.contains("smallest container"), "{message}");
        }
        other => panic!("expected a threshold capacity refusal, got: {other:?}"),
    }
}

/// The largest payload a set says it admits does embed.
///
/// The figure quoted by the refusal is what a user trims their message to, and
/// each piece is framed and compressed once more on its way into a container.
#[test]
fn the_largest_payload_a_set_admits_does_embed() {
    for threshold in [None, Some(2usize)] {
        let (directory, covers) = container_set(3);
        let outputs = output_set(directory.path(), 3);
        let set = pairs(&covers, &outputs);
        let embed = |payload: &[u8]| match threshold {
            None => test_pipeline().embed_set(&set, secret(payload), secret(PASSWORD)),
            Some(k) => test_pipeline().embed_threshold(&set, k, secret(payload), secret(PASSWORD)),
        };

        // Far too much, to learn what the set says it has room for.
        let oversized = support::incompressible_payload(60_000);
        let (quoted, available) = match embed(&oversized).map(|_| ()) {
            Err(PipelineError::ThresholdPayloadTooLarge {
                payload, available, ..
            }) => (payload, available),
            Err(PipelineError::Sizer(SizerError::PayloadTooLarge {
                payload, available, ..
            })) => (payload, available),
            other => panic!("expected a capacity refusal, got: {other:?}"),
        };

        // Incompressible, so the frame around it costs what it cost above.
        let largest = &oversized[..available - (quoted - oversized.len())];
        embed(largest).unwrap_or_else(|error| panic!("{threshold:?}: {error}"));

        let (recovered, _report) = test_pipeline()
            .extract_set(&outputs, secret(PASSWORD))
            .unwrap_or_else(|error| panic!("{threshold:?}: {error}"));
        assert_eq!(recovered.as_slice(), largest);
    }
}
