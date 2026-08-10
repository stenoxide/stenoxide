//! End-to-end tests of a payload split across several containers.
//!
//! # Cost policy
//!
//! As in the rest of the suite, the key deriver is the cheap one: a set of five
//! containers costs five Argon2id derivations on the way in and five on the way
//! out, and at the production cost that is a test nobody would run. Everything
//! else — the cipher, the cost model, the coder, the PNG writer — is exactly
//! what a release build uses.
//!
//! # Why the fixtures are built here rather than shared
//!
//! The set tests need several containers that are *different photographs*, and
//! the shared fixtures offer two. A third and a fourth are drawn from their own
//! seeds into a directory of this suite's own, which also gives the shared-salt
//! test the one thing it cannot get any other way: two files that are the same
//! image.

mod support;

use std::path::{Path, PathBuf};

use stenoxide_core::cost::hill::HillCostProvider;
use stenoxide_core::crypto::aead::{AEADError, CryptoError, XChaCha20Poly1305Cipher};
use stenoxide_core::crypto::kdf::Argon2Kdf;
use stenoxide_core::pipeline::{EmbedPipeline, PipelineError};
use stenoxide_core::test_support;
use tempfile::TempDir;
use zeroize::Zeroizing;

/// The password every test below hides under.
const PASSWORD: &[u8] = "a set of containers, one message".as_bytes();

/// A password that is not [`PASSWORD`].
const WRONG_PASSWORD: &[u8] = "not the passphrase at all".as_bytes();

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
///
/// Far apart so that no two searches can converge on one image however many
/// candidates either of them rejects; see `test_support::stable_cover`.
const COVER_SEEDS: [u64; 5] = [337, 1_000, 2_500, 4_100, 6_400];

/// A set of `count` distinct containers, and the directory holding them.
///
/// The directory is returned alongside the paths because it owns them: dropping
/// it removes the files, so every test cleans up after itself without naming a
/// single path twice.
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
///
/// Named after their position purely so a failing assertion can be read. The
/// program itself encodes nothing in a file name, and the tests below pass the
/// paths around explicitly rather than deriving one from another.
fn output_set(directory: &Path, count: usize) -> Vec<PathBuf> {
    (0..count)
        .map(|index| directory.join(format!("out-{index}.png")))
        .collect()
}

/// Pairs covers with destinations, the shape `embed_set` takes.
fn pairs(covers: &[PathBuf], outputs: &[PathBuf]) -> Vec<(PathBuf, PathBuf)> {
    covers
        .iter()
        .cloned()
        .zip(outputs.iter().cloned())
        .collect()
}

/// A message survives a set of two, three and five containers.
///
/// The property the whole feature exists to provide, at the three sizes a user
/// is likely to reach for.
#[test]
fn a_message_survives_a_set_of_containers() {
    for count in [2usize, 3, 5] {
        let (directory, covers) = container_set(count);
        let outputs = output_set(directory.path(), count);
        let set = pairs(&covers, &outputs);

        let message = format!("one message across {count} photographs, and all of them needed");

        let reports = test_pipeline()
            .embed_set(&set, secret(message.as_bytes()), secret(PASSWORD))
            .unwrap_or_else(|error| panic!("a set of {count} must embed: {error}"));

        assert_eq!(reports.len(), count, "one report per container");

        let (recovered, _report) = test_pipeline()
            .extract_set(&outputs, secret(PASSWORD))
            .unwrap_or_else(|error| panic!("a set of {count} must extract: {error}"));

        assert_eq!(recovered.as_slice(), message.as_bytes());
    }
}

/// The order the stego images are passed in does not matter.
///
/// Each fragment says which piece it is, so a user may name their files in
/// whatever order they come to hand. Both the reverse and a shuffle are tried,
/// so the test cannot pass by symmetry.
#[test]
fn the_order_the_stego_images_are_given_in_is_irrelevant() {
    let (directory, covers) = container_set(4);
    let outputs = output_set(directory.path(), 4);
    let set = pairs(&covers, &outputs);

    let message = b"the order is carried inside the ciphertext, never outside it";

    test_pipeline()
        .embed_set(&set, secret(message), secret(PASSWORD))
        .expect("a set of four must embed");

    let mut reversed = outputs.clone();
    reversed.reverse();

    let shuffled: Vec<PathBuf> = [2usize, 0, 3, 1]
        .iter()
        .map(|&index| outputs[index].clone())
        .collect();

    for order in [&reversed, &shuffled] {
        let (recovered, _report) = test_pipeline()
            .extract_set(order, secret(PASSWORD))
            .expect("a complete set extracts whatever order it arrives in");

        assert_eq!(recovered.as_slice(), message.as_slice());
    }
}

/// A payload too large for one container fits across three.
///
/// The capacity claim stated directly: the same bytes are refused by a single
/// container and accepted by a set, and they come back out of it unchanged.
#[test]
fn a_payload_that_overflows_one_container_fits_across_three() {
    let (directory, covers) = container_set(3);
    let outputs = output_set(directory.path(), 3);

    // Incompressible, or the capacity gate is never reached: the payload is
    // Zstandard-compressed before it is measured, and anything with structure
    // collapses far enough to fit in one container after all.
    let payload = support::incompressible_payload(12_000);

    let alone = test_pipeline()
        .embed(
            &covers[0],
            Zeroizing::new(payload.clone()),
            secret(PASSWORD),
            &outputs[0],
        )
        .map(|_| ())
        .expect_err("the payload must not fit in a single container");

    assert!(
        matches!(alone, PipelineError::Sizer(_)),
        "expected a capacity refusal from one container, got: {alone:?}"
    );

    let set = pairs(&covers, &outputs);
    test_pipeline()
        .embed_set(&set, Zeroizing::new(payload.clone()), secret(PASSWORD))
        .expect("the same payload must fit across three containers");

    let (recovered, _report) = test_pipeline()
        .extract_set(&outputs, secret(PASSWORD))
        .expect("the set must give the payload back");

    assert_eq!(recovered.as_slice(), payload.as_slice());
}

/// A set with a piece missing fails with the single sentence and nothing else.
///
/// How many fragments there are and which one is absent is exactly what must
/// not be said: it is an oracle about the set, in the same way that telling a
/// wrong password from an empty container is an oracle about one image.
#[test]
fn a_set_with_a_piece_missing_says_only_what_every_failure_says() {
    let (directory, covers) = container_set(3);
    let outputs = output_set(directory.path(), 3);
    let set = pairs(&covers, &outputs);

    test_pipeline()
        .embed_set(
            &set,
            secret(b"three pieces, and three are needed"),
            secret(PASSWORD),
        )
        .expect("a set of three must embed");

    let incomplete: Vec<PathBuf> = outputs[..2].to_vec();

    let missing = test_pipeline()
        .extract_set(&incomplete, secret(PASSWORD))
        .map(|_| ())
        .expect_err("an incomplete set must not yield a message");

    assert!(
        matches!(
            missing,
            PipelineError::Crypto(CryptoError::AEADError(AEADError::AuthenticationFailed))
        ),
        "got: {missing:?}"
    );

    // The same sentence a wrong password produces, word for word.
    let wrong_password = test_pipeline()
        .extract_set(&outputs, secret(WRONG_PASSWORD))
        .map(|_| ())
        .expect_err("a wrong password must not yield a message");

    assert_eq!(missing.to_string(), wrong_password.to_string());

    let message = missing.to_string().to_lowercase();
    for leak in ["fragment", "piece", "missing", "set", "three", "2", "3"] {
        assert!(
            !message.contains(leak),
            "the failure must say nothing about the set, found {leak:?} in: {message}"
        );
    }
}

/// A fragment of another message does not complete a set.
///
/// Two messages split the same number of ways have fragment headers that agree
/// in every field but one, and the set identifier is that field.
#[test]
fn a_fragment_of_another_message_is_refused() {
    let (directory, covers) = container_set(4);

    // Two messages, each across the first two containers of the set, written to
    // destinations of their own.
    let ours = output_set(directory.path(), 2);
    let theirs: Vec<PathBuf> = (0..2)
        .map(|index| directory.path().join(format!("theirs-{index}.png")))
        .collect();

    test_pipeline()
        .embed_set(
            &pairs(&covers[..2], &ours),
            secret(b"the message the recipient is expecting to read"),
            secret(PASSWORD),
        )
        .expect("our set must embed");

    test_pipeline()
        .embed_set(
            &pairs(&covers[2..], &theirs),
            secret(b"a different message entirely, of a similar length"),
            secret(PASSWORD),
        )
        .expect("their set must embed");

    // One of ours, one of theirs: two fragments that each claim to be one of
    // two, and are not two of the same message.
    let spliced = vec![ours[0].clone(), theirs[1].clone()];

    let error = test_pipeline()
        .extract_set(&spliced, secret(PASSWORD))
        .map(|_| ())
        .expect_err("fragments of two messages must not reassemble");

    assert!(
        matches!(
            error,
            PipelineError::Crypto(CryptoError::AEADError(AEADError::AuthenticationFailed))
        ),
        "got: {error:?}"
    );
}

/// Two containers that derive one salt are refused, before the password is
/// used for anything.
///
/// The worst case this gate exists for: one key and one nonce over two
/// fragments of a single message, caused by the program itself. The two files
/// are copies, which is the extreme of the perceptual collision a user reaches
/// by picking two frames of one burst.
#[test]
fn a_set_whose_containers_share_a_salt_is_refused() {
    let (directory, covers) = container_set(2);

    // The same image under two names: identical pixels, therefore an identical
    // perceptual hash, therefore one salt.
    let twin = directory.path().join("twin.png");
    std::fs::copy(&covers[0], &twin).expect("the cover must be copyable");

    let outputs = output_set(directory.path(), 2);
    let set = vec![
        (covers[0].clone(), outputs[0].clone()),
        (twin.clone(), outputs[1].clone()),
    ];

    let error = test_pipeline()
        .embed_set(
            &set,
            secret(b"this must never be written"),
            secret(PASSWORD),
        )
        .map(|_| ())
        .expect_err("two containers with one salt must be refused");

    match error {
        PipelineError::SharedSalt { first, second } => {
            assert_eq!((first, second), (0, 1), "the two offenders must be named");
        }
        other => panic!("expected a shared-salt refusal, got: {other:?}"),
    }

    // Nothing was written. The refusal happens before any container is
    // embedded into, so a set that is refused leaves no half-finished output
    // for the user to mistake for a stego image.
    for output in &outputs {
        assert!(
            !output.exists(),
            "a refused set must leave nothing behind: {}",
            output.display()
        );
    }

    // And the advice is actionable: replace one of the photographs.
    let message = PipelineError::SharedSalt {
        first: 0,
        second: 1,
    }
    .to_string();
    assert!(message.contains("replace"), "got: {message}");
}

/// A set of one is the single-container path, byte for byte.
///
/// The compatibility guarantee: without the new flags nothing changes, and a
/// stego image made before any of this existed still reads. A set of one writes
/// no fragment header at all, which is what makes the two files identical.
#[test]
fn a_set_of_one_is_the_path_that_already_existed() {
    let (directory, covers) = container_set(1);

    let through_set = directory.path().join("through-set.png");
    let through_single = directory.path().join("through-single.png");

    let message = b"a message that was never split at all";

    test_pipeline()
        .embed_set(
            &[(covers[0].clone(), through_set.clone())],
            secret(message),
            secret(PASSWORD),
        )
        .expect("a set of one must embed");

    test_pipeline()
        .embed(
            &covers[0],
            secret(message),
            secret(PASSWORD),
            &through_single,
        )
        .expect("the single path must embed");

    let from_set = std::fs::read(&through_set).expect("the set output must be readable");
    let from_single = std::fs::read(&through_single).expect("the single output must be readable");

    assert_eq!(
        from_set, from_single,
        "a set of one must produce the file the unsplit path produces"
    );

    // And it reads back through either entry point.
    let (via_set, _report) = test_pipeline()
        .extract_set(std::slice::from_ref(&through_single), secret(PASSWORD))
        .expect("the set reader must read an unsplit container");
    assert_eq!(via_set.as_slice(), message.as_slice());

    let (via_single, _report) = test_pipeline()
        .extract(&through_set, secret(PASSWORD))
        .expect("the single reader must read a set of one");
    assert_eq!(via_single.as_slice(), message.as_slice());
}

/// An empty set carries nothing and is refused as such.
#[test]
fn an_empty_set_is_refused() {
    let empty: [(PathBuf, PathBuf); 0] = [];

    let error = test_pipeline()
        .embed_set(&empty, secret(b"nowhere to put this"), secret(PASSWORD))
        .map(|_| ())
        .expect_err("a set with no containers must be refused");

    assert!(matches!(error, PipelineError::Sizer(_)), "got: {error:?}");

    let no_paths: [PathBuf; 0] = [];
    let error = test_pipeline()
        .extract_set(&no_paths, secret(PASSWORD))
        .map(|_| ())
        .expect_err("a set with no containers must yield nothing");

    assert!(
        matches!(
            error,
            PipelineError::Crypto(CryptoError::AEADError(AEADError::AuthenticationFailed))
        ),
        "got: {error:?}"
    );
}

/// A payload too large for the whole set is refused in terms of the set.
///
/// The figures a user is given have to be about the thing they assembled, not
/// about whichever photograph happened to overflow first.
#[test]
fn a_payload_beyond_the_whole_set_is_refused_in_terms_of_the_set() {
    let (directory, covers) = container_set(2);
    let outputs = output_set(directory.path(), 2);
    let set = pairs(&covers, &outputs);

    let payload = support::incompressible_payload(200_000);

    let error = test_pipeline()
        .embed_set(&set, Zeroizing::new(payload), secret(PASSWORD))
        .map(|_| ())
        .expect_err("a payload beyond the set must be refused");

    match error {
        PipelineError::Sizer(stenoxide_core::stego::sizer::SizerError::PayloadTooLarge {
            payload,
            available,
            deficit,
        }) => {
            // The capacity quoted is the sum of the set rather than of one
            // container, which is the whole point of the message.
            assert!(available > 0, "the set must report what it can carry");
            assert_eq!(deficit, payload - available);
        }
        other => panic!("expected a capacity refusal, got: {other:?}"),
    }

    for output in &outputs {
        assert!(
            !output.exists(),
            "a refused set must leave nothing behind: {}",
            output.display()
        );
    }
}
