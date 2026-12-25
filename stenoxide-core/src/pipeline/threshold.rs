//! Splitting one payload into `n` shares of which any `k` recover it.
//!
//! # What this is, and how it differs from fragmentation
//!
//! [`crate::pipeline::split`] multiplies capacity: a message is cut into `n`
//! pieces, every piece is smaller than the whole, and **all `n` are needed**.
//! This module buys the opposite property and buys it with capacity:
//!
//! | | fragmentation | threshold |
//! |---|---|---|
//! | capacity of a set of `n` | the sum of the containers | that of the *smallest* container |
//! | share size | a fraction of the message | the size of the **whole** message |
//! | containers needed | all `n` | any `k` |
//! | containers that may be lost | none | `n - k` |
//!
//! The intuition almost everybody arrives with is that spreading a secret over
//! three photographs triples what fits. With a threshold it is exactly the other
//! way round: **splitting 6 KB across three containers costs 6 KB in each one**,
//! because every share is the size of the secret. Nothing is gained in capacity
//! and a great deal is spent on it.
//!
//! What it buys instead: an intercepted container says nothing whatsoever about
//! the message — not even to an adversary who has the password — until `k` of
//! them are in hand, and the user can lose `n - k` photographs without losing
//! the message.
//!
//! # The scheme
//!
//! Shamir's secret sharing over GF(256), byte by byte. Each byte of the
//! compressed message is the constant term of a polynomial of degree `k - 1`
//! whose other coefficients are drawn fresh from the system generator; share `i`
//! carries that polynomial evaluated at `x = i + 1`. Any `k` points determine
//! the polynomial and therefore the byte; any `k - 1` leave every value of it
//! equally likely, which is the information-theoretic guarantee the scheme is
//! chosen for.
//!
//! ## Why it is implemented here rather than taken as a dependency
//!
//! This is home-grown cryptography, which is a thing to be uncomfortable about
//! and the reason the decision is written down rather than assumed.
//!
//! Against implementing it: cryptographic code goes wrong quietly, and a
//! round-trip test proves only that the split and the reconstruction understand
//! *each other*, never that either is correct.
//!
//! For implementing it: the scheme is a hundred lines of finite-field
//! arithmetic with no protocol, no parsing and no state; this workspace weighs
//! every dependency and takes none it does not already compile; and the audited
//! crates in this space each bring their own framing format, which would sit
//! alongside the fragment header that already exists rather than reusing it.
//!
//! The deciding argument is that the failure mode of a wrong implementation is
//! checkable from outside. The field arithmetic is pinned against the
//! multiplication vectors published in FIPS-197, which is somebody else's answer
//! rather than this crate's, and the interpolation is pinned against a
//! polynomial worked out by hand. A round trip is used as well, but never on its
//! own.
//!
//! ## Table access and secret-dependent branches
//!
//! [`gf_mul`] is a loop over the eight bits of one operand with no table lookup
//! and no branch on a value: the reduction is applied through a mask derived
//! from the high bit rather than through an `if`. Logarithm tables would be
//! faster and would index memory at an offset derived from the secret, which is
//! the shape of a cache-timing side channel.
//!
//! There is no remote attacker measuring this — the whole operation happens on
//! the sender's machine, once, on data that machine already holds in the
//! clear — so the property is not load-bearing. It is the kind of detail this
//! repository documents rather than ignores, and the constant-time form costs
//! nothing worth having.
//!
//! # What travels in each share
//!
//! The header of [`crate::pipeline::split`], extended under a version tag of its
//! own rather than duplicated into a parallel format. It sits inside the
//! ciphertext and is covered by the Poly1305 tag that is already there.
//!
//! ```text
//! byte:  0        1       2       3   4     5 .. 20
//!       [version][total ][thresh][index]   [set identifier]   [share bytes ...]
//! ```
//!
//! | Field | Width | Meaning |
//! |-------|-------|---------|
//! | version | 1 | [`THRESHOLD_FORMAT_VERSION`], or [`LEGACY_THRESHOLD_FORMAT_VERSION`] on a set written by an earlier release. A reader that does not know the value refuses the set. |
//! | total | 1 | `n`, how many shares were produced. |
//! | threshold | 1 | `k`, how many are needed. |
//! | index | 2 | Which share this is, big-endian, `0..total`. |
//! | set identifier | 16 | Drawn from the system generator, once per split; see [`crate::pipeline::split`]. |
//!
//! What is shared is the compressed message followed by its
//! [`message_digest`], [`SHARE_CHECK_BYTES`] long, which a reconstruction is
//! checked against. Being shared, it says nothing below the threshold, unlike
//! the identifier of releases up to 4.0.0, which was that digest in the header
//! of every share. Those sets are still read.
//!
//! Nothing about the split appears outside the encrypted bytes — not in the
//! file, not in its envelope, and above all not in its name.

use zeroize::Zeroizing;

use crate::pipeline::split::{message_digest, SplitError, MAX_FRAGMENTS, SET_ID_BYTES};

/// Version of the share header this crate writes.
///
/// Distinct from [`crate::pipeline::split::FRAGMENT_FORMAT_VERSION`] so that a
/// reader can tell a share from a fragment before it does anything with either:
/// the two are recovered differently and a share read as a fragment would
/// reassemble into noise.
pub(crate) const THRESHOLD_FORMAT_VERSION: u8 = 4;

/// Version written by releases up to 4.0.0, still read.
pub(crate) const LEGACY_THRESHOLD_FORMAT_VERSION: u8 = 2;

/// Bytes of digest shared along with the message.
pub(crate) const SHARE_CHECK_BYTES: usize = SET_ID_BYTES;

/// Bytes of header prefixed to every share before it is encrypted.
///
/// One version, one total, one threshold, two of index, and the set identifier.
pub(crate) const SHARE_HEADER_BYTES: usize = 1 + 1 + 1 + 2 + SET_ID_BYTES;

/// Bytes every share takes over the length of the compressed message.
pub(crate) const SHARE_OVERHEAD_BYTES: usize = SHARE_HEADER_BYTES + SHARE_CHECK_BYTES;

/// Smallest threshold that is a threshold.
///
/// With `k` of one every share is a complete copy of the message, which is not
/// a secret shared but a secret duplicated `n` times — strictly worse than one
/// container, since it gives an adversary `n` chances at the same secret. It is
/// refused rather than quietly allowed.
pub(crate) const MIN_THRESHOLD: usize = 2;

/// Largest number of shares GF(256) admits.
///
/// Each share is the polynomial at a distinct non-zero point of the field, of
/// which there are 255. The fragment header caps the count at the same figure,
/// so the two limits coincide.
pub(crate) const MAX_SHARES: usize = MAX_FRAGMENTS;

/// One share of a threshold split: the header, followed by its evaluation of
/// every byte of the compressed message.
pub(crate) type Share = Zeroizing<Vec<u8>>;

/// Multiplies two elements of GF(256).
///
/// The field is the AES one: polynomials over GF(2) modulo
/// `x^8 + x^4 + x^3 + x + 1`, which is `0x11B`. The loop is the schoolbook
/// shift-and-add, with the reduction applied through a mask rather than a
/// branch so that neither operand steers the control flow; see the module
/// documentation for why that is done here.
fn gf_mul(left: u8, right: u8) -> u8 {
    let mut product = 0u8;
    let mut a = left;
    let mut b = right;

    for _ in 0..8 {
        // `0u8.wrapping_sub(bit)` is all ones when the low bit of `b` is set
        // and all zeros when it is not, which is the branch-free form of "add
        // `a` if this bit is set".
        let add = 0u8.wrapping_sub(b & 1);
        product ^= a & add;

        // Likewise for the reduction: all ones when `a` is about to overflow
        // the eighth degree, all zeros otherwise.
        let overflow = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1B & overflow);

        b >>= 1;
    }

    product
}

/// The multiplicative inverse of a non-zero element of GF(256).
///
/// By Fermat's little theorem in the field: `a^254 = a^-1` for every non-zero
/// `a`. Computed as a fixed chain of squarings and multiplications, so the work
/// does not depend on the value. `gf_inv(0)` is zero, which is not an inverse
/// and never asked for: the interpolation only ever inverts a difference of two
/// distinct evaluation points.
fn gf_inv(value: u8) -> u8 {
    let mut result = 1u8;
    let mut power = value;

    // 254 = 0b1111_1110.
    for bit in 0..8 {
        if (254 >> bit) & 1 == 1 {
            result = gf_mul(result, power);
        }
        power = gf_mul(power, power);
    }

    result
}

/// Divides in GF(256).
fn gf_div(numerator: u8, denominator: u8) -> u8 {
    gf_mul(numerator, gf_inv(denominator))
}

/// Evaluates a polynomial at `x`, coefficients in ascending degree.
///
/// Horner's rule, so the evaluation costs one multiplication per coefficient.
fn gf_eval(coefficients: &[u8], x: u8) -> u8 {
    let mut accumulator = 0u8;

    for &coefficient in coefficients.iter().rev() {
        accumulator = gf_mul(accumulator, x) ^ coefficient;
    }

    accumulator
}

/// Recovers the constant term of the polynomial through `points`.
///
/// Lagrange interpolation evaluated at zero, which is where the secret byte
/// lives. `points` are `(x, y)` pairs with distinct `x`, and there must be at
/// least `k` of them; more than `k` is harmless, since every point lies on the
/// same polynomial and the extra ones are redundant rather than contradictory.
fn gf_interpolate_at_zero(points: &[(u8, u8)]) -> u8 {
    let mut secret = 0u8;

    for (index, &(x_i, y_i)) in points.iter().enumerate() {
        // The Lagrange basis polynomial of this point, evaluated at zero:
        // the product over every other point of `x_j / (x_j - x_i)`. In a field
        // of characteristic two subtraction is exclusive or, so the denominator
        // is `x_j ^ x_i`.
        let mut basis = 1u8;

        for (other, &(x_j, _)) in points.iter().enumerate() {
            if other == index {
                continue;
            }

            basis = gf_mul(basis, gf_div(x_j, x_j ^ x_i));
        }

        secret ^= gf_mul(y_i, basis);
    }

    secret
}

/// A source of the random coefficients a split needs.
///
/// The trait exists so that the arithmetic can be pinned against a polynomial
/// chosen by a test, which is the only way to check the interpolation against
/// something other than itself. Production always passes the system generator;
/// see [`split_payload_threshold`].
pub(crate) trait CoefficientSource {
    /// Fills `buffer` with coefficients.
    ///
    /// # Errors
    ///
    /// Returns a message describing why the source could not be read. A split
    /// whose randomness failed is abandoned rather than completed with anything
    /// weaker.
    fn fill(&mut self, buffer: &mut [u8]) -> Result<(), String>;
}

/// The system generator, which is the only source production uses.
///
/// A share produced from predictable coefficients destroys the whole property
/// of the scheme: the polynomial is the only thing standing between `k - 1`
/// shares and the secret, and one that can be guessed is not standing there at
/// all. There is deliberately no seeded constructor, no test hook that a release
/// build could reach, and no fallback when the system generator cannot be read.
pub(crate) struct SystemCoefficients;

impl CoefficientSource for SystemCoefficients {
    fn fill(&mut self, buffer: &mut [u8]) -> Result<(), String> {
        use rand::rngs::SysRng;
        use rand::TryRng;

        SysRng.try_fill_bytes(buffer).map_err(|err| err.to_string())
    }
}

/// Splits `compressed` into `total` shares of which any `threshold` recover it.
///
/// Every share is the length of the message plus [`SHARE_OVERHEAD_BYTES`]; see the
/// module documentation for why that is the point rather than a shortcoming.
///
/// # Errors
///
/// Returns [`SplitError::UnsupportedCount`] when the parameters are not a
/// threshold — a threshold below [`MIN_THRESHOLD`], above the total, or a total
/// outside `1..=MAX_SHARES` — and [`SplitError::Entropy`] when the coefficient
/// source fails.
pub(crate) fn split_payload_threshold(
    compressed: &[u8],
    threshold: usize,
    total: usize,
    coefficients: &mut impl CoefficientSource,
) -> Result<Vec<Share>, SplitError> {
    if total == 0 || total > MAX_SHARES || threshold < MIN_THRESHOLD || threshold > total {
        return Err(SplitError::UnsupportedCount);
    }

    let mut identifier = [0u8; SET_ID_BYTES];
    coefficients
        .fill(&mut identifier)
        .map_err(SplitError::Entropy)?;

    // Sized up front: growing it would leave a copy of the message behind.
    let mut secret = Zeroizing::new(Vec::with_capacity(compressed.len() + SHARE_CHECK_BYTES));
    secret.extend_from_slice(compressed);
    secret.extend_from_slice(&message_digest(compressed));

    let mut shares: Vec<Share> = Vec::with_capacity(total);
    for index in 0..total {
        let mut share = Zeroizing::new(Vec::with_capacity(SHARE_HEADER_BYTES + secret.len()));
        share.push(THRESHOLD_FORMAT_VERSION);
        share.push(total as u8);
        share.push(threshold as u8);
        share.extend_from_slice(&(index as u16).to_be_bytes());
        share.extend_from_slice(&identifier);

        shares.push(share);
    }

    // One polynomial per byte of the message, drawn fresh: reusing coefficients
    // across bytes would make the shares of one message linearly related, which
    // is the classic way this scheme is broken.
    let mut polynomial = Zeroizing::new(vec![0u8; threshold]);

    for &byte in secret.iter() {
        polynomial[0] = byte;
        coefficients
            .fill(&mut polynomial[1..])
            .map_err(SplitError::Entropy)?;

        for (index, share) in shares.iter_mut().enumerate() {
            // The evaluation points are `1..=total`; zero is where the secret
            // is and is never handed out.
            let x = (index + 1) as u8;
            share.push(gf_eval(&polynomial, x));
        }
    }

    Ok(shares)
}

/// One share, parsed into the parts the reconstruction compares.
struct ParsedShare<'bytes> {
    /// How many shares this one claims were produced.
    total: usize,
    /// How many this one claims are needed.
    threshold: usize,
    /// Which share this one claims to be.
    index: usize,
    /// The layout it was written in.
    version: u8,
    /// The split it claims to belong to.
    identifier: [u8; SET_ID_BYTES],
    /// Its evaluation of every byte of the message.
    body: &'bytes [u8],
}

/// Reads the header off one share.
///
/// # Errors
///
/// Returns [`SplitError::Truncated`] for a share shorter than its header and
/// [`SplitError::UnknownVersion`] for one this crate did not write — which
/// includes a fragment of an ordinary split, whose version tag is a different
/// value.
fn parse_share(share: &[u8]) -> Result<ParsedShare<'_>, SplitError> {
    let header = share
        .get(..SHARE_HEADER_BYTES)
        .ok_or(SplitError::Truncated)?;

    let version = header.first().copied().ok_or(SplitError::Truncated)?;
    if version != THRESHOLD_FORMAT_VERSION && version != LEGACY_THRESHOLD_FORMAT_VERSION {
        return Err(SplitError::UnknownVersion);
    }

    let total = usize::from(header.get(1).copied().ok_or(SplitError::Truncated)?);
    let threshold = usize::from(header.get(2).copied().ok_or(SplitError::Truncated)?);

    let index_bytes: [u8; 2] = header
        .get(3..5)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(SplitError::Truncated)?;
    let index = usize::from(u16::from_be_bytes(index_bytes));

    let identifier: [u8; SET_ID_BYTES] = header
        .get(5..SHARE_HEADER_BYTES)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(SplitError::Truncated)?;

    Ok(ParsedShare {
        version,
        total,
        threshold,
        index,
        identifier,
        body: &share[SHARE_HEADER_BYTES..],
    })
}

/// Recovers the message from any `k` of its shares.
///
/// The order the shares arrive in does not matter, and more than `k` of them is
/// as good as exactly `k`: every share lies on the same polynomial, so the extra
/// ones are redundant rather than contradictory. Fewer than `k` is refused, and
/// the refusal never says how many are missing.
///
/// # Errors
///
/// Returns the [`SplitError`] describing what did not line up. Callers collapse
/// all of them into the single sentence every extraction failure produces; see
/// [`SplitError`] for why.
pub(crate) fn reconstruct_payload(
    shares: &[impl AsRef<[u8]>],
) -> Result<Zeroizing<Vec<u8>>, SplitError> {
    let first = shares.first().ok_or(SplitError::IncompleteSet)?;
    let parsed_first = parse_share(first.as_ref())?;

    let total = parsed_first.total;
    let threshold = parsed_first.threshold;
    let identifier = parsed_first.identifier;
    let version = parsed_first.version;
    let length = parsed_first.body.len();

    if total == 0 || total > MAX_SHARES || threshold < MIN_THRESHOLD || threshold > total {
        return Err(SplitError::InconsistentTotal);
    }
    if shares.len() < threshold {
        return Err(SplitError::IncompleteSet);
    }

    // Parsed once, up front, so that a share which disagrees about the set is
    // caught before any arithmetic is done on it.
    let mut points: Vec<(u8, &[u8])> = Vec::with_capacity(shares.len());
    let mut seen: Vec<usize> = Vec::with_capacity(shares.len());

    for share in shares {
        let parsed = parse_share(share.as_ref())?;

        if parsed.total != total || parsed.threshold != threshold {
            return Err(SplitError::InconsistentTotal);
        }
        if parsed.identifier != identifier || parsed.version != version {
            return Err(SplitError::MixedSets);
        }
        if parsed.index >= total || parsed.body.len() != length {
            return Err(SplitError::IncompleteSet);
        }
        // A share handed in twice is one point, not two, and would make the
        // interpolation divide by zero.
        if seen.contains(&parsed.index) {
            return Err(SplitError::IncompleteSet);
        }

        seen.push(parsed.index);
        points.push(((parsed.index + 1) as u8, parsed.body));
    }

    // Exactly `threshold` points are used even when more were handed in: the
    // rest are redundant, and interpolating over all of them would cost more
    // for the same answer.
    points.truncate(threshold);

    let mut compressed = Zeroizing::new(Vec::with_capacity(length));
    let mut column: Vec<(u8, u8)> = vec![(0, 0); threshold];

    for offset in 0..length {
        for (slot, &(x, body)) in column.iter_mut().zip(points.iter()) {
            // Every body was checked to be `length` long above.
            *slot = (x, body.get(offset).copied().unwrap_or(0));
        }

        compressed.push(gf_interpolate_at_zero(&column));
    }

    // The last word on whether these shares are one message: everything above
    // compares what they *claim*, and this compares what they reconstruct to.
    if version == LEGACY_THRESHOLD_FORMAT_VERSION {
        if message_digest(&compressed) != identifier {
            return Err(SplitError::MixedSets);
        }
    } else {
        let end = compressed
            .len()
            .checked_sub(SHARE_CHECK_BYTES)
            .ok_or(SplitError::Truncated)?;
        if message_digest(&compressed[..end])[..] != compressed[end..] {
            return Err(SplitError::MixedSets);
        }
        compressed.truncate(end);
    }

    Ok(compressed)
}

#[cfg(test)]
mod tests {
    // The crate-wide bans on panicking helpers reach into `cfg(test)` code as
    // well. A test that cannot panic cannot fail, so they are lifted here and
    // only here.
    #![allow(clippy::expect_used)]
    #![allow(clippy::panic)]

    use super::*;

    /// A coefficient source that hands out a fixed sequence.
    ///
    /// The only way to pin the arithmetic against a polynomial somebody chose,
    /// which is what makes the interpolation checkable against something other
    /// than this module's own split.
    struct FixedCoefficients {
        values: Vec<u8>,
        next: usize,
    }

    impl CoefficientSource for FixedCoefficients {
        fn fill(&mut self, buffer: &mut [u8]) -> Result<(), String> {
            for slot in buffer.iter_mut() {
                *slot = self.values[self.next % self.values.len()];
                self.next += 1;
            }

            Ok(())
        }
    }

    /// A source that refuses, so the failure path is exercised.
    struct NoCoefficients;

    impl CoefficientSource for NoCoefficients {
        fn fill(&mut self, _buffer: &mut [u8]) -> Result<(), String> {
            Err("no entropy available".to_owned())
        }
    }

    /// A compressed message with no structure worth exploiting.
    fn message(len: usize) -> Vec<u8> {
        (0..len).map(|index| (index % 251) as u8).collect()
    }

    /// Splits with the system generator, which is what production does.
    fn split(compressed: &[u8], k: usize, n: usize) -> Vec<Share> {
        split_payload_threshold(compressed, k, n, &mut SystemCoefficients)
            .expect("the parameters are a threshold")
    }

    /// The field arithmetic matches the vectors published in FIPS-197.
    ///
    /// The point of the whole exercise: a round trip proves the split and the
    /// reconstruction agree with each other, and these prove the field is the
    /// field everybody else means by GF(256).
    #[test]
    fn the_field_matches_the_published_vectors() {
        // FIPS-197, section 4.2: the worked example of the multiplication.
        assert_eq!(gf_mul(0x57, 0x83), 0xC1);
        // FIPS-197, section 4.2.1: the xtime chain, each step published.
        assert_eq!(gf_mul(0x57, 0x02), 0xAE);
        assert_eq!(gf_mul(0x57, 0x04), 0x47);
        assert_eq!(gf_mul(0x57, 0x08), 0x8E);
        assert_eq!(gf_mul(0x57, 0x10), 0x07);
        // And the sum of those, which is the same section's `0x57 * 0x13`.
        assert_eq!(gf_mul(0x57, 0x13), 0xFE);

        // The identities every field has.
        for value in 0..=255u8 {
            assert_eq!(gf_mul(value, 1), value);
            assert_eq!(gf_mul(value, 0), 0);
            assert_eq!(gf_mul(1, value), value);
        }

        // Multiplication commutes and every non-zero element has an inverse.
        for left in [0x01u8, 0x02, 0x53, 0x7F, 0xC1, 0xFF] {
            for right in [0x03u8, 0x11, 0x53, 0x9D, 0xFE] {
                assert_eq!(gf_mul(left, right), gf_mul(right, left));
            }
            assert_eq!(gf_mul(left, gf_inv(left)), 1, "0x{left:02x} has no inverse");
            assert_eq!(gf_div(left, left), 1);
        }
    }

    /// The interpolation recovers a polynomial worked out by hand.
    ///
    /// The secret is `0x53` and the polynomial is `0x53 + 0x11 x + 0x27 x^2`, so
    /// `k` is three. The three evaluations below are computed from the field
    /// vectors above rather than from this module's own split.
    #[test]
    fn the_interpolation_recovers_a_polynomial_chosen_by_hand() {
        let polynomial = [0x53u8, 0x11, 0x27];

        let points: Vec<(u8, u8)> = (1..=3u8).map(|x| (x, gf_eval(&polynomial, x))).collect();

        // Horner by hand at x = 1: every power of one is one, so the value is
        // the sum of the coefficients.
        assert_eq!(points[0].1, 0x53 ^ 0x11 ^ 0x27);

        assert_eq!(gf_interpolate_at_zero(&points), 0x53);

        // Any three of a larger set of points give the same answer, which is
        // what "any k" means at the level of the arithmetic.
        let wider: Vec<(u8, u8)> = (1..=6u8).map(|x| (x, gf_eval(&polynomial, x))).collect();
        for chosen in [[0usize, 1, 2], [3, 4, 5], [0, 2, 5], [5, 1, 3]] {
            let subset: Vec<(u8, u8)> = chosen.iter().map(|&i| wider[i]).collect();
            assert_eq!(
                gf_interpolate_at_zero(&subset),
                0x53,
                "points {chosen:?} must agree"
            );
        }
    }

    /// A share is the size of the whole message, not a fraction of it.
    ///
    /// The property the documentation leads with, asserted so that a change
    /// which quietly turned this into fragmentation would fail here.
    #[test]
    fn every_share_is_the_size_of_the_whole_secret() {
        let original = message(1_000);
        let shares = split(&original, 2, 5);

        assert_eq!(shares.len(), 5);
        for share in &shares {
            assert_eq!(share.len(), SHARE_OVERHEAD_BYTES + original.len());
        }
    }

    /// Exactly `k` shares recover the message, for several `k` and `n`.
    #[test]
    fn any_k_of_n_recover_the_message() {
        for (k, n) in [(2usize, 2usize), (2, 3), (3, 5), (4, 4), (5, 8)] {
            let original = message(300);
            let shares = split(&original, k, n);

            // The first `k`, the last `k`, and a scattered `k`: the guarantee
            // is about *any* subset, so one of them is not evidence.
            let first: Vec<Share> = shares[..k].to_vec();
            let last: Vec<Share> = shares[n - k..].to_vec();
            let scattered: Vec<Share> = (0..k).map(|i| shares[(i * 3 + 1) % n].clone()).collect();

            for (name, subset) in [("first", first), ("last", last), ("scattered", scattered)] {
                // The scattered selection can repeat an index for some (k, n);
                // when it does it is not a valid subset and is skipped rather
                // than asserted against.
                let mut indices: Vec<&[u8]> = subset.iter().map(|s| &s[3..5]).collect();
                indices.sort_unstable();
                indices.dedup();
                if indices.len() != k {
                    continue;
                }

                let recovered = reconstruct_payload(&subset)
                    .unwrap_or_else(|error| panic!("{name} {k} of {n}: {error:?}"));
                assert_eq!(recovered.as_slice(), original.as_slice(), "{name} {k}/{n}");
            }

            // Every share there is, which is more than enough.
            let all = reconstruct_payload(&shares).expect("the whole set reconstructs");
            assert_eq!(all.as_slice(), original.as_slice(), "all of {k}/{n}");
        }
    }

    /// Every subset of size `k` reconstructs the same message.
    ///
    /// Exhaustive over a small set rather than a sample, because "any `k`" is a
    /// claim about all of them and a single subset would not test it.
    #[test]
    fn every_subset_of_the_threshold_size_agrees() {
        let original = message(64);
        let shares = split(&original, 3, 5);

        let mut checked = 0usize;
        for a in 0..5 {
            for b in (a + 1)..5 {
                for c in (b + 1)..5 {
                    let subset = vec![shares[a].clone(), shares[b].clone(), shares[c].clone()];
                    let recovered = reconstruct_payload(&subset)
                        .unwrap_or_else(|error| panic!("{a},{b},{c}: {error:?}"));

                    assert_eq!(recovered.as_slice(), original.as_slice(), "{a},{b},{c}");
                    checked += 1;
                }
            }
        }

        // Five choose three.
        assert_eq!(checked, 10);
    }

    /// The order the shares arrive in does not matter.
    #[test]
    fn the_order_the_shares_arrive_in_is_irrelevant() {
        let original = message(257);
        let shares = split(&original, 3, 4);

        let mut reversed: Vec<Share> = shares.to_vec();
        reversed.reverse();
        assert_eq!(
            reconstruct_payload(&reversed)
                .expect("reversed is still a set")
                .as_slice(),
            original.as_slice()
        );

        let shuffled: Vec<Share> = [2usize, 0, 3, 1]
            .iter()
            .map(|&index| shares[index].clone())
            .collect();
        assert_eq!(
            reconstruct_payload(&shuffled)
                .expect("shuffled is still a set")
                .as_slice(),
            original.as_slice()
        );
    }

    /// One share short of the threshold recovers nothing.
    #[test]
    fn one_short_of_the_threshold_recovers_nothing() {
        for (k, n) in [(2usize, 3usize), (3, 5), (5, 8)] {
            let shares = split(&message(200), k, n);
            let short: Vec<Share> = shares[..k - 1].to_vec();

            assert_eq!(
                reconstruct_payload(&short),
                Err(SplitError::IncompleteSet),
                "{} of {k} must not be enough",
                k - 1
            );
        }
    }

    /// Below the threshold nothing about the message is recoverable at all.
    ///
    /// The property the scheme is chosen for, checked where it can be: with
    /// `k - 1` shares in hand, every candidate value of a secret byte is
    /// consistent with what is held. Demonstrated by interpolating the held
    /// points together with each possible value of the missing one and finding
    /// that every byte comes out.
    #[test]
    fn below_the_threshold_every_secret_is_still_possible() {
        let original = vec![0x42u8];
        let shares = split(&original, 3, 5);

        let held: Vec<(u8, u8)> = shares[..2]
            .iter()
            .map(|share| {
                let index = u16::from_be_bytes([share[3], share[4]]);
                ((index + 1) as u8, share[SHARE_HEADER_BYTES])
            })
            .collect();

        // The third point is unknown. Sweeping its value over the whole field
        // produces every possible secret exactly once, so holding two shares
        // narrows the answer down to "any byte at all".
        let mut reachable = vec![false; 256];
        for candidate in 0..=255u8 {
            let mut points = held.clone();
            points.push((3, candidate));

            reachable[usize::from(gf_interpolate_at_zero(&points))] = true;
        }

        assert!(
            reachable.iter().all(|&seen| seen),
            "two shares must leave every secret byte possible"
        );
    }

    /// Parameters that are not a threshold are refused before anything is cut.
    #[test]
    fn parameters_that_are_not_a_threshold_are_refused() {
        let original = message(10);
        let mut source = SystemCoefficients;

        // k of one is n copies of the message rather than a threshold.
        assert_eq!(
            split_payload_threshold(&original, 1, 3, &mut source).err(),
            Some(SplitError::UnsupportedCount)
        );
        // k of zero is not a threshold either.
        assert_eq!(
            split_payload_threshold(&original, 0, 3, &mut source).err(),
            Some(SplitError::UnsupportedCount)
        );
        // More needed than were produced.
        assert_eq!(
            split_payload_threshold(&original, 4, 3, &mut source).err(),
            Some(SplitError::UnsupportedCount)
        );
        // Nothing produced at all.
        assert_eq!(
            split_payload_threshold(&original, 2, 0, &mut source).err(),
            Some(SplitError::UnsupportedCount)
        );
        // More shares than the field has points.
        assert_eq!(
            split_payload_threshold(&original, 2, MAX_SHARES + 1, &mut source).err(),
            Some(SplitError::UnsupportedCount)
        );

        assert!(split_payload_threshold(&original, 2, MAX_SHARES, &mut source).is_ok());
    }

    /// A split whose randomness failed is abandoned rather than completed.
    #[test]
    fn a_split_without_entropy_is_abandoned() {
        let error = split_payload_threshold(&message(10), 2, 3, &mut NoCoefficients)
            .expect_err("a source that refuses must stop the split");

        assert!(matches!(error, SplitError::Entropy(_)), "got: {error:?}");
    }

    /// The coefficients are drawn fresh for every split.
    ///
    /// Two splits of one message must not produce one set of shares: identical
    /// shares would mean the polynomial was reused, and a polynomial reused
    /// across two splits leaks the secret to anybody holding one share of each.
    #[test]
    fn two_splits_of_one_message_share_nothing() {
        let original = message(500);

        let first = split(&original, 3, 4);
        let second = split(&original, 3, 4);

        for (left, right) in first.iter().zip(second.iter()) {
            assert_ne!(
                left.as_slice(),
                right.as_slice(),
                "a share was reproduced across two splits"
            );
        }

        // Both still reconstruct, so the difference is the randomness rather
        // than a broken split.
        assert_eq!(
            reconstruct_payload(&first[..3])
                .expect("the first set reconstructs")
                .as_slice(),
            original.as_slice()
        );
        assert_eq!(
            reconstruct_payload(&second[1..])
                .expect("the second set reconstructs")
                .as_slice(),
            original.as_slice()
        );
    }

    /// A share of another message is refused.
    #[test]
    fn a_share_of_another_message_is_refused() {
        let ours = split(&message(300), 3, 4);
        let theirs = split(&message(301), 3, 4);

        let mixed = vec![ours[0].clone(), ours[1].clone(), theirs[2].clone()];

        assert_eq!(reconstruct_payload(&mixed), Err(SplitError::MixedSets));
    }

    /// A share handed in twice does not stand in for the one that is missing.
    #[test]
    fn a_repeated_share_does_not_reach_the_threshold() {
        let shares = split(&message(300), 3, 4);
        let duplicated = vec![shares[0].clone(), shares[1].clone(), shares[1].clone()];

        assert_eq!(
            reconstruct_payload(&duplicated),
            Err(SplitError::IncompleteSet)
        );
    }

    /// Shares that disagree about the parameters are refused.
    #[test]
    fn shares_that_disagree_about_the_parameters_are_refused() {
        let shares = split(&message(300), 3, 4);

        let mut wrong_total = shares.to_vec();
        wrong_total[1][1] = 5;
        assert_eq!(
            reconstruct_payload(&wrong_total),
            Err(SplitError::InconsistentTotal)
        );

        let mut wrong_threshold = shares.to_vec();
        wrong_threshold[2][2] = 2;
        assert_eq!(
            reconstruct_payload(&wrong_threshold),
            Err(SplitError::InconsistentTotal)
        );

        // A first share whose own parameters are impossible.
        let mut impossible = shares.to_vec();
        impossible[0][2] = 1;
        assert_eq!(
            reconstruct_payload(&impossible),
            Err(SplitError::InconsistentTotal)
        );
    }

    /// An index outside the set is refused rather than evaluated at.
    #[test]
    fn an_index_outside_the_set_is_refused() {
        let shares = split(&message(300), 2, 3);

        let mut tampered = shares.to_vec();
        tampered[1][3] = 0;
        tampered[1][4] = 9;

        assert_eq!(
            reconstruct_payload(&tampered),
            Err(SplitError::IncompleteSet)
        );
    }

    /// Shares of different lengths are refused.
    #[test]
    fn shares_that_are_not_the_same_length_are_refused() {
        let shares = split(&message(300), 2, 3);

        let mut ragged = shares.to_vec();
        ragged[1].truncate(SHARE_HEADER_BYTES + 10);

        assert_eq!(reconstruct_payload(&ragged), Err(SplitError::IncompleteSet));
    }

    /// A version this crate does not write is refused — a fragment included.
    ///
    /// The reason the two formats carry different version tags: a fragment of an
    /// ordinary split is not a share, and reading one as the other would
    /// interpolate over bytes that lie on no polynomial.
    #[test]
    fn a_share_that_is_not_one_is_refused() {
        let shares = split(&message(300), 2, 3);

        let mut tampered = shares.to_vec();
        tampered[0][0] = crate::pipeline::split::FRAGMENT_FORMAT_VERSION;
        assert_eq!(
            reconstruct_payload(&tampered),
            Err(SplitError::UnknownVersion)
        );

        // Shorter than its own header.
        let stub: Vec<Vec<u8>> = vec![vec![THRESHOLD_FORMAT_VERSION; SHARE_HEADER_BYTES - 1]];
        assert_eq!(reconstruct_payload(&stub), Err(SplitError::Truncated));

        // Nothing at all.
        let nothing: Vec<Vec<u8>> = Vec::new();
        assert_eq!(
            reconstruct_payload(&nothing),
            Err(SplitError::IncompleteSet)
        );
    }

    /// An empty message is still a message.
    #[test]
    fn a_message_of_no_bytes_round_trips() {
        let shares = split(&[], 2, 3);

        for share in &shares {
            assert_eq!(share.len(), SHARE_OVERHEAD_BYTES);
        }

        let recovered = reconstruct_payload(&shares[..2]).expect("an empty set reconstructs");
        assert!(recovered.is_empty());
    }

    /// The header is the shape the format documents.
    #[test]
    fn the_header_is_the_shape_the_format_describes() {
        let shares = split(&message(64), 3, 5);

        for (index, share) in shares.iter().enumerate() {
            assert_eq!(share[0], THRESHOLD_FORMAT_VERSION);
            assert_eq!(share[1], 5);
            assert_eq!(share[2], 3);
            assert_eq!(u16::from_be_bytes([share[3], share[4]]), index as u16);
            assert_eq!(
                &share[5..SHARE_HEADER_BYTES],
                &shares[0][5..SHARE_HEADER_BYTES]
            );
        }
    }

    /// A split from chosen coefficients is the polynomial those coefficients
    /// describe.
    ///
    /// The bridge between the arithmetic tests and the format: it checks that
    /// the bytes a share carries are the evaluations they claim to be, rather
    /// than merely that they come back out again.
    #[test]
    fn a_share_carries_the_polynomial_it_should() {
        let mut source = FixedCoefficients {
            values: vec![0x11, 0x27],
            next: 0,
        };

        let shares = split_payload_threshold(&[0x53], 3, 4, &mut source)
            .expect("the parameters are a threshold");

        // The very polynomial of the interpolation test above.
        let polynomial = [0x53u8, 0x11, 0x27];
        for (index, share) in shares.iter().enumerate() {
            let x = (index + 1) as u8;
            assert_eq!(share[SHARE_HEADER_BYTES], gf_eval(&polynomial, x));
        }
    }

    /// Two sendings of one message must not be linkable, and a guess at it must
    /// not be checkable against one share.
    #[test]
    fn the_identifier_says_nothing_about_the_message() {
        let original = message(300);

        let first = split(&original, 2, 3);
        let second = split(&original, 2, 3);

        assert_ne!(
            first[0][5..SHARE_HEADER_BYTES],
            second[0][5..SHARE_HEADER_BYTES]
        );
    }

    /// Shares written by releases up to 4.0.0, two of three, computed outside
    /// this crate from the documented layout.
    #[test]
    fn shares_written_by_an_earlier_release_still_reconstruct() {
        let shares: [&[u8]; 3] = [
            &[
                0x02, 0x03, 0x02, 0x00, 0x00, 0x12, 0xb2, 0x63, 0x05, 0xed, 0x9c, 0xe8, 0xf7, 0x84,
                0x46, 0x1f, 0xe5, 0x1a, 0x5a, 0x08, 0x78, 0x3f, 0x36, 0x34, 0x32, 0x30, 0x2a, 0x73,
                0x20, 0x36, 0x27,
            ],
            &[
                0x02, 0x03, 0x02, 0x00, 0x01, 0x12, 0xb2, 0x63, 0x05, 0xed, 0x9c, 0xe8, 0xf7, 0x84,
                0x46, 0x1f, 0xe5, 0x1a, 0x5a, 0x08, 0x78, 0xca, 0xc3, 0xc1, 0xc7, 0xc5, 0xdf, 0x86,
                0xd5, 0xc3, 0xd2,
            ],
            &[
                0x02, 0x03, 0x02, 0x00, 0x02, 0x12, 0xb2, 0x63, 0x05, 0xed, 0x9c, 0xe8, 0xf7, 0x84,
                0x46, 0x1f, 0xe5, 0x1a, 0x5a, 0x08, 0x78, 0x99, 0x90, 0x92, 0x94, 0x96, 0x8c, 0xd5,
                0x86, 0x90, 0x81,
            ],
        ];

        for pair in [[0, 1], [0, 2], [2, 1]] {
            let recovered = reconstruct_payload(&pair.map(|index| shares[index]))
                .expect("an earlier set reconstructs");
            assert_eq!(recovered.as_slice(), b"legacy set");
        }
    }

    /// A share whose body was changed does not reconstruct into a message.
    #[test]
    fn a_reconstruction_that_fails_its_check_is_refused() {
        let mut shares = split(&message(300), 2, 3);
        shares[0][SHARE_HEADER_BYTES] ^= 1;

        assert_eq!(
            reconstruct_payload(&shares[..2]),
            Err(SplitError::MixedSets)
        );
    }

    /// Shares of the two layouts do not lie on one polynomial.
    #[test]
    fn shares_of_two_layouts_are_refused() {
        let mut shares = split(&message(300), 2, 3);
        shares[1][0] = LEGACY_THRESHOLD_FORMAT_VERSION;

        assert_eq!(
            reconstruct_payload(&shares[..2]),
            Err(SplitError::MixedSets)
        );
    }
}
