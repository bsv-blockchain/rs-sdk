//! Time-based One-Time Passwords (RFC 6238), ported from `@bsv/sdk` `src/totp`.
//!
//! This module mirrors the reference implementation's semantics exactly,
//! including its two distinct digit conventions:
//!
//! - [`TOTP::generate`] / [`TOTP::validate`] keep the historical **two-digit,
//!   unpadded** default. A passcode is the *last* `digits` characters of the
//!   truncated counter, so a short value is returned verbatim rather than
//!   zero-padded.
//! - [`TOTP::generate_secure`] / [`TOTP::validate_secure`] default to **six
//!   zero-padded** digits and are the recommended path for new authentication
//!   flows.
//!
//! Two digits give an attacker a 1-in-100 guess per period, so an application
//! must still enforce its own independent attempt limit; this module does not
//! count attempts.
//!
//! # Examples
//!
//! Secure, deterministic generation for a known timestamp:
//!
//! ```
//! use bsv::totp::{TOTP, TotpOptions, TotpAlgorithm};
//!
//! let secret = b"12345678901234567890";
//! let opts = TotpOptions::at_millis(59_000)
//!     .with_digits(8)
//!     .with_algorithm(TotpAlgorithm::Sha1);
//! let code = TOTP::generate_secure(secret, &opts).unwrap();
//! assert_eq!(code, "94287082"); // RFC 6238 appendix B, SHA-1, T=59
//! ```
//!
//! Validation with a one-period skew on either side. One options value serves
//! both the generate and the validate call, as it does in the reference:
//!
//! ```
//! use bsv::totp::{TOTP, TotpValidateOptions};
//!
//! let secret = b"shared secret bytes";
//! let opts = TotpValidateOptions::at_millis(bsv::totp::now_millis());
//! let code = TOTP::generate_secure(secret, &opts).unwrap();
//! assert!(TOTP::validate_secure(secret, &code, &opts).unwrap());
//! ```

use crate::primitives::hash::{sha1_hmac, sha256_hmac, sha512_hmac};
use thiserror::Error;

/// Largest secret length accepted, in bytes. Mirrors `MAX_SECRET_BYTES`.
pub const MAX_SECRET_BYTES: usize = 1024;

/// Largest digit count accepted. Mirrors `MAX_DIGITS`.
pub const MAX_DIGITS: u32 = 10;

/// Largest period accepted, in seconds. Mirrors `MAX_PERIOD_SECONDS`.
pub const MAX_PERIOD_SECONDS: u64 = 24 * 60 * 60;

/// Largest skew accepted, in periods. Mirrors `MAX_SKEW`.
pub const MAX_SKEW: u64 = 100;

/// `Number.MAX_SAFE_INTEGER`. The reference guards its counter list against this
/// bound, so the guard is reproduced to keep the accepted-counter set identical.
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Errors produced by TOTP generation and validation.
///
/// The variants split the same way the reference splits `RangeError` from
/// `TypeError`: bounds violations are [`TotpError::OutOfRange`], while a
/// malformed or non-canonical input is [`TotpError::InvalidFormat`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TotpError {
    /// A numeric option fell outside its documented inclusive bounds.
    #[error("TOTP {name} must be an integer between {min} and {max}{unit}.")]
    OutOfRange {
        name: &'static str,
        min: u64,
        max: u64,
        unit: &'static str,
    },

    /// The secret was empty or longer than [`MAX_SECRET_BYTES`].
    #[error("TOTP secret must contain between 1 and {MAX_SECRET_BYTES} bytes.")]
    InvalidSecretLength,

    /// The requested HMAC algorithm is outside the reference's accepted set.
    #[error("TOTP algorithm must be SHA-1, SHA-256, or SHA-512.")]
    UnsupportedAlgorithm,
}

/// HMAC algorithm used to derive the code, matching the reference's
/// `'SHA-1' | 'SHA-256' | 'SHA-512'` union.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TotpAlgorithm {
    /// HMAC-SHA1, the RFC 6238 default and the reference default.
    #[default]
    Sha1,
    /// HMAC-SHA256.
    Sha256,
    /// HMAC-SHA512.
    Sha512,
}

impl TotpAlgorithm {
    /// The reference's wire spelling, e.g. `SHA-256`.
    pub fn as_str(&self) -> &'static str {
        match self {
            TotpAlgorithm::Sha1 => "SHA-1",
            TotpAlgorithm::Sha256 => "SHA-256",
            TotpAlgorithm::Sha512 => "SHA-512",
        }
    }

    /// Parse the reference's wire spelling. Rejects anything else, exactly as
    /// the reference throws `TypeError` for an unsupported algorithm.
    pub fn parse(s: &str) -> Result<Self, TotpError> {
        match s {
            "SHA-1" => Ok(TotpAlgorithm::Sha1),
            "SHA-256" => Ok(TotpAlgorithm::Sha256),
            "SHA-512" => Ok(TotpAlgorithm::Sha512),
            _ => Err(TotpError::UnsupportedAlgorithm),
        }
    }
}

/// Options for [`TOTP::generate`] and [`TOTP::generate_secure`].
///
/// Unset fields take the reference defaults. Build with
/// [`TotpOptions::at_millis`] to pin a timestamp, or [`TotpOptions::now`] to
/// read the system clock.
#[derive(Debug, Clone, Default)]
pub struct TotpOptions {
    /// Digit count of the generated code, 1..=`MAX_DIGITS`.
    ///
    /// Defaults to 2 for [`TOTP::generate`] and 6 for
    /// [`TOTP::generate_secure`], matching the reference.
    pub digits: Option<u32>,
    /// HMAC algorithm. Defaults to [`TotpAlgorithm::Sha1`].
    pub algorithm: Option<TotpAlgorithm>,
    /// Validity period in whole seconds, 1..=`MAX_PERIOD_SECONDS`. Defaults to 30.
    pub period: Option<u64>,
    /// Time in milliseconds since the Unix epoch. Defaults to the system clock.
    pub timestamp: Option<u64>,
}

/// Options for [`TOTP::validate`] and [`TOTP::validate_secure`].
///
/// Carries every [`TotpOptions`] field plus `skew`, mirroring the reference's
/// `TOTPValidateOptions = TOTPOptions & { skew }`.
#[derive(Debug, Clone, Default)]
pub struct TotpValidateOptions {
    /// Digit count, algorithm, period and timestamp.
    pub base: TotpOptions,
    /// Extra periods accepted on each side of the current one,
    /// 0..=`MAX_SKEW`. Defaults to 1.
    ///
    /// A wider window accepts more codes and so proportionally weakens
    /// online-guess resistance.
    pub skew: Option<u64>,
}

/// Whole milliseconds elapsed since the Unix epoch.
///
/// Returns `0` for a clock set before the epoch, since the reference rejects a
/// negative timestamp outright and a pre-epoch clock carries no usable counter.
pub fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Lets one options value serve both a generate and a validate call.
///
/// In the reference `TOTPValidateOptions` extends `TOTPOptions`, so a caller
/// builds one object and hands it to either method. Accepting `AsRef<TotpOptions>`
/// reproduces that without giving up the type distinction between the two
/// option kinds.
impl AsRef<TotpOptions> for TotpOptions {
    fn as_ref(&self) -> &TotpOptions {
        self
    }
}

impl AsRef<TotpOptions> for TotpValidateOptions {
    fn as_ref(&self) -> &TotpOptions {
        &self.base
    }
}

impl TotpOptions {
    /// Pin the options to an explicit millisecond timestamp.
    pub fn at_millis(timestamp: u64) -> Self {
        TotpOptions {
            digits: None,
            algorithm: None,
            period: None,
            timestamp: Some(timestamp),
        }
    }

    /// Read the current time from the system clock.
    pub fn now() -> Self {
        Self::at_millis(now_millis())
    }

    /// Set the digit count.
    pub fn with_digits(mut self, digits: u32) -> Self {
        self.digits = Some(digits);
        self
    }

    /// Set the HMAC algorithm.
    pub fn with_algorithm(mut self, algorithm: TotpAlgorithm) -> Self {
        self.algorithm = Some(algorithm);
        self
    }

    /// Set the validity period in whole seconds.
    pub fn with_period(mut self, period: u64) -> Self {
        self.period = Some(period);
        self
    }

    /// Set the millisecond timestamp.
    pub fn with_timestamp(mut self, timestamp: u64) -> Self {
        self.timestamp = Some(timestamp);
        self
    }
}

impl TotpValidateOptions {
    /// Pin validation to an explicit millisecond timestamp, default skew.
    pub fn at_millis(timestamp: u64) -> Self {
        TotpValidateOptions {
            base: TotpOptions::at_millis(timestamp),
            skew: None,
        }
    }

    /// Validate against the system clock, default skew.
    pub fn now() -> Self {
        Self::at_millis(now_millis())
    }

    /// Set the digit count.
    pub fn with_digits(mut self, digits: u32) -> Self {
        self.base.digits = Some(digits);
        self
    }

    /// Set the HMAC algorithm.
    pub fn with_algorithm(mut self, algorithm: TotpAlgorithm) -> Self {
        self.base.algorithm = Some(algorithm);
        self
    }

    /// Set the validity period in whole seconds.
    pub fn with_period(mut self, period: u64) -> Self {
        self.base.period = Some(period);
        self
    }

    /// Set the millisecond timestamp.
    pub fn with_timestamp(mut self, timestamp: u64) -> Self {
        self.base.timestamp = Some(timestamp);
        self
    }

    /// Set the accepted skew, in periods on each side.
    pub fn with_skew(mut self, skew: u64) -> Self {
        self.skew = Some(skew);
        self
    }
}

/// Resolved, validated generation options.
struct Resolved {
    digits: u32,
    algorithm: TotpAlgorithm,
    period: u64,
    timestamp: u64,
}

/// Resolved, validated validation options.
struct ResolvedValidate {
    base: Resolved,
    skew: u64,
}

/// Validate and resolve the secret, reproducing `validateSecret`.
///
/// Rust's `&[u8]` already guarantees a dense byte array, so the reference's
/// density and byte-range checks are type-enforced here and only the length
/// bound needs a runtime test.
fn validate_secret(secret: &[u8]) -> Result<(), TotpError> {
    if secret.is_empty() || secret.len() > MAX_SECRET_BYTES {
        return Err(TotpError::InvalidSecretLength);
    }
    Ok(())
}

/// Resolve digits/algorithm/period/timestamp against defaults, then bounds-check.
fn resolve(base: &TotpOptions, default_digits: u32) -> Result<Resolved, TotpError> {
    let digits = base.digits.unwrap_or(default_digits);
    let algorithm = base.algorithm.unwrap_or_default();
    let period = base.period.unwrap_or(30);
    let timestamp = base.timestamp.unwrap_or_else(now_millis);

    if !(1..=MAX_DIGITS).contains(&digits) {
        return Err(TotpError::OutOfRange {
            name: "digits",
            min: 1,
            max: MAX_DIGITS as u64,
            unit: "",
        });
    }
    if !(1..=MAX_PERIOD_SECONDS).contains(&period) {
        return Err(TotpError::OutOfRange {
            name: "period",
            min: 1,
            max: MAX_PERIOD_SECONDS,
            unit: " seconds",
        });
    }
    // A `u64` cannot be negative or non-finite, so only the reference's
    // `MAX_SAFE_INTEGER` upper bound can still fail.
    if timestamp > MAX_SAFE_INTEGER {
        return Err(TotpError::OutOfRange {
            name: "timestamp",
            min: 0,
            max: MAX_SAFE_INTEGER,
            unit: " (must be a finite millisecond value)",
        });
    }

    Ok(Resolved {
        digits,
        algorithm,
        period,
        timestamp,
    })
}

/// Resolve validation options, bounds-checking `skew` as well.
fn resolve_validate(
    opts: &TotpValidateOptions,
    default_digits: u32,
) -> Result<ResolvedValidate, TotpError> {
    let skew = opts.skew.unwrap_or(1);
    if skew > MAX_SKEW {
        return Err(TotpError::OutOfRange {
            name: "skew",
            min: 0,
            max: MAX_SKEW,
            unit: "",
        });
    }
    Ok(ResolvedValidate {
        base: resolve(&opts.base, default_digits)?,
        skew,
    })
}

/// `Math.floor(Math.floor(timestamp / 1000) / period)`.
fn counter(timestamp: u64, period: u64) -> u64 {
    timestamp / 1000 / period
}

/// Compute the code for one counter value.
///
/// `pad` selects the two conventions: `false` is the legacy unpadded path,
/// `true` zero-pads to `digits` first. Both then keep only the trailing
/// `digits` characters.
fn generate_hotp(secret: &[u8], counter: u64, opts: &Resolved, pad: bool) -> String {
    let time_pad = counter.to_be_bytes(); // 8 bytes big-endian, the reference's toArray('be', 8)
    let signature = match opts.algorithm {
        TotpAlgorithm::Sha1 => sha1_hmac(secret, &time_pad).to_vec(),
        TotpAlgorithm::Sha256 => sha256_hmac(secret, &time_pad).to_vec(),
        TotpAlgorithm::Sha512 => sha512_hmac(secret, &time_pad).to_vec(),
    };

    // RFC 4226 §5.4 dynamic truncation. Every HMAC output here is at least 20
    // bytes and the offset is masked to 4 bits, so offset + 4 always fits.
    let offset = (signature[signature.len() - 1] & 0x0f) as usize;
    let mut four = [0u8; 4];
    four.copy_from_slice(&signature[offset..offset + 4]);
    let masked = u32::from_be_bytes(four) & 0x7fff_ffff;

    let decimal = masked.to_string();
    let padded = if pad {
        format!("{:0>width$}", decimal, width = opts.digits as usize)
    } else {
        decimal
    };
    last_chars(&padded, opts.digits)
}

/// Keep the trailing `n` characters, the behaviour of JS `String.slice(-n)`.
///
/// Operating on `chars` rather than bytes keeps a multi-byte value from being
/// cut mid-codepoint, which `slice` also guarantees.
fn last_chars(s: &str, n: u32) -> String {
    let n = n as usize;
    let count = s.chars().count();
    if count <= n {
        return s.to_string();
    }
    s.chars().skip(count - n).collect()
}

/// Constant-time byte comparison, matching the reference's `constantTimeEquals`.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Counters accepted for a current counter and skew: the current one, then each
/// offset outward on both sides, in the reference's order.
fn candidate_counters(current: u64, skew: u64) -> Vec<u64> {
    let mut counters = vec![current];
    for i in 1..=skew {
        if let Some(next) = current.checked_add(i) {
            if next <= MAX_SAFE_INTEGER {
                counters.push(next);
            }
        }
        if let Some(prev) = current.checked_sub(i) {
            counters.push(prev);
        }
    }
    counters
}

/// Time-based One-Time Password generation and validation.
pub struct TOTP;

impl TOTP {
    /// Generate a TOTP with the historical two-digit, unpadded default.
    ///
    /// Accepts either [`TotpOptions`] or [`TotpValidateOptions`]; an `skew` field
    /// is ignored here, as it is in the reference.
    pub fn generate(
        secret: &[u8],
        options: &impl AsRef<TotpOptions>,
    ) -> Result<String, TotpError> {
        Self::generate_with_default(secret, options.as_ref(), 2, false)
    }

    /// Generate an RFC-style, zero-padded TOTP defaulting to six digits.
    ///
    /// Prefer this for new authentication flows.
    pub fn generate_secure(
        secret: &[u8],
        options: &impl AsRef<TotpOptions>,
    ) -> Result<String, TotpError> {
        Self::generate_with_default(secret, options.as_ref(), 6, true)
    }

    /// Validate a TOTP against the two-digit, unpadded convention.
    ///
    /// Returns `Ok(false)` for a wrong or expired passcode and `Err` only when
    /// an option or the secret is itself invalid, so a caller can tell "denied"
    /// from "misconfigured".
    pub fn validate(
        secret: &[u8],
        passcode: &str,
        options: &TotpValidateOptions,
    ) -> Result<bool, TotpError> {
        Self::validate_with_default(secret, passcode, options, 2, false)
    }

    /// Validate a TOTP against the six-digit, zero-padded convention.
    ///
    /// Pair this with an independent attempt limit.
    pub fn validate_secure(
        secret: &[u8],
        passcode: &str,
        options: &TotpValidateOptions,
    ) -> Result<bool, TotpError> {
        Self::validate_with_default(secret, passcode, options, 6, true)
    }

    fn generate_with_default(
        secret: &[u8],
        options: &TotpOptions,
        default_digits: u32,
        pad: bool,
    ) -> Result<String, TotpError> {
        validate_secret(secret)?;
        let resolved = resolve(options, default_digits)?;
        let c = counter(resolved.timestamp, resolved.period);
        Ok(generate_hotp(secret, c, &resolved, pad))
    }

    fn validate_with_default(
        secret: &[u8],
        passcode: &str,
        options: &TotpValidateOptions,
        default_digits: u32,
        pad: bool,
    ) -> Result<bool, TotpError> {
        validate_secret(secret)?;
        let resolved = resolve_validate(options, default_digits)?;
        let passcode = passcode.trim();
        if passcode.chars().count() != resolved.base.digits as usize {
            return Ok(false);
        }

        let current = counter(resolved.base.timestamp, resolved.base.period);
        for c in candidate_counters(current, resolved.skew) {
            let expected = generate_hotp(secret, c, &resolved.base, pad);
            if constant_time_eq(passcode.as_bytes(), expected.as_bytes()) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 Appendix B, Table 1. Verified three ways: against RFC 6238
    // directly, against CPython `hmac`, and against the built `@bsv/sdk`
    // reference (18/18 byte-exact).
    //
    // The trap in these vectors is the seed length. RFC 6238 prose mentions only
    // the ASCII secret "12345678901234567890", but the table's SHA-256 and
    // SHA-512 rows are computed with 32-byte and 64-byte seeds. Reusing the
    // 20-byte seed for every mode silently yields wrong codes that look
    // plausible, so each mode gets its own seed here.
    const SHA1_SECRET: &[u8] = b"12345678901234567890";
    const SHA256_SECRET: &[u8] = b"12345678901234567890123456789012";
    const SHA512_SECRET: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";

    fn rfc(alg: TotpAlgorithm, seconds: u64) -> String {
        let secret = match alg {
            TotpAlgorithm::Sha1 => SHA1_SECRET,
            TotpAlgorithm::Sha256 => SHA256_SECRET,
            TotpAlgorithm::Sha512 => SHA512_SECRET,
        };
        let opts = TotpOptions::at_millis(seconds * 1000)
            .with_digits(8)
            .with_algorithm(alg);
        TOTP::generate_secure(secret, &opts).unwrap()
    }

    #[test]
    fn rfc6238_vectors_sha1() {
        assert_eq!(rfc(TotpAlgorithm::Sha1, 59), "94287082");
        assert_eq!(rfc(TotpAlgorithm::Sha1, 1111111109), "07081804");
        assert_eq!(rfc(TotpAlgorithm::Sha1, 1111111111), "14050471");
        assert_eq!(rfc(TotpAlgorithm::Sha1, 1234567890), "89005924");
        assert_eq!(rfc(TotpAlgorithm::Sha1, 2000000000), "69279037");
        assert_eq!(rfc(TotpAlgorithm::Sha1, 20000000000), "65353130");
    }

    #[test]
    fn rfc6238_vectors_sha256() {
        assert_eq!(rfc(TotpAlgorithm::Sha256, 59), "46119246");
        assert_eq!(rfc(TotpAlgorithm::Sha256, 1111111109), "68084774");
        assert_eq!(rfc(TotpAlgorithm::Sha256, 1111111111), "67062674");
        assert_eq!(rfc(TotpAlgorithm::Sha256, 1234567890), "91819424");
        assert_eq!(rfc(TotpAlgorithm::Sha256, 2000000000), "90698825");
        assert_eq!(rfc(TotpAlgorithm::Sha256, 20000000000), "77737706");
    }

    #[test]
    fn rfc6238_vectors_sha512() {
        assert_eq!(rfc(TotpAlgorithm::Sha512, 59), "90693936");
        assert_eq!(rfc(TotpAlgorithm::Sha512, 1111111109), "25091201");
        assert_eq!(rfc(TotpAlgorithm::Sha512, 1111111111), "99943326");
        assert_eq!(rfc(TotpAlgorithm::Sha512, 1234567890), "93441116");
        assert_eq!(rfc(TotpAlgorithm::Sha512, 2000000000), "38618901");
        assert_eq!(rfc(TotpAlgorithm::Sha512, 20000000000), "47863826");
    }

    #[test]
    fn seed_length_is_part_of_the_vector() {
        // Documents the trap above: the 20-byte seed under every mode is a
        // plausible-looking wrong answer, so pin the divergence.
        let opts = |alg| TotpOptions::at_millis(1_234_567_890_000)
            .with_digits(8)
            .with_algorithm(alg);
        let with32 = rfc(TotpAlgorithm::Sha256, 1234567890);
        let with20 = TOTP::generate_secure(SHA1_SECRET, &opts(TotpAlgorithm::Sha256)).unwrap();
        assert_eq!(with32, "91819424");
        assert_eq!(with20, "42829826");
        assert_ne!(with32, with20);
    }

    #[test]
    fn secure_path_preserves_leading_zero() {
        // 07081804 loses its leading zero if padding is dropped, which is the
        // single most likely way to port this wrongly.
        assert_eq!(
            rfc(TotpAlgorithm::Sha1, 1111111109).as_str(),
            "07081804"
        );
        assert!(rfc(TotpAlgorithm::Sha1, 1111111109).starts_with('0'));
    }

    #[test]
    fn legacy_generate_is_two_digit_and_unpadded() {
        let opts = TotpOptions::at_millis(59_000);
        let legacy = TOTP::generate(SHA1_SECRET, &opts).unwrap();
        assert_eq!(legacy.chars().count(), 2);
        // The secure 8-digit code for the same instant ends in these two.
        let secure = rfc(TotpAlgorithm::Sha1, 59);
        assert!(secure.ends_with(&legacy));
    }

    #[test]
    fn secure_generate_defaults_to_six_digits() {
        let opts = TotpOptions::at_millis(59_000);
        let code = TOTP::generate_secure(SHA1_SECRET, &opts).unwrap();
        assert_eq!(code.chars().count(), 6);
        // Six trailing chars of the 8-digit RFC value.
        assert_eq!(code, "287082");
    }

    #[test]
    fn validate_accepts_current_code() {
        let opts = TotpValidateOptions::at_millis(59_000).with_digits(8);
        assert!(TOTP::validate_secure(SHA1_SECRET, "94287082", &opts).unwrap());
    }

    #[test]
    fn validate_rejects_wrong_code() {
        let opts = TotpValidateOptions::at_millis(59_000).with_digits(8);
        assert!(!TOTP::validate_secure(SHA1_SECRET, "94287083", &opts).unwrap());
    }

    #[test]
    fn skew_accepts_an_adjacent_period() {
        // The code for T=59 must validate one period later when skew >= 1.
        let skew_one = TotpValidateOptions::at_millis(89_000)
            .with_digits(8)
            .with_skew(1);
        assert!(TOTP::validate_secure(SHA1_SECRET, "94287082", &skew_one).unwrap());

        let skew_zero = TotpValidateOptions::at_millis(89_000)
            .with_digits(8)
            .with_skew(0);
        assert!(!TOTP::validate_secure(SHA1_SECRET, "94287082", &skew_zero).unwrap());
    }

    #[test]
    fn validate_trims_surrounding_whitespace() {
        let opts = TotpValidateOptions::at_millis(59_000).with_digits(8);
        assert!(TOTP::validate_secure(SHA1_SECRET, "  94287082\n", &opts).unwrap());
    }

    #[test]
    fn wrong_passcode_length_is_denied_not_an_error() {
        let opts = TotpValidateOptions::at_millis(59_000).with_digits(6);
        assert_eq!(
            TOTP::validate_secure(SHA1_SECRET, "12345", &opts).unwrap(),
            false
        );
    }

    #[test]
    fn empty_secret_is_rejected() {
        let opts = TotpOptions::at_millis(59_000);
        assert_eq!(
            TOTP::generate(b"", &opts).err(),
            Some(TotpError::InvalidSecretLength)
        );
    }

    #[test]
    fn oversized_secret_is_rejected() {
        let big = vec![7u8; MAX_SECRET_BYTES + 1];
        let opts = TotpOptions::at_millis(59_000);
        assert_eq!(
            TOTP::generate(&big, &opts).err(),
            Some(TotpError::InvalidSecretLength)
        );
        // Exactly at the bound is still accepted.
        let at_limit = vec![7u8; MAX_SECRET_BYTES];
        assert!(TOTP::generate(&at_limit, &opts).is_ok());
    }

    #[test]
    fn digit_bounds_are_enforced() {
        let too_many = TotpOptions::at_millis(59_000).with_digits(MAX_DIGITS + 1);
        assert!(matches!(
            TOTP::generate(SHA1_SECRET, &too_many).err(),
            Some(TotpError::OutOfRange { name: "digits", .. })
        ));
        let zero = TotpOptions::at_millis(59_000).with_digits(0);
        assert!(matches!(
            TOTP::generate(SHA1_SECRET, &zero).err(),
            Some(TotpError::OutOfRange { name: "digits", .. })
        ));
    }

    #[test]
    fn period_bounds_are_enforced() {
        let zero = TotpOptions::at_millis(59_000).with_period(0);
        assert!(matches!(
            TOTP::generate(SHA1_SECRET, &zero).err(),
            Some(TotpError::OutOfRange { name: "period", .. })
        ));
        let huge = TotpOptions::at_millis(59_000).with_period(MAX_PERIOD_SECONDS + 1);
        assert!(matches!(
            TOTP::generate(SHA1_SECRET, &huge).err(),
            Some(TotpError::OutOfRange { name: "period", .. })
        ));
    }

    #[test]
    fn skew_bound_is_enforced() {
        let too_big = TotpValidateOptions::at_millis(59_000).with_skew(MAX_SKEW + 1);
        assert!(matches!(
            TOTP::validate_secure(SHA1_SECRET, "94287082", &too_big).err(),
            Some(TotpError::OutOfRange { name: "skew", .. })
        ));
    }

    #[test]
    fn timestamp_above_max_safe_integer_is_rejected() {
        let opts = TotpOptions::at_millis(MAX_SAFE_INTEGER + 1);
        assert!(matches!(
            TOTP::generate(SHA1_SECRET, &opts).err(),
            Some(TotpError::OutOfRange { name: "timestamp", .. })
        ));
        assert!(TOTP::generate(SHA1_SECRET, &TotpOptions::at_millis(MAX_SAFE_INTEGER)).is_ok());
    }

    #[test]
    fn algorithm_names_round_trip_like_the_reference_union() {
        for name in ["SHA-1", "SHA-256", "SHA-512"] {
            let alg = TotpAlgorithm::parse(name).unwrap();
            assert_eq!(alg.as_str(), name);
        }
        assert!(TotpAlgorithm::parse("MD5").is_err());
        assert_eq!(TotpAlgorithm::default(), TotpAlgorithm::Sha1);
    }

    #[test]
    fn custom_period_shifts_the_counter() {
        // Same instant, different period, so the derived code must differ.
        let p30 = TotpOptions::at_millis(1_111_111_109_000).with_digits(8);
        let p60 = p30.clone().with_period(60);
        let a = TOTP::generate_secure(SHA1_SECRET, &p30).unwrap();
        let b = TOTP::generate_secure(SHA1_SECRET, &p60).unwrap();
        assert_eq!(a, "07081804");
        assert_ne!(a, b);
    }

    #[test]
    fn candidate_counters_matches_reference_order() {
        assert_eq!(candidate_counters(10, 0), vec![10]);
        assert_eq!(candidate_counters(10, 2), vec![10, 11, 9, 12, 8]);
        // Only the negative side is bounded: at a counter of 1 the i=2
        // predecessor would be -1 and is dropped, while the i=2 successor
        // still lands. Parity with the reference's asymmetric guard.
        assert_eq!(candidate_counters(1, 2), vec![1, 2, 0, 3]);
        assert_eq!(candidate_counters(0, 1), vec![0, 1]);
    }

    #[test]
    fn last_chars_matches_js_slice_negative_index() {
        assert_eq!(last_chars("1234567890", 2), "90");
        assert_eq!(last_chars("12", 4), "12"); // shorter than n keeps all
        assert_eq!(last_chars("000007081804", 8), "07081804");
    }
}
