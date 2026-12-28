//! `Signature`: a standard word, the signature bytes as received and the facts the format handed over.
//!
//! Pattern: Value object – valid on construction; two values are equal when the standard word and the bytes are equal.

use std::hash::{Hash, Hasher};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::SignatureProblem;

/// The most bytes of a signature (decoded): a detached signature is a few hundred bytes, even with many subpackets.
pub const MAX_SIGNATURE_BYTES: usize = 16 * 1024;

/// A signature of some standard.
///
/// The hash word, the issuer and the creation time are CLAIMS as the caller gave them (a format package reads them from the bytes, nothing
/// here checks that): they are not part of the identity and must never be shown as "signed by" before a verification against a public key.
#[derive(Clone, Debug)]
pub struct Signature {
    standard: String,
    hash: Option<String>,
    issuer: Option<String>,
    created: Option<u32>,
    bytes: Vec<u8>,
}

/// A word of a standard or a hash: `[a-z][a-z0-9-]{0,31}`.
fn word_ok(word: &str) -> bool {
    let mut chars = word.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && word.len() <= 32
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// 16 to 128 upper-case hex digits, an even number of them.
fn issuer_ok(text: &str) -> bool {
    (16..=128).contains(&text.len())
        && text.len().is_multiple_of(2)
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

fn given(word: &str) -> Option<&str> {
    (word != "-").then_some(word)
}

impl Signature {
    /// Make a signature from its parts, checking every one.
    ///
    /// # Errors
    /// `StandardWord`, `HashWord`, `IssuerShape`, `NoBytes`, `TooManyBytes`.
    pub fn new(
        standard: &str,
        hash: Option<&str>,
        issuer: Option<&str>,
        created: Option<u32>,
        bytes: Vec<u8>,
    ) -> Result<Self, SignatureProblem> {
        if !word_ok(standard) {
            return Err(SignatureProblem::StandardWord);
        }
        if hash.is_some_and(|h| !word_ok(h)) {
            return Err(SignatureProblem::HashWord);
        }
        if issuer.is_some_and(|i| !issuer_ok(i)) {
            return Err(SignatureProblem::IssuerShape);
        }
        if bytes.is_empty() {
            return Err(SignatureProblem::NoBytes);
        }
        if bytes.len() > MAX_SIGNATURE_BYTES {
            return Err(SignatureProblem::TooManyBytes);
        }
        Ok(Self {
            standard: standard.to_owned(),
            hash: hash.map(str::to_owned),
            issuer: issuer.map(str::to_owned),
            created,
            bytes,
        })
    }

    /// From the one-line text form `<standard> <hash|-> <issuer|-> <created|-> <base64 bytes>`.
    ///
    /// # Errors
    /// `Empty`, `Fields`, `CreatedShape`, `NotBase64`, and the errors of [`Signature::new`].
    pub fn parse(typed: &str) -> Result<Self, SignatureProblem> {
        let typed = typed.trim();
        if typed.is_empty() {
            return Err(SignatureProblem::Empty);
        }
        let parts: Vec<&str> = typed.split_whitespace().collect();
        let [standard, hash, issuer, created, encoded] = parts[..] else {
            return Err(SignatureProblem::Fields);
        };
        let created = match given(created) {
            None => None,
            Some(seconds) => Some(
                seconds
                    .parse::<u32>()
                    .map_err(|_| SignatureProblem::CreatedShape)?,
            ),
        };
        // refuse before decoding: the decoded length is at most three quarters of the text
        if encoded.len() > MAX_SIGNATURE_BYTES / 3 * 4 + 4 {
            return Err(SignatureProblem::TooManyBytes);
        }
        let bytes = STANDARD
            .decode(encoded)
            .map_err(|_| SignatureProblem::NotBase64)?;
        Self::new(standard, given(hash), given(issuer), created, bytes)
    }

    /// The standard word.
    #[must_use]
    pub fn standard(&self) -> &str {
        &self.standard
    }

    /// The hash word the format named, if it did.
    #[must_use]
    pub fn hash(&self) -> Option<&str> {
        self.hash.as_deref()
    }

    /// The issuer as the format handed it over (an UNAUTHENTICATED hint), if it did.
    #[must_use]
    pub fn issuer(&self) -> Option<&str> {
        self.issuer.as_deref()
    }

    /// The creation time in seconds since 1970 as the signature says it (UNAUTHENTICATED), if it did.
    #[must_use]
    pub fn created(&self) -> Option<u32> {
        self.created
    }

    /// The signature bytes as received.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The canonical one-line text.
    #[must_use]
    pub fn to_text(&self) -> String {
        format!(
            "{} {} {} {} {}",
            self.standard,
            self.hash.as_deref().unwrap_or("-"),
            self.issuer.as_deref().unwrap_or("-"),
            self.created
                .map_or_else(|| "-".to_owned(), |c| c.to_string()),
            STANDARD.encode(&self.bytes)
        )
    }
}

impl PartialEq for Signature {
    fn eq(&self, other: &Self) -> bool {
        self.standard == other.standard && self.bytes == other.bytes
    }
}

impl Eq for Signature {}

impl Hash for Signature {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.standard.hash(state);
        self.bytes.hash(state);
    }
}
