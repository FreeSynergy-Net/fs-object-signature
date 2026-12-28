//! `SignatureProblem`: why typed text is not a signature.
//!
//! Pattern: Value object – a plain code, compared by value. No `Deserialize`: it is not a stored form.

/// Why typed text is not a signature; the first rule it breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureProblem {
    /// Nothing typed.
    Empty,
    /// Not exactly five words.
    Fields,
    /// The standard word is not 1 to 32 characters of a-z, 0-9 and `-`, starting with a letter.
    StandardWord,
    /// The hash word breaks the same rule (and is not the dash).
    HashWord,
    /// The issuer is not 16 to 128 upper-case hex digits in whole bytes (and is not the dash).
    IssuerShape,
    /// The creation time is not whole seconds since 1970 that fit 32 bits (and is not the dash).
    CreatedShape,
    /// The signature bytes are not base64.
    NotBase64,
    /// No signature bytes.
    NoBytes,
    /// More signature bytes than a signature has (over 16 KiB).
    TooManyBytes,
}

impl SignatureProblem {
    /// The code word (the name of the variant).
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Empty => "Empty",
            Self::Fields => "Fields",
            Self::StandardWord => "StandardWord",
            Self::HashWord => "HashWord",
            Self::IssuerShape => "IssuerShape",
            Self::CreatedShape => "CreatedShape",
            Self::NotBase64 => "NotBase64",
            Self::NoBytes => "NoBytes",
            Self::TooManyBytes => "TooManyBytes",
        }
    }
}

impl std::fmt::Display for SignatureProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.word())
    }
}

impl std::error::Error for SignatureProblem {}
