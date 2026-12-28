//! Pattern: Value kind of the object contract – the signature as a kind of object (`SignatureKind`), with its value type
//! [`Signature`] and its refusal [`SignatureProblem`].
//!
//! The object is STANDARD-NEUTRAL: a standard word (`openpgp`, later `minisign`, ...), the signature bytes as received (decoded from
//! whatever armor the standard uses; the armor is the format's business) and the facts the format package handed over: the hash
//! word, the issuer (a fingerprint or key id) and the creation time. The facts are HINTS as received: the kind neither verifies them
//! nor judges them (that is the verdict of the operator against a public key). The kind checks only bounds and the shape of the words.
//!
//! The issuer and the creation time are UNAUTHENTICATED hints: nothing in the object binds a signature to a key. That binding is
//! the verdict of the operator against a public key, by design.
//!
//! The text form is one line: `<standard> <hash|-> <issuer|-> <created|-> <base64 bytes>`, a dash meaning "not given".
//! Identity of a value is the standard word and the signature bytes (the same signature armored twice is one signature).
//!
//! Declaration: a signature is published on purpose, so the marking is open, the sight is the owner's and an AI seat may read it. The
//! golden row in `tests/declaration.rs` pins it.
//!
//! The crate depends on `fs-object` only (and `base64`): no format crate, no other kernel crate.

mod kind;
mod problem;
mod value;

pub use kind::SignatureKind;
pub use problem::SignatureProblem;
pub use value::Signature;
