//! Accept and refuse rows of the signature and its one-line text form.

use fs_core_objects::{Object, ObjectId};
use fs_object_signature::{Signature, SignatureKind, SignatureProblem};

const ISSUER: &str = "16A4A3EE563AEF51FCF0C55DED7B57C4A1904342";

fn id() -> ObjectId {
    ObjectId::from_bytes([1, 2, 3, 4, 5, 6, 0x70, 8, 0x80, 1, 2, 3, 4, 5, 6, 7])
        .expect("a version 7 id")
}

#[test]
fn a_full_line_is_made_and_comes_back_as_the_same_line() {
    let typed = format!("openpgp sha256 {ISSUER} 1700000000 AAECAw==");
    let made = Object::<SignatureKind>::make(id(), &typed).expect("a signature");
    let value = made.object.value();
    assert_eq!(value.standard(), "openpgp");
    assert_eq!(value.hash(), Some("sha256"));
    assert_eq!(value.issuer(), Some(ISSUER));
    assert_eq!(value.created(), Some(1_700_000_000));
    assert_eq!(value.bytes(), [0, 1, 2, 3]);
    assert_eq!(value.to_text(), typed);
}

#[test]
fn a_dash_means_not_given() {
    let value = Signature::parse("openpgp - - - AAEC").expect("only the standard and the bytes");
    assert_eq!(
        (value.hash(), value.issuer(), value.created()),
        (None, None, None)
    );
    assert_eq!(value.to_text(), "openpgp - - - AAEC");
}

#[test]
fn the_refusals_are_the_first_rule_broken() {
    let parse = Signature::parse;
    assert_eq!(parse("  ").unwrap_err(), SignatureProblem::Empty);
    assert_eq!(
        parse("openpgp - - AAEC").unwrap_err(),
        SignatureProblem::Fields
    );
    assert_eq!(
        parse("OpenPGP - - - AAEC").unwrap_err(),
        SignatureProblem::StandardWord
    );
    assert_eq!(
        parse("openpgp SHA256 - - AAEC").unwrap_err(),
        SignatureProblem::HashWord
    );
    assert_eq!(
        parse("openpgp sha256 abcdef0123456789 - AAEC").unwrap_err(),
        SignatureProblem::IssuerShape,
        "lower case"
    );
    assert_eq!(
        parse("openpgp sha256 - yesterday AAEC").unwrap_err(),
        SignatureProblem::CreatedShape
    );
    assert_eq!(
        parse("openpgp sha256 - 4294967296 AAEC").unwrap_err(),
        SignatureProblem::CreatedShape,
        "does not fit 32 bits"
    );
    assert_eq!(
        parse("openpgp - - - !!!!").unwrap_err(),
        SignatureProblem::NotBase64
    );
    assert_eq!(
        Signature::new("openpgp", None, None, None, Vec::new()).unwrap_err(),
        SignatureProblem::NoBytes
    );
}

#[test]
fn more_bytes_than_a_signature_has_are_refused_before_and_after_decoding() {
    let big = "A".repeat(100_000);
    assert_eq!(
        Signature::parse(&format!("openpgp - - - {big}")).unwrap_err(),
        SignatureProblem::TooManyBytes,
        "refused on the text length, before any decoding"
    );
    assert_eq!(
        Signature::new("openpgp", None, None, None, vec![1; 16 * 1024 + 1]).unwrap_err(),
        SignatureProblem::TooManyBytes
    );
    assert!(Signature::new("openpgp", None, None, None, vec![1; 16 * 1024]).is_ok());
}

#[test]
fn identity_is_the_standard_and_the_bytes() {
    let a = Signature::new("openpgp", Some("sha256"), None, None, vec![1, 2]).expect("a");
    let b = Signature::new("openpgp", None, Some(ISSUER), Some(5), vec![1, 2]).expect("b");
    let other_bytes = Signature::new("openpgp", Some("sha256"), None, None, vec![1, 3]).expect("c");
    let other_standard =
        Signature::new("minisign", Some("sha256"), None, None, vec![1, 2]).expect("d");
    assert_eq!(a, b, "the facts handed over do not make another signature");
    assert_ne!(a, other_bytes);
    assert_ne!(a, other_standard);
}
