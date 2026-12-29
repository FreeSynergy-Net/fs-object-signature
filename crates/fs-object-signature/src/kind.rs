//! `SignatureKind`: the kind of object "signature".
//!
//! Pattern: Template method with a sealed call – the kind brings its check, only the contract (`Object::make`) calls it.

use fs_core_objects::{AiCeiling, CheckToken, Declared, Kind, Marking, Sight};

use crate::{Signature, SignatureProblem};

/// The kind of object "signature". Make one with `Object::<SignatureKind>::make(id, "openpgp sha256 16A4... 1700000000 <base64>")`.
#[derive(Clone, Copy, Debug)]
pub struct SignatureKind;

impl Declared for SignatureKind {
    const NAME: &'static str = "signature";
    const VERSION: u32 = 1;
    const MARKING: Marking = Marking::Open;
    const SIGHT: Sight = Sight::Owner;
    const AI_CEILING: AiCeiling = AiCeiling::Read;
    const MAX_RAW_BYTES: usize = 32 * 1024;
}

impl Kind for SignatureKind {
    type Value = Signature;
    type Problem = SignatureProblem;

    fn check(_token: &CheckToken, raw: &str) -> Result<Signature, SignatureProblem> {
        Signature::parse(raw)
    }

    fn text(value: &Signature) -> String {
        value.to_text()
    }
}
