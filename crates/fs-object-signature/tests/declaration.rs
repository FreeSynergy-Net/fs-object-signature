//! The golden declaration row of the kind: a weakening (a lower marking, a wider sight, a higher ceiling) turns this red and forces the
//! `VERSION` step of the kind in the same head.

use fs_core_objects::{AiCeiling, Declaration, Declared, Marking, Sight, declaration_of};
use fs_object_signature::SignatureKind;

#[test]
fn the_golden_declaration_row_of_the_signature_kind() {
    assert_eq!(
        declaration_of::<SignatureKind>(),
        Declaration::new(Marking::Open, Sight::Owner, AiCeiling::Read)
    );
    assert_eq!(SignatureKind::VERSION, 1);
    assert_eq!(SignatureKind::NAME, "signature");
}
