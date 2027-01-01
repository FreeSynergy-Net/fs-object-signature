# Checklist

0. The landing head is not complete yet: `fs-core-objects` 0.11.0 is not in the index, so `.fs/ci-patch.toml` (patch by sha) and the lock made by it stay until the index lists it; then drop the patch file, make the tracked Cargo.lock from the index, get the first-main content row plus a second row (security class), then the TAG rows. Delete this line when it lands.
1. The sibling kind `fs-object-public-key` (fingerprint identity); a signature names its issuer only as a hint, the link to a key is the operator's verdict.
2. What a signature signs is named by the caller; this object is the detached signature only.
