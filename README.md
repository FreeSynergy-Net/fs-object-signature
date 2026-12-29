# fs-object-signature

The signature as a value kind of the FreeSynergy object contract (`fs-core-objects`). The object is standard-neutral: a standard word (`openpgp`, later `minisign`, ...), the signature bytes as received and the facts the format package handed over (hash word, issuer, creation time).

- Text form, one line: `<standard> <hash|-> <issuer|-> <created|-> <base64 bytes>`; a dash means "not given".
- The kind checks only bounds (signature bytes at most 16 KiB, refused on the text length before decoding) and the shape of the words, the issuer and the time.
- The issuer and the creation time are hints as received, never authenticated here: the verdict is the operator's, against a public key.
- Identity of a value: standard word and signature bytes.
- Declared: marking open, sight owner, AI ceiling read. The golden row in `tests/declaration.rs` pins it.

Depends on `fs-core-objects` only (and `base64`). Written with AI help (Claude Sonnet 5.5).

Licence: MIT OR Apache-2.0.
