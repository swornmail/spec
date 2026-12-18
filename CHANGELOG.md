# Changelog

Changes to the specification and to `test-vectors/v1.json`. The `-01` wire format is frozen.

## `-01`

The earlier `-00` source was removed, along with `test-vectors/v0.json`,
rather than kept alongside the current revision. Its security considerations
asserted properties this protocol does not have: that DNS spoofing without
DNSSEC could not impersonate an operator, that key theft alone was
non-exploitable, and that replay was confined to one reputation unit. It also
predated policy authorization entirely. A superseded revision sitting in a
public repository is a document someone implements from, and vectors for a
format no implementation targets are a trap for whoever finds them first.
Both remain in git history.

**Policy authorization.** Added within `-01`, after the first `v1.json`
was published. A Mode-2 token now needs a covering policy: the verifier
fetches `_prefixes._sworn.<operator domain>` before the key, the token
prefix must be the same as or a subnet of one of the first 64 policy
prefixes, and the token `unit` must equal the policy `u=`. No policy
record yields `none`; an unauthorized prefix or a unit mismatch yields
`permerror`, and no key query is made. A stolen key therefore cannot
attest space the operator never enumerated, and a syntactically valid
token cannot steer a key query. Verifiers also expose the *observed
unit*, the connecting source masked to /64, and report it as
`policy.observed`. It is derived from the connection, never from the
token or the policy, so a claimant's broader `u=` cannot widen where
reputation lands. The ten authorization cases in `test-vectors/v1.json`
were added with it. Token bytes are unchanged and every earlier case
reproduces byte-identically.

**Record acceptance tightened within `-01`.** Token bytes are unchanged and
`test-vectors/v1.json` still reproduces byte-identically for every case that
existed before it, so the wire format is unaffected and no published token
is invalidated. These classes of *record* that earlier `-01` implementations
accepted are now malformed:

- a policy `u=` coarser than any prefix in the same record's `p=`, since a
  reputation unit may not extend into space the operator did not attest
- `rua=` values outside a conservative ASCII `mailto:<dot-atom>@<domain>`,
  meaning no quoted local parts, URI parameters, or additional recipients
- any octet outside printable US-ASCII (0x20 to 0x7E) and HTAB (0x09) anywhere
  in a record
- a key record whose `pk=` is 32 octets but not an Ed25519 curve point. The
  Go reference used to accept it and fail every signature (`fail`), while
  Rust rejected the record (`permerror`). Both now reject it, and record case
  `key_not_a_curve_point` is appended. Both also accept the two
  non-canonical point encodings RFC 8032 rejects (y of p or more, and x = 0
  with the sign bit set); two more record cases pin that, so an
  implementation that rejects them shows up as a divergence
- numbers that aren't plain digits: `u=`
  and prefix lengths are digits only, with no sign and no leading zero
  (`u=+64`, `u=064` and `p=…/048` were each read differently by at least
  one parser); a tag with an empty name (`=x`, which Rust rejected and Go and
  Lua ignored); and an embedded IPv4 address anywhere but the end of an
  IPv6 address. Eight record cases are appended, two of them pinning
  spellings that stay valid (uppercase hex, an uncompressed address)
- a `pk=` that isn't canonical base64: the unused bits of its last
  character must be zero (RFC 4648, Section 3.5). Go's lenient decoder
  dropped them and accepted the record; Rust rejected it. Record case
  `key_pk_noncanonical_base64` is appended

These are corrections, not features: each one closed a way for two
conforming verifiers to read the same record differently. An operator
publishing a record in one of those shapes must fix it; `sworn genrecord`
will not emit one. The Rust crate ships the earlier tightening from `0.2.0`, and the
number-spelling rules from `0.2.2`; earlier versions accept those spellings.

**Token acceptance widened within `-01`: the COSE `alg` for Ed25519.** The
draft says a token's `alg` must correspond to the key record's `k=`. IANA has
since deprecated the polymorphic `EdDSA` identifier (-8) that tokens carry,
in favour of the fully-specified `Ed25519` (-19, RFC 9864). Both name the
algorithm `k=ed25519` fixes, so verifiers accept either. Three cases were
appended to `test-vectors/v1.json` (a -19 pass, a tampered -19 token, and an
ES256 label over an Ed25519 signature); every earlier case is byte-identical.
Signers keep emitting -8 for now: verifiers built before this change,
including Rust crate `0.2.0`, reject -19.

**Strict Ed25519 verification.** Verifiers treat a small-order public
key or signature `R` as a signature failure. Under the identity key, `R` = identity and `S` = 0 verify for every
message with the cofactorless equation, so a domain that published such a
key would in effect have published its private key. The Go reference
accepted that forgery; the Rust verifier never did. Three cases were
appended: that forgery (`small_order_public_key`), and one case for each
check on its own. Under the identity key with an ordinary `R` and `S` = 1,
only the key check rejects (`small_order_public_key_ordinary_r`). For a key
holder signing with `R` = identity under the real key, only the `R` check
rejects (`small_order_r_component`). Cases that need a key other than the
file's carry it in a new optional `public_key_hex` field. Every earlier case
is byte-identical.

**A size bound on tokens.** The `-01` draft bounded the SWORN command
line at 4096 octets but set no bound on the token itself; it now sets
one. A token longer than 3072 octets is malformed and is
rejected before any CBOR decoding; the longest SWORN command line (4096
octets) carries at most 3066 octets of token. Two cases are appended, both validly signed and differing only
in length: `token_at_size_cap` (3072 octets, a pass) and
`token_over_size_cap` (3073, malformed).

**Payload value types.** The draft's CDDL types the defined payload keys
`tstr`, `bstr` and `uint`. A tagged value is none of these, and a bignum is
CDDL's `biguint`, a different type, so either is malformed; only keys the
draft leaves as `any` may be tagged. `uint` runs to 2^64-1, and a time past
2^63 is far in the future rather than malformed. Six cases are appended:
`operator_tagged`, `iat_tagged_epoch`, `iat_bignum` (malformed),
`unknown_key_tagged_ignored` (a pass), and `iat_beyond_int64` and
`validity_straddles_int64` (not yet valid). Before this, the Go reference
accepted the first three and called the last two malformed, and the Rust
verifier accepted the bignum. Every earlier case is byte-identical.

**Payload and header major types.** The same CDDL, held to the CBOR major
type rather than to what a decoder makes of it. The payload is a map, not a
tagged map. A key is an `int`: a tagged integer or a bignum is not one and
cannot stand in for a defined key, while every CBOR integer is one, however
wide, and is ignored when it names no defined key. `null`, a simple value and
an array of integers are not a `uint` or a `bstr`. A COSE header label is
`int / tstr` (RFC 9052, Section 3), and `alg`, content type and `kid` are an
int, a tstr and a bstr. Twelve cases are appended: `unit_null`,
`unit_simple_value`, `iat_null`, `prefix_integer_array`,
`payload_self_described`, `operator_key_self_described`
and `operator_key_bignum` (malformed); `kid_label_bignum`,
`kid_self_described` and `alg_negative_bignum` (rejected, under any of the
reasons a verifier may name first); and `unknown_key_beyond_int64_ignored` and
`unknown_key_most_negative_ignored` (a pass). Before this, the Go reference
read `null` as the default unit, a simple value as its number and the array
as a prefix, dropped a self-described tag wherever it met one, and rejected
an unknown key past 2^63; the Rust verifier read a bignum as the integer it
encodes, as a payload key, a header label or `alg`. Every earlier case is
byte-identical.
