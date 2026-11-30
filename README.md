# SwornMail Protocol Specification

**Cryptographic IPv6 prefix attestation for SMTP.** A sending operator attests, verifiably and at connection
time, that a connecting IPv6 address belongs to a declared prefix under one accountable domain, so receivers get a
stable reputation unit. Fail-open by design: absence or failure of attestation leaves treatment unchanged.

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Status:** experimental. The `-01` wire format is frozen; the Internet-Draft is not yet
submitted to the IETF and is not a standard. There are no public deployments.

[Internet-Draft](draft-kafedzhy-swornmail-01.md) · [test vectors](test-vectors/v1.json) (74 token, 39 record and 10 authorization cases) · [threat model](threat-model.md) · [changelog](CHANGELOG.md) · [docs](https://swornmail.dev)

Reproduce the published vectors with the [Go reference](https://github.com/swornmail/swornmail-go):

```sh
git clone https://github.com/swornmail/spec && git clone https://github.com/swornmail/swornmail-go
cd swornmail-go
go run ./cmd/genvectors -o /tmp/v1.json         # regenerate every case from the reference
cmp /tmp/v1.json ../spec/test-vectors/v1.json   # no output: byte-identical
go test ./...
```

| File | Contents |
|---|---|
| `draft-kafedzhy-swornmail-01.md` | Internet-Draft source, current revision (kramdown-rfc) |
| `threat-model.md` | Assets, adversaries, analyzed attacks, residual risks |
| `test-vectors/v1.json` | Deterministic vectors for the `-01` wire format: keys, records, verification cases with complete tokens, and policy-authorization cases |
| `CHANGELOG.md` | What changed within `-01`, and which vectors were appended |
| `SECURITY.md` | Vulnerability reporting (security@swornmail.dev) |

## Revisions

`-01`, pre-submission. Wire format v1 (COSE `kid` + content-type,
selector-in-QNAME records) is frozen; corrections to what is accepted are
listed in `CHANGELOG.md`.

**Repo revisions vs IETF revisions.** The datatracker requires a first
submission to be version `-00`, so `draft-kafedzhy-swornmail-01.md` here is
submitted there as `draft-kafedzhy-swornmail-00`. The two numbering schemes
are independent: "the `-01` wire format", as named throughout the
implementations and `test-vectors/v1.json`, always means this repository's
`-01`.

Build the draft: `gem install kramdown-rfc && kdrfc draft-kafedzhy-swornmail-01.md`

Build the submission artifact (v3 XML, IETF-stream numbering):

```sh
mkdir -p submission
sed 's/^docname: draft-kafedzhy-swornmail-01$/docname: draft-kafedzhy-swornmail-00/' \
  draft-kafedzhy-swornmail-01.md |
  kramdown-rfc > submission/draft-kafedzhy-swornmail-00.xml
```

Rebuild it on the day you submit — the toolchain stamps the build date into
the document.

Implementations verifying against the shared vectors:
[swornmail-go](https://github.com/swornmail/swornmail-go) (Go) ·
[swornmail](https://github.com/swornmail/swornmail) (Rust).

## Intellectual property

A US provisional patent application (filed August 2026) covers the
mechanisms described here. It exists to keep the protocol open — to
prevent the mechanism from being patented out from under its implementers.
If it matures into a granted patent, the author intends to bind it with an
irrevocable royalty-free pledge for conforming implementations, in the
spirit of the Tesla and Red Hat patent pledges; it will not be asserted
against implementations of the protocol. The reference implementations are
Apache-2.0, which carries its own patent license grant.

## License

Repository content is Apache-2.0 (see `LICENSE`). Upon IETF datatracker
submission the draft text will additionally be subject to the standard
IETF Trust provisions (BCP 78/79).

Maintained by Val Kafedzhy. Copyright:
see `NOTICE`.
