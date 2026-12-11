# Specification tracking

This document records which external specifications each jwt-pq release
targets, what its current divergences are (if any), and the compatibility
policy for specs that are still in flight.

## Tracked specifications — jwt-pq 0.11.x

Last reviewed: **2026-12-10**.

| Spec                                                                                    | Role in jwt-pq                                                                                 | Status                      |
|-----------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------|-----------------------------|
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)                                   | ML-DSA itself — key generation, signing, verification, key sizes                               | Final (August 2024)         |
| [RFC 9864](https://datatracker.ietf.org/doc/rfc9864/)                                   | Fully-Specified Algorithms for JOSE and COSE — underlies the `AKP` key type concept            | Final (October 2025)        |
| [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515) / [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517) / [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518) / [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) | JWS wire format, JWK structure, `alg` registration, JWK thumbprints                            | Final                       |
| [RFC 9964](https://datatracker.ietf.org/doc/rfc9964/)                                   | ML-DSA for JOSE and COSE — the `AKP` (`"Algorithm Key Pair"`) JWK key type, the JWS `alg` names (`ML-DSA-44/65/87`), and the JWK Thumbprint members | Final (May 2026); was `draft-ietf-cose-dilithium` |
| [RFC 9278](https://www.rfc-editor.org/rfc/rfc9278)                                      | JWK Thumbprint URI — the `urn:ietf:params:oauth:jwk-thumbprint:sha-256:` form returned by `Key#jwk_thumbprint_uri` | Final (August 2022)         |
| [`draft-ietf-jose-pq-composite-sigs`](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/) | PQ/T hybrid composite signatures for JOSE — the composite `alg` names and the composite `AKP` key (experimental, see below) | Internet-Draft, revision 07 (November 2026) |
| RFC 10073 ([`draft-ietf-lamps-pq-composite-sigs`](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/)) | Composite ML-DSA — the signature construction and key serialization the draft above uses       | Cited by the draft as RFC 10073 |
| [RFC 9881](https://datatracker.ietf.org/doc/rfc9881/)                                   | ML-DSA algorithm identifiers for X.509 — the OIDs and the SPKI / PKCS#8 encodings behind `to_pem` / `from_pem` | Final (October 2025)        |

## Composite ML-DSA (experimental)

jwt-pq implements the PQ/T hybrid algorithms of
[`draft-ietf-jose-pq-composite-sigs`](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/),
**revision 07** (2026-11-23), as `JWT::PQ::CompositeKey`. The draft is a
JOSE working group document, not an RFC, and its `alg` names are not
registered with IANA. It takes the construction from RFC 10073
(Composite ML-DSA, from the LAMPS working group).

| `alg`               | ML-DSA    | Traditional                | Pre-hash | Label                               |
|---------------------|-----------|----------------------------|----------|-------------------------------------|
| `ML-DSA-44-ES256`   | ML-DSA-44 | ECDSA, P-256, SHA-256      | SHA-256  | `COMPSIG-MLDSA44-ECDSA-P256-SHA256` |
| `ML-DSA-65-ES256`   | ML-DSA-65 | ECDSA, P-256, SHA-256      | SHA-512  | `COMPSIG-MLDSA65-ECDSA-P256-SHA512` |
| `ML-DSA-65-ES384`   | ML-DSA-65 | ECDSA, P-384, SHA-384      | SHA-512  | `COMPSIG-MLDSA65-ECDSA-P384-SHA512` |
| `ML-DSA-87-ES384`   | ML-DSA-87 | ECDSA, P-384, SHA-384      | SHA-512  | `COMPSIG-MLDSA87-ECDSA-P384-SHA512` |
| `ML-DSA-44-Ed25519` | ML-DSA-44 | Ed25519                    | SHA-512  | `COMPSIG-MLDSA44-Ed25519-SHA512`    |

What jwt-pq does, as the draft and RFC 10073 specify:

- **Message representative.** With `M` the JWS signing input,
  `M' = "CompositeAlgorithmSignatures2025" || Label || 0x00 || PH(M)`.
  The application context is empty, so its length byte is `0x00`.
- **Signature.** `ML-DSA.Sign(M', ctx = Label) || Trad.Sign(M')`: pure
  ML-DSA with the label as its FIPS 204 context string, followed by the
  traditional signature. The ML-DSA part has the fixed size of its
  parameter set; the rest is the traditional signature. ECDSA signatures
  are DER `Ecdsa-Sig-Value` structures, Ed25519 signatures are 64 bytes.
  Both components must verify.
- **Public key.** `kty: "AKP"`, `alg` the composite name, `pub` the
  ML-DSA public key followed by the traditional public key: an
  uncompressed X9.62 point (`0x04 || x || y`) or the 32-byte Ed25519 key.
- **Private key.** `priv` is the 32-byte ML-DSA seed followed by the
  traditional private key: an `ECPrivateKey` with the curve OID and
  without the public key (51 bytes for P-256, 64 for P-384), or the
  32-byte Ed25519 key.
- **Thumbprint.** RFC 7638 over `alg`, `kty`, `pub`, as RFC 9964 defines
  for `AKP` keys.

Where the draft says an encoding MUST be rejected, jwt-pq rejects it: an
`Ecdsa-Sig-Value` that is not the minimal DER encoding, an
`ECPrivateKey` in any form but the fixed one, and an EC public key that
is compressed or not on the curve. It also rejects a `pub` that is not
the key `priv` derives, and a private scalar outside `[1, n-1]`.

How this is checked: the suite runs the five JOSE examples of the
draft's Appendix A (`spec/fixtures/composite/`): the public key and
thumbprint derived from each private JWK, the message representative,
the signature, and the whole JWS. The interop workflow also exchanges
whole tokens and private JWKs, in both directions and for all five
algorithms, with [`jwx-go/compsig`](https://pkg.go.dev/github.com/jwx-go/compsig/v4),
an independent Go implementation of revision 07 whose ML-DSA does not
come from liboqs.

Revisions of the draft have changed both the bytes and the list of
algorithms (revision 04 moved ECDSA to DER encodings; revisions 06 and
07 changed the list). A later revision may do so again, without
changing the `alg` names: see rule 5 of the compatibility policy.

## Deprecated hybrid mode (`EdDSA+ML-DSA-*`)

The hybrid mode (`EdDSA+ML-DSA-*`) is jwt-pq's own convention —
concatenated `Ed25519 || ML-DSA` signatures with a `pq_alg` header for
cross-impl disambiguation. It is **not** an IETF format, and it is not
an earlier revision of the composite draft: the `alg` names, the
component order, what each component signs and the key format all
differ. Tokens signed with `EdDSA+ML-DSA-*` verify only where the
verifier implements this format (jwt-pq does; other JWT libraries do
not). It is **deprecated since 0.12.0** in favor of the composite
algorithms above. Its format does not change, existing tokens keep
verifying with their existing keys, and it will be removed in a later
breaking release (see the compatibility policy below).

The two halves of a hybrid signature sign the same JWS signing input,
so each half is also a valid signature under its component key. The
signed header still carries the hybrid `alg`. A token cut down to one
half is therefore rejected by a plain `EdDSA` or `ML-DSA-*` verifier
that does not allow the hybrid `alg`, and by a hybrid verifier that
requires both halves to verify, as jwt-pq does. It passes only a
verifier that ignores `alg`, or one that accepts the hybrid `alg` but
checks only one half. The
component keys of a `HybridKey` must still not be trusted on their own
for plain `EdDSA` or `ML-DSA-*`: a verifier that does so accepts tokens
forged by breaking that one algorithm.

## What matches the specs

Everything a verifier touches is implemented to RFC 9964:

- `alg` values `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`
- Pure ML-DSA with an empty context string (no HashML-DSA)
- Public JWKs: `kty: "AKP"`, `alg`, and `pub` as the raw FIPS 204 public key
- Private JWKs: `priv` as the 32-byte ML-DSA seed, checked against `pub` on import
- Strict base64url (RFC 7515 §2) for `pub` and `priv`: no padding, URL-safe alphabet only
- JWK Thumbprints over `alg`, `kty`, `pub`
- SPKI public-key PEMs (raw FIPS 204 public key in the BIT STRING)
- PKCS#8 private-key PEMs in the RFC 9881 `seed` form (or `expandedKey`
  with a PKCS#8 v2 public key for keys without a seed); all three
  RFC 9881 forms are read, and their parts checked against each other

How this is checked: verification runs against the NIST ACVP known-answer
vectors for all three parameter sets. The cross-language interop workflow
covers all three as well. It exchanges whole JWS tokens with the Node.js
`jose` library in both directions, each side verifying with the other's
public JWK and computing the same thumbprint, and each importing the
other's private JWK and signing with it. It also exchanges raw
message signatures with `dilithium-py` in both directions, including
decoding the `pub` member of an exported JWK. Thumbprints are also
checked against the `kid` values RFC 9964 publishes for its Appendix A.1
example keys. Private PEMs are exchanged with OpenSSL in both directions
in the test suite when the linked OpenSSL supports ML-DSA.

## Known divergences from the specs

None. Earlier releases diverged in private-key serialization only, and
both divergences are resolved in 0.8.0:

- **JWK `priv`** held the expanded private key instead of the RFC 9964
  seed. jwt-pq now writes the seed ([#83](https://github.com/marcelopazzo/jwt-pq/issues/83)).
- **PKCS#8 private PEMs** held the bare expanded key, without the RFC
  9881 `CHOICE` encoding, and wrote the embedded public key without the
  BIT STRING unused-bits byte. jwt-pq now writes the RFC 9881 `seed`
  form, or `expandedKey` with a correctly encoded public key for keys
  without a seed ([#84](https://github.com/marcelopazzo/jwt-pq/issues/84)).

Following the compatibility policy below, both old forms are still read
in 0.8.x, 0.9.x and 0.10.x, each with a one-time deprecation warning.

Any further divergence will be listed here with a link to the commit
that introduced it.

## Compatibility policy

The ML-DSA wire format is now fixed by RFC 9964, so the `alg`, `kty`,
and `pub` values jwt-pq emits are stable. Changes are still expected in
the composite ML-DSA algorithms, which follow a draft, and the
deprecated `EdDSA+ML-DSA-*` mode will be removed. Our policy for those
changes:

1. **Pre-1.0 (current).** A breaking change in a tracked draft that requires
   a wire-format change — renamed `kty`, renamed `alg`, field moved to
   a different section — ships in a new **minor** version (`0.4 → 0.5`).
   The CHANGELOG entry will call it out as breaking and name the draft
   revision motivating the change.

2. **Post-1.0.** The same class of breaking change ships in a new
   **major** version (`1.x → 2.x`). Minor versions may add support for
   a new draft revision side-by-side with the old one if doing so does
   not break wire-compatible deployments.

3. **Overlap window for in-flight drafts.** Where feasible we accept
   both the previous and the current draft's field names on the import
   side (`JWK.import`, `from_pem`) for one minor version following a
   change, and emit only the current draft's form on the export side.
   This gives operators a migration window without requiring a
   flag-day rollout.

4. **Final RFC.** When a tracked draft is published as an RFC, jwt-pq
   will move to the RFC's final names and encodings on the export side
   in a minor (pre-1.0) or major (post-1.0) release, and document the
   RFC reference here. The import side will continue accepting the
   previous form for at least one further minor to ease migration.
   (`draft-ietf-cose-dilithium` became RFC 9964 with no change to the
   `alg`, `kty`, or `pub` values jwt-pq already emitted. Private-key
   serialization followed in 0.8.0: the RFC 9964 seed `priv` and the
   RFC 9881 PKCS#8 encoding — see "Known divergences" above.)

5. **Composite ML-DSA.** jwt-pq implements one revision of
   `draft-ietf-jose-pq-composite-sigs` at a time, named in this
   document. When a new revision changes the bytes of a signature or a
   key, or removes or renames an algorithm, jwt-pq moves to it in a
   breaking release (rule 1 or 2), and the CHANGELOG names the revision.
   Rule 3 does not apply to signatures: a new revision can keep the `alg`
   name while changing what is signed, so both forms cannot be told
   apart, and tokens signed under the old revision stop verifying.
   Keep composite tokens short-lived, and upgrade issuers and verifiers
   together.

6. **Deprecated hybrid mode.** Rule 4 does not apply to
   `EdDSA+ML-DSA-*`: it is jwt-pq's own format, not an earlier revision
   of `draft-ietf-jose-pq-composite-sigs`, so it is never renamed or
   re-encoded. It is deprecated since 0.12.0, the release that added the
   draft's algorithms under their own `alg` names. Throughout the
   deprecation, existing hybrid tokens keep verifying with their
   existing keys. Support is removed no earlier than the next breaking
   release after the deprecation: a minor pre-1.0, a major post-1.0.

## Reporting divergences

If you find a place where jwt-pq's output does not match the spec,
please open an issue with:

- The jwt-pq version (`JWT::PQ::VERSION`)
- The spec section and line/field that disagrees
- A minimal example showing the difference (e.g. a JWK hash produced by
  jwt-pq alongside what the spec requires)

Correctness issues are prioritized over feature work.
