# Specification tracking

This document records which external specifications each jwt-pq release
targets, what its current divergences are (if any), and the compatibility
policy for specs that are still in flight.

## Tracked specifications — jwt-pq 0.6.x

Last reviewed: **2026-12-03**.

| Spec                                                                                    | Role in jwt-pq                                                                                 | Status                      |
|-----------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------|-----------------------------|
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)                                   | ML-DSA itself — key generation, signing, verification, key sizes                               | Final (August 2024)         |
| [RFC 9864](https://datatracker.ietf.org/doc/rfc9864/)                                   | Fully-Specified Algorithms for JOSE and COSE — underlies the `AKP` key type concept            | Final (October 2025)        |
| [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515) / [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517) / [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518) / [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) | JWS wire format, JWK structure, `alg` registration, JWK thumbprints                            | Final                       |
| [RFC 9964](https://datatracker.ietf.org/doc/rfc9964/)                                   | ML-DSA for JOSE and COSE — the `AKP` (`"Algorithm Key Pair"`) JWK key type, the JWS `alg` names (`ML-DSA-44/65/87`), and the JWK Thumbprint members | Final (May 2026); was `draft-ietf-cose-dilithium` |
| [RFC 9278](https://www.rfc-editor.org/rfc/rfc9278)                                      | JWK Thumbprint URI — the `urn:ietf:params:oauth:jwk-thumbprint:sha-256:` form returned by `Key#jwk_thumbprint_uri` | Final (August 2022)         |
| [RFC 9881](https://datatracker.ietf.org/doc/rfc9881/)                                   | ML-DSA algorithm identifiers for X.509 — the OIDs and the SPKI / PKCS#8 encodings behind `to_pem` / `from_pem` | Final (October 2025)        |

The hybrid mode (`EdDSA+ML-DSA-*`) is jwt-pq's own convention —
concatenated `Ed25519 || ML-DSA` signatures with a `pq_alg` header for
cross-impl disambiguation. It is **not** an IETF format. The JOSE WG's
work on hybrids is
[`draft-ietf-jose-pq-composite-sigs`](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/)
(an active Internet-Draft, revision 07 at the time of this review), which
defines different `alg` names (for example `ML-DSA-44-Ed25519`) and a
different signature construction. Tokens signed with `EdDSA+ML-DSA-*`
verify only where the verifier implements this format (jwt-pq does;
other JWT libraries do not); treat hybrid mode as experimental. The existing
format will not change: if that draft is published, its algorithms will
be added under their own `alg` names and `EdDSA+ML-DSA-*` will be
deprecated (see the compatibility policy below).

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
- JWK Thumbprints over `alg`, `kty`, `pub`
- SPKI public-key PEMs (raw FIPS 204 public key in the BIT STRING)

How this is checked: verification runs against the NIST ACVP known-answer
vectors for all three parameter sets. The cross-language interop workflow
covers all three as well. It exchanges whole JWS tokens with the Node.js
`jose` library in both directions, each side verifying with the other's
public JWK and computing the same thumbprint, and it exchanges raw
message signatures with `dilithium-py` in both directions, including
decoding the `pub` member of an exported JWK. Thumbprints are also
checked against the `kid` values RFC 9964 publishes for its Appendix A.1
example keys. SPKI PEMs are not yet checked against a second
implementation.

## Known divergences from the specs

Both divergences concern **private-key serialization only**. Signatures,
public keys, and thumbprints are unaffected, so tokens signed by jwt-pq
verify with any conforming implementation and vice versa.

1. **JWK `priv` is the expanded private key, not the seed.** RFC 9964
   requires `priv` to be the 32-byte ML-DSA seed. `JWK#export(include_private: true)`
   emits the expanded FIPS 204 private key instead (2,560 / 4,032 / 4,896
   bytes for ML-DSA-44 / 65 / 87), and `JWK.import` accepts only that
   form. A private JWK exported by jwt-pq is therefore not importable by a
   conforming implementation, and a conforming seed-form private JWK is
   rejected by jwt-pq with a key-size `KeyError`. Public JWKs — the ones
   published on `/.well-known/jwks.json` — are not affected.

2. **PKCS#8 private-key PEMs carry the raw expanded key.** RFC 9881
   defines the PKCS#8 `privateKey` content as a DER-encoded `CHOICE` of
   seed, expanded key (a nested `OCTET STRING`), or both, and recommends
   the seed. `Key#private_to_pem` writes the expanded key bytes directly
   into the `privateKey` OCTET STRING, without the inner `CHOICE`
   encoding, and `Key.from_pem` / `Key.from_pem_pair` expect the same.
   The embedded public key (`[1]`) is likewise written as the raw key
   bytes rather than as BIT STRING content. These PEMs round-trip within
   jwt-pq but should not be expected to load in other tooling. In the
   other direction, an RFC 9881-conforming private PEM — seed form or
   `CHOICE`-wrapped expanded key, as OpenSSL 3.5 writes — is rejected
   with a `KeyError`: an invalid private key size from `from_pem_pair`,
   or a missing public key from `from_pem`.

Until these are resolved, use the JWK `priv` and private PEM forms only
to move keys between jwt-pq processes. The two gaps have different
fixes:

- **PKCS#8, expanded-key form.** RFC 9881 permits the expanded key, so
  writing and reading it with the correct inner DER encoding is a change
  to the serialization layer only. It does not depend on the ML-DSA
  backend.
- **Seed forms.** Emitting a seed as JWK `priv`, and importing a seed
  from a JWK or a seed-form PEM, requires deriving the key pair from the
  seed. That needs seed-based key generation in the ML-DSA backend (the
  alternative backend in
  [#14](https://github.com/marcelopazzo/jwt-pq/issues/14) is one route
  to it).

Both are planned for future minor releases and will follow the
compatibility policy below: the import side will keep accepting the
current form for at least one minor version.

Any further divergence will be listed here with a link to the commit
that introduced it.

## Compatibility policy

The ML-DSA wire format is now fixed by RFC 9964, so the `alg`, `kty`,
and `pub` values jwt-pq emits are stable. Changes are still expected in
two places: closing the private-key divergences above, and the hybrid
mode. Once `draft-ietf-jose-pq-composite-sigs` settles, its algorithms
will be added under their own `alg` names next to `EdDSA+ML-DSA-*`,
whose format stays as it is and which will then be deprecated. Removing
a deprecated algorithm is a breaking change and ships under the same
rules. Our policy for those changes:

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
   `alg`, `kty`, or `pub` values jwt-pq already emitted. The exception
   is private-key serialization, where jwt-pq has not yet moved to the
   RFC encodings — see "Known divergences" above.)

5. **Hybrid mode.** Rule 4 does not apply to `EdDSA+ML-DSA-*`: it is
   jwt-pq's own format, not an earlier revision of
   `draft-ietf-jose-pq-composite-sigs`, so it is never renamed or
   re-encoded. The draft's algorithms are added under their own `alg`
   names, and `EdDSA+ML-DSA-*` is deprecated in that same release.
   Throughout the deprecation, existing hybrid tokens keep verifying with
   their existing keys. Support is removed no earlier than the next
   breaking release after the deprecation: a minor pre-1.0, a major
   post-1.0.

## Reporting divergences

If you find a place where jwt-pq's output does not match the spec,
please open an issue with:

- The jwt-pq version (`JWT::PQ::VERSION`)
- The spec section and line/field that disagrees
- A minimal example showing the difference (e.g. a JWK hash produced by
  jwt-pq alongside what the spec requires)

Correctness issues are prioritized over feature work.
