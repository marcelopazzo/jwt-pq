# Security Policy

## Supported versions

jwt-pq is pre-1.0. Only the latest minor release receives security fixes.

| Version | Supported |
|---------|-----------|
| 0.12.x  | Yes       |
| < 0.12  | No        |

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security problems.

Report privately via GitHub's [private vulnerability reporting](https://github.com/marcelopazzo/jwt-pq/security/advisories/new) or by email to `security@marcelopazzo.com`.

Include:

- Affected version(s)
- Reproduction steps or proof of concept
- Impact assessment (key recovery, signature forgery, denial of service, etc.)

You should receive an acknowledgement within **72 hours**. A fix or mitigation plan will follow within **14 days** for high-severity issues.

## Scope

In scope:

- Signature forgery, key recovery, or authentication bypass in `JWT::PQ::Key`, `JWT::PQ::CompositeKey`, `JWT::PQ::HybridKey`, or the JWT algorithm adapters
- JWK/PEM parsers accepting malformed input in a way that leaks private key material or enables forgery
- Memory safety issues in the FFI layer (e.g. out-of-bounds reads through user-controlled inputs)

Out of scope (report upstream):

- Vulnerabilities in [liboqs](https://github.com/open-quantum-safe/liboqs) itself — report to the liboqs maintainers
- Vulnerabilities in [ruby-jwt](https://github.com/jwt/ruby-jwt) or [ed25519](https://github.com/RubyCrypto/ed25519) — report to those projects

## Upstream liboqs advisories

jwt-pq bundles a pinned version of liboqs (see `LIBOQS_VERSION` in `ext/jwt/pq/build.rb`, currently **0.17.0**, integrity-checked against a SHA-256 of the source tarball).

When [liboqs](https://github.com/open-quantum-safe/liboqs/security/advisories) publishes a security advisory affecting an algorithm we ship:

1. A patch release of jwt-pq will bump `LIBOQS_VERSION` to the fixed upstream version.
2. The release will be cut within **7 days** of the liboqs advisory for high-severity issues, **30 days** for medium/low.
3. The changelog entry and GitHub Release notes will link to the upstream advisory.

Users running with a system liboqs (`JWT_PQ_USE_SYSTEM_LIBRARIES` with the source gem, or `OQS_LIB`) are responsible for upgrading the system liboqs themselves. On a platform with a precompiled gem, `JWT_PQ_USE_SYSTEM_LIBRARIES` has no effect unless the source gem is installed (see below): the precompiled gem loads the liboqs it contains.

### Precompiled gems

Besides the source gem, each release publishes gems for `x86_64-linux-gnu`, `aarch64-linux-gnu`, `x86_64-linux-musl`, `aarch64-linux-musl` and `arm64-darwin` that contain a liboqs shared library already built. That library is built from the same pinned, checksummed source with the same build script, so a release that bumps `LIBOQS_VERSION` ships the fix in the precompiled gems too, and updating jwt-pq updates the library.

The binaries are built in the release workflow (`.github/workflows/release.yml`, which runs `native-gems.yml`), on GitHub-hosted runners: the glibc gems in the `quay.io/pypa/manylinux_2_28` image, the musl gems in the official `ruby` Alpine image, the macOS gem on a macOS runner. The suite runs against each library before its gem is built. The same workflow run publishes every gem through RubyGems trusted publishing, with a Sigstore attestation for each: a platform gem that cannot be signed is not pushed, and the run ends by checking that RubyGems has an attestation for all six gems. The release workflow refuses a tag that does not match the gem's version.

Each precompiled gem carries the license notices of the liboqs it contains in `lib/jwt/pq/vendor/licenses/liboqs/`: liboqs's `LICENSE.txt` and `README.md` (which lists the parts under other licenses), the Apache License text, and `NOTICE.txt`, the copyright and license headers of the source files the ML-DSA-only build compiles from.

To build liboqs yourself instead, install the source gem: `gem install jwt-pq --platform ruby`, or `gem "jwt-pq", force_ruby_platform: true` in a Gemfile.

## Cryptographic notes

- ML-DSA operations (keygen, sign, verify) are delegated to liboqs in C or, with the OpenSSL backend, to OpenSSL 3.5+ through Ruby's `openssl` extension. jwt-pq does not reimplement the algorithm. Keys and signatures are the same on both backends. An `OpenSSL::PKey` key given to `JWT.encode` or `JWT.decode` for `ML-DSA-*` is handled by ruby-jwt 3.5.0 and later, on OpenSSL, not by jwt-pq; the notes below on jwt-pq's keys, `destroy!` included, do not cover it.
- Private key material is wiped via `#destroy!` on `JWT::PQ::Key` / `JWT::PQ::CompositeKey` / `JWT::PQ::HybridKey`. Private PEM and JWK import and export zero their intermediate buffers of key material.
- Wiping is best effort, as it must be in Ruby. `destroy!` overwrites in place the private key and seed a key holds. A key that is garbage-collected without `destroy!` has its native secret-key buffer and its seed cleared by finalizers, but not the Ruby String that `private_key` returns: call `destroy!`. jwt-pq cannot reach:
  - copies the application holds, such as a JWK Hash, its JSON, a PEM String or a value returned by `Key#seed`;
  - intermediate copies made by Ruby's standard library, such as the Base64 decoding of a JWK's `priv`;
  - frozen Strings, which cannot be overwritten (they are dropped unwiped);
  - copies the Ruby VM makes on its own: a short String stored inside its object slot can be moved by `GC.compact`, and the old slot is not cleared;
  - memory the OS writes to swap or to a core dump;
  - with the OpenSSL backend, the key OpenSSL holds inside its own key object. `destroy!` drops jwt-pq's reference to it, and OpenSSL clears the key when the object is freed, which happens at the next garbage collection that reclaims it, not at `destroy!`.

  Keep private keys in as few objects as possible, call `destroy!` when done, and use OS controls (encrypted swap, no core dumps) where memory disclosure matters.
- Seeded key generation (`Key.generate`, `Key.from_seed`) calls a liboqs function outside its documented API, `PQCP_MLDSA_NATIVE_MLDSA{44,65,87}_C_keypair_internal`, because the public API cannot derive a key from a seed. jwt-pq binds it only for the liboqs version it bundles and has checked against all NIST ACVP keyGen vectors in CI on Linux and macOS, and every time the library is loaded it runs one known-answer vector per parameter set and leaves the function unused if the result differs. Without it, `Key.generate` falls back to liboqs' public key generation and `Key.from_seed` raises. With the OpenSSL backend, keys are derived from a seed through OpenSSL's documented seed-only PKCS#8 import, so this does not apply.
- Signature verification returns a boolean from the backend (liboqs or OpenSSL); jwt-pq does not compare signatures or MACs itself. When importing a private key, it compares the key material it derives from a seed with the expanded key and public key supplied, using `OpenSSL.fixed_length_secure_compare`.
- Importing an expanded private key (a pre-0.8.0 JWK `priv`, a pre-0.8.0 or `expandedKey` PEM, or a `both` PEM loaded without seeded key generation) checks that the key's first 32 bytes (rho) match the public key. With the OpenSSL backend, OpenSSL then validates the expanded key and derives its public key, which jwt-pq compares in full. With liboqs, jwt-pq signs a probe message with the key and verifies it with the public key, and does so only with liboqs 0.16.0 or later, which caps its signing loop. Older liboqs versions have no cap, so a crafted key whose rho matches could keep the probe signing forever; with those, only rho is checked, so such a key imports, and signing with it may then never return. Import private keys only from a trusted source, and prefer the seed form, whose key is derived and compared in full. `JWKSet.fetch` imports a remote JWKS as public keys and ignores any `priv`, so a key from a remote party is never imported or signed with.
- `JWKSet.loader`, the callable for ruby-jwt's `jwks:` option, trusts the remote JWKS the same way: every member is a verification key only. It drops the private members of every key type (`priv`, `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`) and leaves out symmetric (`kty: "oct"`) members, since a shared secret published in a JWKS would let anyone who reads it forge HMAC tokens; this is not configurable. When a token's `kid` is unknown, ruby-jwt asks the loader to refresh the set. That `kid` is unauthenticated, so while a set is cached, forced refreshes are limited to one per URL every `min_refresh_interval` seconds (default 10) across all loaders in the process, and a flood of forged tokens costs at most one outbound request per interval. With `cache_ttl: 0` or less every decode fetches the document, by that setting's definition, and an unknown `kid` adds no second request. Because the limit is per URL but a forced refresh updates only its own `strict:` mode's entry, use one mode per URL: with both, a rotated key can take up to `cache_ttl` to reach the second loader. A failed forced refresh keeps the cached set. This limit does not cover the ordinary fetch: with nothing cached (the endpoint has never answered), or with an expired set and no `stale_if_error:`, every decode tries to fetch the document, as `JWKSet.fetch` does, whatever the token. Set `stale_if_error:` to bound that during an outage. The URL must come from your configuration, not from a token: the loader does not restrict the hosts or addresses it connects to.
- Key generation draws its 32-byte seed from Ruby's `SecureRandom` (the system CSPRNG) and expands it with the backend; signing randomness comes from the backend's RNG (liboqs' or OpenSSL's, both seeded from the system CSPRNG). With a liboqs that cannot derive keys from a seed, key generation uses liboqs' RNG as well.
- The composite algorithms (`ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`) follow `draft-ietf-jose-pq-composite-sigs` revision 07 and are experimental: the draft is not an RFC, and a later revision may change the format. Both component signatures must verify, and both are always checked. Each component signs a message representative that starts with a fixed prefix and the algorithm's label, and the ML-DSA component uses the label as its context string, so it does not verify as a plain `ML-DSA-*` signature. The traditional component still verifies as a plain `ES256`, `ES384` or `EdDSA` signature over that representative, so the draft forbids using a component key anywhere else: `CompositeKey.generate` makes both keys new and a `CompositeKey` does not expose them. A private composite JWK you import is trusted to follow that rule; jwt-pq cannot tell whether its components are used elsewhere. The ECDSA combinations are not strongly unforgeable (ECDSA signatures are malleable), so do not use a composite signature value, or a hash of the token, as a unique identifier: use a signed claim such as `jti`.
- For the traditional component (ECDSA or Ed25519), composite keys use Ruby's `openssl` extension on both ML-DSA backends. That private key lives inside OpenSSL, as described above for the OpenSSL backend: `destroy!` drops jwt-pq's reference and OpenSSL clears the key when the object is freed. jwt-pq parses the ECDSA encodings itself before OpenSSL sees them and rejects any that is not the exact form the draft requires (a non-minimal DER signature, an `ECPrivateKey` with other fields, a compressed point). Ed25519 keys and signatures are checked for size and then verified by OpenSSL. If Ruby's OpenSSL has no Ed25519, `ML-DSA-44-Ed25519` raises `BackendError`; it is never reported as a failed verification.
- The deprecated hybrid `EdDSA+ML-DSA-*` signature is a concatenation of an Ed25519 and an ML-DSA signature over the same JWS signing input, so each part is also a valid signature under its component key. The signed header still carries the hybrid `alg`, so a token cut down to one part passes only a verifier that ignores `alg`, or one that accepts the hybrid `alg` but checks only one part; jwt-pq requires both parts to verify. The component keys of a `JWT::PQ::HybridKey` must not be trusted on their own for plain `EdDSA` or `ML-DSA-*` verification: a verifier that does so accepts tokens forged by breaking that one algorithm. See "Do not reuse the component keys" in the README.
