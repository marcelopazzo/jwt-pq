# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.13.0] - 2026-12-22

### Removed

- **Breaking:** the `EdDSA+ML-DSA-*` hybrid format, jwt-pq's own, deprecated in 0.12.0: the algorithms `EdDSA+ML-DSA-44`, `EdDSA+ML-DSA-65` and `EdDSA+ML-DSA-87`, `JWT::PQ::HybridKey`, `JWT::PQ.hybrid_available?` and `JWT::PQ::MissingDependencyError`. Tokens signed with it no longer verify: move to the composite algorithms (`JWT::PQ::CompositeKey`) on 0.12.x, which has both formats, before upgrading (see `MIGRATING.md`). jwt-pq no longer uses the `ed25519` gem (#89)

### Fixed

- `ML-DSA-*` tokens can be signed and verified with `OpenSSL::PKey` keys, and JWKs made from them, when ruby-jwt has its own ML-DSA (3.5.0 and later). jwt-pq registers the same algorithm names, so requiring it made those keys fail with "Expected a JWT::PQ::Key"; it now hands them to ruby-jwt. `JWT::PQ::Key` keys keep using jwt-pq's backend. A key of another parameter set fails with `JWT::VerificationError`, not ruby-jwt's `JWT::IncorrectAlgorithm`. The README says what ruby-jwt offers on its own and how to use the two together (#146)

### Dependencies

- **Breaking:** requires ruby-jwt 3.3.1 or later (`jwt ~> 3.3, >= 3.3.1`, was `~> 3.2`). Earlier 3.x releases are affected by [GHSA-gp6v-qjfx-hrxc](https://github.com/jwt/ruby-jwt/security/advisories/GHSA-gp6v-qjfx-hrxc) (low): `JWT.decode` accepts a token whose `nbf` is not a number, ML-DSA tokens included. ruby-jwt 3.3 also reorganized its error classes; see its `UPGRADING.md` (#148)

## [0.12.0] - 2026-12-11

### Added

- Experimental PQ/T hybrid signatures: the composite ML-DSA algorithms of [`draft-ietf-jose-pq-composite-sigs`](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/) revision 07, `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384` and `ML-DSA-44-Ed25519`, through the new `JWT::PQ::CompositeKey` (`generate`, `from_public_key`, `from_private_key`). A composite key is an `AKP` JWK, so it works with `JWT::PQ::JWK`, `JWT::PQ::JWKSet` (including `fetch` and `loader`), `JWT::JWK` and ruby-jwt's `jwks:` option. The traditional half (ECDSA or Ed25519) uses Ruby's `openssl`, so no extra gem is needed. Checked against the JOSE examples of the draft's Appendix A. The draft is not an RFC and its `alg` names are not registered: a later jwt-pq release that moves to a newer revision may not verify tokens signed under this one (see SPEC.md) (#89)
- Cross-interop CI for the composite algorithms against `jwx-go/compsig` (Go, draft revision 07): whole tokens issued on each side and verified on the other, matching RFC 7638 thumbprints, rejected tampered tokens and keys of another algorithm, and private JWKs that import on both sides with the same `priv` (#89)

### Deprecated

- The `EdDSA+ML-DSA-*` hybrid format and `JWT::PQ::HybridKey`, in favor of the composite algorithms above. It is jwt-pq's own format, which no other library implements. Existing tokens and keys keep working and the format does not change; building a `HybridKey` prints a warning once per process, and support will be removed in a later breaking release. The `ed25519` gem is now needed only for this deprecated mode. `MIGRATING.md` has the steps. The draft pairs Ed25519 only with ML-DSA-44: `EdDSA+ML-DSA-65` and `EdDSA+ML-DSA-87` have no composite with Ed25519, only with ECDSA (#89)

### Changed

- A JWKS member with `kty: "AKP"` and a composite `alg` is now imported as a `JWT::PQ::CompositeKey` by `JWT::PQ::JWKSet.import`, `JWKSet.fetch` and `JWKSet.loader`, where it was left out as unrecognized, and by `JWT::PQ::JWK.import`, where it was rejected as an unsupported algorithm. `JWT::PQ::JWK::ALGORITHMS` lists the composite names too (#89)
- The README's performance tables are re-measured on one machine (Apple M4 Max, liboqs 0.17.0, OpenSSL 4.1.0) and now cover the composite algorithms; the table from an older Intel machine is gone. `bench/sign_throughput.rb` and `bench/verify_throughput.rb` take a composite name in `ALG` (#89)

## [0.11.0] - 2026-12-10

The first stable release with precompiled platform gems. It contains everything in 0.11.0.rc1 below, plus the change listed here.

### Changed

- The bundled liboqs is now 0.17.0 (was 0.16.0), in the source gem and the precompiled gems. Its ML-DSA code is mldsa-native v2.0.0, and the internal function behind seeded key generation keeps its signature, so that binding now also accepts a system or `OQS_LIB` liboqs 0.17.0. The build still configures liboqs with `OQS_USE_OPENSSL=OFF` and only ML-DSA, so 0.17.0's breaking changes (no OpenSSL 1.1.1, Classic McEliece off by default, MQOM v3, round 3 UOV/MAYO/SNOVA) do not affect jwt-pq. Of its ten security fixes, seven are in algorithms the build leaves out (SNOVA, SLH-DSA, CROSS, XMSS, LMS); the other three are in shared code. ML-DSA does not call incremental SHA-256 or the AES key schedule. It does reach `OQS_MEM_aligned_alloc`, through liboqs's SHAKE code, but only with the fixed size of a Keccak context, not the near-`SIZE_MAX` size the overflow fix is about (#136)

## [0.11.0.rc1] - 2026-12-06

Release candidate for 0.11.0: the first release published with precompiled platform gems. Install it with `gem install jwt-pq --pre` or `gem "jwt-pq", "0.11.0.rc1"`.

### Added

- Precompiled gems for `x86_64-linux-gnu`, `aarch64-linux-gnu` (glibc 2.28 or later), `x86_64-linux-musl`, `aarch64-linux-musl` and `arm64-darwin` (macOS 11 or later), with the bundled liboqs already built: on those platforms RubyGems and Bundler install jwt-pq with no compiler, `make` or cmake, and without the `rake` dependency. The library is built from the same pinned, checksummed liboqs source in the release workflow, on GitHub-hosted runners, and each gem is published with a Sigstore attestation. Each one carries liboqs's license and the copyright notices of the code compiled into the library, in `lib/jwt/pq/vendor/licenses/liboqs/`; a source install writes them there too. Other platforms get the source gem, which builds liboqs as before. `gem install jwt-pq --platform ruby` or `force_ruby_platform: true` in a Gemfile installs from source (#86)
- CI builds the precompiled gems, runs the suite against each library, checks that the glibc ones need nothing newer than glibc 2.28, and installs each one in images without build tools (the oldest and newest supported Ruby, AlmaLinux 8 for glibc 2.28, Alpine) and on macOS 15 (#86)
- CI also uploads coverage from an OpenSSL backend job, so Codecov counts `lib/jwt/pq/openssl_ml_dsa.rb`, which only that backend runs. New specs cover error paths that had none: a `BackendError` raised while verifying reaches the caller through both algorithms, failures reported by liboqs, and each malformed field of a PKCS#8 private key. Code that runs only with another liboqs build, or that cannot be reached, is excluded from coverage with a comment giving the reason

### Changed

- **Breaking:** on the platforms with a precompiled gem, the install options `JWT_PQ_USE_SYSTEM_LIBRARIES` and `JWT_PQ_BACKEND=openssl` (also set through `bundle config build.jwt-pq`) no longer take effect unless the source gem is installed, because a precompiled gem runs no build step and always contains liboqs. An application that used a system liboqs through `JWT_PQ_USE_SYSTEM_LIBRARIES` loads the bundled liboqs after upgrading: to keep the system one, install the source gem (`gem install jwt-pq --platform ruby`, or `gem "jwt-pq", force_ruby_platform: true`) or set `OQS_LIB` at runtime. `JWT_PQ_BACKEND=openssl` at runtime still selects OpenSSL (#86)
- The gem no longer ships the repository's root `Rakefile`, a development file that now loads build code the gem does not contain. The extension's `ext/jwt/pq/Rakefile` is unchanged (#86)
- When the vendored liboqs exists but cannot be loaded, the `LiboqsError` names its path and the original error instead of saying the library was not found, and says how to install from source (`gem install jwt-pq --platform ruby`, or `force_ruby_platform: true` in a Gemfile) for a precompiled gem that does not fit the system (#86)

### Fixed

- Installing from source on RHEL, Fedora and related 64-bit distributions: cmake put the built liboqs in `vendor/lib64`, where jwt-pq does not look, so the install failed with "liboqs shared library not found after build". The build now sets the library directory (#86)

## [0.10.0] - 2026-12-05

### Changed

- **Breaking:** the gem's extension is a Rakefile (`ext/jwt/pq/Rakefile`) instead of `extconf.rb`, so RubyGems runs no `make`, and an install that builds nothing (`JWT_PQ_BACKEND=openssl`, or a system liboqs) needs no build tools at all. Install options are now environment variables, or `NAME=value` arguments after `--`: use `gem install jwt-pq -- JWT_PQ_USE_SYSTEM_LIBRARIES=1` or `bundle config build.jwt-pq JWT_PQ_USE_SYSTEM_LIBRARIES=1`. `--enable-system-libraries` is gone. `--use-system-libraries`, which the README and the install messages suggested, never took effect (liboqs was built anyway) and now fails. Any `--flag` after `--` makes the install fail with rake's `invalid option`, including flags meant for another gem in the same `gem install` command. `rake` is now a runtime dependency, to run the extension (#86)
- `Key.from_pem` and `Key.from_pem_pair` reject an ML-DSA public key PEM whose AlgorithmIdentifier carries parameters, which RFC 9881 forbids and which were ignored before, as private key PEMs already did. The OID must also be in its canonical DER encoding: an ML-DSA OID with a non-minimally encoded arc was accepted before (#86)
- Hybrid mode docs and messages name the gem it actually needs: the README, the post-install message and the `MissingDependencyError` raised by `HybridKey` now say to add `ed25519`, instead of `jwt-eddsa`. jwt-pq has never depended on `jwt-eddsa`; it still works, since it depends on `ed25519` (#125)
- CI installs the built gem on the OpenSSL backend in the `ruby:4.0-slim-trixie` image, which has no compiler, `make` or cmake, and runs the smoke test (#86)

### Removed

- **Breaking:** the `pqc_asn1` dependency. jwt-pq reads and writes SPKI public-key PEMs itself, as it already did for private keys, so on the OpenSSL backend no runtime dependency of jwt-pq needs a C compiler where `ffi` installs from a precompiled platform gem (it ships them for common Linux, macOS and Windows platforms). `Key#to_pem` and `Key#private_to_pem` write the same bytes as before. `Key::ALGORITHM_OIDS` and `Key::OID_TO_ALGORITHM` now hold the OIDs as dotted Strings (such as `"2.16.840.1.101.3.4.3.17"`) instead of `PqcAsn1::OID` objects, and code that relied on jwt-pq to load `pqc_asn1` must require it itself (#86)

### Dependencies

- **Breaking:** requires ruby-jwt 3.2 or later (`jwt ~> 3.2`). ruby-jwt 3.0 and 3.1 are affected by GHSA-c32j-vqhx-rx3x (CVE-2026-45363) and have no patch release; jwt-pq itself does not use HMAC (#129)
- Removed `pqc_asn1`, a native extension; added `rake ~> 13.0`, which runs the gem's extension at install (#86)

## [0.9.0] - 2026-12-05

### Changed

- **Breaking:** `Key#public_key` returns a frozen, binary-encoded String that the key owns: the key keeps its own copy of the bytes passed to `Key.new` or `Key.from_public_key`. A caller that changed either String in place used to make the key inconsistent, with `JWK#export` and `Key#to_pem` emitting the changed bytes under the old memoized `kid` while verification kept using the original key. Code that modified the String `#public_key` returned now raises `FrozenError`; work on a copy (`key.public_key.dup`) instead (#120)

### Fixed

- `Key.from_pem` and `Key.from_pem_pair` raise `KeyError` for a malformed public key PEM, as they already did for private ones, instead of letting a `PqcAsn1` error, a `TypeError` or a `NoMethodError` through. This covers an argument that is not a String (such as `nil`), empty or garbage text, missing or truncated PEM markers, invalid base64, DER that does not parse (including a malformed OID), and a label other than `PUBLIC KEY` or `PRIVATE KEY`, such as `ENCRYPTED PRIVATE KEY` or `CERTIFICATE`, including a public key PEM whose first block has another label and is followed by a `PUBLIC KEY` block. In `from_pem_pair`, a public key of the wrong size for its algorithm is now reported as such instead of as a `KeyMismatchError` (#119)

## [0.8.1] - 2026-12-05

### Added

- `JWT::PQ::JWKSet.loader(url, **options)` returns a callable for ruby-jwt's `jwks:` option that picks up keys an issuer rotates into a remote JWKS. Inside `cache_ttl` it serves the cached set like `JWKSet.fetch`; when ruby-jwt asks again with `invalidate: true` because a token's `kid` is unknown, it revalidates the document with a conditional GET, at most once per URL every `min_refresh_interval` seconds (default 10), since that `kid` is unauthenticated. A forced refresh that fails keeps the cached set. The set holds every member ruby-jwt can build (RSA, EC, OKP with jwt-eddsa, and ML-DSA), on every ruby-jwt 3.x; private key members are dropped and symmetric (`oct`) members left out. Takes the options of `JWKSet.fetch`, except that `strict: true` applies to `AKP` members only (#85)

### Changed

- README: the Development section now runs `bundle exec rake compile` after `bundle install`, since Bundler does not build liboqs in a checkout, and the fork note no longer claims that a lock held by a signing thread stays locked in a forked child. Keys can be used in forked workers; `destroy!` wipes a key only in the process that calls it (#117)

### Fixed

- **Documentation fix — action required if you copied the migration guide's verifier.** The `verify` example in `MIGRATING.md` ("Teach every verifier to accept both"), as shipped in 0.8.0, rescued `JWT::PQ::Error` to turn an unreachable or malformed JWKS into a `JWT::DecodeError`. That also caught `JWT::PQ::BackendError` (and its subclass `LiboqsError`), raised when the ML-DSA backend cannot run on the host, so a broken host showed up as rejected tokens instead of a visible error. The example now rescues only `JWT::PQ::JWKSFetchError` and `JWT::PQ::KeyError`. The library code itself was not affected. If your code uses the old form, narrow the `rescue` to those two classes (#115)
- Arguments of the wrong type raise jwt-pq errors instead of `NoMethodError`: an algorithm that is not a Symbol or String (`Key.generate(nil)`, `Key.new`, `Key.from_public_key`, `Key.from_seed`, `HybridKey.generate`, `JWT::PQ.seed_keygen_available?`) raises `UnsupportedAlgorithmError`, and key bytes that are not a String raise `KeyError`. `HybridKey.new` raises `KeyError` when `ml_dsa:` is not a `JWT::PQ::Key`, instead of accepting it and failing at the first sign or verify (#118)

## [0.8.0] - 2026-12-04

### Added

- ML-DSA keys work through ruby-jwt's JWK API: `JWT::PQ::JWK::AKP` registers the RFC 9964 `AKP` key type, so `JWT::JWK.new(pq_key)`, `JWT::JWK.import(hash)`, `JWT::JWK::Set` (including sets mixed with RSA, EC and OKP keys) and `JWT.decode(..., jwks:)` accept ML-DSA keys. The default `kid` is the RFC 7638 thumbprint, a caller `kid` is kept, and the key is built on first use. Works with ruby-jwt 3.0 and later; CI covers 3.0, the locked 3.2 and the newest 3.x (#85)
- CI runs the suite against the oldest and newest supported ruby-jwt 3.x (#85)
- `JWT::PQ::KeyMismatchError` (a `KeyError`) for imported private keys whose seed, expanded key and public key do not belong together (#83, #84)
- `Key.from_seed(algorithm, seed)` derives an ML-DSA key pair from its 32-byte FIPS 204 seed, and `Key#seed` returns the seed of a key created by `generate` or `from_seed` (nil for keys built from an expanded private key). Seeded key generation uses the internal function of the bundled liboqs; it is bound only for the liboqs version it was checked against, and runs a NIST known-answer self-test per parameter set each time the library loads. With a system or `OQS_LIB` library that does not export it, or a library that fails the self-test, `from_seed` raises `LiboqsError` (#82)
- `JWT::PQ.seed_keygen_available?(algorithm = nil)` tells whether the active backend can derive keys from a seed (#82)
- OpenSSL backend for ML-DSA, through Ruby's `openssl` extension. It needs the OpenSSL library 3.5 or later and the `openssl` gem 4.0 or later: Ruby 4.0 ships that gem, and on Ruby 3.2 to 3.4 add `gem "openssl", ">= 4.0"` to the Gemfile (the gem bundled with Ruby 3.4 generates ML-DSA keys but cannot import raw ones). liboqs stays the default, and jwt-pq uses OpenSSL only with `JWT_PQ_BACKEND=openssl`; it never switches backend on its own. A value other than `liboqs` or `openssl` warns when jwt-pq is required and uses liboqs. `JWT::PQ.backend` reports the active backend, and `JWT::PQ::BackendError` (now the superclass of `LiboqsError`) is raised when it cannot be used, saying what is missing (#14)
- `gem install` with `JWT_PQ_BACKEND=openssl` skips the liboqs build and needs no cmake, when the OpenSSL library Ruby links has ML-DSA. It warns when the `openssl` gem the installing Ruby loads is older than 4.0. Without that variable cmake is still required, and the error now names this option (#86)
- Specs check seeded key generation against all 75 NIST ACVP `ML-DSA-keyGen-FIPS204` vectors and the three RFC 9964 Appendix A.1 example keys, and against OpenSSL where Ruby's OpenSSL supports ML-DSA (#82)

### Changed

- liboqs is loaded lazily, when the backend is first used, so `require "jwt/pq"` no longer raises `LiboqsError` on a host without it (#14)
- `JWKSet.fetch` imports a remote JWKS as public keys and ignores any `priv` member, so a private key from a remote party is never imported, checked or signed with. `JWKSet.import` takes `public_only: true` for the same behaviour (#83)
- Importing a pre-0.8.0 expanded `priv` checks it against `pub` by its first 32 bytes (rho) and, with liboqs 0.16.0 or later, by a probe signature. Older liboqs versions do not cap ML-DSA's signing loop, so there the probe is skipped and only rho is checked (#83)
- **Breaking:** private JWKs follow RFC 9964 §4: `JWK#export(include_private: true)` writes the 32-byte seed as `priv` instead of the expanded private key, so they import into other implementations. It raises `KeyError` for a private key without a seed: one loaded from a PEM or a legacy private JWK, or any key generated with a system or `OQS_LIB` liboqs that cannot derive keys from a seed. `JWKSet#export(include_private: true)` raises for such a member, naming its `kid`. `JWK.import` derives the key pair from a seed `priv` and raises `KeyError` if it does not match `pub`. A `priv` holding the expanded key, as jwt-pq wrote before, is still accepted for this release with a one-time deprecation warning (#83)
- **Breaking:** private PEMs follow RFC 9881 and work with OpenSSL 3.5+ in both directions. `Key#private_to_pem` writes the `seed` form for a key with a seed, and the `expandedKey` form with a correctly encoded public key (PKCS#8 v2) for one without; jwt-pq 0.7 and earlier cannot read them. `Key.from_pem` and `Key.from_pem_pair` read the `seed`, `expandedKey` and `both` forms, check that seed, expanded key and public key agree (an expanded key without a seed by its rho and, with liboqs 0.16.0 or later, a probe signature), and still read the pre-0.8.0 format with a one-time deprecation warning. Malformed private PEMs now raise `KeyError` instead of a `PqcAsn1` error. jwt-pq reads and writes the private-key DER itself, since `pqc_asn1` 0.1.2 cannot read PKCS#8 v2 (#84)
- **Breaking:** `JWK.import` requires strict base64url (RFC 7515 §2) for `pub` and `priv`: `=` padding, the standard `+` / `/` alphabet and embedded whitespace now raise `KeyError` (#83)
- The Node.js interop workflow now also exchanges private JWKs with `jose` in both directions, each side deriving the same key from the other's seed and signing with it (#83)
- `Key.generate` now draws a random seed and derives the key pair from it, so generated keys carry a `seed`. With a backend that cannot derive keys from a seed it falls back to the backend's own key generation, and the key has no `seed` (#82)
- **Breaking:** `Key#dup` / `#clone` and `HybridKey#dup` / `#clone` now raise `TypeError`. A copy shared the original's secret-key buffer (and now its seed), so destroying either one wiped both, and garbage collecting a copy zeroed the original's key through the copied finalizer. Build an independent key instead, for example from a seed copy you wipe afterwards (`seed = key.seed; Key.from_seed(key.algorithm, seed)`), or by re-importing (#82)

### Fixed

- `Key#destroy!` now overwrites the private key's bytes in place. It used `String#replace`, which gives the string a new buffer and releases the old one to the allocator without zeroing it, so the expanded private key stayed in freed memory. `HybridKey#destroy!` wipes the Ed25519 seed and key pair the same way (#82)

### Dependencies

- The test suite runs against `jwt-eddsa` 2.0, and against 1.x in the ruby-jwt 3.0 job. jwt-pq does not depend on `jwt-eddsa`: hybrid mode needs only the `ed25519` gem, so applications can use either major (#104, #110)

## [0.7.0] - 2026-12-03

### Added

- `Key#jwk_thumbprint_uri` and `JWK#thumbprint_uri` return the [RFC 9278](https://www.rfc-editor.org/rfc/rfc9278) JWK Thumbprint URI (`urn:ietf:params:oauth:jwk-thumbprint:sha-256:<thumbprint>`) of an ML-DSA key. The `kid` emitted by `JWK#export` is unchanged, and `JWKSet#find` / `#[]` accept the URI as well as the bare thumbprint (#100)
- Specs check the RFC 7638 thumbprint of the three RFC 9964 Appendix A.1 example keys against the `kid` values the RFC publishes (#100)
- `JWKSet.fetch` / `Loader#fetch` accept `stale_if_error:` (seconds, default `0`). When a refresh fails after the cache TTL has expired, the last good set is returned for up to that long instead of raising, and from then on one refresh is attempted per 30 seconds until one succeeds. `on_stale:` is called with the error and the set's age on each failed attempt; an exception it raises is reported on `$stderr` and ignored, so the callback must not block (a deadline that fires inside it can be dropped). Off by default, so existing callers see no change (#96)

### Changed

- `Key#jwk_thumbprint` and `JWK#thumbprint` return a frozen string. The value is memoized on the key, and a caller that mutated it changed the key's `kid` for everyone else (#100)
- The cross-interop workflow now exchanges whole JWTs with the Node.js `jose` library in both directions for ML-DSA-44, ML-DSA-65 and ML-DSA-87, including public JWKs, thumbprints and negative cases; the existing `dilithium-py` jobs cover all three parameter sets instead of ML-DSA-65 only (#101)
- `JWKSet.fetch` / `Loader#fetch` raise `ArgumentError` on every call when `cache_ttl` is not a number (`nil`, a String) or is NaN. Before, the first call for a URL worked and later ones failed with a comparison error (or, for NaN, fetched again each time). A negative `cache_ttl` still means "always refresh" (#96)
- `JWKSet.fetch` now raises `JWKSFetchError` for connection resets, broken pipes, unexpected end of stream, malformed HTTP responses, corrupt compressed bodies and `resolv` DNS failures. These previously escaped as raw `Errno::ECONNRESET` / `EPIPE` / `ETIMEDOUT`, `IOError`, `Net::*`, `Zlib::*` or `Resolv::*` exceptions. A non-numeric `cache_ttl` now raises `ArgumentError` (#96)
- README: a "Token size" section replaces the one-line size note, with measured token, header-line, hybrid and JWK sizes per parameter set and guidance for headers, URLs, cookies and JWKS documents. `MIGRATING.md`'s size table now uses the same measurements, in bytes, and links to the new section (#95)

### Fixed

- `JWKSet.fetch` rejects a URL with no host (such as `https:/issuer.example/jwks.json`) instead of sending the request to localhost (#96)
- `JWKSet.fetch` no longer lets `Net::HTTP` silently repeat a timed-out request, which could make a call wait twice the configured timeouts (#96)
- `JWKSet.fetch` no longer returns a set that was cached by a `strict: false` call to a `strict: true` caller of the same URL: the cache is now kept per URL and `strict` value (#96)
- A `304 Not Modified` now only revalidates the entry whose `ETag` was sent. If that entry was dropped by `Loader#clear` during the request, or replaced by a set that has itself expired, the document is fetched again in full; a 304 for an entry cached without an `ETag` is an error (#96)
- An empty or whitespace-only `OQS_LIB` is now treated as unset, so the vendored liboqs is used instead of failing to load. A library that loads but lacks the `OQS_SIG` functions now raises `JWT::PQ::LiboqsError` rather than a raw `FFI::NotFoundError`, and that error names where the library came from (`OQS_LIB`, the vendored build, or the system liboqs). A path in `OQS_LIB` that cannot be loaded is now reported as such, instead of as a missing vendored build (#94)

### Security

- README, `SECURITY.md` and `SPEC.md` now state that the component keys of a `HybridKey` must not be trusted on their own for plain `EdDSA` or `ML-DSA-*` verification, and must not be published in a JWKS: a verifier that trusts a component key by itself loses the protection of the other algorithm. README, `SPEC.md` and `MIGRATING.md` also now say the existing hybrid format will not change: algorithms from `draft-ietf-jose-pq-composite-sigs` would be added under their own `alg` names (#99)

## [0.6.2] - 2026-12-03

### Added

- `MIGRATING.md`: a step-by-step guide for moving from RS256/ES256/EdDSA to ML-DSA without a flag day — parameter-set choice, token-size pitfalls (cookies, header limits), a mixed classical + ML-DSA JWKS, side-by-side verification with the algorithm pinned per key, and retiring the classical key (#81)

### Changed

- Documentation now tracks [RFC 9964](https://datatracker.ietf.org/doc/rfc9964/) (published May 2026, formerly `draft-ietf-cose-dilithium`) and [RFC 9881](https://datatracker.ietf.org/doc/rfc9881/). `SPEC.md` records two known divergences, both limited to private-key serialization: JWK `priv` carries the expanded private key where RFC 9964 requires the 32-byte seed, and PKCS#8 private PEMs carry the expanded key without the inner DER encoding RFC 9881 defines. Signatures, public keys, public JWKs, and thumbprints conform. This documentation update itself changes no behaviour (#80)
- README and `SPEC.md` now state that the hybrid `EdDSA+ML-DSA-*` mode is specific to jwt-pq and experimental, and the README no longer claims interop coverage beyond what the workflow tests (ML-DSA-65); the IETF hybrid format (`draft-ietf-jose-pq-composite-sigs`) uses different `alg` names and a different construction (#80)

### Security

- **Documentation fix — action required if you copied the JWKS consumer example.** The README and YARD examples for resolving a verification key by `kid` passed `algorithms: [header["alg"]]` to `JWT.decode`, taking the allowed algorithm from the unverified token header. With that pattern a forged token carrying `"alg": "none"`, a known `kid`, and no signature decodes successfully. The examples now pin the algorithm to the resolved key (`algorithms: [key.algorithm]`; for a `HybridKey`, use `key.hybrid_algorithm`). The library code itself was not affected: decoding with a pinned algorithm list always rejected such tokens. If your code uses the old form, change it to `key.algorithm` or an explicit allow-list (#79, [GHSA-9w94-vggq-2h3j](https://github.com/marcelopazzo/jwt-pq/security/advisories/GHSA-9w94-vggq-2h3j))
- The `ML-DSA-*` and `EdDSA+ML-DSA-*` algorithms now require the token's `alg` to match the key's parameter set. Previously an ML-DSA-65 key would sign a token labelled `ML-DSA-44` (and verify one), so a token could claim a parameter set it did not use. Signing with a mismatched key now raises `JWT::EncodeError`; on verification a mismatched key simply does not verify, so `JWT.decode` raises `JWT::VerificationError` unless another supplied key matches. Verifying against several keys or several allowed algorithms keeps working: each key is only tried under its own parameter set (#79, [GHSA-56cm-7pgf-xqgv](https://github.com/marcelopazzo/jwt-pq/security/advisories/GHSA-56cm-7pgf-xqgv))

### Dependencies

- Dev dependency `jwt-eddsa` requirement updated from `~> 0.9` to `~> 1.0` (#64)
- CI runners pinned to `ubuntu-24.04` (#76)
- Bump `ruby/setup-ruby` from 1.316.0 to 1.346.0 (#62, #78)
- Bump `rubygems/release-gem` from 1.4.0 to 1.5.0 (#63, #75, #77)
- Bump `actions/setup-python` from 6.3.0 to 7.1.0 (#61, #70)
- Bump `codecov/codecov-action` from 7.0.0 to 7.1.1 (#66)
- Bump `actions/checkout` from 7.0.0 to 7.0.1 (#60)
- Bump `actions/deploy-pages` from 5.0.0 to 5.0.1 (#65)

## [0.6.1] - 2026-07-13

### Security

- Bundled liboqs updated from 0.15.0 to [0.16.0](https://github.com/open-quantum-safe/liboqs/releases/tag/0.16.0), which patches five upstream security issues, including [CVE-2026-44518](https://github.com/open-quantum-safe/liboqs/security/advisories/GHSA-wf7v-fhxj-73m2) and [GHSA-2wxh-55qf-c7wg](https://github.com/open-quantum-safe/liboqs/security/advisories/GHSA-2wxh-55qf-c7wg) (moderate, out-of-bounds reads in XMSS/XMSS^MT signature verification). None of the patched code paths (XMSS/XMSS^MT, CROSS, FrodoKEM) are compiled into jwt-pq's ML-DSA-only build, so jwt-pq itself was not exposed; the bump keeps the bundled library on a supported upstream release (#57)

### Dependencies

- Bump `codecov/codecov-action` from 6.0.1 to 7.0.0 (#49)
- Bump `actions/checkout` from 6.0.3 to 7.0.0 (#52)

## [0.6.0] - 2026-04-22

### Added

- Ruby 4.0 officially supported (CI matrix now covers 3.2, 3.3, 3.4, and 4.0 on Linux and macOS) (#40)
- YARD reference site: `docs.yml` workflow publishes the generated docs to GitHub Pages on every tag push, served at `docs.jwt-pq.marcelopazzo.com` (#41)

### Changed

- `JWT::PQ::JWKSet.import` (and `JWKSet.fetch`) now tolerates mixed JWKSes: members with unknown `kty` (e.g. RSA, EC, OKP) or unsupported `alg` within `kty: "AKP"` are silently skipped instead of aborting the whole set — enabling incremental PQ rollouts where a single `/.well-known/jwks.json` carries both classical and ML-DSA keys. Pass `strict: true` to restore the previous fail-fast behaviour. Recognized-but-malformed AKP members still raise `KeyError` (#39)

## [0.5.1] - 2026-04-22

### Changed

- Gemspec `homepage` now points to `https://jwt-pq.marcelopazzo.com` (the live verifier and docs site); `source_code_uri`, `changelog_uri`, and `bug_tracker_uri` remain on GitHub (#37)

## [0.5.0] - 2026-04-20

### Added

- `JWT::PQ::JWKSet` for RFC 7517 §5 JWK Sets — parse, serialize, lookup by `kid`, and enumerate keys (#22)
- Remote JWKS fetcher with TTL cache and ETag/If-None-Match revalidation for interop with identity providers (#24)
- YARD documentation across the public API surface (`@param`, `@return`, `@raise`, `@example`); `@api private` markers on internals (#21)
- `SPEC.md` tracking the IETF drafts jwt-pq targets (JOSE/COSE PQC) and the gem's compatibility policy (#28)
- Fuzz-style tests hardening `JWK` and `JWKSet` import against malformed input (#23)
- Ruby→Python JWK cross-interop CI job against an independent ML-DSA / FIPS 204 implementation (#19)
- Thumbprint test verifying `JWK#thumbprint` matches an independent RFC 7638 computation (#18)
- Weekly liboqs upstream release monitor workflow (#17)

### Fixed

- **Thread safety**: `Key#sign` / `#verify` / `#destroy!` now use a per-instance mutex instead of a class-level one, restoring real parallelism across keys while keeping a single key safe under concurrent use (#25)
- **Thread safety**: `MlDsa` handle-cache reads are now always synchronized — the previous double-checked pattern relied on Ruby memory-model guarantees that are not portable across implementations (#31)
- `JWK#thumbprint` now uses `JSON.generate` for the canonical member dictionary instead of string interpolation, eliminating a class of subtle escaping bugs (#27)
- `EdDSA+ML-DSA` hybrid `verify` no longer short-circuits between the two component verifications — both are always evaluated so neither timing nor error-path behavior leaks which half failed (#26)
- `HybridKey#destroy!` now wipes the underlying Ed25519 `@keypair` in addition to the ML-DSA half; FFI secret-key buffers are auto-zeroed on GC as a defense-in-depth finalizer (#32)
- `JWKSet` remote fetcher enforces the body cap during streaming read (not just post-hoc) and documents the URL-provenance contract callers must honor (#33)

### Changed

- `pqc_asn1` dependency tightened to `~> 0.1.0` (patch-only) so a future 0.2.0 with potential API breakage does not silently upgrade (#29)
- `bin/` directory no longer packaged into the published gem (smaller install footprint) (#29)

### Dependencies

- Bump `ruby/setup-ruby` from 1.301.0 to 1.302.0 (#30)

## [0.4.0] - 2026-04-19

### Added

- Hybrid-sign throughput benchmark at `bench/hybrid_sign_throughput.rb`
- Hybrid-verify throughput benchmark at `bench/hybrid_verify_throughput.rb`
- Parameterized `bench/sign_throughput.rb` and `bench/verify_throughput.rb` via `ALG` env var — previously hardcoded to `ML-DSA-65`, now supports all three security levels
- PEM key fixtures for ML-DSA-44 and ML-DSA-87 under `bench/fixtures/`
- `bench/generate_fixtures.rb` to regenerate bench fixtures idempotently
- Cross-implementation interop CI against `dilithium-py` (independent pure-Python ML-DSA / FIPS 204 implementation) — runs on push, PR, and weekly

### Changed

- **Hybrid EdDSA+ML-DSA-65 sign throughput: +12.1%** (5200 → 5831 sigs/s on Ruby 3.4.6 + liboqs 0.15.0). Inline type-check in `HybridEdDsa#sign` (+1.6%) plus cached frozen header hash and precomputed `ml_dsa_algorithm` at init (+10.4%) — `#header` is called once per `JWT.encode`, so eliminating the per-call Hash allocation and `String#sub` compounds noticeably.
- **Hybrid EdDSA+ML-DSA-65 verify throughput: +2.3%** (4812 → 4923 verifies/s). Inline type-check in `HybridEdDsa#verify`, mirroring the sign-side pattern.
- `bench/` directory no longer packaged into the published gem (smaller install footprint).

### Benchmarks

Throughput on Ruby 3.4.6, macOS x86_64, liboqs 0.15.0 (benchmark-ips, 2s warmup + 5s measurement):

| Algorithm  |      Sign |     Verify |
|------------|----------:|-----------:|
| ML-DSA-44  |  9678 ops/s  | 12650 ops/s |
| ML-DSA-65  |  6236 ops/s  |  8567 ops/s |
| ML-DSA-87  |  3591 ops/s  |  6510 ops/s |

## [0.3.0] - 2026-04-19

### Added

- Sign-throughput benchmark at `bench/sign_throughput.rb` with a fixed PEM key fixture (`bench/fixtures/ml_dsa_65_sk.pem`), driven by `benchmark-ips`
- Verify-throughput benchmark at `bench/verify_throughput.rb`
- NIST ACVP sigVer KAT tests at `spec/jwt/pq/kat_spec.rb` — external interface, pure ML-DSA, empty context; covers ML-DSA-44, ML-DSA-65, and ML-DSA-87 with both passing and known-bad signatures as a canonical correctness gate
- `JWT::PQ::MlDsa#sign_with_sk_buffer` and `#verify_with_pk_buffer` — fast paths that accept pre-populated FFI buffers. The existing bytes-in `#sign` / `#verify` APIs are unchanged

### Changed

- **ML-DSA signing throughput: +2.6%** (from 6676 to 6849 sigs/s on Ruby 3.4.6 + liboqs 0.15.0 for ML-DSA-65). Class-level cache of the `OQS_SIG` handle per algorithm avoids `OQS_SIG_new`/`OQS_SIG_free` per call; per-`Key` memoization of the secret-key FFI buffer avoids a 4032-byte allocation + copy per sign
- **ML-DSA verification throughput: +19.4%** (from 7995 to 9548 verifies/s on the same setup for ML-DSA-65). Class-level cache of the `OQS_SIG` handle for verify; per-`Key` memoization of the public-key FFI buffer; inlined type-check in the JWA verify entry point. `Key#verify` now reaches 93% of the raw `OQS_SIG_verify` ceiling; remaining overhead lives inside `ruby-jwt`
- `Key#destroy!` now also zeroes the cached secret-key FFI buffer (`@sk_buffer`) in addition to `@private_key`, preserving the secure-erase contract after the buffer memoization

### Dependencies

- Add `benchmark-ips ~> 2.14` as a development/test dependency (powers the bench harnesses)
- Bump `ruby/setup-ruby` from 1.299.0 to 1.301.0 (#2)

## [0.2.0] - 2026-04-06

### Added

- Vendored liboqs build — `gem install jwt-pq` now compiles liboqs from source automatically
- `Key#destroy!` and `HybridKey#destroy!` for explicit zeroization of private key material
- `--use-system-libraries` escape hatch for users with pre-installed liboqs
- `JWT_PQ_LIBOQS_SOURCE` env var for air-gapped environments
- Path traversal protection in tarball extraction (defense-in-depth)
- Smoke test job in CI (builds gem, installs, runs end-to-end verification)
- Weekly CI schedule to catch dependency breakage
- Dependabot for automated dependency updates
- Secret scanning and push protection
- Code coverage with SimpleCov and Codecov

### Changed

- CMake and a C compiler (gcc/clang) are now required at install time
- `Key#inspect` and `HybridKey#inspect` no longer expose private key material
- `Key.resolve_algorithm` is now a private class method
- `JWK::ALGORITHMS` derived from `MlDsa::ALGORITHMS` (single source of truth)
- Pin CI actions to commit SHAs for security
- Use `Net::HTTP` instead of `URI.open` for tarball download
- Restrict CI workflow GITHUB_TOKEN permissions to `contents: read`

### Fixed

- ML-DSA verify with invalid key type now raises `DecodeError` instead of `EncodeError`
- JWK import now validates missing `pub` field and malformed base64url input
- FFI memory holding secret keys is now zeroed after use

### Dependencies

- Bump codecov/codecov-action from 5.5.4 to 6.0.0

## [0.1.0] - 2026-04-04

### Added

- ML-DSA-44, ML-DSA-65, and ML-DSA-87 signature algorithms via liboqs FFI
- JWT signing/verification through `JWT.encode` / `JWT.decode` (ruby-jwt >= 3.0)
- `JWT::PQ::Key` for keypair generation and management
- PEM serialization (SPKI/PKCS#8) via pqc_asn1
- JWK export/import (kty: "AKP") with RFC 7638 thumbprints
- Hybrid EdDSA + ML-DSA mode (`EdDSA+ML-DSA-{44,65,87}`)
  - Concatenated signature format: Ed25519 (64B) || ML-DSA
  - Optional dependency on jwt-eddsa / ed25519
- Error classes: `LiboqsError`, `KeyError`, `SignatureError`, `MissingDependencyError`

[Unreleased]: https://github.com/marcelopazzo/jwt-pq/compare/v0.13.0...HEAD
[0.13.0]: https://github.com/marcelopazzo/jwt-pq/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/marcelopazzo/jwt-pq/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/marcelopazzo/jwt-pq/compare/v0.11.0.rc1...v0.11.0
[0.11.0.rc1]: https://github.com/marcelopazzo/jwt-pq/compare/v0.10.0...v0.11.0.rc1
[0.10.0]: https://github.com/marcelopazzo/jwt-pq/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/marcelopazzo/jwt-pq/compare/v0.8.1...v0.9.0
[0.8.1]: https://github.com/marcelopazzo/jwt-pq/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/marcelopazzo/jwt-pq/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/marcelopazzo/jwt-pq/compare/v0.6.2...v0.7.0
[0.6.2]: https://github.com/marcelopazzo/jwt-pq/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/marcelopazzo/jwt-pq/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/marcelopazzo/jwt-pq/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/marcelopazzo/jwt-pq/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/marcelopazzo/jwt-pq/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/marcelopazzo/jwt-pq/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/marcelopazzo/jwt-pq/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/marcelopazzo/jwt-pq/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/marcelopazzo/jwt-pq/releases/tag/v0.1.0
