# jwt-pq

[![Gem Version](https://badge.fury.io/rb/jwt-pq.svg)](https://rubygems.org/gems/jwt-pq)
[![CI](https://github.com/marcelopazzo/jwt-pq/actions/workflows/ci.yml/badge.svg)](https://github.com/marcelopazzo/jwt-pq/actions/workflows/ci.yml)
[![Cross-interop](https://github.com/marcelopazzo/jwt-pq/actions/workflows/interop.yml/badge.svg)](https://github.com/marcelopazzo/jwt-pq/actions/workflows/interop.yml)
[![codecov](https://codecov.io/gh/marcelopazzo/jwt-pq/graph/badge.svg)](https://codecov.io/gh/marcelopazzo/jwt-pq)

Post-quantum JWT signatures for Ruby. Adds **ML-DSA** (FIPS 204) support to the [ruby-jwt](https://github.com/jwt/ruby-jwt) ecosystem, with experimental **PQ/T hybrid** signatures (composite ML-DSA with ECDSA or Ed25519).

## Features

- ML-DSA-44, ML-DSA-65, and ML-DSA-87 algorithms
- Experimental PQ/T hybrid signatures: the composite ML-DSA algorithms of `draft-ietf-jose-pq-composite-sigs` (`ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`)
- Drop-in integration with `JWT.encode` / `JWT.decode`
- PEM serialization: SPKI public keys and RFC 9881 PKCS#8 private keys, both interoperable with OpenSSL 3.5+
- JWK export/import with RFC 7638 thumbprints and RFC 9278 thumbprint URIs

## Migrating from RS256, ES256 or EdDSA

See [MIGRATING.md](MIGRATING.md) for a step-by-step rollout that keeps
existing tokens working: choosing a parameter set, checking token size
against cookie and header limits, publishing a mixed JWKS, and verifying
classical and ML-DSA tokens side by side until the old key is retired.

## Requirements

- Ruby >= 3.2
- ruby-jwt >= 3.3.1 (the `jwt` gem, 3.x). Earlier 3.x releases are affected by [GHSA-gp6v-qjfx-hrxc](https://github.com/jwt/ruby-jwt/security/advisories/GHSA-gp6v-qjfx-hrxc): a token whose `nbf` is not a number passes the Not Before check
- On x86_64 or aarch64 Linux with glibc 2.28 or later or with musl, and on Apple silicon Macs (macOS 11 or later): nothing else. RubyGems and Bundler install a [precompiled gem](#precompiled-gems) that already contains liboqs
- Elsewhere, or when installing from source: a C compiler (gcc or clang) and CMake >= 3.15, to build the bundled liboqs. On Alpine, aarch64 also needs `linux-headers`. Neither is needed with `JWT_PQ_BACKEND=openssl`, which uses the ML-DSA in OpenSSL >= 3.5 instead: see [Backends](#backends)

## Do you need jwt-pq?

ruby-jwt has its own ML-DSA since 3.5.0: `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` with `OpenSSL::PKey` keys,
and the `AKP` JWK type (RFC 9964). It needs Ruby linked against OpenSSL 3.5 or later, and the `openssl` gem
3.0 or later.

**ruby-jwt alone is enough** when every host has that OpenSSL and plain ML-DSA is all you need:

```ruby
require "jwt"

key = OpenSSL::PKey.generate_key("ML-DSA-65")
token = JWT.encode({ sub: "user-1" }, key, "ML-DSA-65")
JWT.decode(token, key, true, algorithms: ["ML-DSA-65"])
```

**Use jwt-pq** when you need any of these:

- ML-DSA where Ruby links an OpenSSL older than 3.5 (Ubuntu 24.04, Debian 12): jwt-pq brings liboqs
- faster signing and verifying, with liboqs ([measured](#performance-by-backend) through jwt-pq on both)
- the experimental [composite signatures](#pqt-hybrid-composite-ml-dsa-experimental) (ML-DSA with ECDSA or Ed25519)
- a [remote JWKS loader](#fetching-a-remote-jwks) with caching, key rotation and a stale fallback
- `destroy!`, to wipe a private key from memory (at once on liboqs: see [Backends](#backends))

### Using both

Tokens, JWKs and PEMs are the same in both, so one side can issue with ruby-jwt and the other verify with
jwt-pq, or the reverse. In one process, the key you pass decides which one does the work:

| Key | ML-DSA done by |
|---|---|
| `JWT::PQ::Key`, or a JWK made from one | jwt-pq, on its [backend](#backends) |
| `OpenSSL::PKey::PKey`, or a JWK made from one | ruby-jwt, on OpenSSL, whatever `JWT_PQ_BACKEND` says |
| an `AKP` JWK or JWKS given as a Hash | jwt-pq, once `jwt/pq` is required |

Requiring `jwt/pq` changes two things for code written against ruby-jwt's own ML-DSA:

- `JWT::JWK.import` of an `AKP` Hash returns a `JWT::PQ::JWK::AKP`. Its `verify_key` and `signing_key` are
  `JWT::PQ::Key`, not `OpenSSL::PKey`, and it has no `public_key` or `keypair`.
- An `OpenSSL::PKey` of another parameter set than the token's fails with `JWT::VerificationError`, as any
  other wrong key does, where ruby-jwt alone raises `JWT::IncorrectAlgorithm`.

To move a key from one to the other, go through PEM:

```ruby
# Private key
pq_key = JWT::PQ::Key.from_pem(openssl_key.private_to_pem)
openssl_key = OpenSSL::PKey.read(pq_key.private_to_pem)

# Public key
pq_public = JWT::PQ::Key.from_pem(openssl_key.public_to_pem)
openssl_public = OpenSSL::PKey.read(pq_public.to_pem)
```

An OpenSSL private key without its seed needs `JWT::PQ::Key.from_pem_pair`, with both PEMs.

The default `kid` differs: jwt-pq uses the RFC 7638 thumbprint, ruby-jwt a digest of the public key. Set `kid`
yourself, or make ruby-jwt use the thumbprint too, for all its key types:

```ruby
JWT.configuration.jwk.kid_generator_type = :rfc7638_thumbprint
```

jwt-pq 0.12.0 and earlier reject `OpenSSL::PKey` keys for `ML-DSA-*`, even with ruby-jwt 3.5.0.

## Installation

```ruby
# Gemfile
gem "jwt-pq"

# For the deprecated hybrid EdDSA+ML-DSA-* mode only (optional):
gem "ed25519"
```

On the platforms listed under [Precompiled gems](#precompiled-gems), this installs a gem with liboqs
already built, and nothing is compiled. Everywhere else, liboqs is compiled from source during gem
installation (ML-DSA algorithms only, ~30 seconds). Either way jwt-pq uses liboqs, the default and
recommended backend. Where there is no precompiled gem and you cannot install CMake, set
`JWT_PQ_BACKEND=openssl` to use the ML-DSA in OpenSSL 3.5+ instead: see [Backends](#backends).

### Precompiled gems

Each jwt-pq release is also published as a gem for these platforms, with the liboqs shared library
inside. RubyGems and Bundler pick it automatically; installing it runs no build step and needs no
compiler, `make` or CMake.

| Platform | RubyGems platform | Oldest supported system |
|---|---|---|
| Linux x86_64, glibc | `x86_64-linux-gnu` | glibc 2.28 (RHEL 8 and its rebuilds, Debian 10, Ubuntu 20.04) |
| Linux aarch64, glibc | `aarch64-linux-gnu` | glibc 2.28 |
| Linux x86_64, musl (Alpine) | `x86_64-linux-musl` | Alpine 3.16 |
| Linux aarch64, musl (Alpine) | `aarch64-linux-musl` | Alpine 3.16 |
| macOS, Apple silicon | `arm64-darwin` | macOS 11 |

The library is the same pinned liboqs as the source gem builds, from the same checksummed source and with
the same build options. Those include liboqs's default `OQS_DIST_BUILD`, which selects CPU-specific code
at runtime rather than at build time, so the library does not depend on the CPU it was built on. One
library serves every supported Ruby version. The gem also carries liboqs's license notices, in
`lib/jwt/pq/vendor/licenses/liboqs/`. Windows, Intel Macs, 32-bit ARM and other platforms get the
source gem.

Bundler installs the precompiled gem for the platforms listed under `PLATFORMS` in `Gemfile.lock`. A
lockfile made on a Mac and deployed to Linux needs the Linux platform too, for example
`bundle lock --add-platform x86_64-linux`.

To install from source instead, and build liboqs on the host:

```bash
gem install jwt-pq --platform ruby
```

```ruby
# Gemfile
gem "jwt-pq", force_ruby_platform: true
```

Do that on a Linux system older than glibc 2.28, to use a system liboqs at install time, or to build
liboqs yourself. If the bundled library cannot be loaded, the first ML-DSA operation raises
`JWT::PQ::LiboqsError` with the path, the loader's error and these instructions.

The install options below (`JWT_PQ_USE_SYSTEM_LIBRARIES`, and `JWT_PQ_BACKEND=openssl` at install time)
are read by the source gem's build step. A precompiled gem runs none, so they change nothing when it is
installed: it always contains liboqs. At runtime nothing changes: `JWT_PQ_BACKEND=openssl` still selects
OpenSSL (the bundled liboqs is then not used, but it is still in the gem), and `OQS_LIB` still points
jwt-pq at another liboqs.

### Using system liboqs

If you prefer to use a system-installed liboqs (this builds nothing, and applies to the source gem: add
`--platform ruby` or `force_ruby_platform: true` as above where a precompiled gem exists):

```bash
JWT_PQ_USE_SYSTEM_LIBRARIES=1 gem install jwt-pq
# or
gem install jwt-pq -- JWT_PQ_USE_SYSTEM_LIBRARIES=1
# or in Bundler
bundle config build.jwt-pq JWT_PQ_USE_SYSTEM_LIBRARIES=1
```

The install runs the extension through Rake, so options are given as `NAME=value`. A `--flag`
after `--` makes the install fail with `invalid option`: that includes `--use-system-libraries`,
which jwt-pq 0.9 and earlier suggested but ignored, and flags meant for another gem installed in
the same command.

You can also point to a specific library with `OQS_LIB=/path/to/liboqs.dylib`.

A system or `OQS_LIB` library may not export the function jwt-pq uses
to derive keys from a seed; `Key.from_seed` then raises
`JWT::PQ::LiboqsError`. See [Keys from a seed](#keys-from-a-seed).

## Usage

### Basic ML-DSA signing

```ruby
require "jwt/pq"

key = JWT::PQ::Key.generate(:ml_dsa_65)

# Encode
token = JWT.encode({ sub: "1234" }, key, "ML-DSA-65")

# Decode
decoded = JWT.decode(token, key, true, algorithms: ["ML-DSA-65"])
decoded.first # => { "sub" => "1234" }
```

### Verify with public key only

```ruby
pub_key = JWT::PQ::Key.from_public_key("ML-DSA-65", key.public_key)
JWT.decode(token, pub_key, true, algorithms: ["ML-DSA-65"])
```

### Keys from a seed

Every ML-DSA key pair is derived from a 32-byte seed (FIPS 204 `ξ`), and
the same seed always gives the same key pair. Storing the seed is the
most compact way to keep a private key: 32 bytes instead of 2,560 to
4,896.

```ruby
key = JWT::PQ::Key.generate(:ml_dsa_65)
seed = key.seed                     # 32 bytes; store it like a private key

restored = JWT::PQ::Key.from_seed(:ml_dsa_65, seed)
restored.public_key == key.public_key   # => true
```

A private JWK carries the seed as `priv` (RFC 9964), so importing one
gives a key with a seed, and so does a private PEM in the seed or both
form. `Key#seed` is nil for keys built from an expanded private key only
(a PEM or JWK `priv` written by jwt-pq before 0.8.0, or an RFC 9881
`expandedKey` PEM), because the expanded key cannot be turned back into a
seed. `Key#destroy!` zeroes the seed along with the private key.

Treat the seed with the same care as the private key (RFC 9964 §7.1),
and do not reuse the same 32 bytes as the seed of another key, for
example an Ed25519 key: derive separate seeds for separate keys.

Seeded key generation is not part of liboqs's public API, so jwt-pq
binds an internal liboqs function, only for the liboqs versions it has
been checked against (0.16.0 and 0.17.0, the one it bundles) and only
after a known-answer self-test passes when the library loads. The
bundled library qualifies when that self-test passes (it does on every
platform CI covers); a system or `OQS_LIB` library qualifies if it is
one of those versions, exports the function and passes the self-test. The [OpenSSL backend](#backends) derives keys from
a seed through OpenSSL's documented API, unless OpenSSL is configured to
refuse seed-only keys (its `ml-dsa.input_formats` option).

Check with `JWT::PQ.seed_keygen_available?` (optionally for one
parameter set). Without it, `Key.from_seed` raises
`JWT::PQ::BackendError` (`LiboqsError` on liboqs), and `Key.generate`
falls back to the backend's own key generation (with `Key#seed` nil).

### PQ/T hybrid: composite ML-DSA (experimental)

A composite signature is an ML-DSA signature and a traditional (ECDSA or
Ed25519) signature under one `alg`; a token verifies only if both do.
jwt-pq implements the algorithms of
[`draft-ietf-jose-pq-composite-sigs`](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/),
revision 07, which uses the Composite ML-DSA construction of RFC 10073:

| `alg` | ML-DSA | Traditional |
|---|---|---|
| `ML-DSA-44-ES256` | ML-DSA-44 | ECDSA P-256 |
| `ML-DSA-65-ES256` | ML-DSA-65 | ECDSA P-256 |
| `ML-DSA-65-ES384` | ML-DSA-65 | ECDSA P-384 |
| `ML-DSA-87-ES384` | ML-DSA-87 | ECDSA P-384 |
| `ML-DSA-44-Ed25519` | ML-DSA-44 | Ed25519 |

No extra gem is needed: the traditional half uses Ruby's `openssl`.

```ruby
require "jwt/pq"

key = JWT::PQ::CompositeKey.generate("ML-DSA-65-ES256")

token = JWT.encode({ sub: "1234" }, key, key.algorithm)

# Verify: both the ML-DSA and the ECDSA signature must be valid
decoded = JWT.decode(token, key, true, algorithms: ["ML-DSA-65-ES256"])
```

A composite key is an `AKP` JWK, like an ML-DSA key, so it works with
`JWT::PQ::JWK`, `JWT::PQ::JWKSet`, `JWT::JWK` and the `jwks:` option:

```ruby
JWT::PQ::JWK.new(key).export
# => { kty: "AKP", alg: "ML-DSA-65-ES256", pub: "...", kid: "..." }

verifier = JWT::PQ::JWK.import(public_jwk)   # => JWT::PQ::CompositeKey
```

This is experimental: the draft is not an RFC yet, its `alg` names are
not registered with IANA, and few libraries implement it. jwt-pq follows
the draft's revisions, and a revision that changes the names or the
bytes ships as a breaking change (see [SPEC.md](SPEC.md)). Use plain
`ML-DSA-*` (RFC 9964) where you need a stable, standardized format. See
[Composite ML-DSA details](#composite-ml-dsa-details) for the
construction and the rules on key reuse.

### Hybrid EdDSA + ML-DSA (deprecated)

`EdDSA+ML-DSA-*` is jwt-pq's own format, which no other library
implements. It is deprecated in favor of the composite algorithms above:
existing tokens and keys keep working, building a `HybridKey` warns once
per process, and the format will be removed in a later breaking release.
See [MIGRATING.md](MIGRATING.md#from-eddsaml-dsa--to-composite-ml-dsa).

Requires the `ed25519` gem. `jwt-eddsa` is not needed (it depends on
`ed25519`, so an application that already has it is covered).

```ruby
require "jwt/pq"

hybrid_key = JWT::PQ::HybridKey.generate(:ml_dsa_65)

token = JWT.encode({ sub: "1234" }, hybrid_key, "EdDSA+ML-DSA-65")

# Verify — both Ed25519 and ML-DSA signatures must be valid
decoded = JWT.decode(token, hybrid_key, true, algorithms: ["EdDSA+ML-DSA-65"])
```

The hybrid signature is a concatenation of `Ed25519 (64 bytes) || ML-DSA`, stored in the standard JWT signature field. The JWT header includes `"pq_alg": "ML-DSA-65"`.

### PEM serialization

```ruby
# Export
pub_pem  = key.to_pem          # SPKI format
priv_pem = key.private_to_pem  # PKCS#8, RFC 9881 seed form

# Import
pub_key  = JWT::PQ::Key.from_pem(pub_pem)
full_key = JWT::PQ::Key.from_pem_pair(public_pem: pub_pem, private_pem: priv_pem)
```

Public PEMs are standard SPKI. Private PEMs follow RFC 9881 and work
with OpenSSL 3.5 and later in both directions:

- A key with a seed is written in the `seed` form: 32 bytes of key
  material, with no public key (the seed determines it).
- A key without a seed is written in the `expandedKey` form with its
  public key, so `from_pem` can load it on its own.
- `from_pem` reads the `seed`, `expandedKey` and `both` forms (OpenSSL
  writes `both`), checks that the parts of the key agree, and needs
  `from_pem_pair` only for an `expandedKey` PEM without a public key.

A malformed PEM (an argument that is not a String, bad markers or
base64, DER that does not parse, a label other than `PUBLIC KEY` or
`PRIVATE KEY`, or a key of the wrong size) raises `JWT::PQ::KeyError`.
A public key PEM is read from its first block, which must be a
`PUBLIC KEY` block.

Loading a PEM that holds only a seed needs seeded key generation for its
parameter set (see [Keys from a seed](#keys-from-a-seed); the bundled
liboqs always has it, and `JWT::PQ.seed_keygen_available?` tells). Without
it such a PEM does not load, and OpenSSL's `both` form loads through
`from_pem_pair`, which supplies the public key to check the expanded key
against.

Private PEMs written by jwt-pq before 0.8.0 still load, with a one-time
deprecation warning. Re-export them with `private_to_pem` to get the
RFC 9881 encoding; jwt-pq 0.7 and earlier cannot read the new PEMs.

### JWK

ML-DSA keys work through ruby-jwt's own JWK API, next to RSA, EC and
(with jwt-eddsa) Ed25519 keys. `require "jwt/pq"` registers the `AKP`
key type (RFC 9964) with ruby-jwt:

```ruby
jwk = JWT::JWK.new(key, { use: "sig" })   # kid defaults to the RFC 7638 thumbprint
jwk.export                                 # => { kty: "AKP", alg: "ML-DSA-65", pub: "...", use: "sig", kid: "..." }
JWT::JWK.import(jwk_hash)                  # string or symbol keys

# A JWKS with classical and ML-DSA keys side by side, e.g. during a migration
jwks = JWT::JWK::Set.new([JWT::JWK.new(key), JWT::JWK.new(rsa_key)])
JWT.decode(token, nil, true, algorithms: %w[RS256 ML-DSA-65], jwks: jwks)
```

`export` omits `priv` unless you pass `include_private: true`. The key
members (`kty`, `alg`, `pub`, `priv`) cannot be overridden; `alg` may be
restated, and descriptive members such as `use` and a `kid` of your own
are kept.

`JWT::PQ::JWK` is the lower-level codec, with the same RFC 9964 encoding:

```ruby
jwk = JWT::PQ::JWK.new(key)

# Export
jwk.export
# => { kty: "AKP", alg: "ML-DSA-65", pub: "...", kid: "..." }

jwk.export(include_private: true)
# => { kty: "AKP", alg: "ML-DSA-65", pub: "...", priv: "...", kid: "..." }
# `priv` is the 32-byte seed (RFC 9964 §4)

# Import
restored = JWT::PQ::JWK.import(jwk_hash)

# RFC 7638 thumbprint (the `kid` above) and its RFC 9278 URI form
key.jwk_thumbprint
# => "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM"
key.jwk_thumbprint_uri
# => "urn:ietf:params:oauth:jwk-thumbprint:sha-256:Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM"
```

Private JWKs follow RFC 9964 and are interchangeable with other
implementations: `priv` is the key's 32-byte seed, and `JWK.import`
derives the key pair from it and checks that it matches `pub`. A key
without a seed, such as one loaded from a pre-0.8.0 PEM, cannot be exported
as a private JWK; `export(include_private: true)` raises `KeyError` for
it. With a system or `OQS_LIB` liboqs that cannot derive keys from a
seed, no key has a seed, so private JWKs cannot be written or read. `pub` and `priv` must be unpadded base64url.

Private JWKs written by jwt-pq before 0.8.0 carry the expanded private
key as `priv`. `JWK.import` still accepts them for now, with a one-time
deprecation warning; the key they give has no seed, so it cannot be
written back as a private JWK. Rotate to a newly generated key, or keep
the old one as a PEM.

The URI form identifies the key where a URI is expected, such as the
`sub` or `iss` of a self-issued token. The exported `kid` stays the bare
thumbprint; to use the URI as a `kid`, pass it yourself:
`JWT.encode(payload, key, key.algorithm, { kid: key.jwk_thumbprint_uri })`.
`JWKSet#[]` accepts either form, so `jwks[header["kid"]]` finds the key
both ways.

### JWK Set (JWKS)

For publishing multiple verification keys (e.g. during key rotation) or
consuming a remote JWKS endpoint:

```ruby
# Producer — publish verification keys on /.well-known/jwks.json
jwks = JWT::PQ::JWKSet.new([key_current, key_next])
File.write("jwks.json", jwks.to_json)

# Consumer — resolve the verification key by kid
jwks = JWT::PQ::JWKSet.import(JSON.parse(fetch_jwks))
_payload, header = JWT.decode(token, nil, false)        # unverified peek
key = jwks[header["kid"]] or raise "unknown kid"
payload, = JWT.decode(token, key, true, algorithms: [key.algorithm])
```

> [!WARNING]
> Always take `algorithms:` from the key you resolved (`key.algorithm`) or
> from your own configuration — never from the token's header. The header
> is attacker-controlled until the signature is verified: passing
> `algorithms: [header["alg"]]` lets a forged token with `"alg": "none"`
> and no signature decode successfully. Versions of this README up to
> 0.6.1 showed that unsafe form; if you copied it, change it.
>
> For a `JWT::PQ::CompositeKey`, `key.algorithm` is the composite `alg`
> (`"ML-DSA-65-ES256"`). For the deprecated `JWT::PQ::HybridKey`, the JWT
> algorithm is `key.hybrid_algorithm` (`"EdDSA+ML-DSA-65"`);
> `key.algorithm` returns only the ML-DSA half.

Members are indexed by their RFC 7638 thumbprint (the same value
`JWK#export` emits as `kid`). Remember to set the `kid` header when
signing: `JWT.encode(payload, key, alg, { kid: key.jwk_thumbprint })`.
`Key#jwk_thumbprint` memoizes the digest, so it's cheap to call
repeatedly on the same key.

#### Mixed classical + PQ JWKSes

`JWKSet.import` (and `JWKSet.fetch`) tolerates JWKSes that mix this
gem's `ML-DSA-{44,65,87}` keys with classical RSA/EC/EdDSA entries or
future PQ algorithms — members with an unknown `kty` or an
unsupported `alg` within `kty: "AKP"` are silently dropped. This is
the realistic shape of an incremental PQ rollout, where an issuer
publishes both classical and ML-DSA keys on the same
`/.well-known/jwks.json`.

Members that **do** have `kty: "AKP"` with a supported `alg` but are
otherwise malformed (missing `pub`, invalid base64url, wrong key size,
etc.) still raise `JWT::PQ::KeyError` — that is a real bug in the
emitter, not an interop boundary.

Pass `strict: true` to restore fail-fast behaviour on any unknown
`kty`/`alg`:

```ruby
JWT::PQ::JWKSet.import(body, strict: true)
JWT::PQ::JWKSet.fetch(url, strict: true)
```

`JWKSet.loader` keeps classical members (see below), so there
`strict: true` applies to `AKP` members only: one with an `alg` jwt-pq
does not support raises instead of being left out, and other members are
left to ruby-jwt.

### Fetching a remote JWKS

For consuming a JWKS from an identity provider or sibling service,
pass `JWT::PQ::JWKSet.loader` to ruby-jwt's `jwks:` option. It fetches
the document over HTTPS, caches it, and picks up keys the issuer
rotates in:

```ruby
# Build it once, at boot, and reuse it for every decode.
JWKS = JWT::PQ::JWKSet.loader("https://issuer.example/.well-known/jwks.json")

def verify(token)
  payload, = JWT.decode(token, nil, true, algorithms: %w[ML-DSA-65 EdDSA], jwks: JWKS)
  payload
rescue JWT::PQ::JWKSFetchError, JWT::PQ::KeyError => e
  # JWKS unreachable or malformed: fail as a verification error, not a 500.
  raise JWT::DecodeError, "could not load verification keys: #{e.message}"
end
```

List in `algorithms:` the algorithms you accept, from your own
configuration. ruby-jwt finds the key by the token's `kid` and verifies
the signature with it.

`JWT.decode` raises the loader's own errors as they are: when nothing
usable is cached and the fetch fails, it raises
`JWT::PQ::JWKSFetchError`, or `JWT::PQ::KeyError` for a malformed
document, and neither is a `JWT::DecodeError`. Rescue those two as
above, or a JWKS outage becomes an error in your application rather than
a rejected token. Do not rescue `JWT::PQ::Error` here: it also covers
`JWT::PQ::BackendError` (and `LiboqsError`), which means the ML-DSA
backend cannot run on this host, and turning that into a rejected token
would hide it behind 401s.

The set holds every member of the document that ruby-jwt can use, not
only the ML-DSA ones, so one JWKS can carry classical and ML-DSA keys
during a migration. RSA and EC keys work out of the box; Ed25519 (`OKP`)
keys need the `jwt-eddsa` gem. Members ruby-jwt cannot build (an unknown
`kty` or curve, a malformed classical key) are left out; a malformed
`AKP` member raises `JWT::PQ::KeyError`. Private key members (`priv`,
`d`, …) are dropped, and symmetric (`oct`) members are left out
entirely: a shared secret in a published JWKS would let anyone forge
HMAC tokens. ruby-jwt takes the first member whose `kid` matches, so
give every member its own `kid`.

ruby-jwt compares the token's `kid` with each member's `kid` as written.
`JWKSet#[]` also accepts the RFC 9278 URI form of a thumbprint, but the
loader does not: a token whose `kid` is
`urn:ietf:params:oauth:jwk-thumbprint:sha-256:…` only matches a member
whose `kid` is that same URI. A member without `kid` gets one from
ruby-jwt's `kid_generator`: the RFC 7638 thumbprint for an `AKP` member,
and for an `OKP` member with jwt-eddsa, but for an RSA or EC member
ruby-jwt's default (`:key_digest`), which is not the thumbprint.

Load JWK extensions such as `jwt-eddsa` at boot. A member whose `kty`
no loaded class supports is left out; if an extension is loaded later,
the set is built again on the next decode and picks it up.

Use one `strict:` mode per URL. The loader's lenient and `strict: true`
modes keep separate cache entries, and a forced refresh updates only its
own, while the rate limit is shared per URL. With `loader(url)` and
`loader(url, strict: true)` in one process, a rotated key that one of
them has picked up can take up to `cache_ttl` to reach the other.

**Key rotation.** When a token's `kid` is not in the cached set, ruby-jwt
asks the loader again with `invalidate: true`, and the loader revalidates
the document with a conditional GET even inside `cache_ttl`, so a token
signed with a newly published key verifies at once. That `kid` comes
from a token whose signature has not been checked yet, so these forced
refreshes are rate limited: at most one per URL every
`min_refresh_interval` seconds (default 10), counted from the last
forced refresh of that URL by any loader, or the last fetch of the set
the loader uses. Tokens with unknown `kid`s inside the interval fail
without a request, and other threads get the cached set while a forced
refresh is in flight. This also holds with `cache_ttl: 0`, where every
decode fetches the document once. If a forced refresh fails while the cached set is still
inside `cache_ttl`, the cached set is kept and the error is not
reported (not even to `on_stale`); the token fails with ruby-jwt's
"Could not find public key".

`JWT::PQ::JWKSet.fetch` is the same fetch and cache returning a
`JWT::PQ::JWKSet`, for code that looks keys up itself:

```ruby
jwks = JWT::PQ::JWKSet.fetch("https://issuer.example/.well-known/jwks.json")
key = jwks[key_id] or raise "unknown kid"
```

Both share one process-global cache, keyed by URL (and by `strict`, so a
strict and a lenient caller each keep their own entry; the loader's
`strict: true` means something else, so it keeps its own entry too, and
using `fetch(url, strict: true)` next to `loader(url, strict: true)`
fetches the document twice). Repeated calls inside
the TTL window (default: 300 s) return the cached set without touching
the network. Once the TTL expires, the next call issues a conditional
GET with `If-None-Match`; a `304 Not Modified` refreshes the cache
timestamp without re-parsing. Tune via kwargs, which `loader` and
`fetch` both take (`min_refresh_interval:` is for `loader` only):

```ruby
JWT::PQ::JWKSet.loader(url,
  cache_ttl: 600,           # seconds; default 300
  timeout: 3,               # read timeout; default 5
  open_timeout: 3,          # connect timeout; default 5
  max_body_bytes: 65_536,   # response body cap; default 1 MB
  allow_http: false,        # reject plain http:// (default)
  min_refresh_interval: 10) # seconds between forced refreshes; default 10
```

Defense-in-depth defaults: HTTPS only, redirects rejected, body capped
at 1 MB, 5 s timeouts. Network/HTTP failures raise
`JWT::PQ::JWKSFetchError`; malformed JWKS bodies raise
`JWT::PQ::KeyError`.

#### Riding out a JWKS outage

By default a failed refresh raises, so once the cache expires an
unreachable JWKS endpoint means tokens cannot be verified. To keep
using the last good set for a bounded time instead, opt in with
`stale_if_error:`:

```ruby
JWT::PQ::JWKSet.fetch(url,
  cache_ttl: 300,
  stale_if_error: 3600, # serve the last good set for up to 1 h past the TTL
  on_stale: ->(error, age) { logger.warn("JWKS refresh failed (#{error.message}); keys are #{age}s old") })
```

The stale set is returned when the refresh fails because of the
endpoint or its document: a network error, a timeout, a non-2xx
response, or a body that is not a valid JWKS (including one rejected by
`strict: true`). Local failures, such as running out of file
descriptors, and your own deadline around the call still raise. The
stale set is only served
once a refresh has failed. From then on one refresh is attempted per 30
seconds, and callers that arrive between attempts or while one is in
flight get the stale set without waiting; the first success ends that.
Past `cache_ttl + stale_if_error` the error is raised as before. A
successful response always replaces the cached set, even one that lists
no ML-DSA keys.

`on_stale` is called once per failed refresh attempt, not once per
request answered from the stale set. A failing callback never costs you
the stale set: any exception it raises, a timeout of its own included,
is reported on `$stderr` and otherwise ignored. The price of that rule
is that a timeout raised inside the callback cannot be told apart from
your own deadline. `Timeout.timeout(n) { ... }` around the call still
works, but a deadline given an explicit exception class
(`Timeout.timeout(n, SomeError)`), or one enforced by a Fiber scheduler,
is dropped if it fires while the callback is running. Keep the callback
quick and non-blocking.

> [!NOTE]
> This trades revocation speed for availability: a key the issuer has
> removed stays trusted for up to `cache_ttl + stale_if_error` seconds
> while the endpoint is failing. Keep the window as short as you can.

## Algorithms

| Algorithm | NIST Level | Public Key | Signature | JWT `alg` value |
|-----------|-----------|------------|-----------|-----------------|
| ML-DSA-44 | 2 | 1,312 B | 2,420 B | `ML-DSA-44` |
| ML-DSA-65 | 3 | 1,952 B | 3,309 B | `ML-DSA-65` |
| ML-DSA-87 | 5 | 2,592 B | 4,627 B | `ML-DSA-87` |

## Token size

ML-DSA signatures are much larger than classical ones, and that is the
main operational difference when adopting them. Measured with this gem
for a 118-byte claims set and a 43-character `kid`, in bytes:

| `alg` | Signature (base64url) | Token | `Authorization: Bearer` header line | Hybrid `EdDSA+…` token | Public JWK (JSON) |
|-------|-----------------------|-------|-------------------------------------|------------------------|-------------------|
| EdDSA or ES256 (for comparison) | 86 | 336 | 358 | | |
| RS256, 2048-bit (for comparison) | 342 | 592 | 614 | | |
| ML-DSA-44 | 3,227 | 3,482 | 3,504 | 3,603 | 1,842 |
| ML-DSA-65 | 4,412 | 4,667 | 4,689 | 4,789 | 2,695 |
| ML-DSA-87 | 6,170 | 6,425 | 6,447 | 6,546 | 3,548 |

To estimate your own tokens, take a current token, subtract the length
of its signature (the part after the last dot) and add the Signature
column for your target, plus a few bytes for the longer `alg` value. For
the algorithms in the table this is the difference between the two rows
of the Token column: RS256 with a 2048-bit key to ML-DSA-65 adds 4,075
bytes. Other key sizes and algorithms (RS256 with a 4096-bit key, ES384,
PS256) have different signature lengths, so use the general rule for
those. A hybrid token is about 120 bytes larger than the plain ML-DSA
one. Every byte of claims costs 4/3 bytes after base64url encoding.

Where the token travels decides whether it fits. The headroom figures
below are for plain ML-DSA tokens; subtract about 120 bytes for hybrid.

- **HTTP headers.** Many servers and proxies cap a single header line at
  8,192 bytes by default (nginx's `large_client_header_buffers` is
  `4 8k`). All three parameter sets fit for a small token, but ML-DSA-87
  leaves only about 1,700 bytes on that line, which is roughly 1,300
  bytes of extra claims, so tokens with many claims or scopes can cross
  the limit. Some servers and load balancers instead cap the whole
  header block at a similar size (Tomcat's `maxHttpHeaderSize`, for
  example); there, cookies, `User-Agent` and forwarding headers come out
  of the same budget as the token. Check every hop: load balancer, proxy
  and application server.
- **URLs.** The request line is subject to the same kind of limit, and
  browsers, CDNs and access logs truncate or reject long URLs earlier.
  Do not put ML-DSA tokens in query strings.
- **Cookies.** Browsers cap a cookie's name and value together at about
  4,096 bytes. ML-DSA-65 and ML-DSA-87 tokens do not fit. ML-DSA-44
  leaves about 600 bytes, which is roughly 450 bytes of extra claims
  less the cookie's name, so it only fits with a small claims set. Keep
  the token server-side and put a session identifier in the cookie.
- **JWKS documents.** Each ML-DSA public JWK is 1,842 to 3,548 bytes,
  against under 200 bytes for an Ed25519 one. `JWKSet.fetch` caps the
  response body at 1,048,576 bytes by default, which holds about 295
  ML-DSA-87 keys. If you lower `max_body_bytes`, size it for the keys
  the issuer may publish during a rotation: 65,536 bytes holds 18
  ML-DSA-87 keys.

The steps between parameter sets are large (1,185 bytes from ML-DSA-44
to ML-DSA-65, and 1,758 more to ML-DSA-87), so choosing one is a
trade-off between security level and these transport limits, not only
CPU time. [MIGRATING.md](MIGRATING.md) has a short table of which
parameter set to pick for which requirement.

## Composite ML-DSA details

The composite algorithms provide defense-in-depth: a forger has to break both ML-DSA and the traditional algorithm.

The signature is `ML-DSA signature || traditional signature`. Neither component signs the JWS signing input directly. Both sign a message representative, `"CompositeAlgorithmSignatures2025" || label || 0x00 || PH(signing input)`, where the label names the composite algorithm (for example `COMPSIG-MLDSA65-ECDSA-P256-SHA512`) and `PH` is SHA-256 for `ML-DSA-44-ES256` and SHA-512 for the others. The ML-DSA component also uses the label as its FIPS 204 context string, so it does not verify as a plain `ML-DSA-*` signature. The ECDSA signature is a DER `Ecdsa-Sig-Value`, not the fixed-length `r || s` of `ES256`; jwt-pq rejects any encoding of it that is not strict DER.

The JWK is `kty: "AKP"` with the composite `alg`. `pub` is the ML-DSA public key followed by the traditional one (an uncompressed EC point, or the 32-byte Ed25519 key). `priv` is the 32-byte ML-DSA seed followed by the traditional private key (an `ECPrivateKey` of one fixed form, or the 32-byte Ed25519 key); on import, `pub` must be the key that `priv` derives. A composite key has no PEM form in jwt-pq.

Because `priv` holds the ML-DSA seed, exporting or importing a private composite JWK needs seeded key generation (`JWT::PQ.seed_keygen_available?`, true with the bundled liboqs and on OpenSSL by default). Signing and verifying do not.

### Component keys are not reused

The draft requires both component keys to be generated together and used nowhere else: not on their own, and not in another composite. `CompositeKey.generate` makes both, and a `CompositeKey` does not expose them. Do not build a composite JWK from an ECDSA, Ed25519 or ML-DSA key that is in use elsewhere: the traditional half of a composite signature is a valid `ES256`, `ES384` or `EdDSA` signature over the message representative under that key.

Pin the algorithm on verification, as always: `algorithms: [key.algorithm]`.

### ECDSA and Ed25519 implementations

ECDSA and Ed25519 both use Ruby's `openssl` extension, on both ML-DSA backends; the `ed25519` gem is not used. The traditional private key lives inside OpenSSL, so `CompositeKey#destroy!` drops it and OpenSSL clears it when the object is garbage collected. If Ruby's OpenSSL has no Ed25519, `ML-DSA-44-Ed25519` raises `JWT::PQ::BackendError`.

## Deprecated hybrid mode details

The deprecated hybrid algorithms (`EdDSA+ML-DSA-{44,65,87}`) provide defense-in-depth: if either algorithm is broken, the other still protects the token.

The `alg` header values follow a `ClassicAlg+PQAlg` convention that is specific to jwt-pq: other JWT libraries do not implement it, so hybrid tokens verify only where the verifier supports this format (jwt-pq, or code written against [SPEC.md](SPEC.md)). The IETF's hybrid format ([`draft-ietf-jose-pq-composite-sigs`](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/)) uses different `alg` names and a different construction, and jwt-pq now implements it as `JWT::PQ::CompositeKey`. The `EdDSA+ML-DSA-*` format does not change while it is deprecated, so existing tokens keep verifying with their existing keys, and it will be removed in a later breaking release.

### Do not reuse the component keys

A hybrid signature is `Ed25519 (64 bytes) || ML-DSA`, and both parts sign the same JWS signing input. Each part is therefore also a valid signature under its own component key. A token cut down to one part is still rejected: by jwt-pq, because under `EdDSA+ML-DSA-*` both parts must verify, and by any plain `EdDSA` or `ML-DSA-*` verifier whose allowed algorithms do not include `EdDSA+ML-DSA-*`, because the signed header still says `EdDSA+ML-DSA-*`. It would pass only a verifier that ignores `alg`, or one that accepts `EdDSA+ML-DSA-*` but checks only one part.

The risk is in trusting a component key by itself. A verifier that accepts plain `EdDSA` or `ML-DSA-*` tokens under that key accepts anything an attacker can forge by breaking that one algorithm, which removes the defense-in-depth the hybrid mode is for. So keep the keys for hybrid tokens only:

- Do not publish or trust the Ed25519 or ML-DSA key of a `HybridKey` as a standalone `EdDSA` or `ML-DSA-*` verification key, in a JWKS or anywhere else.
- Generate separate keys if you also issue plain `EdDSA` or `ML-DSA-*` tokens.
- Require a hybrid token for anything that should depend on both signatures. Separate keys stop component-key reuse, but if a plain token grants the same access, an attacker who breaks that one algorithm still gets in.
- Pin the algorithm on verification: `algorithms: [key.hybrid_algorithm]`.

A `HybridKey` has no JWK form and cannot go in a `JWT::PQ::JWKSet`. Distribute hybrid verification keys through your own configuration, not by putting `hybrid_key.ml_dsa_key` in a JWKS: there it exports as a plain `ML-DSA-*` key and consumers will trust it as one.

## Correctness

- **NIST ACVP known-answer tests.** `spec/jwt/pq/kat_spec.rb` runs the full sigVer KAT subset shipped with liboqs against `JWT::PQ::Key#verify` for ML-DSA-44/65/87, covering both positive and negative cases. These vectors are executed in CI on every push. (sigGen KATs are not used because FIPS 204 specifies hedged signing with internal randomness, which makes signature output non-deterministic.)
- **Cross-language interop.** The [`Cross-interop`](https://github.com/marcelopazzo/jwt-pq/actions/workflows/interop.yml) workflow runs on every push to `main`, on every pull request and weekly on `cron`, for ML-DSA-44, ML-DSA-65 and ML-DSA-87. Against the Node.js [`jose`](https://github.com/panva/jose) library it exchanges whole tokens in both directions: a token issued by `JWT.encode` is verified by `jose`, and a token issued by `jose` is verified by `JWT.decode`, each from the other side's public JWK. Both sides must also compute the same RFC 7638 thumbprint, reject a token with a tampered payload, and reject a key of another parameter set. Against [`dilithium-py`](https://pypi.org/project/dilithium-py/) it exchanges raw message signatures in both directions, and checks that an exported JWK's `pub` decodes to a working public key. For the five composite algorithms it does the same whole-token exchange as with `jose` against [`jwx-go/compsig`](https://pkg.go.dev/github.com/jwx-go/compsig/v4), a Go implementation of draft-ietf-jose-pq-composite-sigs revision 07 for `lestrrat-go/jwx`, and each side also imports the other's private JWK, checks that it writes back the same `priv`, and signs with it.
- **RFC 9964 example keys.** `spec/jwt/pq/jwk_spec.rb` imports the three example public keys of RFC 9964 Appendix A.1 and checks that the computed RFC 7638 thumbprint equals the `kid` the RFC publishes for each.

## Performance

`JWT.encode` and `JWT.decode`, measured with `bench/sign_throughput.rb` and `bench/verify_throughput.rb` (and the hybrid variants) using `benchmark-ips`. Hardware: Apple M4 Max, macOS 26, Ruby 4.0.10, the default backend with the bundled liboqs 0.17.0, OpenSSL 4.1.0 for the traditional half of the composite algorithms, single-threaded. Each figure is the mean of two runs, which differed by about 1% or less.

| Algorithm | Sign | Verify |
|---|---|---|
| ML-DSA-44 | 18,564 ops/s (54 µs) | 32,445 ops/s (31 µs) |
| ML-DSA-65 | 12,551 ops/s (80 µs) | 22,332 ops/s (45 µs) |
| ML-DSA-87 | 9,101 ops/s (110 µs) | 14,138 ops/s (71 µs) |
| ML-DSA-44-ES256 | 14,645 ops/s (68 µs) | 14,935 ops/s (67 µs) |
| ML-DSA-65-ES256 | 10,616 ops/s (94 µs) | 12,169 ops/s (82 µs) |
| ML-DSA-65-ES384 | 5,503 ops/s (182 µs) | 3,831 ops/s (261 µs) |
| ML-DSA-87-ES384 | 4,709 ops/s (212 µs) | 3,503 ops/s (285 µs) |
| ML-DSA-44-Ed25519 | 13,875 ops/s (72 µs) | 13,540 ops/s (74 µs) |
| EdDSA+ML-DSA-65 (deprecated) | 10,689 ops/s (94 µs) | 12,005 ops/s (83 µs) |

A composite signature costs its ML-DSA signature plus the traditional one. On this machine P-256 and Ed25519 add about 15 to 20 µs to signing and 35 to 45 µs to verification; P-384 adds about 105 µs to signing and 215 µs to verification, so the `-ES384` algorithms verify more slowly than they sign.

Numbers are illustrative: rerun on your target hardware before capacity planning, with `ALG` set to any algorithm in the table except the deprecated one, for example `ALG=ML-DSA-65-ES256 bundle exec ruby bench/sign_throughput.rb`.

## Backends

`JWT::PQ::Key` keys run on one of two backends. liboqs is the default; OpenSSL is used only when you ask for it
with `JWT_PQ_BACKEND=openssl`. jwt-pq never switches backend on its own. (`OpenSSL::PKey` keys are not jwt-pq's:
ruby-jwt handles them, see [Using both](#using-both).) Keys, signatures, PEMs and JWKs are the
same on both: a key made on one works on the other.

| | `:liboqs` (default, recommended) | `:openssl` |
|---|---|---|
| Used when | `JWT_PQ_BACKEND` is unset, or `liboqs` | `JWT_PQ_BACKEND=openssl` |
| Needs | nothing with a [precompiled gem](#precompiled-gems); otherwise CMake at install, to build the bundled liboqs | Ruby linked against OpenSSL 3.5+, and the `openssl` gem 4.0+ |
| Signing | about 3.5x to 4x faster ([measured](#performance-by-backend)) | |
| Verifying | about 1.7x faster | |
| `destroy!` | zeroes the private key at once | drops the key; OpenSSL clears it when it is garbage-collected |

### Which one to use

- **Your platform has a [precompiled gem](#precompiled-gems):** do nothing. The gem comes with liboqs
  and uses it.
- **You can install CMake:** do nothing. The gem builds liboqs and uses it.
- **You cannot install CMake, and Ruby links OpenSSL 3.5+** (Ubuntu 26.04, Debian 13, RHEL 10.1+,
  Homebrew): set `JWT_PQ_BACKEND=openssl` for the install, which then skips the liboqs build, and at
  runtime:

  ```sh
  JWT_PQ_BACKEND=openssl bundle install
  JWT_PQ_BACKEND=openssl bundle exec ruby app.rb
  ```

  Ruby 4.0 ships the `openssl` gem this needs. On Ruby 3.2 to 3.4, whose `openssl` gem cannot import ML-DSA
  keys, also add a newer one to your Gemfile:

  ```ruby
  gem "openssl", ">= 4.0"
  ```

  jwt-pq then builds nothing and needs no build tools, not even `make`. Other gems can still need a compiler:
  `ffi` on a platform it has no precompiled gem for, the `openssl` gem 4.0 on Ruby 3.2 to 3.4, and the
  `ed25519` gem for the deprecated hybrid mode.

- **OpenSSL older than 3.5** (Ubuntu 24.04, Debian 12), on a platform without a precompiled gem: CMake is
  the only way.

On a platform without a precompiled gem, or with the source gem, an install without CMake and without
`JWT_PQ_BACKEND=openssl` fails and says so.

### Checking and troubleshooting

`JWT::PQ.backend` returns `:liboqs` or `:openssl`.

| `JWT_PQ_BACKEND` | Backend | If it cannot be used |
|---|---|---|
| unset, or `liboqs` | liboqs | raises `JWT::PQ::LiboqsError` |
| `openssl` | OpenSSL | raises `JWT::PQ::BackendError`, saying what is missing |
| anything else | liboqs, with a warning when jwt-pq is required | raises `JWT::PQ::LiboqsError` |

The backend is loaded at the first ML-DSA operation, not when the gem is required, so those errors are
raised there. `LiboqsError` is a `BackendError`, so one `rescue` covers both.

`JWT::PQ.seed_keygen_available?` can be false on either backend: see [Keys from a seed](#keys-from-a-seed).
`JWT::PQ.reset_handles!` is a no-op on OpenSSL. See SECURITY.md for what `destroy!` can wipe on each backend.

### Performance by backend

The same machine and runs as the table in [Performance](#performance), with OpenSSL 4.1.0:

| Algorithm | Sign, liboqs | Sign, OpenSSL | Verify, liboqs | Verify, OpenSSL |
|---|---|---|---|---|
| ML-DSA-44 | 18,564 ops/s | 4,990 ops/s | 32,445 ops/s | 19,197 ops/s |
| ML-DSA-65 | 12,551 ops/s | 3,062 ops/s | 22,332 ops/s | 13,256 ops/s |
| ML-DSA-87 | 9,101 ops/s | 2,602 ops/s | 14,138 ops/s | 8,765 ops/s |

The backend changes only the ML-DSA half of a composite algorithm (its traditional half is OpenSSL on both), so
the composite algorithms differ between backends by the same amounts. Rerun on your hardware with
`JWT_PQ_BACKEND=openssl bundle exec ruby bench/sign_throughput.rb` (and `bench/verify_throughput.rb`); each
prints the backend it measured.

## Specification tracking

jwt-pq targets the published IETF and NIST specs for JOSE/COSE post-quantum signatures:

- [RFC 9964](https://datatracker.ietf.org/doc/rfc9964/) — ML-DSA in JOSE/COSE, including the `AKP` key type *(published May 2026)*
- [RFC 9864](https://datatracker.ietf.org/doc/rfc9864/) — Fully-Specified Algorithms for JOSE and COSE *(published October 2025)*
- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) — ML-DSA itself *(final)*

Signatures, public keys, JWKs (public and private), and thumbprints conform to RFC 9964, and PEMs (public and private) to RFC 9881.

See [SPEC.md](SPEC.md) for the full tracked-specs table, the known divergences, the composite ML-DSA draft revision jwt-pq follows, the deprecated hybrid-mode convention, and the compatibility policy.

## Thread safety

`JWT::PQ::Key`, `JWT::PQ::CompositeKey` and `JWT::PQ::HybridKey` are safe to share across threads for `#sign`, `#verify`, `#destroy!`, and `Key#private_to_pem` (composite and hybrid sign also cover both component signatures atomically). Each instance carries its own mutex that serializes those operations against each other, so a concurrent `#destroy!` waits for any in-flight signing/verification/PEM export to finish before zeroing the private key material. Read-only exporters on immutable state (`#to_pem`, `#public_key`, `#algorithm`, `#jwk_thumbprint`, `#jwk_thumbprint_uri`) do not take the mutex.

The mutex cost is negligible against ML-DSA signing latency: when the mutex was added, single-threaded ML-DSA-65 throughput stayed within run-to-run noise of the pre-mutex baseline (~7300 sigs/s, about 137 µs per signature, on an i9-9880H). Under MRI the GVL already serializes signing within a single process; the mutex exists to guarantee atomicity against `destroy!`, not to extract parallelism.

**Forking.** Keys can be used in forked workers (Puma, Unicorn, Resque, etc.). Only the forking thread survives `fork(2)`, so a thread that was signing in the parent does not exist in the child, and on MRI its lock on the key does not carry over. Call `JWT::PQ.reset_handles!` from your post-fork hook (`on_worker_boot` in Puma, `after_fork` in Unicorn) so each worker allocates its own liboqs handles. `destroy!` wipes a key only in the process that calls it: workers forked earlier keep their own copy, so destroy the key in each process that holds it, or load keys in each worker after the fork.

## Algorithm registration

`require "jwt/pq"` registers `ML-DSA-{44,65,87}`, the five composite algorithms and the deprecated `EdDSA+ML-DSA-{44,65,87}` with ruby-jwt via the **public** `JWT::JWA::SigningAlgorithm.register_algorithm` API — this is not a monkey-patch. The registration is idempotent and coexists with other custom algorithms (e.g. `jwt-eddsa`). Load order between `jwt` and `jwt/pq` does not matter. ruby-jwt 3.5.0 and later register `ML-DSA-*` too; jwt-pq takes those names over and hands `OpenSSL::PKey` keys back to ruby-jwt (see [Using both](#using-both)).

## Security

See [SECURITY.md](SECURITY.md) for the supported-versions policy, vulnerability reporting process, and how upstream liboqs advisories are handled.

## Development

`.tool-versions` pins a Ruby and CMake for development (the newest Ruby the CI matrix tests); the gem
itself supports Ruby 3.2 and later. With [mise](https://mise.jdx.dev) or asdf, `mise install` (or
`asdf install`) provides both; otherwise use any supported Ruby and CMake >= 3.15.

```bash
bundle install            # install dependencies (does not build liboqs in a checkout)
bundle exec rake compile  # build the vendored liboqs (needs cmake and a C compiler)
bundle exec rspec         # run tests
bundle exec rubocop       # lint
```

`bundle exec rake "gem:native[x86_64-linux-gnu]"` packages the library `rake compile` built into the
precompiled gem for that platform, in `pkg/`; it must be run on that platform. The published gems are built
by the `native-gems.yml` workflow (in the manylinux_2_28 image for the glibc ones), which also tests and
installs them, and `rake release` pushes them before the source gem.

See [CLAUDE.md](https://github.com/marcelopazzo/jwt-pq/blob/main/CLAUDE.md) for the other test variants (OpenSSL backend, oldest and newest ruby-jwt).

## License

[MIT](LICENSE)

That covers jwt-pq itself. The [precompiled gems](#precompiled-gems) also contain a built copy of
[liboqs](https://github.com/open-quantum-safe/liboqs), which is under the MIT license, with parts under the
Apache License 2.0, CC0 or other permissive terms. Its license and copyright notices are in the gem, in
`lib/jwt/pq/vendor/licenses/liboqs/`.
