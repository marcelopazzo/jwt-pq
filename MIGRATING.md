# Migrating to post-quantum JWT signatures

This guide is for applications that sign JWTs with RS256, ES256, EdDSA or
another classical algorithm today and want to move to ML-DSA with jwt-pq
without a flag day.

## What this does and does not protect

jwt-pq replaces the **signature** on a JWT. A token signed with ML-DSA
cannot be forged by an attacker who can break RSA or elliptic-curve
signatures.

It does not change anything else:

- **Transport.** Tokens still travel over TLS. Moving TLS to post-quantum
  key exchange is a separate change, made in your web server or load
  balancer.
- **Encryption.** jwt-pq signs; it does not encrypt. Encrypted tokens
  (JWE) are out of scope.
- **Stored secrets.** Keys, passwords and data at rest are unaffected.

Signatures are also less exposed than encryption to "record now, break
later": a forged token is only useful while its signing key is still
trusted. That makes the order of work simple — move long-lived keys and
long-lived tokens first.

## Before you start

**Pick a parameter set.**

| If you… | Use |
|---|---|
| have no specific requirement | `ML-DSA-65` |
| must follow NSA CNSA 2.0 | `ML-DSA-87` |
| are tightly constrained on token size | `ML-DSA-44` |

**Use plain `ML-DSA-*`, not a hybrid, unless you control every
verifier.** `ML-DSA-*` is standardized in
[RFC 9964](https://datatracker.ietf.org/doc/rfc9964/) and verifies with
any conforming library. The composite algorithms (`ML-DSA-65-ES256` and
the others) follow an IETF draft that can still change, so jwt-pq marks
them experimental. The older `EdDSA+ML-DSA-*` mode was specific to jwt-pq
and is removed in 0.13.0: see
[From `EdDSA+ML-DSA-*` to composite ML-DSA](#from-eddsaml-dsa--to-composite-ml-dsa)
and [SPEC.md](https://github.com/marcelopazzo/jwt-pq/blob/main/SPEC.md).

**Check that your tokens still fit.** ML-DSA signatures are large. A
118-byte claims set with a 43-character `kid` produces, per algorithm:

| Algorithm | Token size (bytes) |
|---|---|
| ES256 or EdDSA | 336 |
| RS256 (2048-bit) | 592 |
| ML-DSA-44 | 3,482 |
| ML-DSA-65 | 4,667 |
| ML-DSA-87 | 6,425 |

Things that commonly break:

- **Cookies.** Browsers cap a cookie's name and value together at about
  4,096 bytes. ML-DSA-65 and ML-DSA-87 tokens do not fit, and an
  ML-DSA-44 token fits only with a very small payload. For all three,
  keep the token server-side and put a session identifier in the cookie
  instead.
- **Header limits.** Proxies and application servers cap request header
  size, often at 8,192 bytes per header line. A token in
  `Authorization` plus your other headers has to fit; check every hop.
- **Logs, URLs and caches** that assumed tokens of a few hundred bytes.

The README's
[Token size](https://github.com/marcelopazzo/jwt-pq/blob/main/README.md#token-size)
section has the same measurements with signature, header-line and JWKS entry
sizes.

Signing and verification are also slower than Ed25519 (see the
[performance table](https://github.com/marcelopazzo/jwt-pq/blob/main/README.md#performance)), though still thousands of
operations per second per core.

## The rollout

The rule that keeps this safe: **verifiers learn the new key before any
issuer uses it, and forget the old key only after its last token has
expired.**

### 1. Generate and store the ML-DSA key

```ruby
require "jwt/pq"

key = JWT::PQ::Key.generate(:ml_dsa_65)
private_pem = key.private_to_pem   # store this in your secret manager
```

Load it at boot with `JWT::PQ::Key.from_pem(private_pem)`. The private PEM
is a standard RFC 9881 PKCS#8 document holding the key's 32-byte seed, so
OpenSSL 3.5 and later can read it too. Loading a seed needs seeded key
generation. The liboqs bundled with jwt-pq provides it once its load-time
self-test passes, and so does the OpenSSL backend unless OpenSSL is
configured to refuse seed-only keys; check
`JWT::PQ.seed_keygen_available?`, especially with a system or `OQS_LIB`
liboqs.
If you stored a private PEM with
jwt-pq 0.7 or earlier, it still loads (with a deprecation warning);
re-export it with `private_to_pem` and store the new PEM.

### 2. Publish the public key next to your current one

One JWKS document can carry both. jwt-pq's `kid` is the key's RFC 7638
thumbprint.

```ruby
classical = JWT::JWK.new(rsa_public_key, kid: "rsa-2024")
pq_keys   = JWT::PQ::JWKSet.new([key])

jwks_document = { keys: [classical.export] + pq_keys.export[:keys] }
# serve JSON.generate(jwks_document) at /.well-known/jwks.json
```

`JWKSet#export` emits public keys only by default. Older verifiers ignore
the `AKP` entry they do not understand; check that yours do before going
further.

### 3. Teach every verifier to accept both

Deploy this everywhere tokens are verified **before** changing the
issuer. Each key is verified only under its own algorithm, and the
locally configured classical keys are checked first, so existing tokens
never depend on fetching the JWKS.

Before deploying, look at the tokens you issue today. Keep their `kid`
values exactly as they are in the `CLASSICAL` table. If they carry no
`kid` at all, they must still verify after this change: map them
explicitly to one key and one algorithm, as `CLASSICAL_WITHOUT_KID` does
below, and remove that mapping once those tokens have expired.

```ruby
# Your current keys, under the exact `kid` values your issuer already emits.
CLASSICAL = { "rsa-2024" => { key: rsa_public_key, algorithm: "RS256" } }.freeze

# Only if your issuer signs tokens without a `kid` today; otherwise nil.
CLASSICAL_WITHOUT_KID = { key: rsa_public_key, algorithm: "RS256" }.freeze

def pq_keys
  JWT::PQ::JWKSet.fetch("https://issuer.example/.well-known/jwks.json")
end

def verify(token)
  _payload, header = JWT.decode(token, nil, false) # unverified: only `kid` is read
  kid = header["kid"]

  classical = kid ? CLASSICAL[kid] : CLASSICAL_WITHOUT_KID

  if classical
    JWT.decode(token, classical[:key], true, algorithms: [classical[:algorithm]])
  elsif kid && (pq_key = pq_keys[kid])
    JWT.decode(token, pq_key, true, algorithms: [pq_key.algorithm])
  else
    raise JWT::DecodeError, "unknown kid"
  end
rescue JWT::PQ::JWKSFetchError, JWT::PQ::KeyError => e
  # JWKS unreachable or malformed: fail as a verification error, not a 500.
  raise JWT::DecodeError, "could not load verification keys: #{e.message}"
end
```

Rescue only those two. `JWT::PQ::Error` would also catch
`JWT::PQ::BackendError` (and `LiboqsError`), raised when the ML-DSA
backend cannot run on the host, and turn it into rejected tokens instead
of a visible error.

> [!WARNING]
> Never pass the token's own `alg` to `algorithms:`. The header is
> attacker-controlled until the signature is verified; a token that claims
> `"alg": "none"` would be accepted. Take the algorithm from the key you
> resolved, as above.

`JWKSet.fetch` caches for five minutes by default and skips the classical
entries in a mixed JWKS. Call it per request, as above, rather than once
at boot: it returns the cached set, and a rotated key is picked up when
the cache expires. By default it does not serve a stale set when a
refresh fails, so an unreachable JWKS endpoint means ML-DSA tokens are
rejected until it recovers. If that trade-off is wrong for you, pass
`stale_if_error:` to keep using the last good set for a bounded time
(see "Riding out a JWKS outage" in the
[README](https://github.com/marcelopazzo/jwt-pq/blob/main/README.md#riding-out-a-jwks-outage)).

If your verifiers already take every key, classical ones included, from
the issuer's JWKS, `JWT::PQ::JWKSet.loader` does the lookup above for
you: pass it to ruby-jwt's `jwks:` option with the algorithms you
accept, and a newly published key is picked up as soon as a token names
it, unless the JWKS was fetched less than ten seconds before
(`min_refresh_interval:`; see "Fetching a remote JWKS" in the
[README](https://github.com/marcelopazzo/jwt-pq/blob/main/README.md#fetching-a-remote-jwks)).

```ruby
JWKS = JWT::PQ::JWKSet.loader("https://issuer.example/.well-known/jwks.json")

def verify(token)
  payload, = JWT.decode(token, nil, true, algorithms: %w[RS256 ML-DSA-65], jwks: JWKS)
  payload
rescue JWT::PQ::JWKSFetchError, JWT::PQ::KeyError => e
  # JWKS unreachable or malformed: fail as a verification error, not a 500.
  raise JWT::DecodeError, "could not load verification keys: #{e.message}"
end
```

Keep the `rescue`: when the JWKS cannot be fetched, `JWT.decode` raises
`JWT::PQ::JWKSFetchError` (or `JWT::PQ::KeyError` for a malformed
document), which is not a `JWT::DecodeError`. Rescue those two only, not
`JWT::PQ::Error`, which also covers `JWT::PQ::BackendError`: a backend
that cannot run on the host should surface as an error, not as rejected
tokens.

Unlike `pq_keys[kid]` above, the loader matches a token's `kid` against
each member's `kid` exactly as written: a token whose `kid` is the RFC
9278 URI form of the thumbprint (`key.jwk_thumbprint_uri`) only verifies
if the JWKS member's `kid` is that URI too. Tokens without a `kid` do
not work this way either: ruby-jwt needs the `kid` to pick the key.

### 4. Switch the issuer

```ruby
token = JWT.encode(payload, key, key.algorithm, { kid: key.jwk_thumbprint })
```

Pass `key.algorithm` so the `alg` always matches the key's parameter set,
and always set `kid`; it is how verifiers find the key. If you can, switch a
small share of traffic first and watch for verification failures and
oversized-header errors (HTTP 400, 413 or 431).

### 5. Retire the classical key

Wait at least as long as your longest-lived classical token, including
refresh tokens. Then remove the classical branch from your verifiers and
the classical key from the JWKS. Until you do this, the classical
algorithm is still a way in: a forged RS256 token is accepted for as long
as verifiers trust the RSA key.

## From `EdDSA+ML-DSA-*` to composite ML-DSA

jwt-pq 0.13.0 removes its own hybrid format, `EdDSA+ML-DSA-*`
(`JWT::PQ::HybridKey`), deprecated in 0.12.0 in favor of the composite
algorithms of `draft-ietf-jose-pq-composite-sigs`
(`JWT::PQ::CompositeKey`). From 0.13.0 on, hybrid tokens no longer
verify. 0.12.x has both formats, so do the steps below on 0.12.x, and
upgrade to 0.13.0 only when they are finished.

There is no conversion: the two formats sign different bytes, so a
token cannot be re-labelled, and a composite key's components must be
new keys that are used nowhere else. Move the same way as from a
classical algorithm, with both accepted for a while:

| You use | Closest composite | What changes |
|---|---|---|
| `EdDSA+ML-DSA-44` | `ML-DSA-44-Ed25519` | Same two algorithms |
| `EdDSA+ML-DSA-65` | `ML-DSA-65-ES256` or `ML-DSA-65-ES384` | ECDSA in place of Ed25519 |
| `EdDSA+ML-DSA-87` | `ML-DSA-87-ES384` | ECDSA in place of Ed25519 |

The draft pairs Ed25519 only with ML-DSA-44. If you need Ed25519 with a
higher parameter set, there is no composite for it; consider plain
`ML-DSA-65` or `ML-DSA-87`.

1. Generate a composite key and store its private JWK where you store
   secrets:

   ```ruby
   key = JWT::PQ::CompositeKey.generate("ML-DSA-65-ES256")
   private_jwk = JWT::PQ::JWK.new(key).export(include_private: true)
   ```

2. Give every verifier the public key. Unlike a `HybridKey`, it has a
   JWK form and can go in your JWKS (`JWT::PQ::JWK.new(key).export`).
3. Make verifiers accept both, pinned from configuration, with the key
   chosen by the token's `kid` or tried in turn:

   ```ruby
   JWT.decode(token, composite_key, true, algorithms: ["ML-DSA-65-ES256"])
   JWT.decode(token, hybrid_key, true, algorithms: ["EdDSA+ML-DSA-65"])
   ```

4. Switch the issuer to the composite key, wait for the last hybrid
   token to expire, then remove the `HybridKey` and its algorithm.
5. Upgrade to 0.13.0 or later. Drop the `ed25519` gem from your Gemfile
   if nothing else uses it.

While hybrid tokens are still accepted, keep following the
[key-reuse rules of 0.12.0](https://github.com/marcelopazzo/jwt-pq/blob/v0.12.0/README.md#do-not-reuse-the-component-keys):
do not trust the Ed25519 or ML-DSA key of a `HybridKey` on its own for
plain `EdDSA` or `ML-DSA-*` tokens.

The composite header has no `pq_alg` member, and the signature is the
ML-DSA signature first, then the traditional one.

Because the draft can still change, a later jwt-pq release may move to
a revision whose tokens are not compatible with this one. Keep
composite tokens short-lived and upgrade issuers and verifiers together
(see SPEC.md, compatibility policy).

## Rolling back

Until step 5 everything is reversible: point the issuer back at the
classical key and verifiers keep working, because they still accept both.
After step 5, rolling back means re-publishing the classical key and
redeploying verifiers first.

## Checklist

- [ ] Parameter set chosen; tokens fit in every cookie, header limit and
      store they pass through
- [ ] ML-DSA private key generated and stored as a secret
- [ ] Public key published in the JWKS alongside the classical key
- [ ] Every verifier accepts both, with `algorithms:` pinned per key
- [ ] Issuer switched, with `kid` set on every token
- [ ] Classical key removed after the longest token lifetime has passed
