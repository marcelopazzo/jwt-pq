# CLAUDE.md — jwt-pq

Guidance for AI agents working in this repository. Read it before changing
anything. The design itself is described in `README.md`, `SECURITY.md`,
`SPEC.md`, `MIGRATING.md` and `CHANGELOG.md`; this file holds what those do
not: how to work here, and the mistakes already made once.

## What this is

A Ruby gem that adds ML-DSA (FIPS 204) signatures to ruby-jwt, plus an
optional `EdDSA+ML-DSA-*` hybrid. It is a security library published on
RubyGems, so a wrong error class or a lenient parse is a bug, not a detail.

## Commands

```sh
bundle exec rake compile     # build the vendored liboqs (needs cmake + a C compiler; do not set OQS_LIB)
bundle exec rspec            # default backend (liboqs)
bundle exec rubocop
bundle exec yard doc --no-output --fail-on-warning
```

`.tool-versions` pins the development Ruby and CMake. With mise, run
`mise install` once and prefix every command with `mise exec --`; a bare
`bundle` or `ruby` may resolve to the system Ruby (2.6 on macOS), which
cannot install the bundle. To run another supported Ruby, set
`MISE_RUBY_VERSION` (for example `MISE_RUBY_VERSION=3.4.9`). Keep the Ruby
in `.tool-versions` at the newest series in the `ci.yml` matrix.

Run the suite on every variant a change can affect:

| Variant | Command |
|---|---|
| OpenSSL backend | `JWT_PQ_BACKEND=openssl bundle exec rspec` |
| OpenSSL backend on Ruby 3.2 to 3.4 | add `BUNDLE_GEMFILE=gemfiles/openssl.gemfile` (those Rubies ship an `openssl` gem too old to import ML-DSA keys) |
| Oldest ruby-jwt | `BUNDLE_GEMFILE=gemfiles/jwt_3_2.gemfile bundle exec rspec` |
| Newest ruby-jwt | `BUNDLE_GEMFILE=gemfiles/jwt_latest.gemfile bundle exec rspec` |

Specs tagged `:liboqs` or `:openssl` run only on that backend. Anything that
touches JWK sets needs both ruby-jwt variants: `JWT::JWK::Set.new(hash)`
raises on an unsupported member in 3.2 and drops it in 3.3.

## Code map

- `lib/jwt/pq/backend.rb` selects the backend; `ml_dsa.rb` + `liboqs.rb` are
  liboqs through FFI; `openssl_ml_dsa.rb` is OpenSSL 3.5+.
- `key.rb`, `pkcs8.rb` (RFC 9881 PEMs), `jwk.rb` (RFC 9964 codec),
  `jwk_akp.rb` (ruby-jwt's JWK API), `jwk_set.rb`, `jwks_loader.rb` (remote
  JWKS with cache, ETag, stale fallback), `jwks_remote_loader.rb` (the
  `jwks:` callable, `JWKSet.loader`), `hybrid_key.rb`, `algorithms/`.
- `ext/jwt/pq/build.rb` downloads and builds the pinned liboqs, or skips it.
  RubyGems runs it through `ext/jwt/pq/Rakefile` (no make, no mkmf), so
  install options are environment variables or rake `VAR=value` arguments;
  a `--flag` after `gem install jwt-pq --` makes rake fail.
- `.github/workflows`: `ci.yml`, `interop.yml` (Python and Node `jose`),
  `system-libraries.yml`, `liboqs-upstream-check.yml`, `release.yml`, `docs.yml`.

## Invariants

Break one of these only with the maintainer's explicit decision.

- **One backend rule.** liboqs is the default. `JWT_PQ_BACKEND=openssl`
  selects OpenSSL at install and at runtime. The gem never switches backend
  on its own; an unusable backend raises. An unknown value warns and uses
  liboqs. The backend loads at the first ML-DSA operation, not at `require`.
- **A missing backend is never a bad token.** `BackendError` (and its
  subclass `LiboqsError`) must reach the caller. Do not convert it to
  `false`, `JWT::JWKError`, `KeyError` or a verification failure, and do not
  write examples that `rescue JWT::PQ::Error`: that class covers
  `BackendError` too. Rescue the specific errors (`JWKSFetchError`,
  `KeyError`).
- **Remote keys are public keys.** Anything fetched from a URL is imported
  without private members, and symmetric (`oct`) members are dropped. A
  `kid` in a token header is attacker-controlled and unauthenticated: any
  request it can trigger must be rate-limited.
- **Strict parsing.** Unpadded base64url only, exact key sizes, and seed,
  expanded key and public key must belong together (`KeyMismatchError`).
- **Fail closed, and keep the fallbacks reachable.** An error raised outside
  the `rescue` that implements a fallback (for example `stale_if_error`)
  silently disables it. When refactoring shared code, check every existing
  caller: a change for the loader once changed `JWKSet.fetch`'s error from
  `KeyError` to `NoMethodError`.
- **Examples pin `algorithms:`** from configuration, never from the token.
- **Rails features do not belong here.** They go in a separate gem.
- jwt-pq reads and writes its DER and PEM itself (`pkcs8.rb`, `spki.rb`,
  `pem.rb`): do not add a native dependency for it. A C compiler is needed
  for the liboqs build, not on the OpenSSL backend. Hybrid mode needs only
  the `ed25519` gem; `jwt-eddsa` is a test dependency.
- Supported: Ruby 3.2 and later, ruby-jwt 3.2 and later in 3.x (3.0 and
  3.1 have an unpatched HMAC advisory, GHSA-c32j-vqhx-rx3x). The hybrid
  `EdDSA+ML-DSA-*` format is experimental and frozen: it does not change,
  and a standard composite format would be added under its own `alg` names.

## Working rules

- Conventional commits. No `Co-Authored-By` or session trailers. Every
  commit signed: the `main` ruleset rejects a PR with any unsigned commit
  (`git commit-tree` needs `-S`). Check with
  `git log --format='%h %G? %s' origin/main..HEAD`.
- `main` is squash-only and needs green required checks and resolved review
  threads. CI runs only on PRs that target `main`.
- One concern per PR. A small unrelated fix (a comment, a changelog note, a
  doc example elsewhere) gets its own PR; a release PR contains only the
  release.
- Do not merge, tag or publish without the maintainer's explicit word for
  that action. Force-push only a branch you created yourself.
- To correct an issue, edit its body instead of commenting.
- Ruby: double-quoted strings, YARD on public API, `@api private` on the rest.
- Every user-visible change gets a `CHANGELOG.md` entry under `[Unreleased]`
  with its issue number; breaking ones start with `**Breaking:**`.
- A behaviour change updates the documents that describe it in the same PR:
  `README.md`, `SECURITY.md` for anything about trust, secrets or failure
  modes, `MIGRATING.md`, and `SPEC.md` for wire formats and tracked
  specifications.
- PR descriptions say what changed and why, how it was tested (which
  variants, with numbers), and what was left out on purpose. Use
  `Closes #n` only when the issue is fully done, `Part of #n` otherwise.

## Before you say something is done

- **Write the spec that fails without the fix**, and check that it does by
  reverting the fix once.
- **Reproduce before you report.** A review finding read from the code is a
  hypothesis; run it. One confident finding in this repo named the wrong
  call path, and only running it showed the real one.
- **Check claims in docs against the code**, including other gems' code. A
  sentence here once said classical keys never get a thumbprint `kid`;
  jwt-eddsa's OKP keys do.
- **Read `origin/main`, not your checkout**, before describing the state of
  a repository: `git fetch` alone does not update the files you read.
- Review your own diff before pushing, fix what you find, and push once per
  round. Then request a Copilot review and iterate, at most five rounds.
  On cryptographic changes Copilot may end at "Needs a closer look" with no
  open threads: that asks for the maintainer's review, so say what to look at.
- Report what you verified and what you did not, separately.

## Things that have bitten

- `JWT.decode(token, jwk, true, algorithms: [...])` with a JWK object as the
  key fails in ruby-jwt 3.2 and 3.3 even for an RSA JWK, with or without
  `alg`. Test JWK paths through `jwks:` (the token then needs a `kid`).
- Reading `JWT::JWK.classes` resets ruby-jwt's lookup table. To see which
  JWK classes are loaded, walk the descendants of `JWT::JWK::KeyBase`
  (`subclasses` gives only the direct ones).
- `Kernel#warn` is silent under `-W0`. A warning that must be seen is written
  to `$stderr` directly.
- In a workflow `run:` string, ` #` starts a YAML comment. Use a block scalar.
- A container job runs as root over a workspace the runner owns:
  `git config --global --add safe.directory "$GITHUB_WORKSPACE"` before
  anything that calls `git ls-files` (the gemspec does).
- `gemfiles/*.lock` and `Gemfile.lock` are not tracked.
- `gemfiles/jwt_3_2.gemfile` keeps `jwt-eddsa` 1.x on purpose.
- liboqs older than 0.16.0 does not cap ML-DSA's signing loop, so the probe
  signature on imported expanded keys is skipped there.
- The README has benchmark tables from two different machines. Compare
  backends within one table only, and label new numbers with their hardware.
- The gemspec builds its file list from `git ls-files` with an exclusion
  list. A new top-level file that is not for users (like this one) must be
  added to it.

## Releases

1. Substantive changes land first, each in its own PR.
2. Open `chore: release vX.Y.Z` with only: `lib/jwt/pq/version.rb`,
   `CHANGELOG.md` (move `[Unreleased]` under the new heading, add the compare
   links, include relevant dependency bumps), the `SECURITY.md` supported
   versions table and the `SPEC.md` header. Reread the `[Unreleased]` entries
   against the code first.
3. After the maintainer approves the merge, tag `vX.Y.Z` on the merge commit
   and push the tag. `release.yml` publishes to RubyGems after the
   maintainer approves the `rubygems` environment (send the run URL);
   `docs.yml` publishes the YARD reference.
4. When the gem is live, publish the GitHub release (not a draft, marked
   latest) in the "## Highlights … ## Full changelog" format of earlier ones.
5. The documentation site is a separate repository and needs its own update.
