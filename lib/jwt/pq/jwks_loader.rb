# frozen_string_literal: true

require "net/http"
require "openssl"
require "resolv"
require "uri"
require "zlib"

module JWT
  module PQ
    class JWKSet
      # HTTP-backed JWKS loader with TTL cache and ETag revalidation.
      #
      # Fetches a remote JWKS document (e.g. `/.well-known/jwks.json`),
      # parses it via {JWT::PQ::JWKSet.import}, and caches the result
      # per URL and `strict` value. Subsequent calls inside the TTL window return the cached
      # set without touching the network. Once the TTL expires, an
      # `If-None-Match` conditional GET is issued using the stored
      # `ETag`; a `304 Not Modified` response refreshes the cache
      # timestamp without re-parsing.
      #
      # Prefer the {JWT::PQ::JWKSet.fetch} shortcut over instantiating
      # this class directly — it uses a process-global loader so the
      # cache is shared across callers.
      #
      # Defense-in-depth defaults:
      #
      # - HTTPS only (pass `allow_http: true` to override for development).
      # - Redirects are rejected; update the URL to the canonical location.
      # - Response body is capped at 1 MB (`max_body_bytes`); an ML-DSA
      #   public JWK is about 1.8–3.5 KB of JSON, so 1 MB already allows
      #   roughly 295 ML-DSA-87 keys.
      # - Read/open timeouts default to 5 seconds.
      # - Members are imported as public keys: a `priv` in the document is
      #   ignored, so a private key from the remote party is never
      #   imported or signed with.
      # - Failures raise {JWKSFetchError}; parse errors on the fetched body
      #   surface as {KeyError} from {JWKSet.import}.
      # - A failed refresh does not fall back to the expired set unless
      #   the caller opts in with `stale_if_error:` (see {#fetch}).
      #
      # {JWKSet.loader} serves the same cache to ruby-jwt's `jwks:`
      # option.
      #
      # @example Verify tokens against a remote JWKS
      #   JWKS = JWT::PQ::JWKSet.loader("https://issuer.example/.well-known/jwks.json")
      #   payload, = JWT.decode(token, nil, true, algorithms: %w[ML-DSA-65], jwks: JWKS)
      class Loader # rubocop:disable Metrics/ClassLength
        DEFAULT_CACHE_TTL = 300
        DEFAULT_TIMEOUT = 5
        DEFAULT_OPEN_TIMEOUT = 5
        DEFAULT_MAX_BODY_BYTES = 1_048_576

        # Minimum seconds between refresh attempts once a refresh has
        # failed and the expired set is being served under
        # `stale_if_error:`. Keeps an outage from costing every request a
        # full timeout.
        STALE_RETRY_INTERVAL = 30

        # Connection-level failures. Deliberately not all of
        # SystemCallError: running out of file descriptors or memory is a
        # local problem and should surface as itself.
        CONNECTION_ERRORS = [
          Errno::ECONNREFUSED, Errno::ECONNRESET, Errno::ECONNABORTED, Errno::EPIPE,
          Errno::EHOSTUNREACH, Errno::EHOSTDOWN,
          Errno::ENETUNREACH, Errno::ENETDOWN, Errno::EADDRNOTAVAIL
        ].freeze
        private_constant :CONNECTION_ERRORS

        NET_TIMEOUTS = [
          Net::OpenTimeout, Net::ReadTimeout, Net::WriteTimeout, Resolv::ResolvTimeout,
          Errno::ETIMEDOUT, IO::TimeoutError
        ].freeze
        private_constant :NET_TIMEOUTS

        DEFAULT_MUTEX = Mutex.new
        private_constant :DEFAULT_MUTEX

        # Default for `min_refresh_interval:` of {JWKSet.loader}: the
        # fewest seconds between two forced refreshes of one URL.
        DEFAULT_MIN_REFRESH_INTERVAL = 10

        # Members of a remote JWK that hold private key material
        # (RFC 7518 §6.2.2, §6.3.2; RFC 8037 §2; RFC 9964 `priv`). They
        # are removed before a member is kept or handed to ruby-jwt, so a
        # key from the remote party is only ever a verification key.
        PRIVATE_MEMBERS = %w[d p q dp dq qi oth priv].freeze
        private_constant :PRIVATE_MEMBERS

        # `attempted_at` is nil while the endpoint is healthy. It is set
        # when a refresh fails and the stale set is served, moved forward
        # by each later attempt, and cleared when a refresh succeeds.
        # `jwk_build` holds the document's members as ruby-jwt JWKs, for
        # {JWKSet.loader} (see JwkBuild).
        CacheEntry = Struct.new(:jwks, :etag, :fetched_at, :attempted_at, :jwk_build)
        private_constant :CacheEntry

        # The ruby-jwt JWKs of one document. `sources` are the document's
        # members with private material removed (see #public_members),
        # `keys` the JWKs built from them and `extensions` the ruby-jwt
        # JWK classes loaded when they were built. A refresh made by
        # {#jwk_keys} builds them with the JWKSet, so a document whose
        # members break the build counts as a failed refresh; after a
        # refresh made by {#fetch} they are built on the first
        # {#jwk_keys} call. When a JWK extension such as jwt-eddsa is
        # loaded later, they are built again on the next call, so members
        # it supports are no longer left out. Entries renewed by a 304
        # share this object.
        JwkBuild = Struct.new(:sources, :keys, :extensions)
        private_constant :JwkBuild

        # @return [Loader] a process-global loader whose cache is shared
        #   across all {JWKSet.fetch} callers.
        def self.default
          DEFAULT_MUTEX.synchronize { @default ||= new }
        end

        # Reset the process-global loader — mainly for tests.
        # @api private
        def self.reset_default!
          DEFAULT_MUTEX.synchronize { @default = nil }
        end

        def initialize
          @cache = {}
          @forced_at = {}
          @mutex = Mutex.new
        end

        # Fetch the JWKS at `url`, honouring the cache if the entry is
        # still fresh.
        #
        # **URL provenance.** The URL is used verbatim: `Loader#fetch`
        # does not resolve DNS, inspect the target IP, or block private,
        # link-local, or cloud-metadata addresses. Callers are responsible
        # for ensuring the URL comes from a trusted source (e.g. a pinned
        # issuer configuration, not untrusted user input) to avoid SSRF.
        #
        # @param url [String] the absolute URL of the JWKS document.
        # @param cache_ttl [Integer] seconds the cached set is considered
        #   fresh. Default: 300.
        # @param timeout [Integer] read timeout in seconds. Default: 5.
        # @param open_timeout [Integer] connect timeout in seconds. Default: 5.
        # @param max_body_bytes [Integer] cap on response body size.
        #   Default: 1 MB.
        # @param allow_http [Boolean] allow plain `http://` URLs. Default:
        #   false (strongly recommended for production).
        # @param strict [Boolean] forwarded to {JWKSet.import}: if true,
        #   members with unknown `kty`/`alg` raise instead of being
        #   skipped. Default: false.
        # @param stale_if_error [Numeric] seconds past `cache_ttl` during
        #   which the last good set is returned if the refresh fails
        #   (network error, timeout, non-2xx response, redirect, oversized
        #   or malformed body, or a body rejected by `strict: true`).
        #   Default: 0, which raises on a failed refresh. A 2xx response
        #   with a valid JWKS always replaces the cached set, even if it
        #   lists no ML-DSA keys.
        #
        #   The stale set is only ever served after a refresh has failed.
        #   From then on one refresh is attempted per
        #   {STALE_RETRY_INTERVAL} seconds, and callers that pass a stale
        #   window and arrive between attempts, or while one is in
        #   flight, get the stale set without a request of their own.
        #   The first success ends that. This state is kept per URL and
        #   `strict` value, so calls that differ only in `timeout:` or
        #   `max_body_bytes:` share it. A request that is still open
        #   after the interval does not hold back the next attempt, so
        #   keep the timeouts below it.
        #
        #   **Security trade-off.** A key the issuer has removed from its
        #   JWKS stays trusted for up to `cache_ttl + stale_if_error`
        #   seconds if the endpoint is failing. Keep the window as short
        #   as your availability needs allow. Ages are counted in whole
        #   seconds, so the limit can be overshot by up to a second and a
        #   fractional value is rounded accordingly. They are measured on the
        #   monotonic clock, which on some systems does not advance while
        #   the host is suspended, so suspended time may not count.
        # @param on_stale [#call, nil] called as `on_stale.call(error, age)`
        #   each time a refresh fails and the stale set is returned
        #   instead; `age` is the seconds since the set was last fetched
        #   or revalidated. It fires once per failed refresh attempt, not
        #   once per call that was answered from the stale set, so use it
        #   to log or alert rather than to count stale responses. It runs
        #   inside the call to `fetch`, so it must not block: besides
        #   delaying the caller, a deadline that fires inside it can be
        #   mistaken for a failure of the callback and dropped. It has no
        #   effect unless `stale_if_error` is positive. An exception
        #   raised by the callback (any `StandardError`, including a
        #   timeout of its own) is reported on `$stderr` and otherwise
        #   ignored, so that a failing logger or metrics client cannot
        #   turn the fallback into an error. Default: nil.
        # @return [JWKSet] the parsed set of verification keys.
        # @raise [JWKSFetchError] on network error, timeout, non-2xx
        #   response, oversized body, redirect, or non-HTTPS URL.
        # @raise [KeyError] if the fetched body is not a valid JWKS.
        # @raise [ArgumentError] if `cache_ttl` is not a number,
        #   `stale_if_error` is not a non-negative finite number, or
        #   `on_stale` does not respond to `call`.
        def fetch(url, # rubocop:disable Metrics/ParameterLists
                  cache_ttl: DEFAULT_CACHE_TTL,
                  timeout: DEFAULT_TIMEOUT,
                  open_timeout: DEFAULT_OPEN_TIMEOUT,
                  max_body_bytes: DEFAULT_MAX_BODY_BYTES,
                  allow_http: false,
                  strict: false,
                  stale_if_error: 0,
                  on_stale: nil)
          fetch_entry(url, strict ? true : false, nil, false,
                      cache_ttl: cache_ttl, timeout: timeout, open_timeout: open_timeout,
                      max_body_bytes: max_body_bytes, allow_http: allow_http,
                      stale_if_error: stale_if_error, on_stale: on_stale).jwks
        end

        # The members of the JWKS at `url` as ruby-jwt JWKs, for
        # {JWKSet.loader}. Takes the options of {#fetch}, except that
        # `strict:` applies to `AKP` members only (an `AKP` member with an
        # unsupported `alg` raises; other members are left to ruby-jwt),
        # so it keeps a cache entry of its own.
        #
        # With `invalidate: true` a cached set that is still fresh is
        # revalidated anyway, unless the URL was fetched or forced less
        # than `min_refresh_interval` seconds ago. See {JWKSet.loader}.
        #
        # @api private
        # @return [Array<JWT::JWK::KeyBase>] a frozen Array of JWKs,
        #   shared by every caller until the document changes.
        def jwk_keys(url, invalidate: false, min_refresh_interval: DEFAULT_MIN_REFRESH_INTERVAL, strict: false, **options)
          check_interval!(min_refresh_interval)

          entry = fetch_entry(url, strict ? :akp : false, invalidate ? min_refresh_interval : nil, true,
                              **fetch_defaults(options))
          current_jwk_keys(entry.jwk_build)
        end

        # Check options as {#jwk_keys} would, without a request.
        #
        # @api private
        # @return [void]
        # @raise [JWKSFetchError, ArgumentError] as {#fetch} would.
        def check_options!(url, min_refresh_interval: DEFAULT_MIN_REFRESH_INTERVAL, **options)
          check_interval!(min_refresh_interval)

          options = fetch_defaults(options.except(:strict))
          stale_deadline(options[:cache_ttl], options[:stale_if_error], options[:on_stale])
          check_limits!(options)
          validate_uri!(url, allow_http: options[:allow_http])
          nil
        end

        # Drop all cached entries.
        # @return [void]
        def clear
          @mutex.synchronize do
            @cache.clear
            @forced_at.clear
          end
        end

        # @api private
        def cached?(url)
          @mutex.synchronize { @cache.each_key.any? { |cached_url, _strict| cached_url == url } }
        end

        private

        FETCH_OPTIONS = %i[cache_ttl timeout open_timeout max_body_bytes allow_http stale_if_error on_stale].freeze
        private_constant :FETCH_OPTIONS

        # The options of {#fetch}, defaults filled in; an unknown one
        # raises ArgumentError as it would from {#fetch}.
        def fetch_defaults(options)
          unknown = options.keys - FETCH_OPTIONS
          raise ArgumentError, "unknown keyword#{"s" if unknown.size > 1}: #{unknown.map(&:inspect).join(", ")}" if unknown.any?

          { cache_ttl: DEFAULT_CACHE_TTL, timeout: DEFAULT_TIMEOUT, open_timeout: DEFAULT_OPEN_TIMEOUT,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES, allow_http: false, stale_if_error: 0, on_stale: nil }.merge(options)
        end

        # The cache entry for `url`, fetched or revalidated as needed.
        # `mode` is the import mode, and part of the cache key: false
        # (lenient), true (`strict:` of {#fetch}) or :akp (`strict:` of
        # {#jwk_keys}). `force_interval` is nil, or the
        # `min_refresh_interval` of a forced refresh. `build` is true for
        # {#jwk_keys}, which builds the ruby-jwt JWKs as part of a refresh
        # it makes; {#fetch} leaves them to the first {#jwk_keys} call.
        def fetch_entry(url, mode, force_interval, build, cache_ttl:, timeout:, open_timeout:, max_body_bytes:, # rubocop:disable Metrics/ParameterLists
                        allow_http:, stale_if_error:, on_stale:)
          stale_until = stale_deadline(cache_ttl, stale_if_error, on_stale)
          uri = validate_uri!(url, allow_http: allow_http)
          # The URL is copied and frozen so that a caller mutating its
          # string later cannot corrupt the cache key.
          key = [-url.to_s, mode]

          entry, state = lookup(key, cache_ttl, stale_until, force_interval)
          return entry unless %i[refresh forced].include?(state)

          begin
            refresh(key, uri, entry, cache_ttl, [timeout, open_timeout, max_body_bytes], build)
          rescue JWKSFetchError, KeyError => e
            # Only failures of the endpoint or its document fall back.
            # Anything else (a broken liboqs, the caller's own deadline)
            # propagates. A forced refresh that fails keeps a set that is
            # still fresh, without a report: it was not due.
            (state == :forced && fresh_entry(key, cache_ttl)) ||
              stale_fallback(key, entry, [cache_ttl, stale_until], e, on_stale) or raise
          end
        end

        def validate_uri!(url, allow_http:)
          uri = URI.parse(url)
          raise JWKSFetchError, "Invalid URL: #{url.inspect} (expected http/https)" unless uri.is_a?(URI::HTTP)
          raise JWKSFetchError, "Invalid URL: #{url.inspect} (no host)" if uri.host.nil? || uri.host.empty?

          if uri.scheme == "http" && !allow_http
            raise JWKSFetchError,
                  "Refusing non-HTTPS URL #{url.inspect} (pass allow_http: true to override)"
          end
          uri
        rescue URI::InvalidURIError => e
          raise JWKSFetchError, "Invalid URL: #{e.message}"
        end

        # Decide, in one step under the mutex, what to do for `key`
        # (the URL and the `strict` flag, so that a set imported
        # leniently is never handed to a strict caller). Returns the
        # cached entry, if any, and one of:
        #
        # - `:fresh`: inside `cache_ttl`; use it.
        # - `:stale`: expired, the caller accepts a stale set, an earlier
        #   refresh failed, and the last attempt started less than
        #   STALE_RETRY_INTERVAL seconds ago; use it.
        # - `:refresh`: fetch. While the endpoint is healthy every caller
        #   gets this, exactly as without `stale_if_error:`. After a
        #   failure, the caller whose turn it is to retry moves the
        #   attempt mark forward, so the others get `:stale` meanwhile.
        #   The mark is a timestamp that simply ages out: nothing has to
        #   release it, so a retry that is interrupted, a thread that
        #   dies or a process forked mid-request cannot leave the entry
        #   stuck, and still counts as that interval's attempt.
        # - `:forced`: inside `cache_ttl`, but the caller forces a
        #   refresh and one is due; fetch. The URL's forced mark moves
        #   forward first, so callers that arrive meanwhile get `:fresh`
        #   without waiting, the same way as the attempt mark above.
        #
        # A forced call also gets `:fresh` for an entry fetched less than
        # `force_interval` ago even if it is past `cache_ttl`: with a
        # TTL of zero or less, the call that fetched it a moment before
        # must not be followed by a second request. An entry expired for
        # longer takes the usual path even when forced: the call that
        # found it expired has already refreshed it.
        def lookup(key, cache_ttl, stale_until, force_interval = nil)
          @mutex.synchronize do
            entry = @cache[key]
            next [nil, :refresh] unless entry

            next fresh_or_forced(key, entry, force_interval) if usable?(entry, cache_ttl, force_interval)
            next [entry, :refresh] unless entry.attempted_at && within_stale_window?(entry, stale_until)
            next [entry, :stale] if recently_attempted?(entry)

            entry.attempted_at = now
            [entry, :refresh]
          end
        end

        # Inside `cache_ttl`, or, for a forced call, fetched less than
        # `force_interval` ago (see #lookup).
        def usable?(entry, cache_ttl, force_interval)
          age = now - entry.fetched_at
          age < cache_ttl || (!force_interval.nil? && age < force_interval)
        end

        # Inside the mutex. A forced refresh is due once this entry has
        # not been fetched, revalidated or attempted, and the URL not
        # forced in any import mode, for `force_interval` seconds. The
        # forced mark is per URL, which keeps forged `kid`s to one
        # request per interval across modes; ordinary fetches in another
        # mode do not count, since they do not refresh this entry.
        def fresh_or_forced(key, entry, force_interval)
          return [entry, :fresh] unless force_interval

          url = key.first
          last = [entry.fetched_at, entry.attempted_at, @forced_at[url]].compact.max
          return [entry, :fresh] if (now - last) < force_interval

          @forced_at[url] = now
          [entry, :forced]
        end

        # The cached entry for `key` if it is inside `cache_ttl`, else nil.
        def fresh_entry(key, cache_ttl)
          @mutex.synchronize do
            current = @cache[key]
            current if current && (now - current.fetched_at) < cache_ttl
          end
        end

        def recently_attempted?(entry)
          entry.attempted_at && (now - entry.attempted_at) < STALE_RETRY_INTERVAL
        end

        def within_stale_window?(entry, stale_until)
          !stale_until.nil? && (now - entry.fetched_at) < stale_until
        end

        # `limits` is `[timeout, open_timeout, max_body_bytes]`.
        def refresh(key, uri, existing, cache_ttl, limits, build) # rubocop:disable Metrics/ParameterLists
          result = do_http_get(uri, existing&.etag, *limits)

          if result[:not_modified]
            # Only a request that sent If-None-Match may be answered with 304.
            raise JWKSFetchError, "Unexpected 304 Not Modified for an unconditional request to #{uri}" unless existing&.etag

            revalidated(key, existing, cache_ttl) ||
              refresh(key, uri, nil, cache_ttl, limits, build)
          else
            jwks, jwk_build = import_document(result[:body], key.last, build)
            entry = CacheEntry.new(jwks, result[:etag], now, nil, jwk_build)
            @mutex.synchronize { @cache[key] = entry }
            entry
          end
        end

        # Parse a fetched body into the JWKSet and a JwkBuild, whose JWKs
        # are built now if `build` is true. A remote JWKS holds public
        # keys: any priv is ignored.
        def import_document(body, mode, build)
          document = begin
            ::JSON.parse(body)
          rescue ::JSON::ParserError => e
            raise KeyError, "Invalid JSON for JWKS: #{e.message}"
          end
          # Checked here: JWKSet.import would parse a String again.
          raise KeyError, "Expected Hash for JWKS body, got #{document.class}" unless document.is_a?(Hash)

          jwks = JWKSet.import(document, strict: mode == true, public_only: true)
          # JWKSet.import has checked that `keys` is an Array.
          members = document["keys"]
          members.each { |member| reject_unsupported_akp!(member) } if mode == :akp
          jwk_build = JwkBuild.new(public_members(members).freeze)
          current_jwk_keys(jwk_build) if build
          [jwks, jwk_build]
        end

        def build_jwks(members)
          members.filter_map { |member| build_jwk(member) }.freeze
        end

        # The ruby-jwt JWK classes loaded, in a stable order: every
        # descendant of KeyBase, since an extension may subclass another
        # JWK class. Read from the class tree: JWT::JWK.classes would
        # reset ruby-jwt's lookup table.
        def jwk_extensions
          descendants = []
          pending = [::JWT::JWK::KeyBase]
          while (klass = pending.pop)
            klass.subclasses.each do |subclass|
              descendants << subclass
              pending << subclass
            end
          end
          descendants.sort_by(&:object_id)
        end

        # The JWKs of `build`, built on first use and again if the JWK
        # classes loaded have changed since. The classes are read before
        # building, so one loaded during a build triggers another. A race
        # builds twice and keeps either result.
        def current_jwk_keys(build)
          extensions = jwk_extensions
          return build.keys if build.keys && build.extensions == extensions

          keys = build_jwks(build.sources)
          @mutex.synchronize do
            build.keys = keys
            build.extensions = extensions
          end
          keys
        end

        # The members to build JWKs from: private members and
        # `kid_generator` (a Ruby option ruby-jwt also reads from a JWK
        # hash) are removed, and objects other than JWKs and symmetric
        # (`oct`) members are left out (a symmetric secret in a published
        # document is never a verification key, and would let anyone who
        # reads it forge an HMAC token).
        def public_members(members)
          members.filter_map do |member|
            member.except(*PRIVATE_MEMBERS, "kid_generator").freeze if member.is_a?(Hash) && member["kty"] != "oct"
          end
        end

        # In :akp mode an AKP member jwt-pq cannot import raises, as
        # under `strict: true`; JWK.import gives the same error.
        def reject_unsupported_akp!(member)
          return unless member.is_a?(Hash) && member["kty"] == JWK::KTY && !JWK.recognized?(member)

          JWK.import(member)
        end

        # A member from {#public_members} as a ruby-jwt JWK, or nil when
        # it is left out:
        #
        # - `AKP` with an `alg` jwt-pq does not support (in :akp mode
        #   that has raised already);
        # - any other member ruby-jwt cannot build, or builds but cannot
        #   turn into a key: unknown `kty`, unknown curve, bad encoding.
        #   A broken classical key must not stop ML-DSA verification.
        #
        # `AKP` members were checked by JWKSet.import, so they are built
        # as they are; their key is made on first use. One that ruby-jwt
        # still rejects fails the refresh as a malformed document would.
        def build_jwk(member)
          return classical_jwk(member) unless member["kty"] == JWK::KTY
          return nil unless JWK.recognized?(member)

          begin
            ::JWT::JWK.new(member)
          rescue *MEMBER_ERRORS => e
            raise KeyError, "Invalid AKP member in JWKS: #{e.message}"
          end
        end

        # What ruby-jwt and the libraries under it raise for a member
        # they do not support or cannot decode: a missing or mistyped
        # field surfaces as NoMethodError or TypeError. A caller's
        # deadline (Timeout::Error) or a local failure is not in the
        # list, so it propagates.
        MEMBER_ERRORS = [::JWT::DecodeError, ArgumentError, TypeError, NoMethodError, OpenSSL::OpenSSLError].freeze
        private_constant :MEMBER_ERRORS

        def classical_jwk(member)
          jwk = ::JWT::JWK.new(member)
          # Build the key now: a member that cannot become one is left
          # out here instead of failing every token that names its kid.
          jwk.verify_key
          jwk
        rescue *MEMBER_ERRORS
          nil
        end

        # The entry to use after a 304, or nil if the document has to
        # be fetched again in full. The 304 vouches only for the entry
        # whose ETag was sent. If another caller replaced that entry
        # while the request was open, the replacement is used when it is
        # still inside this caller's `cache_ttl`; an entry that is
        # expired, or was dropped by {#clear}, is not. In that rare case
        # one call makes two requests, so it can wait for the configured
        # timeouts twice.
        def revalidated(key, existing, cache_ttl)
          @mutex.synchronize do
            current = @cache[key]
            next nil unless current
            next ((now - current.fetched_at) < cache_ttl ? current : nil) unless same_document?(current, existing)

            # Store a new entry rather than updating this one in place:
            # a refresh of the old entry that is still in flight and then
            # fails must see that the entry was replaced by a success,
            # and not mark it as failing.
            @cache[key] = CacheEntry.new(existing.jwks, existing.etag, now, nil, current.jwk_build || existing.jwk_build)
          end
        end

        # True if `current` is the entry the 304 was for, or the entry
        # another caller's 304 for that same document put in its place.
        def same_document?(current, existing)
          current.equal?(existing) || (current.jwks.equal?(existing.jwks) && current.etag == existing.etag)
        end

        # Age in seconds up to which an expired set may still be served
        # after a failed refresh, or nil if the caller did not opt in.
        def stale_deadline(cache_ttl, stale_if_error, on_stale)
          raise ArgumentError, "on_stale must respond to #call" unless on_stale.nil? || on_stale.respond_to?(:call)
          raise ArgumentError, "stale_if_error must be a non-negative, finite number of seconds" unless seconds?(stale_if_error)
          raise ArgumentError, "cache_ttl must be a number of seconds" unless ttl?(cache_ttl)

          # A negative TTL means "always refresh"; it must not eat into the window.
          [cache_ttl, 0].max + stale_if_error if stale_if_error.positive?
        end

        # Unlike a stale window, a TTL may be negative (always refresh) or
        # infinite (never refresh).
        def ttl?(value)
          value.is_a?(Numeric) && value.real? && !value.to_f.nan?
        end

        # {#fetch} leaves these to Net::HTTP; the loader checks them up
        # front, so that a typo does not surface inside JWT.decode.
        def check_limits!(options)
          %i[timeout open_timeout].each do |name|
            next if seconds?(options[name]) && options[name].positive?

            raise ArgumentError, "#{name} must be a positive, finite number of seconds"
          end
          return if options[:max_body_bytes].is_a?(Integer) && options[:max_body_bytes].positive?

          raise ArgumentError, "max_body_bytes must be a positive Integer"
        end

        # Zero would let every unknown `kid` start a request of its own.
        def check_interval!(value)
          return if seconds?(value) && value.positive?

          raise ArgumentError, "min_refresh_interval must be a positive, finite number of seconds"
        end

        def seconds?(value)
          value.is_a?(Numeric) && value.real? && value.to_f.finite? && !value.negative?
        end

        # After a failed refresh: the entry to use instead of raising,
        # or nil if the caller did not opt in or nothing cached is inside
        # its stale window. Whatever is in the cache now is judged by the
        # caller's own limits, whether it is the entry the caller started
        # with or one another caller stored meanwhile: still inside
        # `cache_ttl`, it is returned as an ordinary fresh hit; expired
        # but inside the stale window, it is returned and reported; an
        # entry dropped by {#clear} during the request is not served.
        #
        # The retry interval restarts here, so it is counted from the
        # failure and not from the start of a slow request. `limits` is
        # the caller's `[cache_ttl, stale_until]`.
        def stale_fallback(key, existing, limits, error, on_stale)
          cache_ttl, stale_until = limits
          return nil unless stale_until

          entry, age = @mutex.synchronize do
            current = @cache[key]
            next nil unless current && within_stale_window?(current, stale_until)

            # Only the entry this caller tried to refresh is marked as
            # failing. One that another caller stored meanwhile came from
            # a refresh that worked.
            current.attempted_at = now if current.equal?(existing)
            [current, now - current.fetched_at]
          end
          return nil unless entry

          notify_stale(on_stale, error, age) unless age < cache_ttl
          entry
        end

        # A callback failure must not cost the caller the stale set, so
        # every StandardError is reported and dropped, timeouts of the
        # callback's own included (a logger or metrics client may be down
        # in the same outage).
        #
        # The cost: a caller's deadline cannot be told apart from those
        # when it arrives as a StandardError. A plain `Timeout.timeout(n)`
        # on a thread is delivered outside StandardError and passes
        # through, but one given an explicit exception class, or run
        # under a Fiber scheduler, is dropped here if it fires inside the
        # callback. Hence the documented advice that `on_stale` must not
        # block.
        def notify_stale(on_stale, error, age)
          on_stale&.call(error, age)
        rescue StandardError => e
          report_callback_failure(e)
        end

        # Written to $stderr directly: Kernel#warn is silent under -W0,
        # and this is the only trace of a broken callback. A $stderr that
        # cannot be written to must not cost the caller the stale set
        # either.
        def report_callback_failure(error)
          $stderr.puts "jwt-pq: on_stale callback raised #{error.class}: #{error.message}" # rubocop:disable Style/StderrPuts
        rescue StandardError
          nil
        end

        def do_http_get(uri, etag, timeout, open_timeout, max_body_bytes)
          result = nil
          perform_request(uri, etag, timeout, open_timeout) do |response|
            result = handle_response(response, max_body_bytes)
          end
          result
        rescue *NET_TIMEOUTS => e
          raise JWKSFetchError, "Timeout fetching JWKS from #{uri}: #{e.message}"
        rescue SocketError, IOError, OpenSSL::SSL::SSLError, Zlib::Error, Resolv::ResolvError, *CONNECTION_ERRORS,
               Net::ProtocolError, Net::HTTPBadResponse, Net::HTTPHeaderSyntaxError => e
          raise JWKSFetchError, "Network error fetching JWKS from #{uri}: #{e.message}"
        end

        # simplecov:disable — real HTTP path; unit tests stub this method.
        def perform_request(uri, etag, timeout, open_timeout, &)
          http = Net::HTTP.new(uri.host, uri.port)
          http.use_ssl = (uri.scheme == "https")
          http.read_timeout = timeout
          http.open_timeout = open_timeout
          # Net::HTTP would otherwise repeat a timed-out GET once, doubling
          # how long a caller can wait on a failing endpoint.
          http.max_retries = 0

          req = Net::HTTP::Get.new(uri.request_uri)
          req["Accept"] = "application/jwk-set+json, application/json"
          req["If-None-Match"] = etag if etag

          http.request(req, &)
        end
        # simplecov:enable

        def handle_response(response, max_body_bytes)
          case response
          when Net::HTTPNotModified
            { not_modified: true }
          when Net::HTTPSuccess
            body = read_body_with_cap!(response, max_body_bytes)
            { not_modified: false, body: body, etag: response["ETag"] }
          when Net::HTTPRedirection
            raise JWKSFetchError,
                  "Refusing to follow redirect to #{response["Location"].inspect}"
          else
            raise JWKSFetchError, "HTTP #{response.code} #{response.message}"
          end
        end

        # Stream the response body into memory while enforcing the cap
        # on every chunk. A server that omits `Content-Length` cannot
        # force unbounded allocation: the accumulator is checked before
        # and after each append, and the connection is abandoned the
        # moment the cap is exceeded.
        def read_body_with_cap!(response, max_body_bytes)
          declared = response["Content-Length"]&.to_i
          if declared && declared > max_body_bytes
            raise JWKSFetchError,
                  "JWKS body too large: Content-Length #{declared} > #{max_body_bytes}"
          end

          buffer = String.new(capacity: declared || 0)
          response.read_body do |chunk|
            if buffer.bytesize + chunk.bytesize > max_body_bytes
              raise JWKSFetchError,
                    "JWKS body too large: exceeded #{max_body_bytes} bytes during streaming read"
            end
            buffer << chunk
          end
          buffer
        end

        def now
          Process.clock_gettime(Process::CLOCK_MONOTONIC).to_i
        end
      end
    end
  end
end
