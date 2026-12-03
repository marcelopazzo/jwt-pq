# frozen_string_literal: true

require "net/http"
require "openssl"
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
      # - Failures raise {JWKSFetchError}; parse errors on the fetched body
      #   surface as {KeyError} from {JWKSet.import}.
      # - A failed refresh does not fall back to the expired set unless
      #   the caller opts in with `stale_if_error:` (see {#fetch}).
      #
      # @example Fetch and verify a token
      #   jwks = JWT::PQ::JWKSet.fetch("https://issuer.example/.well-known/jwks.json")
      #   _payload, header = JWT.decode(token, nil, false)
      #   key = jwks[header["kid"]] or raise "unknown kid"
      #   payload, = JWT.decode(token, key, true, algorithms: [key.algorithm])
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

        # `attempted_at` is nil while the endpoint is healthy. It is set
        # when a refresh fails and the stale set is served, moved forward
        # by each later attempt, and cleared when a refresh succeeds.
        # Connection-level failures. Deliberately not all of
        # SystemCallError: running out of file descriptors or memory is a
        # local problem and should surface as itself.
        CONNECTION_ERRORS = [
          Errno::ECONNREFUSED, Errno::ECONNRESET, Errno::ECONNABORTED, Errno::EPIPE,
          Errno::ETIMEDOUT, Errno::EHOSTUNREACH, Errno::EHOSTDOWN,
          Errno::ENETUNREACH, Errno::ENETDOWN
        ].freeze
        private_constant :CONNECTION_ERRORS

        CacheEntry = Struct.new(:jwks, :etag, :fetched_at, :attempted_at)
        private_constant :CacheEntry

        # @return [Loader] a process-global loader whose cache is shared
        #   across all {JWKSet.fetch} callers.
        def self.default
          @default ||= new
        end

        # Reset the process-global loader — mainly for tests.
        # @api private
        def self.reset_default!
          @default = nil
        end

        def initialize
          @cache = {}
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
        #   as your availability needs allow. Ages are measured on the
        #   monotonic clock, which on some systems does not advance while
        #   the host is suspended, so suspended time may not count.
        # @param on_stale [#call, nil] called as `on_stale.call(error, age)`
        #   each time a refresh fails and the stale set is returned
        #   instead; `age` is the seconds since the set was last fetched
        #   or revalidated. It fires once per failed refresh attempt, not
        #   once per call that was answered from the stale set, so use it
        #   to log or alert rather than to count stale responses. It has no
        #   effect unless `stale_if_error` is positive. An exception
        #   raised by the callback is reported on `$stderr` and otherwise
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
          stale_until = stale_deadline(cache_ttl, stale_if_error, on_stale)
          uri = validate_uri!(url, allow_http: allow_http)
          # The URL is copied and frozen so that a caller mutating its
          # string later cannot corrupt the cache key.
          key = [-url.to_s, strict ? true : false]

          entry, state, mark = lookup(key, cache_ttl, stale_until)
          return entry.jwks unless state == :refresh

          settled = false
          begin
            jwks = refresh(key, uri, entry, timeout, open_timeout, max_body_bytes)
            settled = true
            jwks
          rescue JWT::PQ::Error => e
            settled = true
            stale_fallback(key, cache_ttl, stale_until, e, on_stale) or raise
          ensure
            # Interrupted by something else (a request-level timeout, a
            # killed thread): nobody was told, so do not let this call's
            # attempt mark hold back the next one.
            forget_attempt(entry, mark) unless settled
          end
        end

        # Drop all cached entries.
        # @return [void]
        def clear
          @mutex.synchronize { @cache.clear }
        end

        # @api private
        def cached?(url)
          @mutex.synchronize { @cache.each_key.any? { |cached_url, _strict| cached_url == url } }
        end

        private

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
        #   attempt mark forward, so the others get `:stale` meanwhile;
        #   that mark is returned as a third element. It is a timestamp
        #   that simply ages out: nothing has to release it, so a thread
        #   that dies or a process forked mid-request cannot leave the
        #   entry stuck.
        def lookup(key, cache_ttl, stale_until)
          @mutex.synchronize do
            entry = @cache[key]
            next [nil, :refresh] unless entry
            next [entry, :fresh] if (now - entry.fetched_at) < cache_ttl
            next [entry, :refresh] unless entry.attempted_at && within_stale_window?(entry, stale_until)
            next [entry, :stale] if recently_attempted?(entry)

            entry.attempted_at = now
            [entry, :refresh, entry.attempted_at]
          end
        end

        # Clear the attempt mark, but only the one this call wrote: a
        # call that made no mark, or whose mark was replaced by a later
        # failure, leaves the retry pause alone.
        def forget_attempt(entry, mark)
          return unless mark

          @mutex.synchronize { entry.attempted_at = nil if entry.attempted_at == mark }
        end

        def recently_attempted?(entry)
          entry.attempted_at && (now - entry.attempted_at) < STALE_RETRY_INTERVAL
        end

        def within_stale_window?(entry, stale_until)
          !stale_until.nil? && (now - entry.fetched_at) < stale_until
        end

        def refresh(key, uri, existing, timeout, open_timeout, max_body_bytes) # rubocop:disable Metrics/ParameterLists
          result = do_http_get(uri, existing&.etag, timeout, open_timeout, max_body_bytes)

          if result[:not_modified]
            # Only a request that sent If-None-Match may be answered with 304.
            raise JWKSFetchError, "Unexpected 304 Not Modified for an unconditional request to #{uri}" unless existing&.etag

            revalidated(key, existing) || refresh(key, uri, nil, timeout, open_timeout, max_body_bytes)
          else
            jwks = JWKSet.import(result[:body], strict: key.last)
            @mutex.synchronize do
              @cache[key] = CacheEntry.new(jwks, result[:etag], now, nil)
            end
            jwks
          end
        end

        # The set to return after a 304. If the entry was dropped by
        # {#clear} while the request was open, returns nil so that the
        # caller fetches the document again in full.
        def revalidated(key, existing)
          @mutex.synchronize do
            current = @cache[key]
            next nil unless current
            next current.jwks unless current.equal?(existing)

            existing.fetched_at = now
            existing.attempted_at = nil
            existing.jwks
          end
        end

        # Age in seconds up to which an expired set may still be served
        # after a failed refresh, or nil if the caller did not opt in.
        def stale_deadline(cache_ttl, stale_if_error, on_stale)
          raise ArgumentError, "on_stale must respond to #call" unless on_stale.nil? || on_stale.respond_to?(:call)
          raise ArgumentError, "stale_if_error must be a non-negative, finite number of seconds" unless seconds?(stale_if_error)
          raise ArgumentError, "cache_ttl must be a number of seconds" unless cache_ttl.is_a?(Numeric) && cache_ttl.real?

          cache_ttl + stale_if_error if stale_if_error.positive?
        end

        def seconds?(value)
          value.is_a?(Numeric) && value.real? && value.to_f.finite? && !value.negative?
        end

        # After a failed refresh: the set to return instead of raising,
        # or nil if the caller did not opt in or nothing cached is inside
        # its stale window. Whatever is in the cache now is judged by the
        # caller's own limits, whether it is the entry the caller started
        # with or one another caller stored meanwhile: still inside
        # `cache_ttl`, it is returned as an ordinary fresh hit; expired
        # but inside the stale window, it is returned and reported; an
        # entry dropped by {#clear} during the request is not served.
        #
        # The retry interval restarts here, so it is counted from the
        # failure and not from the start of a slow request.
        def stale_fallback(key, cache_ttl, stale_until, error, on_stale)
          return nil unless stale_until

          entry, age = @mutex.synchronize do
            current = @cache[key]
            next nil unless current && within_stale_window?(current, stale_until)

            age = now - current.fetched_at
            current.attempted_at = now unless age < cache_ttl
            [current, age]
          end
          return nil unless entry

          notify_stale(on_stale, error, age) unless age < cache_ttl
          entry.jwks
        end

        # Written to $stderr directly: Kernel#warn is silent under -W0,
        # and this is the only trace of a broken callback.
        def notify_stale(on_stale, error, age)
          on_stale&.call(error, age)
        rescue StandardError => e
          $stderr.puts "jwt-pq: on_stale callback raised #{e.class}: #{e.message}" # rubocop:disable Style/StderrPuts
        end

        def do_http_get(uri, etag, timeout, open_timeout, max_body_bytes)
          result = nil
          perform_request(uri, etag, timeout, open_timeout) do |response|
            result = handle_response(response, max_body_bytes)
          end
          result
        rescue Net::OpenTimeout, Net::ReadTimeout, Net::WriteTimeout => e
          raise JWKSFetchError, "Timeout fetching JWKS from #{uri}: #{e.message}"
        rescue SocketError, EOFError, OpenSSL::OpenSSLError, Zlib::Error, *CONNECTION_ERRORS,
               Net::ProtocolError, Net::HTTPBadResponse, Net::HTTPHeaderSyntaxError => e
          raise JWKSFetchError, "Network error fetching JWKS from #{uri}: #{e.message}"
        end

        # :nocov: — real HTTP path; unit tests stub this method.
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
        # :nocov:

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
