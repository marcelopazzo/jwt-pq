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
      # per-URL. Subsequent calls inside the TTL window return the cached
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
      # - Response body is capped at 1 MB (`max_body_bytes`); ML-DSA public
      #   keys are ~1.3–2.6 KB each, so 1 MB already allows several hundred
      #   rotation candidates.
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

        # Seconds to wait before trying the endpoint again after a refresh
        # failed with a {JWKSFetchError} and the expired set was served
        # under `stale_if_error:`. Keeps an outage from costing every
        # request a full timeout.
        STALE_RETRY_INTERVAL = 30

        CacheEntry = Struct.new(:jwks, :etag, :fetched_at, :failed_at, :refreshing_since)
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
        #   Default: 0, which raises on a failed refresh. After a fetch
        #   error the endpoint is not tried again for
        #   {STALE_RETRY_INTERVAL} seconds. Callers that pass a stale
        #   window and arrive during that pause, or while another
        #   caller's refresh is in flight, get the expired set without a
        #   request of their own. That state is kept per URL, so calls
        #   for one URL with different `timeout:` or `max_body_bytes:`
        #   values share it.
        #
        #   **Security trade-off.** A key the issuer has removed from its
        #   JWKS stays trusted for up to `cache_ttl + stale_if_error`
        #   seconds if the endpoint is failing. Keep the window as short
        #   as your availability needs allow.
        # @param on_stale [#call, nil] called as `on_stale.call(error, age)`
        #   each time a refresh fails and the stale set is returned
        #   instead; `age` is the seconds since the set was last fetched
        #   or revalidated. Use it to log or count the event. It has no
        #   effect unless `stale_if_error` is positive. An exception
        #   raised by the callback is reported on `$stderr` and otherwise
        #   ignored, so that a failing logger or metrics client cannot
        #   turn the fallback into an error. Default: nil.
        # @return [JWKSet] the parsed set of verification keys.
        # @raise [JWKSFetchError] on network error, timeout, non-2xx
        #   response, oversized body, redirect, or non-HTTPS URL.
        # @raise [KeyError] if the fetched body is not a valid JWKS.
        # @raise [ArgumentError] if `stale_if_error` is not a non-negative
        #   finite number, or `on_stale` does not respond to `call`.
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

          fresh = fresh_entry(url, cache_ttl)
          return fresh.jwks if fresh

          existing, claim = claim_refresh(url, stale_until)
          return existing.jwks if claim == :wait

          begin
            refresh(url, uri, existing, strict, timeout, open_timeout, max_body_bytes)
          rescue JWKSFetchError, KeyError => e
            stale_fallback(url, existing, stale_until, e, on_stale) or raise
          ensure
            release_refresh(existing) if claim == :claimed
          end
        end

        # Drop all cached entries.
        # @return [void]
        def clear
          @mutex.synchronize { @cache.clear }
        end

        # @api private
        def cached?(url)
          @mutex.synchronize { @cache.key?(url) }
        end

        private

        def validate_uri!(url, allow_http:)
          uri = URI.parse(url)
          raise JWKSFetchError, "Invalid URL: #{url.inspect} (expected http/https)" unless uri.is_a?(URI::HTTP)

          if uri.scheme == "http" && !allow_http
            raise JWKSFetchError,
                  "Refusing non-HTTPS URL #{url.inspect} (pass allow_http: true to override)"
          end
          uri
        rescue URI::InvalidURIError => e
          raise JWKSFetchError, "Invalid URL: #{e.message}"
        end

        def fresh_entry(url, cache_ttl)
          @mutex.synchronize do
            entry = @cache[url]
            return nil unless entry
            return entry if (now - entry.fetched_at) < cache_ttl

            nil
          end
        end

        def refresh(url, uri, existing, strict, timeout, open_timeout, max_body_bytes) # rubocop:disable Metrics/ParameterLists
          result = do_http_get(uri, existing&.etag, timeout, open_timeout, max_body_bytes)

          if result[:not_modified] && existing
            revalidated(url, existing) ||
              refresh(url, uri, nil, strict, timeout, open_timeout, max_body_bytes)
          else
            jwks = JWKSet.import(result[:body], strict: strict)
            @mutex.synchronize do
              @cache[url] = CacheEntry.new(jwks, result[:etag], now, nil, nil)
            end
            jwks
          end
        end

        # The set to return after a 304. If the entry was dropped by
        # {#clear} while the request was open, returns nil so that the
        # caller fetches the document again in full.
        def revalidated(url, existing)
          @mutex.synchronize do
            current = @cache[url]
            next nil unless current
            next current.jwks unless current.equal?(existing)

            existing.fetched_at = now
            existing.failed_at = nil
            existing.jwks
          end
        end

        # Age in seconds up to which an expired set may still be served
        # after a failed refresh, or nil if the caller did not opt in.
        def stale_deadline(cache_ttl, stale_if_error, on_stale)
          raise ArgumentError, "on_stale must respond to #call" unless on_stale.nil? || on_stale.respond_to?(:call)
          raise ArgumentError, "stale_if_error must be a non-negative, finite number of seconds" unless seconds?(stale_if_error)

          cache_ttl + stale_if_error if stale_if_error.positive?
        end

        def seconds?(value)
          finite = value.is_a?(Integer) || (value.is_a?(Float) && value.finite?)
          finite && !value.negative?
        end

        # Look up the cached entry and decide what this caller does:
        #
        # - `:wait`: the caller accepts a stale set, and either another
        #   caller's refresh is in flight or a recent one failed with a
        #   fetch error. Use the entry as it is.
        # - `:claimed`: the caller accepts a stale set and is the one to
        #   refresh; it must call {#release_refresh} afterwards.
        # - `:unclaimed`: no usable stale entry; refresh and raise on
        #   failure.
        def claim_refresh(url, stale_until)
          @mutex.synchronize do
            entry = @cache[url]
            next [entry, :unclaimed] unless entry && within_stale_window?(entry, stale_until)
            next [entry, :wait] if refresh_in_flight?(entry) || backing_off?(entry)

            entry.refreshing_since = now
            [entry, :claimed]
          end
        end

        def release_refresh(entry)
          @mutex.synchronize { entry.refreshing_since = nil }
        end

        # A claim older than STALE_RETRY_INTERVAL is treated as abandoned:
        # its thread died, or the process was forked while it was open.
        def refresh_in_flight?(entry)
          entry.refreshing_since && (now - entry.refreshing_since) < STALE_RETRY_INTERVAL
        end

        def backing_off?(entry)
          entry.failed_at && (now - entry.failed_at) < STALE_RETRY_INTERVAL
        end

        def within_stale_window?(entry, stale_until)
          !stale_until.nil? && (now - entry.fetched_at) < stale_until
        end

        # After a failed refresh: the set to return instead of raising,
        # or nil if the caller did not opt in or there is nothing usable.
        # An entry dropped by {#clear} while the refresh was in flight is
        # not served.
        #
        # After a fetch error, a newer entry stored by another caller in
        # the meantime is returned and nothing is reported, and the
        # retry pause starts. After an import error neither happens: the
        # caller rejected the document itself (for example under
        # `strict: true`), so it gets its own previous set, and the next
        # caller may well accept the document.
        def stale_fallback(url, existing, stale_until, error, on_stale)
          return nil unless stale_until && existing

          fetch_error = error.is_a?(JWKSFetchError)
          outcome = @mutex.synchronize { stale_outcome(url, existing, stale_until, fetch_error) }
          return outcome unless outcome.is_a?(Numeric)

          notify_stale(on_stale, error, outcome)
          existing.jwks
        end

        # Must be called with the mutex held. Returns nil (nothing to
        # serve), another caller's newer set, or the age in seconds of
        # `existing` when that is the set to serve.
        def stale_outcome(url, existing, stale_until, fetch_error)
          current = @cache[url]
          return nil unless current
          return current.jwks if fetch_error && !current.equal?(existing)
          return nil unless within_stale_window?(existing, stale_until)

          existing.failed_at = now if fetch_error
          now - existing.fetched_at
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
        rescue Timeout::Error => e
          raise JWKSFetchError, "Timeout fetching JWKS from #{uri}: #{e.message}"
        rescue SocketError, SystemCallError, IOError, OpenSSL::OpenSSLError, Zlib::Error,
               Net::ProtocolError, Net::HTTPBadResponse, Net::HTTPHeaderSyntaxError => e
          raise JWKSFetchError, "Network error fetching JWKS from #{uri}: #{e.message}"
        end

        # :nocov: — real HTTP path; unit tests stub this method.
        def perform_request(uri, etag, timeout, open_timeout, &)
          http = Net::HTTP.new(uri.host, uri.port)
          http.use_ssl = (uri.scheme == "https")
          http.read_timeout = timeout
          http.open_timeout = open_timeout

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
