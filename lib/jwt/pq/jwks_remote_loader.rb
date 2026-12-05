# frozen_string_literal: true

module JWT
  module PQ
    class JWKSet
      # A remote JWKS as a callable for ruby-jwt's `jwks:` option, which
      # picks up keys the issuer rotates in. Build one with
      # {JWKSet.loader}.
      #
      # ruby-jwt calls it once per decode and, when the token's `kid` is
      # not in the set it got, once more with `invalidate: true`. The
      # first call is answered like {JWKSet.fetch}: from the cache inside
      # `cache_ttl`. The second revalidates the document with a
      # conditional GET even inside `cache_ttl`, so a token signed with a
      # key added after the last fetch verifies at once.
      #
      # The `kid` that triggers the second call comes from a token whose
      # signature has not been checked, so forced refreshes are rate
      # limited: at most one per URL every `min_refresh_interval`
      # seconds, counted from the last forced attempt of that URL by any
      # loader, or the last fetch, revalidation or attempt of the cache
      # entry this loader uses. A set fetched less than the interval ago
      # is not forced again even with `cache_ttl: 0`, so an unknown
      # `kid` costs one request there too. Calls that arrive inside the
      # interval, or while a forced refresh is in flight, get the cached
      # set at once.
      # The limit is kept in the process-global cache that
      # {JWKSet.fetch} uses, so every loader for a URL shares it. Times
      # are counted in whole seconds on the monotonic clock, so an
      # interval can come out up to a second short, and a forced request
      # still open after the interval does not hold back the next one:
      # keep `timeout` + `open_timeout` (10 s by default) at or below it.
      #
      # The limit covers forced refreshes only. With nothing cached, or
      # with an expired set and no `stale_if_error:`, every call fetches
      # the document, as {JWKSet.fetch} does.
      #
      # A forced refresh that fails while the cached set is still inside
      # `cache_ttl` returns that set without raising and without calling
      # `on_stale`: the set was not due for a refresh, so the failure
      # only means the unknown `kid` stays unknown, and the token fails
      # with ruby-jwt's "Could not find public key". Once the set has
      # expired, the usual `stale_if_error:` / `on_stale:` rules apply.
      #
      # The set holds every member of the document that ruby-jwt can
      # build a JWK for, not only ML-DSA ones, so one JWKS can carry
      # classical and ML-DSA keys during a migration:
      #
      # - `AKP` members with an ML-DSA `alg` become {JWT::PQ::JWK::AKP};
      #   a malformed one raises {KeyError}, as {JWKSet.import} does.
      # - Other members go to `JWT::JWK.new` one by one. A member that
      #   ruby-jwt does not support (an `OKP` key without jwt-eddsa, an
      #   unknown `kty` or curve) or cannot turn into a key is left out,
      #   on every ruby-jwt 3.x. Load JWK extensions such as jwt-eddsa
      #   at boot; one loaded after the set was built is picked up by
      #   building the set again on the next call.
      # - Private key members (`priv`, `d`, `p`, `q`, `dp`, `dq`, `qi`,
      #   `oth`) are dropped, so remote keys are verification keys only.
      # - `kty: "oct"` members are left out: a symmetric secret published
      #   in a JWKS would let anyone forge HMAC tokens.
      # - `use` and `key_ops` are not checked, as in {JWKSet.import} and
      #   in ruby-jwt.
      #
      # ruby-jwt matches the token's `kid` against each member's `kid`
      # and takes the first match. A member without `kid` gets one from
      # ruby-jwt's `kid_generator` (`JWT.configuration.jwk`): an `AKP`
      # member gets its RFC 7638 thumbprint under either generator, and
      # so does an `OKP` member with jwt-eddsa, but an RSA or EC member
      # gets ruby-jwt's default (`:key_digest`, not the thumbprint)
      # unless you configure `:rfc7638_thumbprint`, so the
      # issuer's token `kid` may not match it. Publish a `kid` on every
      # member. The RFC 9278 URI form of a thumbprint is not matched.
      # If two members share a `kid`, only the first is ever tried, so a
      # token for the other one fails; it is never verified with a key
      # of the wrong type.
      #
      # @example Verify tokens against a rotating remote JWKS
      #   JWKS = JWT::PQ::JWKSet.loader("https://issuer.example/.well-known/jwks.json")
      #   payload, = JWT.decode(token, nil, true, algorithms: %w[ML-DSA-65 EdDSA], jwks: JWKS)
      class RemoteLoader
        # @return [String] the JWKS URL.
        attr_reader :url

        # @param url [String] absolute JWKS URL.
        # @param min_refresh_interval [Numeric] fewest seconds between two
        #   forced refreshes of `url`; must be positive. Default: 10.
        # @param options [Hash] the options of {Loader#fetch}. `strict:`
        #   applies to `AKP` members only: one with an `alg` jwt-pq does
        #   not support raises {KeyError} instead of being left out.
        # @raise [JWKSFetchError] if `url` is not a valid http(s) URL, or
        #   is plain http without `allow_http: true`.
        # @raise [ArgumentError] if an option is unknown or out of range.
        def initialize(url, min_refresh_interval: Loader::DEFAULT_MIN_REFRESH_INTERVAL, **options)
          Loader.default.check_options!(url, min_refresh_interval: min_refresh_interval, **options)
          @url = -url.to_s
          @options = options.merge(min_refresh_interval: min_refresh_interval).freeze
        end

        # Called by ruby-jwt's key finder.
        #
        # @param options [Hash] ruby-jwt's options: `invalidate: true`
        #   forces a refresh, rate limited as described above; the
        #   others (`kid:`, `kid_not_found:`) are ignored.
        # @return [JWT::JWK::Set] a new set on each call. Its members are
        #   shared with other calls, so add or remove members on the
        #   returned set rather than change a member in place.
        # @raise [JWKSFetchError, KeyError] as {JWKSet.fetch} does.
        def call(options = {})
          keys = Loader.default.jwk_keys(@url, invalidate: options[:invalidate] == true, **@options)
          # Set.new(keys) would build every JWK again (and ruby-jwt 3.0
          # would share the Array), so fill an empty set instead.
          ::JWT::JWK::Set.new(nil).tap { |set| set.keys.concat(keys) }
        end

        # @return [String] short diagnostic string.
        def inspect
          "#<#{self.class} url=#{@url.inspect}>"
        end
        alias to_s inspect
      end

      # A callable for ruby-jwt's `jwks:` option that serves the JWKS at
      # `url` and picks up keys the issuer rotates in. See
      # {RemoteLoader} for how the set is built, cached and refreshed.
      #
      # Build it once (at boot, or in a constant) and reuse it. Its
      # options are checked here, without a request, so a bad URL or
      # option fails at once.
      #
      # @example
      #   JWKS = JWT::PQ::JWKSet.loader("https://issuer.example/.well-known/jwks.json", cache_ttl: 300)
      #   payload, = JWT.decode(token, nil, true, algorithms: %w[ML-DSA-65 EdDSA], jwks: JWKS)
      #
      # Takes `min_refresh_interval:` and the options of {Loader#fetch};
      # see {RemoteLoader#initialize}.
      #
      # @param url [String] absolute JWKS URL.
      # @return [RemoteLoader]
      # @raise [JWKSFetchError, ArgumentError] see {RemoteLoader#initialize}.
      def self.loader(url, **)
        RemoteLoader.new(url, **)
      end
    end
  end
end
