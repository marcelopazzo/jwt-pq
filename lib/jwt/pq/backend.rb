# frozen_string_literal: true

module JWT
  module PQ
    # @api private
    #
    # Chooses the library that does the ML-DSA work for this process.
    #
    # Two backends implement the same per-algorithm interface:
    #
    # - `:liboqs` — {MlDsa}, liboqs through FFI (bundled with the gem or a
    #   system/`OQS_LIB` library). Faster, and works with any OpenSSL.
    # - `:openssl` — {OpenSSLMlDsa}, the ML-DSA built into OpenSSL 3.5+,
    #   through Ruby's `openssl` extension. Needs no cmake and no liboqs.
    #
    # liboqs is the default. Selection happens once, on first use, and
    # never switches backend on its own:
    #
    # - `JWT_PQ_BACKEND=openssl` uses OpenSSL, and raises if it cannot be
    #   used.
    # - Unset, or `JWT_PQ_BACKEND=liboqs`, uses liboqs, and raises if it
    #   cannot be loaded.
    # - Any other value warns when jwt-pq is required and is treated as
    #   liboqs.
    #
    # liboqs is required lazily, only here: `require "jwt/pq"` no longer
    # fails on a host without it.
    module Backend
      NAMES = %i[liboqs openssl].freeze
      ENV_VAR = "JWT_PQ_BACKEND"

      @lock = Mutex.new
      @current = nil

      class << self
        # @return [Symbol] `:liboqs` or `:openssl`.
        def active_name
          current.backend_name
        end

        # The implementation class for the active backend: {MlDsa} or
        # {OpenSSLMlDsa}.
        def current
          @current || @lock.synchronize { @current ||= select }
        end

        # A per-algorithm instance of the active backend.
        def ml_dsa(algorithm)
          current.new(algorithm)
        end

        # Whether `name` can be used in this process.
        def available?(name)
          case name.to_s.strip.downcase.to_sym
          when :liboqs then load_liboqs.nil?
          when :openssl then OpenSSLMlDsa.supported?
          else false
          end
        end

        # Switch backend. For jwt-pq's own tests and benchmarks; applications
        # choose with JWT_PQ_BACKEND. Keys already built keep the backend
        # they were created with.
        def use!(name)
          name = validate_name!(name)
          @lock.synchronize { @current = load!(name) }
          name
        end

        # Warn about a JWT_PQ_BACKEND that names no backend. Called when
        # jwt-pq is required, so a typo shows at boot and not at the first
        # signature; liboqs is used. Called again at selection, for a
        # variable set after the require; each value is reported once.
        def warn_about_unknown_name
          value = ENV.fetch(ENV_VAR, "").strip
          return if value.empty? || NAMES.include?(value.downcase.to_sym) || value == @warned_name

          @warned_name = value
          # Written to $stderr directly: Kernel#warn is silent under -W0.
          $stderr.write "jwt-pq: unknown #{ENV_VAR}=#{value.inspect} (expected one of: #{NAMES.join(", ")}). Using liboqs.\n"
        end

        # Forget the selection; the next use selects again.
        def reset!
          @lock.synchronize { @current = nil }
        end

        private

        def select
          warn_about_unknown_name
          load!(requested_name)
        end

        # The backend JWT_PQ_BACKEND asks for: OpenSSL only when it says
        # so, liboqs otherwise (see {.warn_about_unknown_name}).
        def requested_name
          ENV.fetch(ENV_VAR, "").strip.downcase == "openssl" ? :openssl : :liboqs
        end

        def load!(name)
          case name # simplecov:disable — no else: callers pass a name from NAMES (validate_name!, requested_name)
          when :liboqs
            error = load_liboqs
            raise error.class, "#{error.message}#{openssl_hint}" if error

            MlDsa
          when :openssl
            raise BackendError, "#{ENV_VAR}=openssl, but OpenSSL cannot be used: #{OpenSSLMlDsa.unsupported_reason}" unless OpenSSLMlDsa.supported?

            OpenSSLMlDsa
          end
        end

        # Require the FFI bindings. Returns nil on success, or the
        # LiboqsError explaining why liboqs cannot be used. A failure is
        # remembered: retrying would re-run a half-loaded module body.
        def load_liboqs
          return @liboqs_error if defined?(@liboqs_error)

          require_relative "liboqs"
          @liboqs_error = nil
        rescue LiboqsError => e
          @liboqs_error = e
        end

        # Names the other backend in a liboqs load error, only where it
        # would work and the user has not pointed at a liboqs with OQS_LIB.
        def openssl_hint
          return "" unless ENV.fetch("OQS_LIB", "").strip.empty? && OpenSSLMlDsa.supported?

          " (to use the ML-DSA in this Ruby's OpenSSL instead, set #{ENV_VAR}=openssl)"
        end

        def validate_name!(name)
          sym = name.to_s.strip.downcase.to_sym
          return sym if NAMES.include?(sym)

          raise BackendError, "Unknown ML-DSA backend #{name.inspect}. Use one of: #{NAMES.join(", ")}"
        end
      end
    end
  end
end
