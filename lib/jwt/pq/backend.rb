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
    # Selection happens once, on first use:
    #
    # 1. `JWT_PQ_BACKEND=liboqs|openssl` forces one, and raises if it
    #    cannot be used.
    # 2. Otherwise liboqs when it loads, so upgrading never makes anyone
    #    slower, then OpenSSL when it supports ML-DSA.
    # 3. Neither: {BackendError} naming both ways out.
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

        # Forget the selection; the next use selects again.
        def reset!
          @lock.synchronize { @current = nil }
        end

        private

        def select
          forced = ENV.fetch(ENV_VAR, "").strip
          return load!(validate_name!(forced)) unless forced.empty?

          liboqs_error = load_liboqs
          return MlDsa unless liboqs_error
          # A library the user named and that does not load is a
          # misconfiguration to report, not a reason to switch backends.
          raise fresh(liboqs_error) if oqs_lib_given?
          return OpenSSLMlDsa if OpenSSLMlDsa.supported?

          raise BackendError, <<~MSG.tr("\n", " ").strip
            No ML-DSA backend is available. liboqs could not be loaded
            (#{liboqs_error.message}), and OpenSSL cannot be used:
            #{OpenSSLMlDsa.unsupported_reason}. Either reinstall jwt-pq with
            cmake and a C compiler available so it builds liboqs, or fix
            the OpenSSL side.
          MSG
        end

        def load!(name)
          case name
          when :liboqs
            error = load_liboqs
            raise fresh(error) if error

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

        # The load error is remembered for the process; raise a copy so each
        # failure has its own backtrace and no object is shared by threads.
        def fresh(error)
          error.class.new(error.message)
        end

        # Same rule as LibOQS: a blank OQS_LIB counts as unset.
        def oqs_lib_given?
          !ENV.fetch("OQS_LIB", "").strip.empty?
        end

        def validate_name!(name)
          sym = name.to_s.strip.downcase.to_sym
          return sym if NAMES.include?(sym)

          raise BackendError, "Unknown ML-DSA backend #{name.inspect} (#{ENV_VAR}). Use one of: #{NAMES.join(", ")}"
        end
      end
    end
  end
end
