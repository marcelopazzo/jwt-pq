# frozen_string_literal: true

require "ffi"
require_relative "seed_keypair_self_test"

module JWT
  module PQ
    # @api private
    #
    # FFI bindings for liboqs signature operations.
    #
    # Library search order:
    #   1. OQS_LIB environment variable (explicit path)
    #   2. Vendored liboqs (compiled during gem install, or shipped in a
    #      precompiled platform gem)
    #   3. System-installed liboqs (via standard library search)
    module LibOQS # rubocop:disable Metrics/ModuleLength
      extend FFI::Library

      OQS_SUCCESS = 0
      OQS_ERROR = -1

      def self.lib_path
        # 1. Explicit path from environment
        # 2. Vendored library (compiled during gem install, or precompiled)
        # 3. System library
        explicit_lib_path || vendored_lib_path || "oqs"
      end

      # The path given in OQS_LIB, or nil. An empty or whitespace-only
      # value (an unset variable interpolated in a script, a compose entry
      # with no value) is treated as unset. A nonblank value is used
      # verbatim: whitespace is only stripped to decide whether it is blank.
      def self.explicit_lib_path
        explicit = ENV.fetch("OQS_LIB", nil)
        explicit unless explicit.nil? || explicit.strip.empty?
      end
      private_class_method :explicit_lib_path

      # Message for a library that could not be loaded at all, worded for
      # where the path came from.
      def self.load_error_message(error)
        if (explicit = explicit_lib_path)
          "Could not load the liboqs library named by OQS_LIB (#{explicit}). " \
            "Check the path, or unset OQS_LIB to use the library bundled with jwt-pq. " \
            "Original error: #{error.message}"
        elsif (vendored = vendored_lib_path)
          # A precompiled gem cannot be rebuilt in place: say how to leave it.
          "Could not load the liboqs library bundled with jwt-pq (#{vendored}). " \
            "With a precompiled jwt-pq gem this usually means the C library of this system is older than the gem supports, " \
            "or the gem was installed for another platform: install jwt-pq from source instead (gem install jwt-pq --platform ruby, " \
            "or gem \"jwt-pq\", force_ruby_platform: true in a Gemfile). Otherwise reinstall jwt-pq to rebuild the vendored library. " \
            "Original error: #{error.message}"
        else
          "liboqs not found. The vendored library may not have been compiled " \
            "during gem install. Ensure cmake and a C compiler are installed, " \
            "then reinstall: gem install jwt-pq. Alternatively, install liboqs " \
            "manually and set OQS_LIB to the full path. " \
            "Original error: #{error.message}"
        end
      end

      # Message for a library that loaded but lacks the OQS_SIG functions.
      def self.missing_symbol_message(error)
        loaded, hint =
          if (explicit = explicit_lib_path)
            ["the library named by OQS_LIB (#{explicit})", "Check OQS_LIB."]
          elsif (vendored = vendored_lib_path)
            ["the vendored library (#{vendored})", "Reinstall jwt-pq to rebuild it."]
          else
            ["the system liboqs",
             "Upgrade it, or reinstall jwt-pq without JWT_PQ_USE_SYSTEM_LIBRARIES to build the bundled one."]
          end

        "liboqs was loaded from #{loaded}, but it does not provide the expected " \
          "signature API (#{error.message}). #{hint}"
      end

      def self.vendored_lib_path
        %w[dylib so].each do |ext|
          path = File.join(__dir__, "vendor", "lib", "liboqs.#{ext}")
          return path if File.exist?(path)
        end
        nil
      end
      private_class_method :vendored_lib_path

      begin
        ffi_lib lib_path
      rescue LoadError => e
        # simplecov:disable — reached only when liboqs is missing at module load
        raise JWT::PQ::LiboqsError, load_error_message(e)
        # simplecov:enable
      end

      begin
        # OQS_SIG *OQS_SIG_new(const char *method_name)
        attach_function :OQS_SIG_new, [:string], :pointer

        # void OQS_SIG_free(OQS_SIG *sig)
        attach_function :OQS_SIG_free, [:pointer], :void

        # OQS_STATUS OQS_SIG_keypair(const OQS_SIG *sig, uint8_t *public_key, uint8_t *secret_key)
        attach_function :OQS_SIG_keypair, %i[pointer pointer pointer], :int

        # OQS_STATUS OQS_SIG_sign(const OQS_SIG *sig, uint8_t *signature, size_t *signature_len,
        #                          const uint8_t *message, size_t message_len,
        #                          const uint8_t *secret_key)
        attach_function :OQS_SIG_sign, %i[pointer pointer pointer
                                          pointer size_t pointer], :int

        # OQS_STATUS OQS_SIG_verify(const OQS_SIG *sig, const uint8_t *message,
        #                            size_t message_len, const uint8_t *signature,
        #                            size_t signature_len, const uint8_t *public_key)
        attach_function :OQS_SIG_verify, %i[pointer pointer size_t
                                            pointer size_t pointer], :int
      rescue FFI::NotFoundError => e
        # simplecov:disable — reached only when the loaded library lacks the OQS_SIG API
        raise JWT::PQ::LiboqsError, missing_symbol_message(e)
        # simplecov:enable
      end

      # FIPS 204 context strings (OQS_SIG_sign_with_ctx_str and
      # OQS_SIG_verify_with_ctx_str, liboqs 0.12.0 and later). Composite
      # ML-DSA signs its ML-DSA component with the composite's label as
      # the context. Bound when exported, so an older system or OQS_LIB
      # library still loads for plain ML-DSA.
      @context_strings =
        begin
          # OQS_STATUS OQS_SIG_sign_with_ctx_str(const OQS_SIG *sig, uint8_t *signature,
          #   size_t *signature_len, const uint8_t *message, size_t message_len,
          #   const uint8_t *ctx_str, size_t ctx_str_len, const uint8_t *secret_key)
          attach_function :OQS_SIG_sign_with_ctx_str, %i[pointer pointer pointer
                                                         pointer size_t pointer size_t pointer], :int

          # OQS_STATUS OQS_SIG_verify_with_ctx_str(const OQS_SIG *sig, const uint8_t *message,
          #   size_t message_len, const uint8_t *signature, size_t signature_len,
          #   const uint8_t *ctx_str, size_t ctx_str_len, const uint8_t *public_key)
          attach_function :OQS_SIG_verify_with_ctx_str, %i[pointer pointer size_t
                                                           pointer size_t pointer size_t pointer], :int
          true
        rescue FFI::NotFoundError
          # simplecov:disable — reached only with a liboqs older than 0.12.0
          false
          # simplecov:enable
        end

      # True when the loaded liboqs signs and verifies with a context string.
      def self.context_strings?
        @context_strings
      end

      # liboqs versions whose internal keypair function (see
      # SEED_KEYPAIR_FUNCTIONS) has been checked against the NIST keyGen
      # vectors. The binding is skipped for any other version: the
      # function is not public API, so another version may change its
      # signature without notice.
      SEED_KEYPAIR_LIBOQS_VERSIONS = ["0.16.0", "0.17.0"].freeze

      # Seeded key generation (FIPS 204 ML-DSA.KeyGen_internal).
      #
      # The public OQS_SIG API has no seeded key generation, so this binds
      # the function liboqs builds from mldsa-native for its portable
      # ("C") implementation of each parameter set:
      #
      #   int PQCP_MLDSA_NATIVE_MLDSA{44,65,87}_C_keypair_internal(
      #     uint8_t *pk, uint8_t *sk, const uint8_t seed[32])
      #
      # It is not part of liboqs's documented API. liboqs exports it from
      # the shared library (it is declared with OQS_API), and the gem pins
      # the liboqs version it builds, so the symbol is known to exist in
      # the vendored library; the keyGen KAT spec guards it, and a
      # known-answer self-test runs each time the library is loaded. A
      # system or OQS_LIB library of another version, one that does not
      # export it, or one that fails the self-test leaves the binding
      # unused, and {.seed_keypair_function} returns nil.
      #
      # The portable variant is always built, on every platform, so the
      # binding does not depend on the CPU. liboqs's own OQS_SIG_keypair
      # may pick a faster AArch64 or AVX2 variant; the difference measured
      # on Apple M-series is 3 to 10 µs per key (ML-DSA-44 to -87).
      SEED_KEYPAIR_FUNCTIONS = {
        "ML-DSA-44" => :PQCP_MLDSA_NATIVE_MLDSA44_C_keypair_internal,
        "ML-DSA-65" => :PQCP_MLDSA_NATIVE_MLDSA65_C_keypair_internal,
        "ML-DSA-87" => :PQCP_MLDSA_NATIVE_MLDSA87_C_keypair_internal
      }.freeze

      checked_version =
        begin
          # const char *OQS_version(void)
          attach_function :OQS_version, [], :string
          SEED_KEYPAIR_LIBOQS_VERSIONS.include?(self.OQS_version)
        rescue FFI::NotFoundError
          # simplecov:disable — reached only with a liboqs library that does not export OQS_version
          false
          # simplecov:enable
        end

      @seed_keypair_available = SEED_KEYPAIR_FUNCTIONS.to_h do |algorithm, function|
        next [algorithm, false] unless checked_version # simplecov:disable — needs another liboqs version; tested in a subprocess (liboqs_spec.rb)

        attach_function function, %i[pointer pointer pointer], :int
        [algorithm, SeedKeypairSelfTest.pass?(self, algorithm, function)]
      rescue FFI::NotFoundError, StandardError
        # Not exported (FFI::NotFoundError, which is a LoadError), or the
        # self-test itself raised: leave the function unused rather than
        # fail to load the library.
        # simplecov:disable — needs a liboqs that lacks the function or fails the self-test; tested in subprocesses (liboqs_spec.rb)
        [algorithm, false]
        # simplecov:enable
      end.freeze

      # liboqs 0.16.0 and later sign ML-DSA with mldsa-native, which caps
      # the signing loop (MLD_CONFIG_MAX_SIGNING_ATTEMPTS) and returns an
      # error when the cap is reached. Earlier versions use the
      # pq-crystals code, whose loop has no cap: a crafted private key can
      # keep it signing forever.
      BOUNDED_SIGNING_SINCE = Gem::Version.new("0.16.0")

      # True when signing with an untrusted private key is sure to end.
      def self.bounded_signing?
        Gem::Version.new(self.OQS_version) >= BOUNDED_SIGNING_SINCE
      rescue NoMethodError, ArgumentError
        # OQS_version not exported, or not a version string.
        false
      end

      # True when the library in use is the one jwt-pq built and bundled
      # (not OQS_LIB or a system library).
      def self.bundled?
        explicit_lib_path.nil? && !vendored_lib_path.nil?
      end

      # The name of the attached seeded key-generation function for
      # `algorithm`, or nil when it is not used: the loaded liboqs is not a
      # checked version, does not export it, or failed the self-test.
      def self.seed_keypair_function(algorithm)
        SEED_KEYPAIR_FUNCTIONS[algorithm] if @seed_keypair_available[algorithm] # simplecov:disable — nil needs a liboqs whose binding is unused; tested in subprocesses (liboqs_spec.rb)
      end
    end
  end
end
