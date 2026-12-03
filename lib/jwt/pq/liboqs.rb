# frozen_string_literal: true

require "ffi"

module JWT
  module PQ
    # @api private
    #
    # FFI bindings for liboqs signature operations.
    #
    # Library search order:
    #   1. OQS_LIB environment variable (explicit path)
    #   2. Vendored liboqs (compiled during gem install)
    #   3. System-installed liboqs (via standard library search)
    module LibOQS
      extend FFI::Library

      OQS_SUCCESS = 0
      OQS_ERROR = -1

      def self.lib_path
        # 1. Explicit path from environment. An empty or whitespace-only
        #    value (an unset variable interpolated in a script, a compose
        #    entry with no value) is treated as unset.
        explicit = ENV.fetch("OQS_LIB", "").strip
        return explicit unless explicit.empty?

        # 2. Vendored library (compiled during gem install)
        vendored = vendored_lib_path
        return vendored if vendored

        # 3. System library
        "oqs"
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
        # :nocov: — reached only when liboqs is missing at module load
        raise JWT::PQ::LiboqsError,
              "liboqs not found. The vendored library may not have been compiled " \
              "during gem install. Ensure cmake and a C compiler are installed, " \
              "then reinstall: gem install jwt-pq. Alternatively, install liboqs " \
              "manually and set OQS_LIB to the full path. " \
              "Original error: #{e.message}"
        # :nocov:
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
        # :nocov: — reached only when the loaded library lacks the OQS_SIG API
        raise JWT::PQ::LiboqsError,
              "The liboqs library that was loaded does not provide the expected " \
              "signature API (#{e.message}). Check OQS_LIB, or reinstall jwt-pq " \
              "to rebuild the vendored library."
        # :nocov:
      end
    end
  end
end
