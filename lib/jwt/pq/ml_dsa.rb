# frozen_string_literal: true

module JWT
  module PQ
    # @api private
    #
    # Ruby wrapper around liboqs ML-DSA operations.
    # Handles memory allocation, FFI calls, and cleanup.
    class MlDsa # rubocop:disable Metrics/ClassLength
      # Size in bytes of the FIPS 204 key-generation seed (ξ).
      SEED_SIZE = 32

      ALGORITHMS = {
        "ML-DSA-44" => { public_key: 1312, secret_key: 2560, signature: 2420, nist_level: 2 },
        "ML-DSA-65" => { public_key: 1952, secret_key: 4032, signature: 3309, nist_level: 3 },
        "ML-DSA-87" => { public_key: 2592, secret_key: 4896, signature: 4627, nist_level: 5 }
      }.freeze

      @sign_handles = {}
      @sign_handles_mutex = Mutex.new

      def self.sign_handle(algorithm)
        @sign_handles_mutex.synchronize do
          @sign_handles[algorithm] ||= begin
            h = LibOQS.OQS_SIG_new(algorithm)
            raise LiboqsError, "Failed to initialize #{algorithm}" if h.null?

            h
          end
        end
      end

      @verify_handles = {}
      @verify_handles_mutex = Mutex.new

      def self.verify_handle(algorithm)
        @verify_handles_mutex.synchronize do
          @verify_handles[algorithm] ||= begin
            h = LibOQS.OQS_SIG_new(algorithm)
            raise LiboqsError, "Failed to initialize #{algorithm}" if h.null?

            h
          end
        end
      end

      # Drop the process-wide cache of `OQS_SIG` handles.
      #
      # The first call to {.sign_handle} or {.verify_handle} in a process
      # (or after this reset) lazily allocates a fresh handle. The
      # inherited handles in the child are not explicitly freed — doing
      # so can confuse `malloc` bookkeeping across forked processes. The
      # handles leak until process exit (≤3 algorithms × <1 KB each),
      # which is negligible.
      #
      # Prefer the public {JWT::PQ.reset_handles!} wrapper from
      # application code.
      #
      # @api private
      # @return [void]
      def self.reset_handles!
        @sign_handles_mutex.synchronize { @sign_handles.clear }
        @verify_handles_mutex.synchronize { @verify_handles.clear }
      end

      def self.backend_name
        :liboqs
      end

      attr_reader :algorithm

      def initialize(algorithm)
        algorithm = algorithm.to_s
        unless ALGORITHMS.key?(algorithm)
          raise UnsupportedAlgorithmError,
                "Unsupported algorithm: #{algorithm}. " \
                "Supported: #{ALGORITHMS.keys.join(", ")}"
        end

        @algorithm = algorithm
        @sizes = ALGORITHMS[algorithm]
      end

      # Generate a new keypair.
      # Returns [public_key_bytes, secret_key_bytes]
      def keypair
        sig = LibOQS.OQS_SIG_new(@algorithm)
        raise LiboqsError, "Failed to initialize #{@algorithm}" if sig.null?

        pk = FFI::MemoryPointer.new(:uint8, @sizes[:public_key])
        sk = FFI::MemoryPointer.new(:uint8, @sizes[:secret_key])

        status = LibOQS.OQS_SIG_keypair(sig, pk, sk)
        raise LiboqsError, "Keypair generation failed for #{@algorithm}" unless status == LibOQS::OQS_SUCCESS

        [pk.read_bytes(@sizes[:public_key]), sk.read_bytes(@sizes[:secret_key])]
      ensure
        sk&.clear
        LibOQS.OQS_SIG_free(sig) if sig && !sig.null?
      end

      # Whether the loaded liboqs can derive a keypair from a seed.
      def seed_keypair_available?
        !LibOQS.seed_keypair_function(@algorithm).nil?
      end

      # Why keys cannot be derived from a seed here, for error messages.
      def seed_keygen_unavailable_reason
        "the loaded liboqs cannot derive keys from a seed (use the liboqs bundled with jwt-pq)"
      end

      # Derive the keypair for a 32-byte seed (FIPS 204
      # ML-DSA.KeyGen_internal). Deterministic: the same seed always gives
      # the same keypair.
      # Returns [public_key_bytes, secret_key_bytes]
      def keypair_from_seed(seed)
        validate_seed!(seed)
        function = LibOQS.seed_keypair_function(@algorithm)
        unless function
          raise LiboqsError,
                "The loaded liboqs does not export seeded key generation for #{@algorithm}. " \
                "Use the liboqs bundled with jwt-pq (unset OQS_LIB, or reinstall without " \
                "JWT_PQ_USE_SYSTEM_LIBRARIES) to create keys from a seed."
        end

        seed_buf = FFI::MemoryPointer.new(:uint8, SEED_SIZE).put_bytes(0, seed)
        pk = FFI::MemoryPointer.new(:uint8, @sizes[:public_key])
        sk = FFI::MemoryPointer.new(:uint8, @sizes[:secret_key])

        status = LibOQS.public_send(function, pk, sk, seed_buf)
        raise LiboqsError, "Key derivation from seed failed for #{@algorithm}" unless status.zero?

        [pk.read_bytes(@sizes[:public_key]), sk.read_bytes(@sizes[:secret_key])]
      ensure
        seed_buf&.clear
        sk&.clear
      end

      # Message signed and verified to check an expanded private key.
      PROBE_MESSAGE = "jwt-pq private/public key consistency check"

      # Whether the expanded `private_key` belongs to `public_key`, by
      # signing a probe message and verifying it. Only with a liboqs that
      # caps its signing loop ({LibOQS.bounded_signing?}): with an older
      # one a crafted key could keep the probe signing forever, so this
      # returns nil (not checked).
      #
      # @return [Boolean, nil]
      # @raise [SignatureError] if liboqs cannot sign with the key.
      def check_expanded_key(public_key, private_key)
        return nil unless LibOQS.bounded_signing?

        verify(PROBE_MESSAGE, sign(PROBE_MESSAGE, private_key), public_key)
      end

      # Sign a message with a secret key.
      # Returns the signature bytes.
      def sign(message, secret_key)
        validate_key_size!(secret_key, :secret_key)

        sk_buf = FFI::MemoryPointer.new(:uint8, secret_key.bytesize)
        sk_buf.put_bytes(0, secret_key)
        sign_with_sk_buffer(message, sk_buf)
      ensure
        sk_buf&.clear
      end

      # Faster sign path: takes a pre-populated FFI::MemoryPointer holding the
      # secret key. Caller is responsible for buffer lifecycle (allocation,
      # zeroing). Used by JWT::PQ::Key to avoid re-allocating+copying the
      # secret key on every sign call.
      #
      # `context` is the FIPS 204 context string (at most 255 bytes), or
      # nil for the empty context that plain ML-DSA JWS uses.
      def sign_with_sk_buffer(message, sk_buf, context = nil)
        sig = self.class.sign_handle(@algorithm)
        sig_buf = FFI::MemoryPointer.new(:uint8, @sizes[:signature])
        sig_len = FFI::MemoryPointer.new(:size_t)
        msg_buf = FFI::MemoryPointer.from_string(message)

        status =
          if context
            ctx_buf = context_buffer(context)
            LibOQS.OQS_SIG_sign_with_ctx_str(sig, sig_buf, sig_len, msg_buf, message.bytesize,
                                             ctx_buf, context.bytesize, sk_buf)
          else
            LibOQS.OQS_SIG_sign(sig, sig_buf, sig_len, msg_buf, message.bytesize, sk_buf)
          end
        raise SignatureError, "Signing failed for #{@algorithm}" unless status == LibOQS::OQS_SUCCESS

        sig_buf.read_bytes(sig_len.read(:size_t))
      end

      # Verify a signature against a message and public key.
      # Returns true if valid, false otherwise.
      def verify(message, signature, public_key)
        validate_key_size!(public_key, :public_key)

        pk_buf = FFI::MemoryPointer.new(:uint8, public_key.bytesize)
        pk_buf.put_bytes(0, public_key)
        verify_with_pk_buffer(message, signature, pk_buf)
      end

      # Faster verify path: takes a pre-populated FFI::MemoryPointer holding
      # the public key. Caller is responsible for buffer lifecycle. Used by
      # JWT::PQ::Key to avoid re-allocating+copying the public key on every
      # verify call.
      #
      # `context` as in {#sign_with_sk_buffer}.
      def verify_with_pk_buffer(message, signature, pk_buf, context = nil)
        sig = self.class.verify_handle(@algorithm)
        msg_buf = FFI::MemoryPointer.from_string(message)
        sig_buf = FFI::MemoryPointer.new(:uint8, signature.bytesize)
        sig_buf.put_bytes(0, signature)

        status =
          if context
            ctx_buf = context_buffer(context)
            LibOQS.OQS_SIG_verify_with_ctx_str(sig, msg_buf, message.bytesize, sig_buf, signature.bytesize,
                                               ctx_buf, context.bytesize, pk_buf)
          else
            LibOQS.OQS_SIG_verify(sig, msg_buf, message.bytesize, sig_buf, signature.bytesize, pk_buf)
          end
        status == LibOQS::OQS_SUCCESS
      end

      # Build the per-key handle {Key} keeps for its lifetime: FFI
      # buffers holding the public and (when present) private key.
      def load_key(public_key, private_key)
        KeyHandle.new(self, public_key, private_key)
      end

      # Key sizes for this algorithm
      def public_key_size
        @sizes[:public_key]
      end

      def secret_key_size
        @sizes[:secret_key]
      end

      def signature_size
        @sizes[:signature]
      end

      private

      # The context string in native memory. Raises when the loaded liboqs
      # cannot take one: that is the host's library, not a bad signature.
      def context_buffer(context)
        unless LibOQS.context_strings?
          # simplecov:disable — reached only with a liboqs older than 0.12.0
          raise LiboqsError, "The loaded liboqs cannot sign or verify #{@algorithm} with a context string, " \
                             "which composite ML-DSA needs (liboqs 0.12.0 or later)"
          # simplecov:enable
        end
        raise ArgumentError, "ML-DSA context string longer than 255 bytes" if context.bytesize > 255

        FFI::MemoryPointer.from_string(context)
      end

      def validate_seed!(seed)
        return if seed.is_a?(String) && seed.bytesize == SEED_SIZE

        got = seed.is_a?(String) ? "#{seed.bytesize} bytes" : seed.class
        raise KeyError, "Invalid seed for #{@algorithm}: expected #{SEED_SIZE} bytes, got #{got}"
      end

      def validate_key_size!(key, type)
        expected = @sizes[type]
        return if key.bytesize == expected

        raise KeyError,
              "Invalid #{type} size for #{@algorithm}: " \
              "expected #{expected} bytes, got #{key.bytesize}"
      end

      # One key's FFI buffers, allocated eagerly at construction:
      # `@var ||= ...` is not atomic under MRI, so lazy allocation could
      # leave two unzeroed copies of the secret key behind. Each handle
      # holds exactly one copy of each buffer for its lifetime.
      #
      # A GC finalizer zeros the secret-key buffer before FFI releases it,
      # so a forgotten {Key#destroy!} cannot leak key bytes to the
      # allocator. The finalizer closes over the buffer only, not the
      # handle, so it does not pin the handle from GC.
      class KeyHandle
        def self.finalizer_for(sk_buffer)
          proc { sk_buffer.clear }
        end
        private_class_method :finalizer_for

        def initialize(ml_dsa, public_key, private_key)
          @ml_dsa = ml_dsa
          # simplecov:disable — defensive: Key, the only caller, always passes a public key (Key.check_sizes! requires one)
          @pk_buffer = FFI::MemoryPointer.new(:uint8, public_key.bytesize).put_bytes(0, public_key) if public_key
          # simplecov:enable
          return unless private_key

          @sk_buffer = FFI::MemoryPointer.new(:uint8, private_key.bytesize).put_bytes(0, private_key)
          ObjectSpace.define_finalizer(self, self.class.send(:finalizer_for, @sk_buffer))
        end

        def private?
          !@sk_buffer.nil?
        end

        def sign(message, context = nil)
          raise KeyError, "Private key not available — cannot sign" unless @sk_buffer

          @ml_dsa.sign_with_sk_buffer(message, @sk_buffer, context)
        end

        def verify(message, signature, context = nil)
          @ml_dsa.verify_with_pk_buffer(message, signature, @pk_buffer, context)
        end

        def clear_private!
          @sk_buffer&.clear
          @sk_buffer = nil
        end
      end
    end
  end
end
