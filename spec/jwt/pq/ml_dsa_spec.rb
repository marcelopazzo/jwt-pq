# frozen_string_literal: true

# These examples exercise the liboqs FFI layer, which is not loaded on
# the OpenSSL backend.
return unless JWT::PQ.backend == :liboqs

RSpec.describe JWT::PQ::MlDsa do
  described_class::ALGORITHMS.each_key do |alg_name|
    context "with #{alg_name}" do
      subject(:ml_dsa) { described_class.new(alg_name) }

      let(:sizes) { described_class::ALGORITHMS[alg_name] }

      describe "#keypair" do
        it "generates keys of the correct sizes" do
          pk, sk = ml_dsa.keypair
          expect(pk.bytesize).to eq(sizes[:public_key])
          expect(sk.bytesize).to eq(sizes[:secret_key])
        end

        it "generates different keypairs each time" do
          pk1, = ml_dsa.keypair
          pk2, = ml_dsa.keypair
          expect(pk1).not_to eq(pk2)
        end
      end

      describe "#sign" do
        let(:keypair) { ml_dsa.keypair }
        let(:public_key) { keypair[0] }
        let(:secret_key) { keypair[1] }

        it "produces a signature within expected size" do
          sig = ml_dsa.sign("test message", secret_key)
          expect(sig.bytesize).to be <= sizes[:signature]
          expect(sig.bytesize).to be > 0
        end

        it "produces different signatures for different messages" do
          sig1 = ml_dsa.sign("message one", secret_key)
          sig2 = ml_dsa.sign("message two", secret_key)
          expect(sig1).not_to eq(sig2)
        end

        it "raises KeyError for wrong-size secret key" do
          expect { ml_dsa.sign("msg", "short") }.to raise_error(JWT::PQ::KeyError, /secret_key/)
        end
      end

      describe "#verify" do
        let(:keypair) { ml_dsa.keypair }
        let(:public_key) { keypair[0] }
        let(:secret_key) { keypair[1] }
        let(:message) { "test message for verification" }
        let(:signature) { ml_dsa.sign(message, secret_key) }

        it "returns true for a valid signature" do
          expect(ml_dsa.verify(message, signature, public_key)).to be true
        end

        it "returns false for a tampered message" do
          expect(ml_dsa.verify("tampered message", signature, public_key)).to be false
        end

        it "returns false for a tampered signature" do
          bad_sig = signature.dup
          bad_sig.setbyte(0, (bad_sig.getbyte(0) + 1) % 256)
          expect(ml_dsa.verify(message, bad_sig, public_key)).to be false
        end

        it "returns false for a different public key" do
          other_pk, = ml_dsa.keypair
          expect(ml_dsa.verify(message, signature, other_pk)).to be false
        end

        it "raises KeyError for wrong-size public key" do
          expect { ml_dsa.verify(message, signature, "short") }.to raise_error(JWT::PQ::KeyError, /public_key/)
        end
      end

      describe "#signature_size" do
        it "returns the maximum signature size" do
          expect(ml_dsa.signature_size).to eq(sizes[:signature])
        end
      end

      describe "#sign and #verify with binary data" do
        it "handles binary message content" do
          ml_dsa.keypair
          ml_dsa.keypair[0] # different key to ensure independence
          pk, sk = ml_dsa.keypair

          binary_msg = (0..255).map(&:chr).join
          sig = ml_dsa.sign(binary_msg, sk)
          expect(ml_dsa.verify(binary_msg, sig, pk)).to be true
        end

        it "handles empty message" do
          pk, sk = ml_dsa.keypair
          sig = ml_dsa.sign("", sk)
          expect(ml_dsa.verify("", sig, pk)).to be true
        end
      end
    end
  end

  describe "#keypair_from_seed", :seed_keygen do
    let(:ml_dsa) { described_class.new("ML-DSA-44") }

    [16, 31, 33].each do |size|
      it "rejects a #{size}-byte seed instead of padding or truncating it" do
        expect { ml_dsa.keypair_from_seed("\x01" * size) }
          .to raise_error(JWT::PQ::KeyError, /expected 32 bytes/)
      end
    end

    it "rejects a seed that is not a String" do
      expect { ml_dsa.keypair_from_seed(nil) }.to raise_error(JWT::PQ::KeyError)
    end
  end

  describe ".new" do
    it "raises UnsupportedAlgorithmError for unknown algorithm" do
      expect { described_class.new("ML-DSA-999") }.to raise_error(
        JWT::PQ::UnsupportedAlgorithmError, /ML-DSA-999/
      )
    end
  end

  # Failures reported by liboqs itself. OQS_SIG_new returns NULL for a
  # parameter set the library was built without; signing fails once
  # liboqs 0.16.0's cap on signing attempts is reached.
  describe "when liboqs reports a failure" do
    let(:ml_dsa) { described_class.new("ML-DSA-44") }
    let(:lib) { JWT::PQ::LibOQS }

    around do |example|
      described_class.reset_handles!
      example.run
    ensure
      described_class.reset_handles!
    end

    it "raises LiboqsError when liboqs cannot allocate the parameter set, freeing nothing" do
      allow(lib).to receive(:OQS_SIG_new).and_return(FFI::Pointer::NULL)
      allow(lib).to receive(:OQS_SIG_free)

      expect { ml_dsa.keypair }.to raise_error(JWT::PQ::LiboqsError, "Failed to initialize ML-DSA-44")
      expect { described_class.sign_handle("ML-DSA-44") }.to raise_error(JWT::PQ::LiboqsError, "Failed to initialize ML-DSA-44")
      expect { described_class.verify_handle("ML-DSA-44") }.to raise_error(JWT::PQ::LiboqsError, "Failed to initialize ML-DSA-44")
      expect(lib).not_to have_received(:OQS_SIG_free)
    end

    it "raises LiboqsError when key generation fails, and still frees the handle" do
      allow(lib).to receive(:OQS_SIG_keypair).and_return(lib::OQS_ERROR)
      allow(lib).to receive(:OQS_SIG_free).and_call_original

      expect { ml_dsa.keypair }.to raise_error(JWT::PQ::LiboqsError, "Keypair generation failed for ML-DSA-44")
      expect(lib).to have_received(:OQS_SIG_free).once
    end

    it "raises LiboqsError when key derivation from a seed fails", :seed_keygen do
      allow(lib).to receive(lib.seed_keypair_function("ML-DSA-44")).and_return(lib::OQS_ERROR)

      expect { ml_dsa.keypair_from_seed("\x01".b * 32) }
        .to raise_error(JWT::PQ::LiboqsError, "Key derivation from seed failed for ML-DSA-44")
    end

    it "raises SignatureError when liboqs refuses to sign" do
      _, sk = ml_dsa.keypair
      allow(lib).to receive(:OQS_SIG_sign).and_return(lib::OQS_ERROR)

      expect { ml_dsa.sign("message", sk) }.to raise_error(JWT::PQ::SignatureError, "Signing failed for ML-DSA-44")
    end
  end

  describe JWT::PQ::MlDsa::KeyHandle do
    describe ".finalizer_for (GC safety net)" do
      it "returns a proc that zeros the given FFI buffer when called" do
        size = 32
        buffer = FFI::MemoryPointer.new(:uint8, size).put_bytes(0, "A" * size)

        finalizer = described_class.send(:finalizer_for, buffer)
        expect(finalizer).to be_a(Proc)
        finalizer.call

        expect(buffer.read_bytes(size)).to eq("\0" * size)
      end

      it "is idempotent — calling the proc on an already-zeroed buffer is a no-op" do
        size = 16
        buffer = FFI::MemoryPointer.new(:uint8, size).put_bytes(0, "B" * size)
        finalizer = described_class.send(:finalizer_for, buffer)

        finalizer.call
        expect { finalizer.call }.not_to raise_error
        expect(buffer.read_bytes(size)).to eq("\0" * size)
      end
    end

    it "holds no secret-key buffer for a verification-only key" do
      key = JWT::PQ::Key.generate(:ml_dsa_44)
      handle = JWT::PQ::MlDsa.new("ML-DSA-44").load_key(key.public_key, nil)

      expect(handle).not_to be_private
      expect(handle.instance_variable_get(:@sk_buffer)).to be_nil
    end

    it "zeros the secret-key buffer on clear_private!" do
      key = JWT::PQ::Key.generate(:ml_dsa_44)
      handle = JWT::PQ::MlDsa.new("ML-DSA-44").load_key(key.public_key, key.private_key)
      buffer = handle.instance_variable_get(:@sk_buffer)

      handle.clear_private!

      expect(buffer.read_bytes(key.private_key.bytesize)).to eq("\0" * key.private_key.bytesize)
      expect(handle).not_to be_private
    end
  end
end
