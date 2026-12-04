# frozen_string_literal: true

require "securerandom"

RSpec.describe JWT::PQ::OpenSSLMlDsa do
  describe ".supported?" do
    it "is a boolean probe that never raises" do
      expect(described_class.supported?).to be(true).or be(false)
    end
  end

  # The memoized .unsupported_reason runs this probe once per process.
  describe "the support probe" do
    def probe
      described_class.send(:probe)
    end

    it "blames the library when it cannot generate an ML-DSA key" do
      # As if the gem were new enough, so only the library is missing.
      allow(OpenSSL::PKey).to receive(:respond_to?).and_call_original
      allow(OpenSSL::PKey).to receive(:respond_to?).with(:new_raw_private_key).and_return(true)
      allow(OpenSSL::PKey).to receive(:generate_key).and_raise(OpenSSL::PKey::PKeyError, "unsupported algorithm")

      expect(probe).to include("has no ML-DSA", "OpenSSL 3.5 or later is needed")
    end

    it "asks for a newer openssl gem when it lacks the raw key methods" do
      allow(OpenSSL::PKey).to receive(:respond_to?).and_call_original
      allow(OpenSSL::PKey).to receive(:respond_to?).with(:new_raw_private_key).and_return(false)

      expect(probe).to include("has no raw key support", 'gem "openssl", ">= 4.0"')
    end

    context "with an OpenSSL library that has ML-DSA and a gem with raw key methods" do
      before do
        skip "the openssl gem here has no raw key methods" unless OpenSSL::PKey.respond_to?(:new_raw_private_key)
        skip "the OpenSSL here has no ML-DSA" if probe&.include?("has no ML-DSA")
      end

      it "asks for a newer openssl gem when it cannot import raw ML-DSA keys" do
        allow(OpenSSL::PKey).to receive(:new_raw_private_key).and_raise(OpenSSL::PKey::PKeyError, "algorithm ML-DSA-44 not found")

        expect(probe).to include("cannot import raw ML-DSA keys", "openssl gem #{OpenSSL::VERSION}", 'gem "openssl", ">= 4.0"')
      end

      it "asks for a newer openssl gem when keys cannot export raw bytes" do
        allow(OpenSSL::PKey).to receive(:generate_key).and_return(Object.new)

        expect(probe).to include("cannot export raw keys", 'gem "openssl", ">= 4.0"')
      end
    end

    it "finds nothing missing on a usable OpenSSL", :openssl do
      expect(probe).to be_nil
      expect(described_class.unsupported_reason).to be_nil
    end
  end

  context "when OpenSSL has ML-DSA", :openssl do
    JWT::PQ::MlDsa::ALGORITHMS.each do |alg, sizes|
      context "with #{alg}" do
        subject(:ml_dsa) { described_class.new(alg) }

        it "generates keys of the FIPS 204 sizes (expanded private key)" do
          pk, sk = ml_dsa.keypair

          expect(pk.bytesize).to eq(sizes[:public_key])
          expect(sk.bytesize).to eq(sizes[:secret_key])
        end

        it "signs and verifies" do
          pk, sk = ml_dsa.keypair
          sig = ml_dsa.sign("message", sk)

          expect(sig.bytesize).to eq(sizes[:signature])
          expect(ml_dsa.verify("message", sig, pk)).to be true
          expect(ml_dsa.verify("other", sig, pk)).to be false
        end

        it "returns false, not an exception, for a malformed signature" do
          pk, = ml_dsa.keypair

          expect(ml_dsa.verify("message", "\x00" * 10, pk)).to be false
        end

        it "derives the same keypair from the same seed" do
          seed = "\x42".b * 32

          first = ml_dsa.keypair_from_seed(seed)

          expect(ml_dsa.keypair_from_seed(seed)).to eq(first)
        end

        it "raises KeyError for a key of the wrong size" do
          expect { ml_dsa.load_key("\x00" * 10, nil) }.to raise_error(JWT::PQ::KeyError)
        end

        it "derives the keypair from a seed in any encoding" do
          seed = SecureRandom.random_bytes(32)

          expect(ml_dsa.keypair_from_seed(seed.dup.force_encoding(Encoding::UTF_8))).to eq(ml_dsa.keypair_from_seed(seed))
        end

        it "checks an expanded private key against the public key in full" do
          pk, sk = ml_dsa.keypair
          other_pk, other_sk = ml_dsa.keypair
          flipped = sk.dup.tap { |s| s.setbyte(200, s.getbyte(200) ^ 0x80) }

          expect(ml_dsa.check_expanded_key(pk, sk)).to be true
          expect(ml_dsa.check_expanded_key(other_pk, sk)).to be false
          expect(ml_dsa.check_expanded_key(pk, other_sk)).to be false
          expect(ml_dsa.check_expanded_key(pk, flipped)).to be false
        end
      end
    end

    it "reports itself as the openssl backend" do
      expect(described_class.backend_name).to eq(:openssl)
    end

    describe "when OpenSSL refuses seed-only PKCS#8" do
      around do |example|
        saved = described_class.instance_variable_get(:@seed_import)
        described_class.remove_instance_variable(:@seed_import) if described_class.instance_variable_defined?(:@seed_import)
        example.run
      ensure
        described_class.instance_variable_set(:@seed_import, saved) unless saved.nil?
      end

      before do
        allow(OpenSSL::PKey).to receive(:read).and_call_original
        allow(OpenSSL::PKey).to receive(:read).with(satisfy { |der| der.is_a?(String) && der.bytesize < 100 })
                                              .and_raise(OpenSSL::PKey::PKeyError, "unsupported input format")
      end

      it "reports seeded key generation as unavailable" do
        expect(described_class.new("ML-DSA-44").seed_keypair_available?).to be false
      end

      it "says what to check in OpenSSL, not liboqs, when deriving a key from a seed" do
        expect { described_class.new("ML-DSA-44").keypair_from_seed("\x01".b * 32) }
          .to raise_error(JWT::PQ::BackendError, /refuses seed-only PKCS#8.*ml-dsa\.input_formats/)
      end

      it "names OpenSSL, not liboqs, when a seed priv cannot be imported", :openssl do
        b64 = ->(bytes) { Base64.urlsafe_encode64(bytes, padding: false) }
        jwk = { "kty" => "AKP", "alg" => "ML-DSA-44", "pub" => b64.call("\0".b * 1312), "priv" => b64.call("\1".b * 32) }

        expect { JWT::PQ::JWK.import(jwk) }.to raise_error(JWT::PQ::KeyError) { |e|
          expect(e.message).to include("this OpenSSL cannot derive keys from a seed")
          expect(e.message).not_to include("liboqs")
        }
      end

      it "names OpenSSL, not liboqs, when a generated key has no seed to export", :openssl do
        key = JWT::PQ::Key.generate(:ml_dsa_44)

        expect { JWT::PQ::JWK.new(key).export(include_private: true) }.to raise_error(JWT::PQ::KeyError) { |e|
          expect(e.message).to include("this OpenSSL cannot derive keys from a seed")
          expect(e.message).not_to include("liboqs")
        }
      end

      it "still generates keys, without a seed", :openssl do
        key = JWT::PQ::Key.generate(:ml_dsa_44)

        expect(key.seed).to be_nil
        expect(key.verify("m", key.sign("m"))).to be true
      end
    end
  end

  # Not tied to the active backend: runs wherever both load, such as the
  # macOS liboqs jobs, whose Ruby links an OpenSSL with ML-DSA.
  describe "interop with liboqs in the same process" do
    before do
      skip "OpenSSL here cannot be used: #{described_class.unsupported_reason}" unless described_class.supported?
      skip "liboqs not loadable here" unless JWT::PQ::Backend.available?(:liboqs)
    end

    it "derives the same keys from a seed as liboqs" do
      skip "liboqs here cannot derive keys from a seed" unless JWT::PQ::MlDsa.new("ML-DSA-65").seed_keypair_available?
      seed = SecureRandom.random_bytes(32)

      expect(described_class.new("ML-DSA-65").keypair_from_seed(seed))
        .to eq(JWT::PQ::MlDsa.new("ML-DSA-65").keypair_from_seed(seed))
    end

    it "verifies liboqs signatures, and liboqs verifies OpenSSL ones" do
      openssl = described_class.new("ML-DSA-44")
      liboqs = JWT::PQ::MlDsa.new("ML-DSA-44")
      pk, sk = liboqs.keypair

      expect(openssl.verify("m", liboqs.sign("m", sk), pk)).to be true
      expect(liboqs.verify("m", openssl.sign("m", sk), pk)).to be true
    end

    it "agrees with liboqs on which expanded keys match their public key" do
      openssl = described_class.new("ML-DSA-65")
      pk, sk = JWT::PQ::MlDsa.new("ML-DSA-65").keypair

      expect(openssl.check_expanded_key(pk, sk)).to be true
    end
  end
end
