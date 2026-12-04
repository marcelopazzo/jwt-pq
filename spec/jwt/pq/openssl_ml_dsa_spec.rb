# frozen_string_literal: true

require "securerandom"

RSpec.describe JWT::PQ::OpenSSLMlDsa do
  describe ".supported?" do
    it "is a boolean probe that never raises" do
      expect(described_class.supported?).to be(true).or be(false)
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
      end
    end

    it "reports itself as the openssl backend" do
      expect(described_class.backend_name).to eq(:openssl)
    end

    describe "interop with liboqs in the same process" do
      before { skip "liboqs not loadable here" unless JWT::PQ::Backend.available?(:liboqs) }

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
    end
  end
end
