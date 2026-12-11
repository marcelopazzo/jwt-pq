# frozen_string_literal: true

require "ed25519"

RSpec.describe JWT::PQ::HybridKey do
  describe ".generate" do
    it "creates a hybrid key with default ML-DSA-65" do
      key = described_class.generate
      expect(key.algorithm).to eq("ML-DSA-65")
      expect(key.hybrid_algorithm).to eq("EdDSA+ML-DSA-65")
      expect(key).to be_private
    end

    JWT::PQ::MlDsa::ALGORITHMS.each_key do |alg_name|
      it "creates a hybrid key with #{alg_name}" do
        symbol = alg_name.downcase.tr("-", "_").to_sym
        key = described_class.generate(symbol)
        expect(key.algorithm).to eq(alg_name)
        expect(key.hybrid_algorithm).to eq("EdDSA+#{alg_name}")
      end
    end

    it "raises UnsupportedAlgorithmError for a nil algorithm" do
      expect { described_class.generate(nil) }.to raise_error(JWT::PQ::UnsupportedAlgorithmError, /NilClass/)
    end

    it "raises MissingDependencyError when ed25519 is not available" do
      allow(described_class).to receive(:require).with("ed25519").and_raise(LoadError)
      expect { described_class.generate }.to raise_error(JWT::PQ::MissingDependencyError, /gem 'ed25519'/)
    end
  end

  describe "deprecation" do
    after { described_class.instance_variable_set(:@deprecation_warned, true) }

    it "warns once per process that EdDSA+ML-DSA-* is deprecated" do
      described_class.instance_variable_set(:@deprecation_warned, false)
      expect { described_class.generate(:ml_dsa_44) }
        .to output(/EdDSA\+ML-DSA-\* hybrid format .* is deprecated.*CompositeKey/).to_stderr
      expect { described_class.generate(:ml_dsa_44) }.not_to output.to_stderr
    end

    it "does not stop a subclass from being built" do
      expect(Class.new(described_class).generate(:ml_dsa_44)).to be_a(described_class)
    end

    it "still signs and verifies" do
      key = described_class.generate(:ml_dsa_44)
      token = JWT.encode({ "a" => 1 }, key, "EdDSA+ML-DSA-44")
      expect(JWT.decode(token, key, true, algorithms: ["EdDSA+ML-DSA-44"]).first).to eq("a" => 1)
    end
  end

  describe ".new" do
    let(:ed_key) { Ed25519::SigningKey.generate }
    let(:ml_key) { JWT::PQ::Key.generate(:ml_dsa_44) }

    it "accepts an Ed25519::SigningKey" do
      key = described_class.new(ed25519: ed_key, ml_dsa: ml_key)
      expect(key.ed25519_signing_key).to eq(ed_key)
      expect(key.ed25519_verify_key).to eq(ed_key.verify_key)
      expect(key).to be_private
    end

    it "accepts an Ed25519::VerifyKey (verification only)" do
      key = described_class.new(ed25519: ed_key.verify_key, ml_dsa: ml_key)
      expect(key.ed25519_signing_key).to be_nil
      expect(key.ed25519_verify_key).to eq(ed_key.verify_key)
      expect(key).not_to be_private
    end

    it "is not private when ML-DSA key has no private component" do
      pub_ml = JWT::PQ::Key.from_public_key(:ml_dsa_44, ml_key.public_key)
      key = described_class.new(ed25519: ed_key, ml_dsa: pub_ml)
      expect(key).not_to be_private
    end

    it "raises for invalid Ed25519 key type" do
      expect { described_class.new(ed25519: "not a key", ml_dsa: ml_key) }
        .to raise_error(JWT::PQ::KeyError, /Ed25519/)
    end

    ["not a key", nil, Ed25519::SigningKey.generate].each do |bad|
      it "raises KeyError at construction for a #{bad.class} ML-DSA key" do
        expect { described_class.new(ed25519: ed_key, ml_dsa: bad) }
          .to raise_error(JWT::PQ::KeyError, /JWT::PQ::Key, got #{bad.class}/)
      end
    end
  end

  describe "#inspect" do
    let(:key) { described_class.generate(:ml_dsa_44) }

    it "does not expose key material" do
      output = key.inspect
      expect(output).to include("EdDSA+ML-DSA-44")
      expect(output).to include("private=true")
      expect(output).not_to include(key.ml_dsa_key.private_key)
    end

    it "is used by to_s" do
      expect(key.to_s).to eq(key.inspect)
    end
  end

  describe "#sign" do
    it "raises KeyError, before signing with either half, when the Ed25519 half is verification-only" do
      ml_key = JWT::PQ::Key.generate(:ml_dsa_44)
      key = described_class.new(ed25519: Ed25519::SigningKey.generate.verify_key, ml_dsa: ml_key)
      allow(ml_key).to receive(:sign).and_call_original

      expect { key.sign("data") }.to raise_error(JWT::PQ::KeyError, /Ed25519 private key not available/)
      expect(ml_key).not_to have_received(:sign)
    end
  end

  describe "#destroy!" do
    let(:key) { described_class.generate(:ml_dsa_44) }

    it "zeros both key components" do
      expect(key).to be_private
      key.destroy!
      expect(key).not_to be_private
      expect(key.ed25519_signing_key).to be_nil
      expect(key.ml_dsa_key).not_to be_private
    end

    it "prevents signing after destroy" do
      key.destroy!
      expect do
        JWT.encode({ "sub" => "1" }, key, "EdDSA+ML-DSA-44")
      end.to raise_error(JWT::EncodeError)
    end

    it "is safe to call on a verify-only key" do
      verify_key = described_class.new(
        ed25519: key.ed25519_verify_key,
        ml_dsa: JWT::PQ::Key.from_public_key(:ml_dsa_44, key.ml_dsa_key.public_key)
      )
      expect(verify_key.destroy!).to be true
    end

    it "zeros the Ed25519 seed (@seed) in place" do
      ed_sk = Ed25519::SigningKey.generate
      hybrid = described_class.new(
        ed25519: ed_sk,
        ml_dsa: JWT::PQ::Key.generate(:ml_dsa_44)
      )

      hybrid.destroy!

      expect(ed_sk.to_bytes).to eq("\0" * 32)
    end

    it "zeros the Ed25519 @keypair (seed || public_key) in place" do
      ed_sk = Ed25519::SigningKey.generate
      hybrid = described_class.new(
        ed25519: ed_sk,
        ml_dsa: JWT::PQ::Key.generate(:ml_dsa_44)
      )
      # Capture the internal keypair String before destroy so we can verify
      # the live object (attr_reader returns the ivar by reference) got wiped.
      keypair_ref = ed_sk.keypair
      expect(keypair_ref.bytesize).to eq(64)

      hybrid.destroy!

      expect(keypair_ref).to eq("\0" * 64)
      expect(ed_sk.keypair).to eq("\0" * 64)
    end

    # String#replace would release the old buffer with the seed still in
    # it; the bytes must be overwritten where they are.
    it "overwrites the Ed25519 seed and keypair without moving them" do
      ed_sk = Ed25519::SigningKey.generate
      hybrid = described_class.new(ed25519: ed_sk, ml_dsa: JWT::PQ::Key.generate(:ml_dsa_44))
      strings = [ed_sk.to_bytes, ed_sk.keypair]
      addresses = strings.map { |s| [s].pack("p").unpack1("J") }

      hybrid.destroy!

      expect(strings.map { |s| [s].pack("p").unpack1("J") }).to eq(addresses)
      expect(strings.map { |s| s.bytes.uniq }).to eq([[0], [0]])
    end

    it "drops a frozen Ed25519 seed, which it cannot overwrite, without raising" do
      ed_sk = Ed25519::SigningKey.new(Random.bytes(32).freeze)
      hybrid = described_class.new(ed25519: ed_sk, ml_dsa: JWT::PQ::Key.generate(:ml_dsa_44))

      expect(hybrid.destroy!).to be true
      expect(hybrid.ed25519_signing_key).to be_nil
      expect(ed_sk.keypair.bytes.uniq).to eq([0])
    end
  end

  describe "#dup and #clone" do
    it "refuse to copy a hybrid key, which would share its component keys" do
      key = described_class.generate(:ml_dsa_44)

      expect { key.dup }.to raise_error(TypeError, /cannot be copied/)
      expect { key.clone }.to raise_error(TypeError, /cannot be copied/)
    end
  end
end
