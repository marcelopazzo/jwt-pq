# frozen_string_literal: true

RSpec.describe JWT::PQ do
  describe ".seed_keygen_available?" do
    it "is true with the bundled liboqs, for one parameter set or all", :seed_keygen do
      expect(described_class.seed_keygen_available?).to be true
      expect(described_class.seed_keygen_available?(:ml_dsa_65)).to be true
      expect(described_class.seed_keygen_available?("ML-DSA-87")).to be true
    end

    it "is false when the loaded liboqs cannot derive keys from a seed for that parameter set" do
      allow(JWT::PQ::Backend).to receive(:ml_dsa).and_wrap_original do |original, alg|
        original.call(alg).tap { |m| allow(m).to receive(:seed_keypair_available?).and_return(alg != "ML-DSA-44") }
      end

      expect(described_class.seed_keygen_available?(:ml_dsa_44)).to be false
      expect(described_class.seed_keygen_available?(:ml_dsa_65)).to be true
      expect(described_class.seed_keygen_available?).to be false
    end

    it "rejects an unknown parameter set" do
      expect { described_class.seed_keygen_available?("ML-DSA-99") }.to raise_error(JWT::PQ::Error)
    end

    it "rejects a parameter set that is not a Symbol or String" do
      expect { described_class.seed_keygen_available?(65) }
        .to raise_error(JWT::PQ::UnsupportedAlgorithmError, /Integer/)
      expect { described_class.seed_keygen_available?(false) }
        .to raise_error(JWT::PQ::UnsupportedAlgorithmError, /FalseClass/)
    end
  end

  describe ".hybrid_available?" do
    it "returns true when ed25519 is available" do
      expect(described_class.hybrid_available?).to be true
    end

    it "returns false when ed25519 cannot be required" do
      allow(described_class).to receive(:require).with("ed25519").and_raise(LoadError)
      expect(described_class.hybrid_available?).to be false
    end
  end
end
