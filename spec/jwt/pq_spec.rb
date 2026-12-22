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

  # Removed in 0.13.0. The names themselves must be unknown: a token under
  # one is refused, never accepted because one of its two signatures verifies.
  %w[ML-DSA-44 ML-DSA-65 ML-DSA-87].each do |ml_dsa|
    it "does not verify or issue the removed EdDSA+#{ml_dsa}" do
      alg = "EdDSA+#{ml_dsa}"
      key = JWT::PQ::Key.generate(ml_dsa)
      input = [%({"alg":"#{alg}"}), "{}"].map { |part| JWT::Base64.url_encode(part) }.join(".")
      token = "#{input}.#{JWT::Base64.url_encode(("\0" * 64) + key.sign(input))}"

      [alg, ml_dsa].each do |allowed|
        expect { JWT.decode(token, key, true, algorithms: [allowed]) }.to raise_error(JWT::IncorrectAlgorithm)
      end
      expect { JWT.encode({}, key, alg) }.to raise_error(JWT::EncodeError, /Unsupported signing method/)
    end
  end
end
