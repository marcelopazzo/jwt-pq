# frozen_string_literal: true

require "digest"
require "json"

RSpec.describe "ML-DSA keyGen KATs (NIST ACVP) and RFC 9964 example seeds", :seed_keygen do
  fixture_path = File.expand_path("../../fixtures/ml_dsa_acvp_keygen.json", __dir__)
  fixture = JSON.parse(File.read(fixture_path))

  counts = fixture["groups"].to_h { |g| [g["parameterSet"], g["tests"].size] }
  raise "expected 25 keyGen vectors per parameter set, got #{counts}" unless counts.values.uniq == [25] && counts.size == 3

  fixture["groups"].each do |group|
    context "with #{group["parameterSet"]}" do
      group["tests"].each do |tc|
        it "tcId=#{tc["tcId"]} derives the expected keypair from the seed" do
          key = JWT::PQ::Key.from_seed(group["parameterSet"], [tc["seed"]].pack("H*"))

          expect(Digest::SHA256.hexdigest(key.public_key)).to eq(tc["pkSha256"])
          expect(Digest::SHA256.hexdigest(key.private_key)).to eq(tc["skSha256"])
        end
      end
    end
  end

  # RFC 9964 Appendix A.1: every example key uses the all-zero seed.
  rfc_path = File.expand_path("../../fixtures/rfc9964_appendix_a1_jwks.json", __dir__)
  JSON.parse(File.read(rfc_path)).fetch("keys").each do |example|
    it "derives the published #{example["alg"]} public key from the all-zero seed" do
      key = JWT::PQ::Key.from_seed(example["alg"], "\0" * 32)

      expect(JWT::PQ::JWK.new(key).export[:pub]).to eq(example["pub"])
      expect(key.jwk_thumbprint).to eq(example["kid"])
    end
  end

  # A second implementation: OpenSSL 3.5+ derives ML-DSA keys from a seed
  # too. Skipped where Ruby's OpenSSL cannot.
  context "when cross-checked against OpenSSL" do
    def openssl_public_key(algorithm, seed)
      OpenSSL::PKey.generate_key(algorithm, "hexseed" => seed.unpack1("H*")).raw_public_key
    rescue OpenSSL::PKey::PKeyError, NoMethodError, ArgumentError
      nil
    end

    %w[ML-DSA-44 ML-DSA-65 ML-DSA-87].each do |algorithm|
      it "derives the same #{algorithm} public key as OpenSSL" do
        require "openssl"
        seed = SecureRandom.random_bytes(32)
        expected = openssl_public_key(algorithm, seed)
        skip "Ruby's OpenSSL (#{OpenSSL::OPENSSL_LIBRARY_VERSION}) cannot derive #{algorithm} keys from a seed" unless expected

        expect(JWT::PQ::Key.from_seed(algorithm, seed).public_key).to eq(expected)
      end
    end
  end
end
