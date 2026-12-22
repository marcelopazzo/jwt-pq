# frozen_string_literal: true

require "json"
require "open3"
require "rbconfig"

# Whole tokens, JWKs and PEMs exchanged with ruby-jwt's own ML-DSA, which
# runs in a process that does not load jwt-pq (spec/interop/ruby_jwt_peer.rb).
# algorithms/native_ml_dsa_spec.rb covers the two in one process.
RSpec.describe "Interop with ruby-jwt's own ML-DSA" do
  before do
    skip "ruby-jwt older than 3.5.0 has no ML-DSA" unless defined?(JWT::JWA::MlDsa)
    skip "ruby-jwt's ML-DSA needs OpenSSL 3.5" unless JWT::JWA::MlDsa.supported?
  end

  def run_peer(command, alg, input = nil)
    peer = File.expand_path("../../interop/ruby_jwt_peer.rb", __dir__)
    out, err, status = Open3.capture3(RbConfig.ruby, peer, command, alg, stdin_data: JSON.generate(input))
    raise "ruby_jwt_peer.rb #{command} failed: #{err}" unless status.success?

    JSON.parse(out)
  end

  def decode(token, key, alg, **)
    JWT.decode(token, key, true, algorithms: [alg], **).first
  end

  # The same token with another payload under the same signature.
  def tamper(token)
    header, _payload, signature = token.split(".")
    [header, JWT::Base64.url_encode(JSON.generate("iss" => "mallory")), signature].join(".")
  end

  { "ML-DSA-44" => "ML-DSA-65", "ML-DSA-65" => "ML-DSA-87", "ML-DSA-87" => "ML-DSA-44" }.each do |alg, other_alg|
    describe "#{alg} issued by ruby-jwt" do
      let(:theirs) { run_peer("issue", alg) }
      let(:payload) { { "iss" => "ruby-jwt" } }
      let(:public_key) { JWT::PQ::Key.from_pem(theirs["public_pem"]) }

      it "verifies the token with their public JWK and PEM" do
        expect(decode(theirs["token"], nil, alg, jwks: { "keys" => [theirs["public_jwk"]] })).to eq(payload)
        expect(decode(theirs["token"], JWT::PQ::JWK.import(theirs["public_jwk"]), alg)).to eq(payload)
        expect(decode(theirs["token"], public_key, alg)).to eq(payload)
      end

      it "rejects a tampered token and a key of another parameter set" do
        other = JWT::PQ::Key.generate(other_alg)

        expect { decode(tamper(theirs["token"]), public_key, alg) }.to raise_error(JWT::VerificationError)
        expect { decode(theirs["token"], other, alg) }.to raise_error(JWT::VerificationError)
      end

      it "computes the same RFC 7638 thumbprint" do
        expect(public_key.jwk_thumbprint).to eq(theirs["thumbprint"])
      end

      it "signs with their private JWK and PEM", :seed_keygen do
        [JWT::PQ::JWK.import(theirs["private_jwk"]), JWT::PQ::Key.from_pem(theirs["private_pem"])].each do |key|
          expect(key).to be_private
          expect(decode(JWT.encode({ "k" => 1 }, key, alg), public_key, alg)).to eq("k" => 1)
        end
      end
    end

    describe "#{alg} issued by jwt-pq" do
      let(:key) { JWT::PQ::Key.generate(alg) }
      let(:payload) { { "iss" => "jwt-pq" } }
      let(:token) { JWT.encode(payload, key, alg, { kid: key.jwk_thumbprint }) }
      let(:material) do
        {
          token: token, tampered: tamper(token),
          public_jwk: JWT::JWK.new(key).export, public_pem: key.to_pem,
          other_pem: JWT::PQ::Key.generate(other_alg).to_pem
        }
      end

      it "is verified by ruby-jwt with our public JWK and PEM, and rejected when it must be" do
        result = run_peer("verify", alg, material)

        expect(result).to eq(
          "with_jwks" => payload, "with_pem" => payload,
          "tampered" => "JWT::VerificationError", "other_key" => "JWT::IncorrectAlgorithm",
          "thumbprint" => key.jwk_thumbprint
        )
      end

      it "lets ruby-jwt sign with our private JWK and PEM", :seed_keygen do
        private_material = { private_jwk: JWT::JWK.new(key).export(include_private: true), private_pem: key.private_to_pem }
        result = run_peer("verify", alg, material.merge(private_material))

        expect(decode(result.fetch("signed_with_jwk"), key, alg)).to eq("iss" => "ruby-jwt")
        expect(decode(result.fetch("signed_with_pem"), key, alg)).to eq("iss" => "ruby-jwt")
      end
    end
  end
end
