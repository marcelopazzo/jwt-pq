# frozen_string_literal: true

require "openssl"

# ruby-jwt 3.5.0 has its own ML-DSA, which takes OpenSSL::PKey::PKey keys.
# jwt-pq registers the same algorithm names, so it must keep those keys
# working next to JWT::PQ::Key.
RSpec.describe JWT::PQ::Algorithms::MlDsa do
  context "with ruby-jwt's own ML-DSA" do
    before do
      skip "ruby-jwt older than 3.5.0 has no ML-DSA" unless defined?(JWT::JWA::MlDsa)
      skip "ruby-jwt's ML-DSA needs OpenSSL 3.5" unless JWT::JWA::MlDsa.supported?
    end

    let(:payload) { { "sub" => "user-1" } }
    let(:pkey) { OpenSSL::PKey.generate_key("ML-DSA-65") }
    let(:public_pkey) { OpenSSL::PKey.read(pkey.public_to_der) }

    %w[ML-DSA-44 ML-DSA-65 ML-DSA-87].each do |alg|
      it "signs and verifies #{alg} with an OpenSSL key" do
        key = OpenSSL::PKey.generate_key(alg)
        token = JWT.encode(payload, key, alg)

        expect(JWT.decode(token, OpenSSL::PKey.read(key.public_to_der), true, algorithms: [alg]).first).to eq(payload)
      end
    end

    it "verifies tokens across the two key types" do
      pq_key = JWT::PQ::Key.from_pem(pkey.public_to_pem)
      from_openssl = JWT.encode(payload, pkey, "ML-DSA-65")

      expect(JWT.decode(from_openssl, pq_key, true, algorithms: ["ML-DSA-65"]).first).to eq(payload)

      signer = JWT::PQ::Key.generate(:ml_dsa_65)
      from_pq = JWT.encode(payload, signer, "ML-DSA-65")

      expect(JWT.decode(from_pq, OpenSSL::PKey.read(signer.to_pem), true, algorithms: ["ML-DSA-65"]).first).to eq(payload)
    end

    it "rejects a signature by another OpenSSL key" do
      token = JWT.encode(payload, OpenSSL::PKey.generate_key("ML-DSA-65"), "ML-DSA-65")

      expect { JWT.decode(token, public_pkey, true, algorithms: ["ML-DSA-65"]) }.to raise_error(JWT::VerificationError)
    end

    it "returns false, not an error, for a bad signature when another parameter set is allowed too" do
      token = JWT::EncodedToken.new(JWT.encode(payload, OpenSSL::PKey.generate_key("ML-DSA-65"), "ML-DSA-65"))

      expect(token.valid_signature?(algorithm: %w[ML-DSA-44 ML-DSA-65], key: public_pkey)).to be(false)
    end

    it "does not sign with a key of another parameter set, or a public key" do
      expect { JWT.encode(payload, pkey, "ML-DSA-44") }.to raise_error(JWT::EncodeError, /ML-DSA-65/)
      expect { JWT.encode(payload, public_pkey, "ML-DSA-65") }.to raise_error(JWT::EncodeError, /not a private key/)
    end

    it "tries every key of a list that mixes both types and parameter sets" do
      signer = JWT::PQ::Key.generate(:ml_dsa_65)
      others = [OpenSSL::PKey.generate_key("ML-DSA-44"), public_pkey]
      token = JWT.encode(payload, signer, "ML-DSA-65")

      expect(JWT.decode(token, others + [signer], true, algorithms: ["ML-DSA-65"]).first).to eq(payload)

      token = JWT.encode(payload, pkey, "ML-DSA-65")

      expect(JWT.decode(token, [signer] + others, true, algorithms: ["ML-DSA-65"]).first).to eq(payload)
    end

    it "signs and verifies with a JWK made from an OpenSSL key, in a set with jwt-pq's" do
      jwk = JWT::JWK.new(pkey, { kid: "openssl" })
      pq_jwk = JWT::JWK.new(JWT::PQ::Key.generate(:ml_dsa_65), { kid: "pq" })
      set = JWT::JWK::Set.new([jwk, pq_jwk])

      [jwk, pq_jwk].each do |signer|
        token = JWT.encode(payload, signer, "ML-DSA-65", { kid: signer.kid })

        expect(JWT.decode(token, nil, true, algorithms: ["ML-DSA-65"], jwks: set).first).to eq(payload)
        expect(JWT.decode(token, nil, true, algorithms: ["ML-DSA-65"], jwks: set.export).first).to eq(payload)
      end
    end
  end

  it "still asks for a JWT::PQ::Key when given a classical OpenSSL key" do
    rsa = OpenSSL::PKey::RSA.new(2048)

    expect { JWT.encode({}, rsa, "ML-DSA-65") }.to raise_error(JWT::EncodeError, /Expected a JWT::PQ::Key/)
  end

  it "asks for a JWT::PQ::Key when ruby-jwt has no ML-DSA of its own" do
    hide_const("JWT::JWA::MlDsa") if defined?(JWT::JWA::MlDsa)
    pkey = OpenSSL::PKey::PKey.allocate

    expect { JWT.encode({}, pkey, "ML-DSA-65") }.to raise_error(JWT::EncodeError, /Expected a JWT::PQ::Key/)
  end
end
