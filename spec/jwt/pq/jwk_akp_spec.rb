# frozen_string_literal: true

require "json"
require "openssl"

# ML-DSA keys through ruby-jwt's own JWK API (issue #85).
RSpec.describe JWT::PQ::JWK::AKP do
  let(:key) { JWT::PQ::Key.generate(:ml_dsa_65) }
  let(:algorithms) { %w[EdDSA ML-DSA-44 ML-DSA-65] }

  def roundtrip(hash)
    JSON.parse(JSON.generate(hash))
  end

  describe "JWT::JWK.new" do
    it "builds an AKP JWK from a JWT::PQ::Key" do
      expect(JWT::JWK.new(key)).to be_a(described_class)
    end

    it "keeps a caller kid and descriptive members such as use" do
      jwk = JWT::JWK.new(key, { use: "sig", alg: "ML-DSA-65", kid: "my-kid" })

      expect(jwk.kid).to eq("my-kid")
      expect(jwk.export).to include(use: "sig", kid: "my-kid", alg: "ML-DSA-65", kty: "AKP")
    end

    it "takes a String param as the kid" do
      expect(JWT::JWK.new(key, "legacy-kid").kid).to eq("legacy-kid")
    end

    %i[key_digest rfc7638_thumbprint].each do |generator|
      it "defaults kid to the RFC 7638 thumbprint under the #{generator} generator" do
        previous = JWT.configuration.jwk.kid_generator
        JWT.configuration.jwk.kid_generator_type = generator

        expect(JWT::JWK.new(key).kid).to eq(key.jwk_thumbprint)
      ensure
        JWT.configuration.jwk.kid_generator = previous
      end
    end

    it "rejects an alg that contradicts the key, and any kty, pub or priv param" do
      expect { JWT::JWK.new(key, { alg: "ML-DSA-44" }) }.to raise_error(JWT::JWKError, /contradicts/)
      %i[kty pub priv].each do |member|
        expect { JWT::JWK.new(key, { member => "x" }) }.to raise_error(JWT::JWKError, /Cannot override/)
      end
    end

    it "rejects a JWK of another key type, and anything that is not a key, a JWK or a Hash" do
      ec = JWT::JWK.new(OpenSSL::PKey::EC.generate("prime256v1"))

      expect { described_class.new(ec) }.to raise_error(JWT::JWKError, /Incorrect 'kty' value: "EC", expected AKP/)
      expect { described_class.new("not a key") }.to raise_error(ArgumentError, /key must be a JWT::PQ::Key/)
    end

    it "refuses to change a key member afterwards" do
      jwk = JWT::JWK.new(key)

      expect { jwk[:pub] = "x" }.to raise_error(JWT::JWKError, /Cannot change/)
      jwk[:use] = "sig"
      expect(jwk[:use]).to eq("sig")
    end
  end

  describe "#export" do
    it "omits priv unless include_private: true", :seed_keygen do
      jwk = JWT::JWK.new(key)

      expect(jwk.export).not_to have_key(:priv)
      expect(jwk.export(include_private: true)[:priv]).to eq(JWT::PQ::JWK.new(key).export(include_private: true)[:priv])
    end

    it "round-trips a private JWK through JSON and JWT::JWK.import, and it still signs", :seed_keygen do
      restored = JWT::JWK.import(roundtrip(JWT::JWK.new(key).export(include_private: true)))
      token = JWT.encode({ "sub" => "u" }, restored.signing_key, "ML-DSA-65")

      expect(JWT.decode(token, key, true, algorithms: ["ML-DSA-65"]).first).to eq("sub" => "u")
    end

    it "signs with a seedless private key but refuses to export it as a private JWK" do
      seedless = JWT::PQ::Key.new(algorithm: "ML-DSA-65", public_key: key.public_key, private_key: key.private_key)
      jwk = JWT::JWK.new(seedless)

      expect(jwk).to be_private
      expect(jwk.signing_key).to equal(seedless)
      expect(jwk.export).not_to have_key(:priv)
      expect { jwk.export(include_private: true) }.to raise_error(JWT::JWKError, /no seed/)
    end

    it "keeps a seedless signing key when re-wrapped, as JWT::JWK::Set.new does" do
      seedless = JWT::PQ::Key.new(algorithm: "ML-DSA-65", public_key: key.public_key, private_key: key.private_key)
      member = JWT::JWK::Set.new([JWT::JWK.new(seedless, { kid: "k1" })]).first

      expect(member.kid).to eq("k1")
      expect(member.signing_key).to equal(seedless)
    end
  end

  describe "key material handling" do
    it "never shows key material in inspect" do
      example = JSON.parse(File.read(File.expand_path("../../fixtures/rfc9964_appendix_a1_jwks.json", __dir__)))["keys"][0]
      jwk = JWT::JWK.import(example.merge("priv" => "A" * 43))

      expect(jwk.inspect).not_to include("A" * 43)
      expect(JWT::JWK.new(key).inspect).not_to include(key.public_key.unpack1("H*")[0, 16])
      expect(JWT::JWK.new(key).inspect).to match(/AKP kid=.* alg="ML-DSA-65" private=true/)
    end

    it "keeps the seed out of the JWK's members until a private export", :seed_keygen do
      expect(JWT::JWK.new(key)[:priv]).to be_nil
    end

    it "does not write back a pre-0.8.0 expanded priv" do
      legacy = JWT::PQ::JWK.new(key).export.merge(priv: Base64.urlsafe_encode64(key.private_key, padding: false))
      jwk = JWT::JWK.import(legacy)

      expect { jwk.export(include_private: true) }.to raise_error(JWT::JWKError, /not an RFC 9964 seed/)
    end

    it "raises BackendError, not a verification failure, when no ML-DSA backend can be used" do
      token = JWT.encode({ "sub" => "x" }, key, "ML-DSA-65", { kid: key.jwk_thumbprint })
      set = JWT::JWK::Set.new(roundtrip(keys: [JWT::PQ::JWK.new(key).export]))
      allow(JWT::PQ::Backend).to receive(:ml_dsa).and_raise(JWT::PQ::BackendError, "No ML-DSA backend is available")

      expect { JWT.decode(token, nil, true, algorithms: ["ML-DSA-65"], jwks: set) }
        .to raise_error(JWT::PQ::BackendError, /No ML-DSA backend/)
    end

    it "lets ruby-jwt move past a malformed JWK to the right key" do
      bad = JWT::JWK.import({ "kty" => "AKP", "alg" => "ML-DSA-65", "pub" => "AAAA", "kid" => "bad" })

      expect(JWT::PQ::Algorithms::MlDsa.new("ML-DSA-65").verify(data: "x", signature: "y", verification_key: bad))
        .to be false

      token = JWT::Token.new(payload: { "ok" => true })
      token.sign!(key: key, algorithm: "ML-DSA-65")
      encoded = JWT::EncodedToken.new(token.jwt)
      expect { encoded.verify_signature!(algorithm: "ML-DSA-65", key: [bad, JWT::JWK.new(key)]) }.not_to raise_error
    end

    it "returns false, not an error, for a JWK of another key type" do
      ec = JWT::JWK.new(OpenSSL::PKey::EC.generate("prime256v1"))

      expect(JWT::PQ::Algorithms::MlDsa.new("ML-DSA-65").verify(data: "x", signature: "y", verification_key: ec))
        .to be false
    end

    it "does not export an imported priv that does not belong to pub", :seed_keygen do
      jwk = JWT::JWK.import(JWT::JWK.new(key).export.merge(priv: "A" * 43)) # the all-zero seed

      expect { jwk.export(include_private: true) }.to raise_error(JWT::JWKError, /does not match/)
    end

    it "accepts a Symbol kty" do
      expect(JWT::JWK.import(JWT::JWK.new(key).export.merge(kty: :AKP))[:kty]).to eq("AKP")
    end

    it "does not let parameters change the key members" do
      jwk = JWT::JWK.new(key)

      expect { jwk.parameters[:pub] = "x" }.to raise_error(FrozenError)
      expect { jwk[:pub].replace("x") }.to raise_error(FrozenError)

      input = JWT::JWK.new(key).export.transform_keys(&:to_s).transform_values(&:dup)
      imported = JWT::JWK.import(input)
      input["pub"].replace("x")
      expect(imported[:pub]).not_to eq("x")
    end

    it "raises an encode error for a JWK whose key material is malformed" do
      bad = JWT::JWK.import({ "kty" => "AKP", "alg" => "ML-DSA-65", "pub" => "AAAA", "priv" => "A" * 43 })

      expect { JWT::PQ::Algorithms::MlDsa.new("ML-DSA-65").sign(data: "x", signing_key: bad) }
        .to raise_error(JWT::EncodeError)
    end

    it "explains that a public JWK cannot sign" do
      public_jwk = JWT::JWK.new(JWT::PQ::Key.from_public_key(:ml_dsa_65, key.public_key))

      expect { JWT::PQ::Algorithms::MlDsa.new("ML-DSA-65").sign(data: "x", signing_key: public_jwk) }
        .to raise_error(JWT::EncodeError, /Private key required/)
      expect { JWT::PQ::Algorithms::MlDsa.new("ML-DSA-65").sign(data: "x", signing_key: nil) }
        .to raise_error(JWT::EncodeError, /Private key required/)
    end

    it "reuses keys an imported JWK has already built when re-wrapped", :seed_keygen do
      imported = JWT::JWK.import(roundtrip(JWT::JWK.new(key).export(include_private: true)))
      built = imported.signing_key

      expect(JWT::JWK::Set.new([imported]).first.signing_key).to equal(built)
    end

    it "builds one key per JWK when several threads ask for it at once", :seed_keygen do
      allow(JWT::PQ::JWK).to receive(:import).and_wrap_original do |original, *args|
        sleep(0.01) # widen the window in which unsynchronized callers would both build
        original.call(*args)
      end
      private_jwk = JWT::JWK.import(roundtrip(JWT::JWK.new(key).export(include_private: true)))
      public_jwk = JWT::JWK.import(roundtrip(JWT::JWK.new(key).export))

      signing = Array.new(8) { Thread.new { private_jwk.signing_key } }.map(&:value)
      verifying = Array.new(8) { Thread.new { public_jwk.verify_key } }.map(&:value)

      expect(signing.uniq(&:object_id).size).to eq(1)
      expect(verifying.uniq(&:object_id).size).to eq(1)
    end

    it "raises an encode error when ruby-jwt signs through a malformed private JWK" do
      bad = JWT::JWK.import({ "kty" => "AKP", "alg" => "ML-DSA-65", "pub" => "AAAA", "priv" => "A" * 43 })

      expect { JWT.encode({}, bad, "ML-DSA-65") }.to raise_error(JWT::EncodeError)
      token = JWT::Token.new(payload: {})
      expect { token.sign!(key: bad, algorithm: "ML-DSA-65") }.to raise_error(JWT::EncodeError)
    end

    it "can be dumped with Marshal, before or after its keys are built, and re-wrapped" do
      jwk = JWT::JWK.import(roundtrip(JWT::JWK.new(key).export))
      member = JWT::JWK::Set.new([jwk]).first
      expect(Marshal.load(Marshal.dump(jwk)).export).to eq(jwk.export)

      jwk.verify_key
      restored = Marshal.load(Marshal.dump(member))
      expect(restored.export).to eq(jwk.export)
      expect(restored.verify_key.public_key).to eq(key.public_key)
      expect { restored[:pub].replace("AAAA") }.to raise_error(FrozenError)
      expect { restored[:alg].replace("ML-DSA-44") }.to raise_error(FrozenError)
    end

    it "refuses Marshal for a JWK whose private key cannot be rebuilt from its members" do
      expect { Marshal.dump(JWT::JWK.new(key)) }.to raise_error(TypeError, /export it instead/)
    end

    it "is no longer private once its signing key is destroyed", :seed_keygen do
      held = JWT::JWK.new(JWT::PQ::Key.generate(:ml_dsa_65))
      imported = JWT::JWK.import(roundtrip(JWT::JWK.new(key).export(include_private: true)))

      [held, imported].each do |jwk|
        jwk.signing_key.destroy!

        expect(jwk).not_to be_private
        expect(jwk.export(include_private: true)).not_to have_key(:priv)
        expect(JWT::JWK::Set.new([jwk]).first).not_to be_private
        expect(JWT::JWK::Set.new([jwk]).first[:priv]).to be_nil
        expect(jwk.signing_key).to be_nil
        expect { JWT::PQ::Algorithms::MlDsa.new("ML-DSA-65").sign(data: "x", signing_key: jwk) }
          .to raise_error(JWT::EncodeError)
      end
    end

    it "shares keys with a re-wrapping JWK built before either has built them", :seed_keygen do
      imported = JWT::JWK.import(roundtrip(JWT::JWK.new(key).export(include_private: true)))
      member = JWT::JWK::Set.new([imported]).first

      expect(member.signing_key).to equal(imported.signing_key)
      imported.signing_key.destroy!

      expect(member).not_to be_private
      expect(member.signing_key).to be_nil
      expect { JWT::PQ::Algorithms::MlDsa.new("ML-DSA-65").sign(data: "x", signing_key: member) }
        .to raise_error(JWT::EncodeError)
    end

    it "reuses the keys of the JWK it re-wraps" do
      jwk = JWT::JWK.new(key)
      member = JWT::JWK::Set.new([jwk]).first

      expect(member.signing_key).to equal(key)
      expect(member.verify_key).to equal(key)
    end
  end

  describe "JWT::JWK.import" do
    it "accepts string and symbol keys" do
      exported = JWT::JWK.new(key).export

      expect(JWT::JWK.import(exported).verify_key.public_key).to eq(key.public_key)
      expect(JWT::JWK.import(roundtrip(exported)).verify_key.public_key).to eq(key.public_key)
    end

    it "does not build the JWT::PQ::Key until it is used" do
      allow(JWT::PQ::JWK).to receive(:import).and_call_original
      jwk = JWT::JWK.import(roundtrip(JWT::JWK.new(key).export))
      expect(JWT::PQ::JWK).not_to have_received(:import)

      2.times { jwk.verify_key }
      expect(JWT::PQ::JWK).to have_received(:import).once
    end

    it "surfaces bad key material as JWT::JWKError" do
      jwk = JWT::JWK.import({ "kty" => "AKP", "alg" => "ML-DSA-65", "pub" => "AAAA" })

      expect { jwk.verify_key }.to raise_error(JWT::JWKError, /Invalid AKP JWK/)
      expect { JWT::JWK.import({ "kty" => "AKP", "alg" => "ML-DSA-65" }) }.to raise_error(JWT::JWKError, /pub/)
      expect { JWT::JWK.import({ "kty" => "AKP", "pub" => "AAAA" }) }.to raise_error(JWT::JWKError, /Missing 'alg'/)
    end

    it "imports the RFC 9964 Appendix A.1 public JWKs with their published kid" do
      fixture = File.expand_path("../../fixtures/rfc9964_appendix_a1_jwks.json", __dir__)
      JSON.parse(File.read(fixture)).fetch("keys").each do |example|
        jwk = JWT::JWK.import(example)

        expect(jwk.kid).to eq(example["kid"])
        expect(jwk.key_digest).to eq(example["kid"])
        expect(jwk.verify_key.algorithm).to eq(example["alg"])
      end
    end
  end

  context "with a mixed OKP + AKP JWT::JWK::Set" do
    before { require "jwt/eddsa" }

    let(:ed_key) { Ed25519::SigningKey.generate }
    let(:ml44) { JWT::PQ::Key.generate(:ml_dsa_44) }
    let(:set) do
      JWT::JWK::Set.new(roundtrip(JWT::JWK::Set.new([JWT::JWK.new(key), JWT::JWK.new(ed_key)]).export))
    end
    let(:ed_kid) { JWT::JWK.new(ed_key).kid }

    def decode(token)
      JWT.decode(token, nil, true, algorithms: algorithms, jwks: set).first
    end

    it "rebuilds both members after a JSON round trip" do
      expect(set.map(&:class)).to contain_exactly(described_class, JWT::EdDSA::JWK::OKP)
    end

    it "verifies an ML-DSA token and an EdDSA token from the same set" do
      ml_token = JWT.encode({ "k" => "ml" }, key, "ML-DSA-65", { kid: key.jwk_thumbprint })
      ed_token = JWT.encode({ "k" => "ed" }, ed_key, "EdDSA", { kid: ed_kid })

      expect(decode(ml_token)).to eq("k" => "ml")
      expect(decode(ed_token)).to eq("k" => "ed")
    end

    it "rejects a tampered token, crossed kids, an unknown kid and the wrong parameter set" do
      ml_token = JWT.encode({ "k" => "ml" }, key, "ML-DSA-65", { kid: key.jwk_thumbprint })
      header, _payload, signature = ml_token.split(".")
      tampered = [header, JWT::Base64.url_encode(JSON.generate({ "k" => "evil" })), signature].join(".")

      expect { decode(tampered) }.to raise_error(JWT::VerificationError)
      expect { decode(JWT.encode({}, key, "ML-DSA-65", { kid: ed_kid })) }.to raise_error(JWT::DecodeError)
      expect { decode(JWT.encode({}, ed_key, "EdDSA", { kid: key.jwk_thumbprint })) }.to raise_error(JWT::DecodeError)
      expect { decode(JWT.encode({}, key, "ML-DSA-65", { kid: "nope" })) }.to raise_error(JWT::DecodeError, /kid/)
      expect { decode(JWT.encode({}, ml44, "ML-DSA-44", { kid: key.jwk_thumbprint })) }
        .to raise_error(JWT::DecodeError)
    end
  end

  it "works as the key for JWT::Token#sign! and JWT::EncodedToken#verify_signature!", :seed_keygen do
    jwk = JWT::JWK.import(roundtrip(JWT::JWK.new(key).export(include_private: true)))
    token = JWT::Token.new(payload: { "sub" => "u" })
    token.sign!(key: jwk, algorithm: "ML-DSA-65")

    encoded = JWT::EncodedToken.new(token.jwt)
    expect { encoded.verify_signature!(algorithm: "ML-DSA-65", key: jwk) }.not_to raise_error
  end
end
