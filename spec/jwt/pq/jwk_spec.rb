# frozen_string_literal: true

require "json"
require "openssl"
require "base64"

RSpec.describe JWT::PQ::JWK do
  JWT::PQ::MlDsa::ALGORITHMS.each_key do |alg_name|
    context "with #{alg_name}" do
      let(:key) { JWT::PQ::Key.generate(alg_name) }
      let(:jwk) { described_class.new(key) }

      describe "#export" do
        it "exports public-only JWK by default" do
          exported = jwk.export
          expect(exported[:kty]).to eq("AKP")
          expect(exported[:alg]).to eq(alg_name)
          expect(exported[:pub]).to be_a(String)
          expect(exported[:kid]).to be_a(String)
          expect(exported).not_to have_key(:priv)
        end

        it "exports JWK with private key when requested" do
          exported = jwk.export(include_private: true)
          expect(exported[:priv]).to be_a(String)
        end

        it "does not include private key when not available" do
          pub_key = JWT::PQ::Key.from_public_key(alg_name, key.public_key)
          pub_jwk = described_class.new(pub_key)
          exported = pub_jwk.export(include_private: true)
          expect(exported).not_to have_key(:priv)
        end
      end

      describe ".import" do
        it "round-trips a public-only JWK" do
          exported = jwk.export
          restored = described_class.import(exported)

          expect(restored.algorithm).to eq(alg_name)
          expect(restored.public_key).to eq(key.public_key)
          expect(restored).not_to be_private
        end

        it "round-trips a JWK with private key" do
          exported = jwk.export(include_private: true)
          restored = described_class.import(exported)

          expect(restored.algorithm).to eq(alg_name)
          expect(restored.public_key).to eq(key.public_key)
          expect(restored.private_key).to eq(key.private_key)
          expect(restored).to be_private
        end

        it "accepts string keys" do
          exported = jwk.export.transform_keys(&:to_s)
          restored = described_class.import(exported)
          expect(restored.public_key).to eq(key.public_key)
        end
      end

      describe "#thumbprint" do
        it "produces a deterministic thumbprint" do
          t1 = jwk.thumbprint
          t2 = described_class.new(key).thumbprint
          expect(t1).to eq(t2)
        end

        it "produces different thumbprints for different keys" do
          other_key = JWT::PQ::Key.generate(alg_name)
          other_jwk = described_class.new(other_key)
          expect(jwk.thumbprint).not_to eq(other_jwk.thumbprint)
        end

        it "is used as kid in export" do
          exported = jwk.export
          expect(exported[:kid]).to eq(jwk.thumbprint)
        end

        # Independent RFC 7638 thumbprint calculation, following the AKP
        # required-members list from RFC 9964: alg, kty, pub.
        # Any divergence here (field order, field name, JSON canonicalization,
        # hash, encoding) would break interop with other AKP implementations.
        it "matches an independent RFC 7638 computation over (alg, kty, pub)" do
          pub_b64 = Base64.urlsafe_encode64(key.public_key, padding: false)
          canonical = JSON.generate("alg" => alg_name, "kty" => "AKP", "pub" => pub_b64)
          expected_digest = OpenSSL::Digest::SHA256.digest(canonical)
          expected = Base64.urlsafe_encode64(expected_digest, padding: false)

          expect(jwk.thumbprint).to eq(expected)
        end
      end

      describe "JWT round-trip with JWK-restored keys" do
        let(:payload) { { "sub" => "jwk-test", "iat" => 1_700_000_000 } }

        it "signs with original, verifies with JWK-imported key" do
          token = JWT.encode(payload, key, alg_name)
          restored = described_class.import(jwk.export)

          decoded = JWT.decode(token, restored, true, algorithms: [alg_name])
          expect(decoded.first).to eq(payload)
        end

        it "signs with JWK-imported key, verifies with original" do
          full_jwk = jwk.export(include_private: true)
          restored = described_class.import(full_jwk)
          token = JWT.encode(payload, restored, alg_name)

          decoded = JWT.decode(token, key, true, algorithms: [alg_name])
          expect(decoded.first).to eq(payload)
        end
      end
    end
  end

  describe "RFC 9964 Appendix A.1 example keys" do
    fixture_path = File.expand_path("../../fixtures/rfc9964_appendix_a1_jwks.json", __dir__)
    examples = JSON.parse(File.read(fixture_path)).fetch("keys")

    it "has one example key per parameter set" do
      algs = JSON.parse(File.read(File.expand_path("../../fixtures/rfc9964_appendix_a1_jwks.json", __dir__)))
                 .fetch("keys").map { |jwk| jwk["alg"] }

      expect(algs).to match_array(described_class::ALGORITHMS)
    end

    examples.each do |example|
      context "with #{example["alg"]}" do
        let(:key) { described_class.import(example) }

        it "computes the published kid as the RFC 7638 thumbprint" do
          expect(described_class.new(key).thumbprint).to eq(example["kid"])
        end

        it "builds the RFC 9278 thumbprint URI from the published kid" do
          expected = "urn:ietf:params:oauth:jwk-thumbprint:sha-256:#{example["kid"]}"

          expect(key.jwk_thumbprint_uri).to eq(expected)
          expect(described_class.new(key).thumbprint_uri).to eq(expected)
        end
      end
    end
  end

  describe "#thumbprint_uri" do
    let(:key) { JWT::PQ::Key.generate(:ml_dsa_44) }
    let(:public_key) { JWT::PQ::Key.from_public_key(key.algorithm, key.public_key) }

    it "is the RFC 9278 prefix followed by the thumbprint" do
      expect(described_class.new(key).thumbprint_uri)
        .to eq("urn:ietf:params:oauth:jwk-thumbprint:sha-256:#{key.jwk_thumbprint}")
    end

    it "agrees with Key#jwk_thumbprint_uri for a key with a private part" do
      expect(described_class.new(key).thumbprint_uri).to eq(key.jwk_thumbprint_uri)
    end

    it "agrees with Key#jwk_thumbprint_uri for a public-only key" do
      expect(described_class.new(public_key).thumbprint_uri).to eq(public_key.jwk_thumbprint_uri)
    end

    it "is the same for the public-only and the private form of a key" do
      expect(public_key.jwk_thumbprint_uri).to eq(key.jwk_thumbprint_uri)
    end

    it "is not affected by a caller changing a URI it was given" do
      expected = key.jwk_thumbprint_uri.dup
      key.jwk_thumbprint_uri << "tampered"

      expect(key.jwk_thumbprint_uri).to eq(expected)
    end

    it "is protected from a caller changing the thumbprint, which is frozen" do
      expect { key.jwk_thumbprint << "tampered" }.to raise_error(FrozenError)
      expect(described_class.new(key).thumbprint).to be_frozen
    end

    it "resolves in a JWKSet, like the bare thumbprint" do
      jwks = JWT::PQ::JWKSet.new([key])

      expect(jwks[key.jwk_thumbprint_uri]).to equal(key)
      expect(jwks.find(key.jwk_thumbprint_uri)).to equal(key)
      expect(jwks["urn:ietf:params:oauth:jwk-thumbprint:sha-256:unknown"]).to be_nil
      expect(jwks["urn:ietf:params:oauth:jwk-thumbprint:sha-512:#{key.jwk_thumbprint}"]).to be_nil
      expect(jwks[nil]).to be_nil
    end

    it "works as an explicit kid header" do
      token = JWT.encode({ "sub" => "x" }, key, key.algorithm, { kid: key.jwk_thumbprint_uri })
      _payload, header = JWT.decode(token, public_key, true, algorithms: [key.algorithm])

      expect(header["kid"]).to eq(key.jwk_thumbprint_uri)
    end

    it "does not change the kid that export emits" do
      expect(described_class.new(key).export[:kid]).to eq(key.jwk_thumbprint)
    end
  end

  describe "validation" do
    it "raises for missing kty" do
      expect { described_class.import({ "alg" => "ML-DSA-44", "pub" => "abc" }) }
        .to raise_error(JWT::PQ::KeyError, /kty/)
    end

    it "raises for wrong kty" do
      expect { described_class.import({ "kty" => "RSA", "alg" => "ML-DSA-44", "pub" => "abc" }) }
        .to raise_error(JWT::PQ::KeyError, /kty/)
    end

    it "raises for missing alg" do
      expect { described_class.import({ "kty" => "AKP", "pub" => "abc" }) }
        .to raise_error(JWT::PQ::KeyError, /alg/)
    end

    it "raises for unsupported alg" do
      expect { described_class.import({ "kty" => "AKP", "alg" => "FAKE", "pub" => "abc" }) }
        .to raise_error(JWT::PQ::KeyError, /Unsupported/)
    end

    it "raises for non-Key input" do
      expect { described_class.new("not a key") }
        .to raise_error(JWT::PQ::KeyError, /JWT::PQ::Key/)
    end

    it "raises for missing pub field" do
      expect { described_class.import({ "kty" => "AKP", "alg" => "ML-DSA-44" }) }
        .to raise_error(JWT::PQ::KeyError, /pub/)
    end

    it "raises for invalid base64url in pub" do
      expect { described_class.import({ "kty" => "AKP", "alg" => "ML-DSA-44", "pub" => "!!!invalid!!!" }) }
        .to raise_error(JWT::PQ::KeyError, /base64url.*pub/i)
    end

    it "raises for invalid base64url in priv" do
      key = JWT::PQ::Key.generate(:ml_dsa_44)
      jwk = described_class.new(key).export
      jwk[:priv] = "!!!invalid!!!"
      expect { described_class.import(jwk) }
        .to raise_error(JWT::PQ::KeyError, /base64url.*priv/i)
    end
  end
end
