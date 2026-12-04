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

        it "exports JWK with private key when requested", :seed_keygen do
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

        it "round-trips a JWK with private key", :seed_keygen do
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

        it "signs with JWK-imported key, verifies with original", :seed_keygen do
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

  describe "private JWKs (RFC 9964 §4 seed priv)" do
    let(:key) { JWT::PQ::Key.generate(:ml_dsa_65) }
    let(:zero_seed_priv) { "A" * 43 }
    let(:rfc_examples) do
      JSON.parse(File.read(File.expand_path("../../fixtures/rfc9964_appendix_a1_jwks.json", __dir__))).fetch("keys")
    end

    it "exports priv as the 32-byte seed", :seed_keygen do
      priv = described_class.new(key).export(include_private: true)[:priv]

      expect(priv).to match(/\A[A-Za-z0-9_-]{43}\z/)
      expect(Base64.urlsafe_decode64(priv)).to eq(key.seed)
    end

    it "round-trips a private JWK to the same key pair and seed", :seed_keygen do
      restored = described_class.import(described_class.new(key).export(include_private: true))

      expect(restored.seed).to eq(key.seed)
      expect(restored.private_key).to eq(key.private_key)
      expect(key.verify("m", restored.sign("m"))).to be true
    end

    it "imports the RFC 9964 Appendix A.1 private keys and writes the same priv back", :seed_keygen do
      rfc_examples.each do |example|
        restored = described_class.import(example.merge("priv" => zero_seed_priv))
        exported = described_class.new(restored).export(include_private: true)

        expect(exported[:priv]).to eq(zero_seed_priv)
        expect(exported[:pub]).to eq(example["pub"])
        expect(exported[:kid]).to eq(example["kid"])
      end
    end

    it "rejects a seed priv whose derived public key does not match pub", :seed_keygen do
      jwk = described_class.new(key).export.merge(priv: zero_seed_priv)

      expect { described_class.import(jwk) }.to raise_error(JWT::PQ::KeyError, /does not match/)
    end

    it "rejects a seed priv with a pub of the wrong size", :seed_keygen do
      jwk = rfc_examples.first.merge("priv" => zero_seed_priv, "pub" => "AAAA")

      expect { described_class.import(jwk) }.to raise_error(JWT::PQ::KeyError, /does not match/)
    end

    it "rejects a priv that is neither a seed nor an expanded key" do
      jwk = described_class.new(key).export.merge(priv: Base64.urlsafe_encode64("x" * 33, padding: false))

      expect { described_class.import(jwk) }.to raise_error(JWT::PQ::KeyError, /expected 32 bytes.*got 33/)
    end

    it "raises KeyError, not LiboqsError, for a seed priv when seeded keygen is unavailable" do
      allow(JWT::PQ::MlDsa).to receive(:new).and_wrap_original do |original, *args|
        original.call(*args).tap { |m| allow(m).to receive(:seed_keypair_available?).and_return(false) }
      end
      jwk = rfc_examples.first.merge("priv" => zero_seed_priv)

      expect { described_class.import(jwk) }.to raise_error(JWT::PQ::KeyError, /cannot derive keys/)
    end

    it "names the key that has no seed when exporting a JWKS" do
      seedless = JWT::PQ::Key.new(algorithm: "ML-DSA-65", public_key: key.public_key, private_key: key.private_key)

      expect { JWT::PQ::JWKSet.new([seedless]).export(include_private: true) }
        .to raise_error(JWT::PQ::KeyError, /#{seedless.jwk_thumbprint}.*no seed/)
    end

    it "does not spend the deprecation warning on a legacy priv that is rejected" do
      described_class.instance_variable_set(:@expanded_priv_warned, false)
      other = JWT::PQ::Key.generate(:ml_dsa_65)
      mixed = described_class.new(other).export
                             .merge(priv: Base64.urlsafe_encode64(key.private_key, padding: false))

      expect { expect { described_class.import(mixed) }.to raise_error(JWT::PQ::KeyError) }.not_to output.to_stderr
    end

    it "refuses to export a private key that has no seed" do
      seedless = JWT::PQ::Key.new(algorithm: "ML-DSA-65", public_key: key.public_key, private_key: key.private_key)

      expect { described_class.new(seedless).export(include_private: true) }
        .to raise_error(JWT::PQ::KeyError, /no seed/)
      expect(described_class.new(seedless).export).not_to have_key(:priv)
    end

    context "with a pre-0.8.0 priv holding the expanded private key" do
      let(:legacy) do
        described_class.new(key).export.merge(priv: Base64.urlsafe_encode64(key.private_key, padding: false))
      end

      before { described_class.instance_variable_set(:@expanded_priv_warned, false) }

      it "still imports it, without a seed" do
        restored = nil
        expect { restored = described_class.import(legacy) }.to output(/deprecated/).to_stderr

        expect(restored).to be_private
        expect(restored.seed).to be_nil
        expect(key.verify("m", restored.sign("m"))).to be true
      end

      it "rejects one whose pub belongs to another key, without signing with it" do
        other = JWT::PQ::Key.generate(:ml_dsa_65)
        mixed = legacy.merge(pub: Base64.urlsafe_encode64(other.public_key, padding: false))
        signed = false
        allow(JWT::PQ::Key).to receive(:new).and_wrap_original do |original, **kwargs|
          original.call(**kwargs).tap { |k| allow(k).to(receive(:sign).and_wrap_original { |m, *a| (signed = true) && m.call(*a) }) }
        end

        expect { described_class.import(mixed) }.to raise_error(JWT::PQ::KeyError, /does not match/)
        expect(signed).to be false
      end

      it "only checks rho, without signing, with a liboqs whose signing loop has no cap" do
        allow(JWT::PQ::LibOQS).to receive(:bounded_signing?).and_return(false)
        sk = key.private_key.dup.tap { |s| s.setbyte(200, s.getbyte(200) ^ 0x80) }
        signed = false
        allow(JWT::PQ::Key).to receive(:new).and_wrap_original do |original, **kwargs|
          original.call(**kwargs).tap do |k|
            allow(k).to(receive(:sign).and_wrap_original { |m, *a| (signed = true) && m.call(*a) })
          end
        end

        expect(described_class.import(legacy.merge(priv: Base64.urlsafe_encode64(sk, padding: false)))).to be_private
        expect(signed).to be false
        other = JWT::PQ::Key.generate(:ml_dsa_65)
        expect { described_class.import(legacy.merge(pub: Base64.urlsafe_encode64(other.public_key, padding: false))) }
          .to raise_error(JWT::PQ::KeyError, /does not match/)
      end

      it "signs to check a key whose rho matches pub but whose secret part does not" do
        skip "the loaded liboqs does not cap its signing loop" unless JWT::PQ::LibOQS.bounded_signing?

        sk = key.private_key.dup.tap { |s| s.setbyte(200, s.getbyte(200) ^ 0x80) }
        crafted = legacy.merge(priv: Base64.urlsafe_encode64(sk, padding: false))

        expect { described_class.import(crafted) }.to raise_error(JWT::PQ::KeyError, /does not match/)
      end

      it "warns once per process" do
        expect { 3.times { described_class.import(legacy) } }
          .to output(/\A[^\n]*deprecated[^\n]*\n\z/).to_stderr
      end

      it "destroys the half-built key and reports a key that liboqs cannot sign with as KeyError" do
        allow(JWT::PQ::LibOQS).to receive(:bounded_signing?).and_return(true) # sign is stubbed below
        built = nil
        allow(JWT::PQ::Key).to receive(:new).and_wrap_original do |original, **kwargs|
          built = original.call(**kwargs)
          allow(built).to receive(:sign).and_raise(JWT::PQ::SignatureError, "Signing failed")
          allow(built).to receive(:destroy!).and_call_original
          built
        end

        expect { described_class.import(legacy) }.to raise_error(JWT::PQ::KeyError, /Invalid JWK 'priv': Invalid ML-DSA-65 expanded/)
        expect(built).to have_received(:destroy!)
      end

      it "lets an error that is not about the key through, after destroying the half-built key" do
        allow(JWT::PQ::LibOQS).to receive(:bounded_signing?).and_return(true) # sign is stubbed below
        built = nil
        allow(JWT::PQ::Key).to receive(:new).and_wrap_original do |original, **kwargs|
          built = original.call(**kwargs)
          allow(built).to receive(:sign).and_raise(JWT::PQ::LiboqsError, "boom")
          allow(built).to receive(:destroy!).and_call_original
          built
        end

        expect { described_class.import(legacy) }.to raise_error(JWT::PQ::LiboqsError, "boom")
        expect(built).to have_received(:destroy!)
      end
    end

    JWT::PQ::MlDsa::ALGORITHMS.each_key do |alg|
      context "with a pre-0.8.0 #{alg} priv" do
        let(:alg_key) { JWT::PQ::Key.generate(alg.downcase.tr("-", "_").to_sym) }
        let(:public_jwk) { described_class.new(alg_key).export }

        before { described_class.instance_variable_set(:@expanded_priv_warned, true) }

        def with_priv(bytes)
          public_jwk.merge(priv: Base64.urlsafe_encode64(bytes, padding: false))
        end

        it "imports a key that signs tokens the original verifies" do
          restored = described_class.import(with_priv(alg_key.private_key))
          token = JWT.encode({ "sub" => "x" }, restored, alg)

          expect(JWT.decode(token, alg_key, true, algorithms: [alg]).first).to eq("sub" => "x")
        end

        {
          "random bytes" => [false, ->(sk) { SecureRandom.random_bytes(sk.bytesize) }],
          "all zeros" => [false, ->(sk) { ("\0" * sk.bytesize).b }],
          # These keep rho, so only the probe signature catches them.
          "a flipped bit in the secret vectors" => [true, ->(sk) { sk.dup.tap { |s| s.setbyte(200, s.getbyte(200) ^ 0x80) } }],
          "a flipped bit in tr" => [true, ->(sk) { sk.dup.tap { |s| s.setbyte(70, s.getbyte(70) ^ 1) } }]
        }.each do |what, (needs_probe, corrupt)|
          it "rejects an expanded key of #{what}" do
            skip "the loaded liboqs does not cap its signing loop, so the probe does not run" if needs_probe && !JWT::PQ::LibOQS.bounded_signing?

            expect { described_class.import(with_priv(corrupt.call(alg_key.private_key))) }
              .to raise_error(JWT::PQ::KeyError, /does not match the expanded private key/)
          end
        end
      end
    end
  end

  describe "strict base64url (RFC 7515 §2)" do
    let(:key) { JWT::PQ::Key.generate(:ml_dsa_44) }
    let(:jwk) { described_class.new(key).export }
    let(:pub_bytes) { key.public_key }

    it "rejects padding" do
      padded = Base64.urlsafe_encode64(pub_bytes + "x".b) # 1313 bytes: needs padding
      expect(padded).to end_with("=")

      expect { described_class.import(jwk.merge(pub: padded)) }.to raise_error(JWT::PQ::KeyError, /base64url.*pub/)
    end

    it "rejects the standard base64 alphabet" do
      standard = jwk[:pub].dup
      standard[0] = "+"
      standard[-1] = "/"

      expect { described_class.import(jwk.merge(pub: standard)) }.to raise_error(JWT::PQ::KeyError, /base64url.*pub/)
    end

    it "rejects whitespace and line breaks" do
      wrapped = jwk[:pub].scan(/.{1,76}/).join("\n")

      expect { described_class.import(jwk.merge(pub: wrapped)) }.to raise_error(JWT::PQ::KeyError, /base64url.*pub/)
    end

    it "rejects a length that cannot encode whole bytes" do
      pub = jwk[:pub] + ("A" * ((1 - jwk[:pub].length) % 4))
      expect(pub.length % 4).to eq(1)

      expect { described_class.import(jwk.merge(pub: pub)) }
        .to raise_error(JWT::PQ::KeyError, /base64url.*pub/)
    end

    it "applies to priv as well" do
      expect { described_class.import(jwk.merge(priv: "#{"A" * 43}=")) }
        .to raise_error(JWT::PQ::KeyError, /base64url.*priv/)
    end
  end
end
