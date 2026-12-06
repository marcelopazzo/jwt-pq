# frozen_string_literal: true

RSpec.describe JWT::PQ::Algorithms::MlDsa do
  %w[ML-DSA-44 ML-DSA-65 ML-DSA-87].each do |alg_name|
    context "with #{alg_name}" do
      let(:key) { JWT::PQ::Key.generate(alg_name) }
      let(:payload) { { "sub" => "1234567890", "name" => "Test User", "iat" => 1_516_239_022 } }

      describe "JWT.encode / JWT.decode round-trip" do
        it "encodes and decodes a JWT" do
          token = JWT.encode(payload, key, alg_name)

          expect(token).to be_a(String)
          expect(token.split(".").length).to eq(3)

          decoded = JWT.decode(token, key, true, algorithms: [alg_name])
          expect(decoded.first).to eq(payload)
        end

        it "sets the correct algorithm in the header" do
          token = JWT.encode(payload, key, alg_name)
          decoded = JWT.decode(token, key, true, algorithms: [alg_name])
          expect(decoded.last["alg"]).to eq(alg_name)
        end
      end

      describe "verification with public key only" do
        it "verifies using a public-key-only Key instance" do
          token = JWT.encode(payload, key, alg_name)
          pub_key = JWT::PQ::Key.from_public_key(alg_name, key.public_key)

          decoded = JWT.decode(token, pub_key, true, algorithms: [alg_name])
          expect(decoded.first).to eq(payload)
        end
      end

      describe "rejection of tampered tokens" do
        it "rejects a token with a different key" do
          token = JWT.encode(payload, key, alg_name)
          other_key = JWT::PQ::Key.generate(alg_name)

          expect do
            JWT.decode(token, other_key, true, algorithms: [alg_name])
          end.to raise_error(JWT::VerificationError)
        end
      end

      describe "error handling" do
        it "raises EncodeError when signing with a non-Key object" do
          expect do
            JWT.encode(payload, "not a key", alg_name)
          end.to raise_error(JWT::EncodeError, /JWT::PQ::Key/)
        end

        it "raises EncodeError when signing with a public-only key" do
          pub_key = JWT::PQ::Key.from_public_key(alg_name, key.public_key)
          expect do
            JWT.encode(payload, pub_key, alg_name)
          end.to raise_error(JWT::EncodeError, /Private key/)
        end

        it "raises DecodeError when verifying with a non-Key object" do
          token = JWT.encode(payload, key, alg_name)
          expect do
            JWT.decode(token, "not a key", true, algorithms: [alg_name])
          end.to raise_error(JWT::DecodeError)
        end
      end
    end
  end

  describe "binding between the alg header and the key's parameter set" do
    let(:payload) { { "sub" => "1234567890" } }
    let(:key) { JWT::PQ::Key.generate(:ml_dsa_65) }

    def b64(bytes)
      Base64.urlsafe_encode64(bytes, padding: false)
    end

    # A token whose header claims `alg` but whose signature was produced by
    # `signing_key`, built by hand because JWT.encode refuses to emit one.
    def mislabelled_token(alg, signing_key)
      signing_input = [b64(JSON.generate({ alg: alg })), b64(JSON.generate(payload))].join(".")
      "#{signing_input}.#{b64(signing_key.sign(signing_input))}"
    end

    it "refuses to sign under an alg that does not match the key" do
      expect do
        JWT.encode(payload, key, "ML-DSA-44")
      end.to raise_error(JWT::EncodeError, /ML-DSA-65.*ML-DSA-44|ML-DSA-44.*ML-DSA-65/)
    end

    it "rejects a validly signed token whose alg does not match the key" do
      token = mislabelled_token("ML-DSA-44", key)

      expect do
        JWT.decode(token, key, true, algorithms: ["ML-DSA-44"])
      end.to raise_error(JWT::VerificationError)
    end

    it "tries every key when given keys of different parameter sets" do
      other = JWT::PQ::Key.generate(:ml_dsa_44)
      token = JWT.encode(payload, key, "ML-DSA-65")

      decoded, = JWT.decode(token, [other, key], true, algorithms: %w[ML-DSA-44 ML-DSA-65])
      expect(decoded).to eq(payload)
    end

    it "returns false, not an error, from valid_signature? with an allow-list" do
      header, body, signature = JWT.encode(payload, key, "ML-DSA-65").split(".")
      raw = Base64.urlsafe_decode64(signature)
      raw.setbyte(0, raw.getbyte(0) ^ 0x01)
      tampered = JWT::EncodedToken.new("#{header}.#{body}.#{b64(raw)}")

      expect(tampered.valid_signature?(algorithm: %w[ML-DSA-44 ML-DSA-65], key: key)).to be(false)
    end

    it "still accepts a hand-built token whose alg matches the key" do
      token = mislabelled_token("ML-DSA-65", key)

      decoded, = JWT.decode(token, key, true, algorithms: ["ML-DSA-65"])
      expect(decoded).to eq(payload)
    end
  end

  describe "a backend failure during verification" do
    it "reaches the caller as BackendError, not as a failed verification" do
      key = JWT::PQ::Key.generate(:ml_dsa_65)
      token = JWT.encode({ "sub" => "1" }, key, "ML-DSA-65")
      allow(key).to receive(:verify).and_raise(JWT::PQ::BackendError, "No ML-DSA backend is available")

      expect { JWT.decode(token, key, true, algorithms: ["ML-DSA-65"]) }
        .to raise_error(JWT::PQ::BackendError, "No ML-DSA backend is available")
    end
  end
end
