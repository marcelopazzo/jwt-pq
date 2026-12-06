# frozen_string_literal: true

require "ed25519"

RSpec.describe JWT::PQ::Algorithms::HybridEdDsa do
  %w[ML-DSA-44 ML-DSA-65 ML-DSA-87].each do |ml_alg|
    context "with EdDSA+#{ml_alg}" do
      let(:hybrid_alg) { "EdDSA+#{ml_alg}" }
      let(:key) { JWT::PQ::HybridKey.generate(ml_alg.downcase.tr("-", "_").to_sym) }
      let(:payload) { { "sub" => "42", "name" => "PQ User", "iat" => 1_700_000_000 } }

      describe "JWT.encode / JWT.decode round-trip" do
        it "encodes and decodes a JWT" do
          token = JWT.encode(payload, key, hybrid_alg)
          decoded = JWT.decode(token, key, true, algorithms: [hybrid_alg])
          expect(decoded.first).to eq(payload)
        end

        it "sets the correct headers" do
          token = JWT.encode(payload, key, hybrid_alg)
          decoded = JWT.decode(token, key, true, algorithms: [hybrid_alg])
          header = decoded.last

          expect(header["alg"]).to eq(hybrid_alg)
          expect(header["pq_alg"]).to eq(ml_alg)
        end

        it "produces a token with concatenated signature" do
          token = JWT.encode(payload, key, hybrid_alg)
          parts = token.split(".")
          sig_bytes = Base64.urlsafe_decode64(parts[2])

          # Ed25519 sig (64 bytes) + ML-DSA sig
          expect(sig_bytes.bytesize).to be > 64
        end
      end

      describe "verification with verify-only key" do
        it "verifies using a HybridKey with only public keys" do
          token = JWT.encode(payload, key, hybrid_alg)

          verify_key = JWT::PQ::HybridKey.new(
            ed25519: key.ed25519_verify_key,
            ml_dsa: JWT::PQ::Key.from_public_key(ml_alg, key.ml_dsa_key.public_key)
          )

          decoded = JWT.decode(token, verify_key, true, algorithms: [hybrid_alg])
          expect(decoded.first).to eq(payload)
        end
      end

      describe "rejection of tampered tokens" do
        it "rejects a token signed with a different hybrid key" do
          token = JWT.encode(payload, key, hybrid_alg)
          other_key = JWT::PQ::HybridKey.generate(ml_alg.downcase.tr("-", "_").to_sym)

          expect do
            JWT.decode(token, other_key, true, algorithms: [hybrid_alg])
          end.to raise_error(JWT::VerificationError)
        end

        it "rejects a token with tampered Ed25519 signature" do
          token = JWT.encode(payload, key, hybrid_alg)
          parts = token.split(".")
          sig_bytes = Base64.urlsafe_decode64(parts[2])

          # Tamper the Ed25519 portion (first 64 bytes)
          tampered = sig_bytes.dup
          tampered.setbyte(0, (tampered.getbyte(0) + 1) % 256)
          parts[2] = Base64.urlsafe_encode64(tampered, padding: false)
          tampered_token = parts.join(".")

          expect do
            JWT.decode(tampered_token, key, true, algorithms: [hybrid_alg])
          end.to raise_error(JWT::VerificationError)
        end

        it "rejects a token with tampered ML-DSA signature" do
          token = JWT.encode(payload, key, hybrid_alg)
          parts = token.split(".")
          sig_bytes = Base64.urlsafe_decode64(parts[2])

          # Tamper the ML-DSA portion (after first 64 bytes)
          tampered = sig_bytes.dup
          tampered.setbyte(65, (tampered.getbyte(65) + 1) % 256)
          parts[2] = Base64.urlsafe_encode64(tampered, padding: false)
          tampered_token = parts.join(".")

          expect do
            JWT.decode(tampered_token, key, true, algorithms: [hybrid_alg])
          end.to raise_error(JWT::VerificationError)
        end
      end

      describe "error handling" do
        it "raises when signing with a verify-only key" do
          verify_key = JWT::PQ::HybridKey.new(
            ed25519: key.ed25519_verify_key,
            ml_dsa: JWT::PQ::Key.from_public_key(ml_alg, key.ml_dsa_key.public_key)
          )

          expect do
            JWT.encode(payload, verify_key, hybrid_alg)
          end.to raise_error(JWT::EncodeError)
        end

        it "raises when using a non-HybridKey for signing" do
          expect do
            JWT.encode(payload, "not a key", hybrid_alg)
          end.to raise_error(JWT::EncodeError, /HybridKey/)
        end

        it "raises when verifying with a non-HybridKey" do
          token = JWT.encode(payload, key, hybrid_alg)
          expect do
            JWT.decode(token, "not a key", true, algorithms: [hybrid_alg])
          end.to raise_error(JWT::DecodeError, /HybridKey/)
        end

        it "rejects a signature that is too short" do
          token = JWT.encode(payload, key, hybrid_alg)
          parts = token.split(".")
          # Replace signature with something <= 64 bytes
          parts[2] = Base64.urlsafe_encode64("x" * 64, padding: false)
          short_token = parts.join(".")

          expect do
            JWT.decode(short_token, key, true, algorithms: [hybrid_alg])
          end.to raise_error(JWT::VerificationError)
        end
      end
    end
  end

  describe "binding between the alg header and the key's parameter set" do
    let(:payload) { { "sub" => "42" } }
    let(:key) { JWT::PQ::HybridKey.generate(:ml_dsa_65) }

    def b64(bytes)
      Base64.urlsafe_encode64(bytes, padding: false)
    end

    it "refuses to sign under a hybrid alg that does not match the key" do
      expect do
        JWT.encode(payload, key, "EdDSA+ML-DSA-87")
      end.to raise_error(JWT::EncodeError, /EdDSA\+ML-DSA-65/)
    end

    it "tries every key when given keys of different parameter sets" do
      other = JWT::PQ::HybridKey.generate(:ml_dsa_44)
      token = JWT.encode(payload, key, "EdDSA+ML-DSA-65")

      decoded, = JWT.decode(token, [other, key], true, algorithms: %w[EdDSA+ML-DSA-44 EdDSA+ML-DSA-65])
      expect(decoded).to eq(payload)
    end

    it "returns false, not an error, from valid_signature? with an allow-list" do
      header, body, signature = JWT.encode(payload, key, "EdDSA+ML-DSA-65").split(".")
      raw = Base64.urlsafe_decode64(signature)
      raw.setbyte(0, raw.getbyte(0) ^ 0x01)
      tampered = JWT::EncodedToken.new("#{header}.#{body}.#{b64(raw)}")

      expect(tampered.valid_signature?(algorithm: %w[EdDSA+ML-DSA-44 EdDSA+ML-DSA-65], key: key)).to be(false)
    end

    it "rejects a validly signed token whose alg does not match the key" do
      header = { alg: "EdDSA+ML-DSA-87", pq_alg: "ML-DSA-87" }
      signing_input = [b64(JSON.generate(header)), b64(JSON.generate(payload))].join(".")
      token = "#{signing_input}.#{b64(key.sign(signing_input))}"

      expect do
        JWT.decode(token, key, true, algorithms: ["EdDSA+ML-DSA-87"])
      end.to raise_error(JWT::VerificationError)
    end
  end

  describe "a backend failure during verification" do
    it "reaches the caller as BackendError, not as a failed verification" do
      key = JWT::PQ::HybridKey.generate(:ml_dsa_65)
      token = JWT.encode({ "sub" => "1" }, key, "EdDSA+ML-DSA-65")
      allow(key.ml_dsa_key).to receive(:verify).and_raise(JWT::PQ::BackendError, "No ML-DSA backend is available")

      expect { JWT.decode(token, key, true, algorithms: ["EdDSA+ML-DSA-65"]) }
        .to raise_error(JWT::PQ::BackendError, "No ML-DSA backend is available")
    end
  end
end
