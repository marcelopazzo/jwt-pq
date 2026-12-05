# frozen_string_literal: true

require "openssl"

RSpec.describe "PEM serialization" do
  JWT::PQ::MlDsa::ALGORITHMS.each_key do |alg_name|
    context "with #{alg_name}" do
      let(:key) { JWT::PQ::Key.generate(alg_name) }

      describe "#to_pem" do
        it "exports a valid PEM public key" do
          pem = key.to_pem
          expect(pem).to start_with("-----BEGIN PUBLIC KEY-----")
          expect(pem).to end_with("-----END PUBLIC KEY-----\n")
        end

        it "round-trips through from_pem" do
          pem = key.to_pem
          restored = JWT::PQ::Key.from_pem(pem)

          expect(restored.algorithm).to eq(alg_name)
          expect(restored.public_key).to eq(key.public_key)
          expect(restored).not_to be_private
        end
      end

      describe "#private_to_pem" do
        it "exports a valid PEM private key" do
          pem = key.private_to_pem
          expect(pem).to start_with("-----BEGIN PRIVATE KEY-----")
          expect(pem).to end_with("-----END PRIVATE KEY-----\n")
        end

        it "raises when no private key is available" do
          pub_only = JWT::PQ::Key.from_public_key(alg_name, key.public_key)
          expect { pub_only.private_to_pem }.to raise_error(JWT::PQ::KeyError, /Private key/)
        end
      end

      describe ".from_pem_pair" do
        it "round-trips public + private PEM" do
          pub_pem = key.to_pem
          priv_pem = key.private_to_pem

          restored = JWT::PQ::Key.from_pem_pair(public_pem: pub_pem, private_pem: priv_pem)
          expect(restored.algorithm).to eq(alg_name)
          expect(restored.public_key).to eq(key.public_key)
          expect(restored.private_key).to eq(key.private_key)
          expect(restored).to be_private
        end

        it "can sign and verify after restoration" do
          pub_pem = key.to_pem
          priv_pem = key.private_to_pem
          restored = JWT::PQ::Key.from_pem_pair(public_pem: pub_pem, private_pem: priv_pem)

          message = "test message"
          sig = restored.sign(message)
          expect(restored.verify(message, sig)).to be true
        end

        it "raises on algorithm mismatch" do
          other_key = JWT::PQ::Key.generate(
            (JWT::PQ::MlDsa::ALGORITHMS.keys - [alg_name]).first
          )
          expect do
            JWT::PQ::Key.from_pem_pair(public_pem: key.to_pem, private_pem: other_key.private_to_pem)
          end.to raise_error(JWT::PQ::KeyError, /mismatch/)
        end
      end

      describe ".from_pem with PKCS#8" do
        it "imports a PKCS#8 PEM with embedded public key" do
          priv_pem = key.private_to_pem
          restored = JWT::PQ::Key.from_pem(priv_pem)

          expect(restored.algorithm).to eq(alg_name)
          expect(restored.public_key).to eq(key.public_key)
          expect(restored.private_key).to eq(key.private_key)
          expect(restored).to be_private
        end
      end

      describe "JWT round-trip with PEM-restored keys" do
        let(:payload) { { "sub" => "42", "data" => "post-quantum" } }

        it "signs with original key, verifies with PEM-restored public key" do
          token = JWT.encode(payload, key, alg_name)
          restored = JWT::PQ::Key.from_pem(key.to_pem)

          decoded = JWT.decode(token, restored, true, algorithms: [alg_name])
          expect(decoded.first).to eq(payload)
        end

        it "signs with PEM-restored key, verifies with original" do
          restored = JWT::PQ::Key.from_pem_pair(
            public_pem: key.to_pem,
            private_pem: key.private_to_pem
          )
          token = JWT.encode(payload, restored, alg_name)

          decoded = JWT.decode(token, key, true, algorithms: [alg_name])
          expect(decoded.first).to eq(payload)
        end
      end
    end
  end

  describe "error handling" do
    # id-slh-dsa-sha2-128f (2.16.840.1.101.3.4.3.21), not supported by jwt-pq.
    let(:slh_dsa_oid) { "\x60\x86\x48\x01\x65\x03\x04\x03\x15".b }

    def tlv(tag, value)
      JWT::PQ::PKCS8.tlv(tag, value)
    end

    def slh_dsa_public_pem(key_bytes)
      der = tlv(0x30, tlv(0x30, tlv(0x06, slh_dsa_oid)) + tlv(0x03, "\x00".b + key_bytes))
      JWT::PQ::PEM.encode(der, "PUBLIC KEY")
    end

    it "raises for PEM with unknown OID" do
      pem = slh_dsa_public_pem("\x00".b * 32)

      expect { JWT::PQ::Key.from_pem(pem) }.to raise_error(JWT::PQ::KeyError, /Unknown OID/)
    end

    it "raises for from_pem_pair with unknown public OID" do
      ml_key = JWT::PQ::Key.generate(:ml_dsa_44)
      bad_pub_pem = slh_dsa_public_pem("\x00".b * 32)

      expect do
        JWT::PQ::Key.from_pem_pair(public_pem: bad_pub_pem, private_pem: ml_key.private_to_pem)
      end.to raise_error(JWT::PQ::KeyError, /Unknown OID/)
    end

    it "raises for from_pem_pair with unknown private OID" do
      ml_key = JWT::PQ::Key.generate(:ml_dsa_44)
      der = tlv(0x30, tlv(0x02, "\x00".b) + tlv(0x30, tlv(0x06, slh_dsa_oid)) + tlv(0x04, "\x00".b * 64))
      bad_priv_pem = JWT::PQ::PEM.encode(der, "PRIVATE KEY")

      expect do
        JWT::PQ::Key.from_pem_pair(public_pem: ml_key.to_pem, private_pem: bad_priv_pem)
      end.to raise_error(JWT::PQ::KeyError, /Unknown OID/)
    end
  end

  describe "malformed input" do
    let(:key) { JWT::PQ::Key.generate(:ml_dsa_44) }
    let(:public_pem) { key.to_pem }
    let(:private_pem) { key.private_to_pem }

    def tlv(tag, value)
      JWT::PQ::PKCS8.tlv(tag, value)
    end

    def spki_pem(oid_bytes, key_bytes)
      der = tlv(0x30, tlv(0x30, tlv(0x06, oid_bytes)) + tlv(0x03, "\x00".b + key_bytes))
      JWT::PQ::PEM.encode(der, "PUBLIC KEY")
    end

    def block(label, body = "AAAA")
      "-----BEGIN #{label}-----\n#{body}\n-----END #{label}-----\n"
    end

    # Each case: name => [input, message the KeyError must match].
    def non_string_inputs
      {
        "nil" => [nil, /expected a String, got NilClass/],
        "an Integer" => [42, /expected a String, got Integer/],
        "a Symbol" => [:pem, /expected a String, got Symbol/]
      }
    end

    def malformed_public_inputs
      non_string_inputs.merge(
        "an empty String" => ["", /expected a PUBLIC KEY/],
        "garbage text" => ["garbage", /expected a PUBLIC KEY/],
        "a PEM without its BEGIN marker" => [public_pem.lines.drop(1).join, /expected a PUBLIC KEY/],
        "a truncated PEM" => [public_pem[0, 200], /Invalid public key PEM/],
        "invalid base64" => [block("PUBLIC KEY", "!!!!"), /Invalid public key PEM.*Base64/],
        "an ENCRYPTED PRIVATE KEY block" => [block("ENCRYPTED PRIVATE KEY"), /expected a PUBLIC KEY/],
        "an RSA PRIVATE KEY block" => [block("RSA PRIVATE KEY"), /expected a PUBLIC KEY/],
        "a CERTIFICATE block" => [public_pem.gsub("PUBLIC KEY", "CERTIFICATE"), /expected a PUBLIC KEY/]
      ).merge(malformed_public_der)
    end

    # PUBLIC KEY blocks with valid base64 whose DER is wrong.
    def malformed_public_der
      der = public_pem.lines[1..-2].join.unpack1("m")
      {
        "DER that does not parse" => [block("PUBLIC KEY"), /Invalid public key PEM/],
        "trailing DER data" => [JWT::PQ::PEM.encode("#{der}\x00", "PUBLIC KEY"), /Invalid public key PEM/],
        "a malformed OID" => [spki_pem("\x80".b, "x" * 32), /Invalid public key PEM/],
        "a key of the wrong size for its OID" => [spki_pem(JWT::PQ::PKCS8::OIDS["ML-DSA-44"], "x" * 1311),
                                                  /Invalid public key size for ML-DSA-44/]
      }
    end

    # Inputs that carry a PRIVATE KEY BEGIN marker, so that both
    # .from_pem and from_pem_pair's private_pem: read them as PKCS#8.
    def malformed_private_blocks
      {
        "a truncated PEM" => [private_pem[0, 40], /no complete PRIVATE KEY block/],
        "invalid base64" => [block("PRIVATE KEY", "!!!!"), /invalid base64/],
        "DER that does not parse" => [block("PRIVATE KEY"), /Malformed PKCS#8/]
      }
    end

    describe ".from_pem" do
      it "raises KeyError for every kind of malformed input" do
        malformed_public_inputs.merge(malformed_private_blocks.transform_keys { |k| "private: #{k}" })
                               .each do |name, (input, message)|
          expect { JWT::PQ::Key.from_pem(input) }.to raise_error(JWT::PQ::KeyError, message), name
        end
      end
    end

    describe ".from_pem_pair" do
      it "raises KeyError for every kind of malformed public_pem" do
        malformed_public_inputs.each do |name, (input, message)|
          expect { JWT::PQ::Key.from_pem_pair(public_pem: input, private_pem: private_pem) }
            .to raise_error(JWT::PQ::KeyError, message), name
        end
      end

      it "raises KeyError for every kind of malformed private_pem" do
        non_string_inputs.merge(
          "an empty String" => ["", /no complete PRIVATE KEY block/],
          "garbage text" => ["garbage", /no complete PRIVATE KEY block/],
          "an ENCRYPTED PRIVATE KEY block" => [block("ENCRYPTED PRIVATE KEY"), /no complete PRIVATE KEY block/],
          "a public key PEM" => [public_pem, /no complete PRIVATE KEY block/]
        ).merge(malformed_private_blocks).each do |name, (input, message)|
          expect { JWT::PQ::Key.from_pem_pair(public_pem: public_pem, private_pem: input) }
            .to raise_error(JWT::PQ::KeyError, message), name
        end
      end
    end

    it "lets a BackendError from the key import through unchanged" do
      pem = public_pem
      allow(JWT::PQ::Backend).to receive(:ml_dsa).and_raise(JWT::PQ::BackendError, "no backend")

      expect { JWT::PQ::Key.from_pem(pem) }.to raise_error(JWT::PQ::BackendError, "no backend")
    end

    describe "a public PEM with more than one block" do
      # A real, well-formed ENCRYPTED PRIVATE KEY PEM, whose DER a lenient
      # parser could read as another kind of key info.
      let(:encrypted_pem) do
        OpenSSL::PKey::EC.generate("prime256v1").private_to_pem(OpenSSL::Cipher.new("aes-256-cbc"), "pw")
      end

      def first_block_not_public
        {
          "an ENCRYPTED PRIVATE KEY block, then a PUBLIC KEY block" => encrypted_pem + public_pem,
          "an ENCRYPTED PRIVATE KEY block, then a bare PUBLIC KEY marker" =>
            "#{encrypted_pem}-----BEGIN PUBLIC KEY-----\n",
          "a CERTIFICATE block, then a PUBLIC KEY block" => block("CERTIFICATE") + public_pem
        }
      end

      it "raises KeyError from .from_pem when the first block is not a PUBLIC KEY" do
        first_block_not_public.each do |name, input|
          expect { JWT::PQ::Key.from_pem(input) }
            .to raise_error(JWT::PQ::KeyError, /Invalid public key PEM.*PUBLIC KEY/), name
        end
      end

      it "raises KeyError from .from_pem_pair when the first public_pem block is not a PUBLIC KEY" do
        first_block_not_public.each do |name, input|
          expect { JWT::PQ::Key.from_pem_pair(public_pem: input, private_pem: private_pem) }
            .to raise_error(JWT::PQ::KeyError, /Invalid public key PEM.*PUBLIC KEY/), name
        end
      end

      it "reads the first block when it is a PUBLIC KEY" do
        input = public_pem + encrypted_pem

        expect(JWT::PQ::Key.from_pem(input).public_key).to eq(key.public_key)
        expect(JWT::PQ::Key.from_pem_pair(public_pem: input, private_pem: private_pem).private?).to be(true)
      end

      it "reads a private PEM followed by a public PEM through .from_pem as a private key" do
        expect(JWT::PQ::Key.from_pem(private_pem + public_pem).private?).to be(true)
      end
    end
  end
end
