# frozen_string_literal: true

require "base64"
require "json"
require "openssl"

# SPKI public-key PEMs (RFC 9881 §4), written and read by jwt-pq itself.
RSpec.describe "SPKI public keys" do
  def tlv(tag, value)
    JWT::PQ::PKCS8.tlv(tag, value)
  end

  def spki_der(oid, key, parameters: nil, unused_bits: 0)
    tlv(0x30, tlv(0x30, tlv(0x06, oid) + parameters.to_s.b) + tlv(0x03, unused_bits.chr.b + key))
  end

  def pem(der)
    JWT::PQ::PEM.encode(der, "PUBLIC KEY")
  end

  def openssl_ml_dsa?
    OpenSSL::PKey.generate_key("ML-DSA-44").respond_to?(:raw_public_key)
  rescue OpenSSL::PKey::PKeyError, ArgumentError, NotImplementedError
    false
  end

  # The RFC 9964 Appendix A.1 public keys, and their SPKI PEMs as jwt-pq
  # 0.9.0 wrote them through pqc_asn1 (spec/fixtures/spki).
  JSON.parse(File.read(File.expand_path("../../fixtures/rfc9964_appendix_a1_jwks.json", __dir__)))["keys"]
      .each do |jwk|
    context "with the RFC 9964 Appendix A.1 #{jwk["alg"]} key" do
      let(:alg) { jwk["alg"] }
      let(:public_key) { Base64.urlsafe_decode64(jwk["pub"]) }
      let(:fixture) { File.read(File.expand_path("../../fixtures/spki/rfc9964_#{alg.downcase.tr("-", "_")}.pem", __dir__)) }

      it "writes the same PEM, byte for byte, as jwt-pq 0.9.0" do
        written = JWT::PQ::Key.from_public_key(alg, public_key).to_pem

        expect(written).to eq(fixture)
        expect(written.encoding).to eq(Encoding::US_ASCII)
        expect(written).to be_frozen
      end

      it "reads the PEM jwt-pq 0.9.0 wrote" do
        key = JWT::PQ::Key.from_pem(fixture)

        expect([key.algorithm, key.public_key]).to eq([alg, public_key])
      end
    end
  end

  JWT::PQ::MlDsa::ALGORITHMS.each do |alg, sizes|
    context "with #{alg}" do
      let(:key) { JWT::PQ::Key.generate(alg) }
      let(:oid) { JWT::PQ::PKCS8::OIDS.fetch(alg) }

      it "writes 64-character base64 lines between the markers" do
        lines = key.to_pem.lines(chomp: true)

        expect(lines.first).to eq("-----BEGIN PUBLIC KEY-----")
        expect(lines.last).to eq("-----END PUBLIC KEY-----")
        expect(lines[1..-3].map(&:size).uniq).to eq([64])
        expect(lines[-2].size).to be_between(1, 64)
      end

      it "reads CRLF line endings, unwrapped base64 and text around the block" do
        body = [spki_der(oid, key.public_key)].pack("m0")
        variants = [
          key.to_pem.gsub("\n", "\r\n"),
          "-----BEGIN PUBLIC KEY-----\n#{body}\n-----END PUBLIC KEY-----",
          "Subject: test\n#{key.to_pem}trailing text\n"
        ]

        variants.each do |input|
          expect(JWT::PQ::Key.from_pem(input).public_key).to eq(key.public_key), input[0, 40]
        end
      end

      it "rejects AlgorithmIdentifier parameters" do
        input = pem(spki_der(oid, key.public_key, parameters: tlv(0x05, "")))

        expect { JWT::PQ::Key.from_pem(input) }.to raise_error(JWT::PQ::KeyError, /must not have parameters/)
      end

      it "rejects a BIT STRING with unused bits" do
        input = pem(spki_der(oid, key.public_key, unused_bits: 1))

        expect { JWT::PQ::Key.from_pem(input) }.to raise_error(JWT::PQ::KeyError, /unused bits/)
      end

      it "rejects a public key of the wrong size" do
        input = pem(spki_der(oid, "\x00".b * (sizes[:public_key] - 1)))

        expect { JWT::PQ::Key.from_pem(input) }.to raise_error(JWT::PQ::KeyError, /Invalid public key size/)
      end

      it "rejects a BEGIN or END marker that does not start a line, or text after one" do
        [
          key.to_pem.sub("-----BEGIN", "x-----BEGIN"),
          key.to_pem.sub("-----END", "x-----END"),
          key.to_pem.sub("KEY-----\n", "KEY----- x\n"),
          key.to_pem.sub(/KEY-----\n\z/, "KEY----- x\n")
        ].each do |input|
          expect { JWT::PQ::Key.from_pem(input) }.to raise_error(JWT::PQ::KeyError, /Invalid public key PEM/), input
        end
      end

      context "with OpenSSL" do
        before { skip "the linked OpenSSL does not support ML-DSA" unless openssl_ml_dsa? }

        it "writes a PEM that OpenSSL reads" do
          expect(OpenSSL::PKey.read(key.to_pem).raw_public_key).to eq(key.public_key)
        end

        it "reads the PEM OpenSSL writes" do
          theirs = OpenSSL::PKey.generate_key(alg)

          expect(JWT::PQ::Key.from_pem(theirs.public_to_pem).public_key).to eq(theirs.raw_public_key)
        end
      end
    end
  end

  it "leaves no String other than the PEM holding a private key's base64" do
    der = Random.bytes(2560)
    GC.disable
    written = JWT::PQ::PEM.encode(der, "PRIVATE KEY")
    candidates = ObjectSpace.each_object(String).reject { |str| str.equal?(written) || str.bytesize < 64 }
    lines = written.lines(chomp: true)[1..-3]
    holders = candidates.count { |str| lines.any? { |line| str.b.include?(line) } }

    expect(holders).to eq(0)
  ensure
    GC.enable
  end

  it "does not quote a long label from the input in its error" do
    input = "-----BEGIN #{"X" * 100_000}-----\nAAAA\n-----END X-----\n#{JWT::PQ::Key.generate(:ml_dsa_44).to_pem}"

    expect { JWT::PQ::Key.from_pem(input) }.to raise_error(JWT::PQ::KeyError) { |e| expect(e.message.size).to be < 200 }
  end

  it "rejects an ML-DSA OID with a non-minimally encoded arc" do
    key = JWT::PQ::Key.generate(:ml_dsa_44)
    oid = "\x60\x86\x48\x01\x65\x03\x04\x03\x80\x11".b

    expect { JWT::PQ::Key.from_pem(pem(spki_der(oid, key.public_key))) }.to raise_error(JWT::PQ::KeyError)
  end

  it "writes an empty block for empty DER, as pqc_asn1 did" do
    expect(JWT::PQ::PEM.encode("", "PUBLIC KEY")).to eq("-----BEGIN PUBLIC KEY-----\n\n-----END PUBLIC KEY-----\n")
  end

  it "rejects a BEGIN marker without a label or with a non-printable one" do
    pem = JWT::PQ::Key.generate(:ml_dsa_44).to_pem
    {
      "an empty label" => ["-----BEGIN -----\nAAAA\n-----END -----\n#{pem}", /no PEM BEGIN marker/],
      "no closing dashes" => ["-----BEGIN PUBLIC KEY\n#{pem.lines.drop(1).join}", /no PEM BEGIN marker|PUBLIC KEY/],
      "a control character" => ["-----BEGIN PUBLIC\tKEY-----\nAAAA\n#{pem}", /malformed PEM label/]
    }.each do |name, (input, message)|
      expect { JWT::PQ::Key.from_pem(input) }.to raise_error(JWT::PQ::KeyError, message), name
    end
  end

  it "rejects an SPKI with an empty OID or an extra field" do
    key = JWT::PQ::Key.generate(:ml_dsa_44)
    bits = tlv(0x03, "\x00".b + key.public_key)
    alg_id = tlv(0x30, tlv(0x06, JWT::PQ::PKCS8::OIDS["ML-DSA-44"]))
    {
      "an empty OID" => [tlv(0x30, tlv(0x30, tlv(0x06, "".b)) + bits), /malformed OID/],
      "an extra field" => [tlv(0x30, alg_id + bits + tlv(0x05, "")), /Unexpected data in SPKI/]
    }.each do |name, (der, message)|
      expect { JWT::PQ::Key.from_pem(pem(der)) }.to raise_error(JWT::PQ::KeyError, message), name
    end
  end

  it "reports an unknown algorithm by its dotted OID" do
    rsa = OpenSSL::PKey::RSA.new(2048).public_to_pem

    expect { JWT::PQ::Key.from_pem(rsa) }.to raise_error(JWT::PQ::KeyError, /Unknown OID in PEM: 1\.2\.840\.113549\.1\.1\.1/)
  end
end
