# frozen_string_literal: true

require "json"

RSpec.describe JWT::PQ::CompositeKey do
  # Appendix A of draft-ietf-jose-pq-composite-sigs-07, from the working
  # group repository (see spec/fixtures/composite/README.md).
  def load_vector(alg)
    JSON.parse(File.read(File.expand_path("../../fixtures/composite/#{alg}.json", __dir__)))
  end

  def hex(string)
    [string].pack("H*")
  end

  def b64(bytes)
    Base64.urlsafe_encode64(bytes, padding: false)
  end

  described_class::ALGORITHMS.each do |alg|
    context "with the #{alg} test vector" do
      let(:vector) { load_vector(alg) }
      let(:private_key) { JWT::PQ::JWK.import(vector["jwk"]) }
      let(:public_key) { JWT::PQ::JWK.import(vector["jwk"].except("priv")) }
      let(:signing_input) { hex(vector["raw_to_be_signed"]) }
      let(:signature) { hex(vector["raw_composite_signature"]) }

      it "derives the serialized public key from the private JWK", :seed_keygen do
        expect(private_key.public_key.unpack1("H*")).to eq(vector["raw_composite_public_key"])
        expect(private_key).to be_private
        expect(public_key).not_to be_private
      end

      it "builds the message representative" do
        spec = JWT::PQ::Composite.fetch(alg)
        expect(JWT::PQ::Composite.message_representative(spec, signing_input).unpack1("H*"))
          .to eq(vector["raw_message_representative"])
      end

      it "verifies the composite signature" do
        expect(public_key.verify(signing_input, signature)).to be(true)
      end

      it "verifies the JWS" do
        token = JWT::EncodedToken.new(vector["jws"])
        expect(token.valid_signature?(algorithm: alg, key: public_key)).to be(true)
        expect(token.valid_signature?(algorithm: alg, key: JWT::JWK.import(vector["jwk"].except("priv")))).to be(true)
      end

      it "rejects the JWS signed over another input" do
        header, payload, sig = vector["jws"].split(".")
        token = JWT::EncodedToken.new([header, "#{payload}A", sig].join("."))
        expect(token.valid_signature?(algorithm: alg, key: public_key)).to be(false)
      end

      it "rejects a signature with either component changed" do
        ml_size = JWT::PQ::MlDsa::ALGORITHMS.fetch(JWT::PQ::Composite.fetch(alg).ml_dsa)[:signature]
        [0, ml_size + 10].each do |index|
          tampered = signature.dup
          tampered.setbyte(index, tampered.getbyte(index) ^ 1)
          expect(public_key.verify(signing_input, tampered)).to be(false)
        end
      end

      it "exports the JWK of the vector", :seed_keygen do
        exported = JWT::PQ::JWK.new(private_key).export(include_private: true)
        expect(exported).to eq(vector["jwk"].transform_keys(&:to_sym))
        expect(private_key.jwk_thumbprint).to eq(vector["jwk"]["kid"])
      end

      it "signs tokens that the public key verifies", :seed_keygen do
        token = JWT.encode({ "sub" => "u-1" }, private_key, alg)
        payload, header = JWT.decode(token, public_key, true, algorithms: [alg])
        expect(payload).to eq("sub" => "u-1")
        expect(header).to eq("alg" => alg)
      end

      it "signs its ML-DSA component with the label as context, so it is not a plain ML-DSA signature" do
        spec = JWT::PQ::Composite.fetch(alg)
        sizes = JWT::PQ::MlDsa::ALGORITHMS.fetch(spec.ml_dsa)
        ml_dsa = JWT::PQ::Key.from_public_key(spec.ml_dsa, public_key.public_key.byteslice(0, sizes[:public_key]))
        ml_sig = signature.byteslice(0, sizes[:signature])
        message = JWT::PQ::Composite.message_representative(spec, signing_input)

        expect(ml_dsa.verify_with_context(message, ml_sig, spec.label)).to be(true)
        expect(ml_dsa.verify(message, ml_sig)).to be(false)
        expect(ml_dsa.verify(signing_input, ml_sig)).to be(false)
      end
    end
  end

  describe ".generate" do
    described_class::ALGORITHMS.each do |alg|
      it "makes a #{alg} key that signs and verifies" do
        key = described_class.generate(alg)
        expect(key.algorithm).to eq(alg)
        expect(key).to be_private
        token = JWT.encode({ "n" => 1 }, key, alg)
        expect(JWT.decode(token, key, true, algorithms: [alg]).first).to eq("n" => 1)
      end
    end

    it "accepts a symbol" do
      expect(described_class.generate(:ml_dsa_65_es384).algorithm).to eq("ML-DSA-65-ES384")
      expect(described_class.generate(:ml_dsa_44_ed25519).algorithm).to eq("ML-DSA-44-Ed25519")
    end

    it "names its ML-DSA parameter set" do
      expect(described_class.generate("ML-DSA-87-ES384").ml_dsa_algorithm).to eq("ML-DSA-87")
    end

    it "makes new component keys each time" do
      a = described_class.generate("ML-DSA-44-ES256")
      b = described_class.generate("ML-DSA-44-ES256")
      size = JWT::PQ::MlDsa::ALGORITHMS["ML-DSA-44"][:public_key]
      expect(a.public_key.byteslice(0, size)).not_to eq(b.public_key.byteslice(0, size))
      expect(a.public_key.byteslice(size..)).not_to eq(b.public_key.byteslice(size..))
    end

    it "rejects other algorithms" do
      %w[ML-DSA-65 EdDSA+ML-DSA-44 ML-DSA-65-Ed25519 ML-DSA-87-Ed448 ES256].each do |alg|
        expect { described_class.generate(alg) }.to raise_error(JWT::PQ::UnsupportedAlgorithmError)
      end
      expect { described_class.generate(nil) }.to raise_error(JWT::PQ::UnsupportedAlgorithmError, /NilClass/)
    end

    it "makes ML-DSA-44-Ed25519 keys without the ed25519 gem" do
      hide_const("Ed25519")
      allow(JWT::PQ).to receive(:hybrid_available?).and_raise("the ed25519 gem must not be consulted")
      key = described_class.generate("ML-DSA-44-Ed25519")
      expect(key.verify("m", key.sign("m"))).to be(true)
    end

    it "uses no raw key method of the openssl gem, which Ruby 3.2's gem lacks", :seed_keygen do
      # Where the gem has no such method there is nothing to stub. The
      # OpenSSL backend calls the same methods for its ML-DSA keys.
      %i[new_raw_private_key new_raw_public_key].each do |method|
        next unless OpenSSL::PKey.respond_to?(method)

        allow(OpenSSL::PKey).to receive(method).and_call_original
        allow(OpenSSL::PKey).to receive(method).with("ED25519", anything).and_raise(NoMethodError)
      end
      jwk = JWT::PQ::JWK.new(described_class.generate("ML-DSA-44-Ed25519")).export(include_private: true)
      key = JWT::PQ::JWK.import(jwk)
      expect(key.verify("m", key.sign("m"))).to be(true)
      expect(JWT::PQ::JWK.new(key).export(include_private: true)).to eq(jwk)
    end

    it "raises BackendError when OpenSSL has no Ed25519" do
      allow(OpenSSL::PKey).to receive(:generate_key).and_call_original
      allow(OpenSSL::PKey).to receive(:generate_key).with("ED25519")
                                                    .and_raise(OpenSSL::PKey::PKeyError, "unsupported algorithm")
      expect { described_class.generate("ML-DSA-44-Ed25519") }
        .to raise_error(JWT::PQ::BackendError, /cannot be used for Ed25519.*unsupported algorithm/)
    end

    it "is not reachable through .new" do
      expect { described_class.new }.to raise_error(NoMethodError)
    end
  end

  describe ".from_public_key" do
    let(:key) { described_class.generate("ML-DSA-44-ES256") }
    let(:ml_size) { JWT::PQ::MlDsa::ALGORITHMS["ML-DSA-44"][:public_key] }

    it "round-trips the serialized public key" do
      copy = described_class.from_public_key("ML-DSA-44-ES256", key.public_key)
      expect(copy.public_key).to eq(key.public_key)
      expect(copy.verify("m", key.sign("m"))).to be(true)
    end

    it "rejects a key of the wrong size" do
      expect { described_class.from_public_key("ML-DSA-44-ES256", key.public_key.byteslice(0..-2)) }
        .to raise_error(JWT::PQ::KeyError, /expected #{ml_size + 65}/)
    end

    it "rejects a compressed or malformed EC point" do
      point = key.public_key.byteslice(ml_size..)
      compressed = point.dup.tap { |p| p.setbyte(0, 2) }
      expect { described_class.from_public_key("ML-DSA-44-ES256", key.public_key.byteslice(0, ml_size) + compressed) }
        .to raise_error(JWT::PQ::KeyError, /uncompressed point/)
    end

    it "rejects a point that is not on the curve" do
      off_curve = key.public_key.dup.tap { |p| p.setbyte(-1, p.getbyte(-1) ^ 1) }
      expect { described_class.from_public_key("ML-DSA-44-ES256", off_curve) }
        .to raise_error(JWT::PQ::KeyError, /Invalid P256 public key/)
    end

    it "rejects a non-String" do
      expect { described_class.from_public_key("ML-DSA-44-ES256", nil) }.to raise_error(JWT::PQ::KeyError, /NilClass/)
    end
  end

  describe ".from_private_key", :seed_keygen do
    let(:vector) { load_vector("ML-DSA-44-ES256") }
    let(:priv) { Base64.urlsafe_decode64(vector["jwk"]["priv"]) }
    let(:pub) { Base64.urlsafe_decode64(vector["jwk"]["pub"]) }

    it "derives the key and checks the public key" do
      key = described_class.from_private_key("ML-DSA-44-ES256", priv.dup, public_key: pub)
      expect(key.public_key).to eq(pub)
    end

    it "does not change the caller's String" do
      bytes = priv.dup
      described_class.from_private_key("ML-DSA-44-ES256", bytes)
      expect(bytes).to eq(priv)
    end

    it "raises KeyMismatchError for another public key" do
      other = described_class.generate("ML-DSA-44-ES256").public_key
      expect { described_class.from_private_key("ML-DSA-44-ES256", priv.dup, public_key: other) }
        .to raise_error(JWT::PQ::KeyMismatchError)
    end

    it "rejects an ECPrivateKey that carries the public key" do
      d = priv.byteslice(32 + 7, 32)
      ec = OpenSSL::PKey.read(priv.byteslice(32..))
      with_public = OpenSSL::ASN1::Sequence.new([
                                                  OpenSSL::ASN1::Integer.new(1),
                                                  OpenSSL::ASN1::OctetString.new(d),
                                                  OpenSSL::ASN1::ObjectId.new("prime256v1", 0, :EXPLICIT),
                                                  OpenSSL::ASN1::BitString.new(ec.public_key.to_octet_string(:uncompressed), 1, :EXPLICIT)
                                                ]).to_der
      expect { described_class.from_private_key("ML-DSA-44-ES256", priv.byteslice(0, 32) + with_public) }
        .to raise_error(JWT::PQ::KeyError, /expected 83/)
    end

    it "rejects an ECPrivateKey with other bytes around the scalar" do
      bad = priv.dup.tap { |p| p.setbyte(-1, 8) }
      expect { described_class.from_private_key("ML-DSA-44-ES256", bad) }
        .to raise_error(JWT::PQ::KeyError, /not the encoding/)
    end

    it "rejects a scalar of zero or not below the group order" do
      order = OpenSSL::PKey::EC::Group.new("prime256v1").order.to_s(2)
      ["\0".b * 32, order, "\xff".b * 32].each do |d|
        bytes = priv.byteslice(0, 39) + d + priv.byteslice(71..)
        expect { described_class.from_private_key("ML-DSA-44-ES256", bytes) }.to raise_error(JWT::PQ::KeyError)
      end
    end

    it "rejects an Ed25519 private key of the wrong size" do
      bytes = Base64.urlsafe_decode64(load_vector("ML-DSA-44-Ed25519")["jwk"]["priv"])
      expect { described_class.from_private_key("ML-DSA-44-Ed25519", "#{bytes}\0") }
        .to raise_error(JWT::PQ::KeyError, /expected 64/)
    end

    it "rejects a non-String" do
      expect { described_class.from_private_key("ML-DSA-44-ES256", 1) }.to raise_error(JWT::PQ::KeyError, /Integer/)
    end
  end

  describe "#verify" do
    let(:key) { described_class.generate("ML-DSA-44-ES256") }
    let(:signature) { key.sign("m") }
    let(:ml_size) { JWT::PQ::MlDsa::ALGORITHMS["ML-DSA-44"][:signature] }

    def der_integer(bytes, extra_zero: false)
      bytes = "\0".b + bytes if bytes.getbyte(0) >= 0x80
      bytes = "\0".b + bytes if extra_zero
      "\x02".b + bytes.bytesize.chr + bytes
    end

    # The ECDSA half rebuilt with another DER encoding of the same r and s.
    def reencode(signature, ml_size, pad_r:)
      r, s = OpenSSL::ASN1.decode(signature.byteslice(ml_size..)).value.map { |i| i.value.to_s(2) }
      body = der_integer(r, extra_zero: pad_r) + der_integer(s)
      signature.byteslice(0, ml_size) + "\x30".b + body.bytesize.chr + body
    end

    it "accepts the strict DER that OpenSSL writes" do
      expect(key.verify("m", signature)).to be(true)
      expect(key.verify("m", reencode(signature, ml_size, pad_r: false))).to be(true)
    end

    it "rejects an ECDSA integer with a superfluous leading zero" do
      expect(key.verify("m", reencode(signature, ml_size, pad_r: true))).to be(false)
    end

    it "rejects non-strict DER itself, whatever OpenSSL would accept" do
      padded = reencode(signature, ml_size, pad_r: true)
      allow_any_instance_of(OpenSSL::PKey::EC).to receive(:verify).and_return(true) # rubocop:disable RSpec/AnyInstance
      expect(key.verify("m", padded)).to be(false)
      expect(key.verify("m", signature)).to be(true)
    end

    it "rejects a negative ECDSA integer" do
      ml = signature.byteslice(0, ml_size)
      body = "\x02\x01\x80\x02\x01\x01".b
      expect(key.verify("m", "#{ml}\x30#{body.bytesize.chr}#{body}xx".b.byteslice(0, ml_size + 8))).to be(false)
    end

    it "rejects an Ecdsa-Sig-Value that does not hold two integers" do
      ml = signature.byteslice(0, ml_size)
      body = "\x02\x01\x01\x04\x01\x01".b
      expect(key.verify("m", "#{ml}\x30\x06#{body}".b)).to be(false)
      expect(key.verify("m", "#{ml}\x30\x06\x02\x04\x01\x01\x01\x01".b)).to be(false)
    end

    it "rejects an Ed25519 signature of the wrong size" do
      ed = described_class.generate("ML-DSA-44-Ed25519")
      ed_signature = ed.sign("m")
      expect(ed.verify("m", ed_signature)).to be(true)
      expect(ed.verify("m", "#{ed_signature}\0")).to be(false)
      expect(ed.verify("m", ed_signature.byteslice(0..-2))).to be(false)
    end

    it "rejects a long-form DER length" do
      ml = signature.byteslice(0, ml_size)
      ecdsa = signature.byteslice(ml_size..)
      long = "\x30\x81".b + ecdsa.byteslice(1..)
      expect(key.verify("m", ml + long)).to be(false)
    end

    it "rejects trailing bytes" do
      expect(key.verify("m", "#{signature}\0")).to be(false)
    end

    it "rejects a truncated or empty signature" do
      expect(key.verify("m", signature.byteslice(0, ml_size))).to be(false)
      expect(key.verify("m", "")).to be(false)
      expect(key.verify("m", nil)).to be(false)
    end
  end

  describe "with JWT.decode" do
    let(:key) { described_class.generate("ML-DSA-65-ES256") }
    let(:token) { JWT.encode({ "a" => 1 }, key, "ML-DSA-65-ES256") }

    it "rejects a token for another composite algorithm" do
      other = described_class.generate("ML-DSA-65-ES384")
      expect { JWT.decode(token, other, true, algorithms: ["ML-DSA-65-ES256"]) }
        .to raise_error(JWT::VerificationError)
    end

    it "rejects a plain ML-DSA key" do
      ml = JWT::PQ::Key.generate(:ml_dsa_65)
      expect { JWT.decode(token, ml, true, algorithms: ["ML-DSA-65-ES256"]) }.to raise_error(JWT::VerificationError)
    end

    it "is not accepted by an ML-DSA verifier" do
      expect { JWT.decode(token, key, true, algorithms: ["ML-DSA-65"]) }.to raise_error(JWT::DecodeError)
    end

    it "refuses to sign with a key of another algorithm" do
      expect { JWT.encode({}, key, "ML-DSA-65-ES384") }.to raise_error(JWT::EncodeError, /Algorithm mismatch/)
    end

    it "refuses to sign with a plain ML-DSA key" do
      expect { JWT.encode({}, JWT::PQ::Key.generate(:ml_dsa_65), "ML-DSA-65-ES256") }
        .to raise_error(JWT::EncodeError, /CompositeKey/)
    end

    it "refuses to sign with a public key" do
      public_only = described_class.from_public_key("ML-DSA-65-ES256", key.public_key)
      expect { JWT.encode({}, public_only, "ML-DSA-65-ES256") }.to raise_error(JWT::EncodeError, /Private key required/)
    end

    it "raises a verification error for a key of an unrelated type" do
      expect { JWT.decode(token, "secret", true, algorithms: ["ML-DSA-65-ES256"]) }
        .to raise_error(JWT::DecodeError, /CompositeKey/)
    end

    it "lets a backend error through instead of failing verification" do
      allow(key).to receive(:verify).and_raise(JWT::PQ::BackendError, "liboqs gone")
      expect { JWT.decode(token, key, true, algorithms: ["ML-DSA-65-ES256"]) }
        .to raise_error(JWT::PQ::BackendError, "liboqs gone")
    end

    it "finds its key by kid in a JWKS with keys of other kinds" do
      kid_token = JWT.encode({ "a" => 1 }, key, "ML-DSA-65-ES256", { kid: "k" })
      rsa = JWT::JWK.new(OpenSSL::PKey::RSA.generate(2048), kid: "r")
      jwks = JWT::JWK::Set.new([rsa, JWT::JWK.new(key, kid: "k")])
      expect(JWT.decode(kid_token, nil, true, algorithms: %w[RS256 ML-DSA-65-ES256], jwks: jwks).first).to eq("a" => 1)
    end

    # ruby-jwt hands the algorithm a JWK's verify_key; a JWK object can
    # still reach it from other callers.
    describe "when the algorithm is handed a JWK object" do
      let(:jwa) { JWT::JWA.resolve("ML-DSA-65-ES256") }
      let(:signature) { key.sign("data") }

      it "verifies with an AKP JWK" do
        expect(jwa.verify(data: "data", signature: signature, verification_key: JWT::JWK.new(key))).to be(true)
      end

      it "returns false for a JWK of another kind or a malformed AKP JWK" do
        rsa = JWT::JWK.new(OpenSSL::PKey::RSA.generate(2048))
        broken = JWT::JWK.import({ kty: "AKP", alg: "ML-DSA-65-ES256", pub: "AAAA" })
        [rsa, broken].each do |jwk|
          expect(jwa.verify(data: "data", signature: signature, verification_key: jwk)).to be(false)
        end
      end

      it "signs with a private AKP JWK, and raises EncodeError for a malformed one", :seed_keygen do
        made = jwa.sign(data: "data", signing_key: JWT::JWK.new(key))
        expect(key.verify("data", made)).to be(true)

        exported = JWT::JWK.new(key).export(include_private: true)
        other_pub = JWT::JWK.new(described_class.generate("ML-DSA-65-ES256")).export[:pub]
        mismatched = JWT::JWK.import(exported.merge(pub: other_pub).except(:kid))
        expect { jwa.sign(data: "data", signing_key: mismatched) }.to raise_error(JWT::EncodeError, /does not match/)
        expect { jwa.sign(data: "data", signing_key: nil) }.to raise_error(JWT::EncodeError, /Private key required/)
      end

      it "is not verified by the ML-DSA algorithm of its parameter set" do
        plain = JWT::JWA.resolve("ML-DSA-65")
        expect(plain.verify(data: "data", signature: signature, verification_key: key)).to be(false)
      end

      it "returns false for a HybridKey" do
        hybrid = JWT::PQ::HybridKey.generate(:ml_dsa_65)
        expect(jwa.verify(data: "data", signature: signature, verification_key: hybrid)).to be(false)
      end
    end

    it "raises EncodeError when signing through a public or malformed JWK", :seed_keygen do
      public_jwk = JWT::JWK.import(JWT::JWK.new(key).export)
      expect { JWT.encode({}, public_jwk, "ML-DSA-65-ES256") }.to raise_error(JWT::EncodeError)
      exported = JWT::JWK.new(key).export(include_private: true)
      other_pub = JWT::JWK.new(described_class.generate("ML-DSA-65-ES256")).export[:pub]
      mismatched = JWT::JWK.import(exported.merge(pub: other_pub).except(:kid))
      expect { JWT.encode({}, mismatched, "ML-DSA-65-ES256") }.to raise_error(JWT::EncodeError, /does not match/)
    end

    it "verifies through a JWKS with the kid" do
      kid_token = JWT.encode({ "a" => 1 }, key, "ML-DSA-65-ES256", { kid: key.jwk_thumbprint })
      jwks = JWT::JWK::Set.new([JWT::JWK.new(JWT::PQ::Key.generate(:ml_dsa_65)), JWT::JWK.new(key)])
      payload, = JWT.decode(kid_token, nil, true, algorithms: ["ML-DSA-65-ES256"], jwks: jwks)
      expect(payload).to eq("a" => 1)
    end

    it "signs through a private AKP JWK" do
      jwk = JWT::JWK.new(key)
      t = JWT.encode({ "a" => 2 }, jwk, "ML-DSA-65-ES256")
      expect(JWT.decode(t, key, true, algorithms: ["ML-DSA-65-ES256"]).first).to eq("a" => 2)
    end
  end

  describe "JWK" do
    let(:key) { described_class.generate("ML-DSA-87-ES384") }

    it "round-trips a private JWK", :seed_keygen do
      exported = JWT::PQ::JWK.new(key).export(include_private: true)
      expect(exported).to include(kty: "AKP", alg: "ML-DSA-87-ES384", kid: key.jwk_thumbprint)
      restored = JWT::PQ::JWK.import(exported)
      expect(restored).to be_a(described_class)
      expect(restored.public_key).to eq(key.public_key)
      expect(key.verify("m", restored.sign("m"))).to be(true)
    end

    it "leaves out priv by default" do
      expect(JWT::PQ::JWK.new(key).export).not_to have_key(:priv)
    end

    it "raises KeyMismatchError when pub does not match priv", :seed_keygen do
      exported = JWT::PQ::JWK.new(key).export(include_private: true)
      exported[:pub] = b64(described_class.generate("ML-DSA-87-ES384").public_key)
      expect { JWT::PQ::JWK.import(exported) }.to raise_error(JWT::PQ::KeyMismatchError, /'pub' does not match/)
    end

    it "rejects padded base64url in priv", :seed_keygen do
      exported = JWT::PQ::JWK.new(key).export(include_private: true)
      expect { JWT::PQ::JWK.import(exported.merge(priv: "#{exported[:priv]}=")) }.to raise_error(JWT::PQ::KeyError, /base64url/)
    end

    it "rejects a priv that is not a String" do
      exported = JWT::PQ::JWK.new(key).export
      expect { JWT::PQ::JWK.import(exported.merge(priv: 1)) }.to raise_error(JWT::PQ::KeyError, /'priv' must be a String/)
    end

    it "is recognized in a JWKS" do
      expect(JWT::PQ::JWK.recognized?(JWT::PQ::JWK.new(key).export)).to be(true)
    end

    it "raises KeyError when the backend cannot derive keys from a seed", :seed_keygen do
      exported = JWT::PQ::JWK.new(key).export(include_private: true)
      stub_backend(:seed_keypair_available?) { false }
      expect { JWT::PQ::JWK.import(exported) }.to raise_error(JWT::PQ::KeyError, /holds an ML-DSA seed/)
    end

    context "when OpenSSL has no Ed25519" do
      let(:ed_jwk) { JWT::PQ::JWK.new(described_class.generate("ML-DSA-44-Ed25519")).export }

      before do
        ed_jwk
        allow(OpenSSL::PKey).to receive(:read).and_call_original
        allow(OpenSSL::PKey).to receive(:read).with(a_string_starting_with(JWT::PQ::Composite::Ed25519Component::SPKI_PREFIX))
                                              .and_raise(OpenSSL::PKey::PKeyError, "unsupported")
      end

      it "raises BackendError when an ML-DSA-44-Ed25519 JWK is imported" do
        expect { JWT::PQ::JWK.import(ed_jwk) }.to raise_error(JWT::PQ::BackendError, /Ed25519/)
      end

      it "does not report it as a bad signature through ruby-jwt's JWK" do
        jwk = JWT::JWK.import(ed_jwk)
        expect { jwk.verify(data: "data", signature: "x" * 2500) }.to raise_error(JWT::PQ::BackendError, /Ed25519/)
      end
    end

    it "goes into a JWKSet" do
      set = JWT::PQ::JWKSet.new([key, JWT::PQ::Key.generate(:ml_dsa_44)])
      expect(set.find(key.jwk_thumbprint)).to equal(key)
      imported = JWT::PQ::JWKSet.import(JSON.parse(set.to_json))
      expect(imported.find(key.jwk_thumbprint).public_key).to eq(key.public_key)
    end

    it "round-trips through ruby-jwt's JWK API", :seed_keygen do
      exported = JWT::JWK.new(key).export(include_private: true)
      imported = JWT::JWK.import(exported)
      expect(imported).to be_a(JWT::PQ::JWK::AKP)
      expect(imported.signing_key).to be_a(described_class)
      expect(imported.verify_key.public_key).to eq(key.public_key)
      expect(JWT::JWK.import(imported.export(include_private: true)).export(include_private: true)).to eq(exported)
    end
  end

  describe "#private_key_bytes" do
    it "raises KeyError when the ML-DSA component has no seed" do
      key = described_class.generate("ML-DSA-44-ES256")
      allow(key.instance_variable_get(:@ml_dsa_key)).to receive(:seed).and_return(nil)
      expect { key.private_key_bytes }.to raise_error(JWT::PQ::KeyError, /no seed/)
    end

    # With the GC off, a temporary String that was not wiped is still there.
    def strings_holding(secret, except:)
      ObjectSpace.each_object(String).to_a
                 .select { |string| string.b.include?(secret) }
                 .reject { |string| except.any? { |own| own.equal?(string) } }
    end

    # The traditional private key inside the serialized composite one: the
    # scalar of the ECPrivateKey, or the Ed25519 key.
    { "ML-DSA-65-ES384" => [7, 48], "ML-DSA-44-Ed25519" => [0, 32] }.each do |alg, (offset, size)|
      it "leaves the #{alg} traditional key in no String but the one it returns", :seed_keygen do
        key = described_class.generate(alg)
        GC.disable
        bytes = key.private_key_bytes
        secret = JWT::PQ::Composite.copy(bytes, JWT::PQ::MlDsa::SEED_SIZE + offset, size)
        expect(strings_holding(secret, except: [bytes, secret]).size).to eq(0)
      ensure
        GC.enable
      end

      it "is read back without leaving the #{alg} traditional key in another String", :seed_keygen do
        bytes = described_class.generate(alg).private_key_bytes
        secret = JWT::PQ::Composite.copy(bytes, JWT::PQ::MlDsa::SEED_SIZE + offset, size)
        GC.start
        GC.disable
        described_class.from_private_key(alg, bytes)
        expect(strings_holding(secret, except: [bytes, secret]).size).to eq(0)
      ensure
        GC.enable
      end
    end
  end

  describe "#destroy!" do
    described_class::ALGORITHMS.values_at(0, 4).each do |alg|
      it "drops the private key of #{alg}" do
        key = described_class.generate(alg)
        expect(key.destroy!).to be(true)
        expect(key).not_to be_private
        expect { key.sign("m") }.to raise_error(JWT::PQ::KeyError, /not available/)
        expect { key.private_key_bytes }.to raise_error(JWT::PQ::KeyError, /not available/)
        expect(key.destroy!).to be(true)
      end
    end

    it "keeps verifying" do
      key = described_class.generate("ML-DSA-44-Ed25519")
      signature = key.sign("m")
      key.destroy!
      expect(key.verify("m", signature)).to be(true)
    end
  end

  describe "copies and inspection" do
    let(:key) { described_class.generate("ML-DSA-44-Ed25519") }

    it "cannot be duplicated" do
      expect { key.dup }.to raise_error(TypeError, /cannot be copied/)
      expect { key.clone }.to raise_error(TypeError, /cannot be copied/)
    end

    it "shows no key material" do
      expect(key.inspect).to eq("#<JWT::PQ::CompositeKey algorithm=ML-DSA-44-Ed25519 private=true>")
      expect(key.to_s).to eq(key.inspect)
    end

    it "has a thumbprint URI" do
      expect(key.jwk_thumbprint_uri).to eq("urn:ietf:params:oauth:jwk-thumbprint:sha-256:#{key.jwk_thumbprint}")
    end
  end
end
