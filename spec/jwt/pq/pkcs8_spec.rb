# frozen_string_literal: true

require "openssl"

# RFC 9881 private-key PEMs: the seed, expandedKey and both forms, the
# format jwt-pq wrote before 0.8.0, and OpenSSL in both directions.
RSpec.describe "RFC 9881 PKCS#8 private keys" do
  def der_of(pem)
    pem.lines.reject { |l| l.start_with?("-----") }.join.unpack1("m")
  end

  def pem_of(der)
    "-----BEGIN PRIVATE KEY-----\n#{[der].pack("m")}-----END PRIVATE KEY-----\n"
  end

  def seedless(key)
    JWT::PQ::Key.new(algorithm: key.algorithm, public_key: key.public_key, private_key: key.private_key)
  end

  # The linked OpenSSL must support ML-DSA, and Ruby's openssl gem must
  # read raw keys: the gem shipped with Ruby 3.2 can generate an ML-DSA
  # key through a new enough OpenSSL but has no raw_public_key.
  def openssl_ml_dsa?
    OpenSSL::PKey.generate_key("ML-DSA-44").respond_to?(:raw_public_key)
  rescue OpenSSL::PKey::PKeyError, ArgumentError, NotImplementedError
    false
  end

  JWT::PQ::MlDsa::ALGORITHMS.each do |alg, sizes|
    context "with #{alg}" do
      let(:key) { JWT::PQ::Key.generate(alg) }
      let(:builder) { JWT::PQ::PKCS8 }

      it "writes the seed form, version 0, without a public key, for a key with a seed", :seed_keygen do
        der = der_of(key.private_to_pem)

        expect(der.bytesize).to eq(54) # SEQUENCE { INTEGER 0, AlgorithmIdentifier, OCTET STRING { [0] seed } }
        expect(der.byteslice(-34, 34)).to eq("\x80\x20".b + key.seed)
      end

      it "round-trips the seed form", :seed_keygen do
        restored = JWT::PQ::Key.from_pem(key.private_to_pem)

        expect(restored.seed).to eq(key.seed)
        expect(restored.private_key).to eq(key.private_key)
        expect(restored.public_key).to eq(key.public_key)
      end

      it "writes the expandedKey form with the public key (version 1) for a key without a seed" do
        doc = JWT::PQ::PKCS8.parse(der_of(seedless(key).private_to_pem))

        expect(doc.seed).to be_nil
        expect(doc.expanded_key).to eq(key.private_key)
        expect(doc.public_key).to eq(key.public_key)
        expect(doc.legacy).to be false
        expect(der_of(seedless(key).private_to_pem).byteslice(4, 3)).to eq("\x02\x01\x01".b)
      end

      it "round-trips the expandedKey form with from_pem alone" do
        restored = JWT::PQ::Key.from_pem(seedless(key).private_to_pem)

        expect(restored.private_key).to eq(key.private_key)
        expect(restored.seed).to be_nil
      end

      it "reads the both form and checks that the seed and expanded key match", :seed_keygen do
        both = JWT::PQ::PKCS8.tlv(0x30, JWT::PQ::PKCS8.tlv(0x04, key.seed) + JWT::PQ::PKCS8.tlv(0x04, key.private_key))
        restored = JWT::PQ::Key.from_pem(pem_of(build_doc(alg, both)))
        expect(restored.seed).to eq(key.seed)

        other = JWT::PQ::Key.generate(alg)
        mixed = JWT::PQ::PKCS8.tlv(0x30, JWT::PQ::PKCS8.tlv(0x04, key.seed) + JWT::PQ::PKCS8.tlv(0x04, other.private_key))
        expect { JWT::PQ::Key.from_pem(pem_of(build_doc(alg, mixed))) }
          .to raise_error(JWT::PQ::KeyMismatchError, /seed and the expanded key .* do not match/)
      end

      it "reads an expandedKey form without a public key only with from_pem_pair" do
        pem = pem_of(build_doc(alg, JWT::PQ::PKCS8.tlv(0x04, key.private_key)))

        expect { JWT::PQ::Key.from_pem(pem) }.to raise_error(JWT::PQ::KeyError, /no seed and no public key/)
        expect(JWT::PQ::Key.from_pem_pair(public_pem: key.to_pem, private_pem: pem).private_key).to eq(key.private_key)
      end

      it "rejects the public PEM of another key by rho, before the backend checks the expanded key" do
        other = JWT::PQ::Key.generate(alg)
        pem = pem_of(build_doc(alg, builder.tlv(0x04, key.private_key)))
        checked = watch_backend(:check_expanded_key)

        expect { JWT::PQ::Key.from_pem_pair(public_pem: other.to_pem, private_pem: pem) }
          .to raise_error(JWT::PQ::KeyMismatchError)
        expect(checked.call).to be false
      end

      it "only checks rho, without signing, with a liboqs whose signing loop has no cap", :liboqs do
        allow(JWT::PQ::LibOQS).to receive(:bounded_signing?).and_return(false)
        signed = watch_backend(:sign)

        expect(JWT::PQ::Key.from_pem(seedless(key).private_to_pem).private_key).to eq(key.private_key)
        expect(signed.call).to be false
      end

      it "rejects a public key that does not match the private key" do
        other = JWT::PQ::Key.generate(alg)

        expect { JWT::PQ::Key.from_pem_pair(public_pem: other.to_pem, private_pem: seedless(key).private_to_pem) }
          .to raise_error(JWT::PQ::KeyError, /does not match/)
        expect { JWT::PQ::Key.from_pem_pair(public_pem: other.to_pem, private_pem: key.private_to_pem) }
          .to raise_error(JWT::PQ::KeyError, /does not match/)
      end

      it "reads the format jwt-pq wrote before 0.8.0, warning once" do
        legacy = File.read(File.expand_path("../../fixtures/legacy_pkcs8/ml_dsa_#{alg[-2, 2]}.pem", __dir__))
        JWT::PQ::Key.instance_variable_set(:@legacy_pem_warned, false)

        restored = nil
        expect { restored = JWT::PQ::Key.from_pem(legacy) }.to output(/before 0\.8\.0/).to_stderr
        expect { JWT::PQ::Key.from_pem(legacy) }.not_to output.to_stderr

        verifier = JWT::PQ::Key.from_public_key(alg, restored.public_key)
        expect(verifier.verify("m", restored.sign("m"))).to be true
        expect(restored.private_key.bytesize).to eq(sizes[:secret_key])
      end

      it "re-exports a legacy key in a form that loads without a warning" do
        legacy = File.read(File.expand_path("../../fixtures/legacy_pkcs8/ml_dsa_#{alg[-2, 2]}.pem", __dir__))
        JWT::PQ::Key.instance_variable_set(:@legacy_pem_warned, true)
        restored = JWT::PQ::Key.from_pem(legacy)
        JWT::PQ::Key.instance_variable_set(:@legacy_pem_warned, false)

        expect { JWT::PQ::Key.from_pem(restored.private_to_pem) }.not_to output.to_stderr
      end

      context "when the backend cannot derive keys from a seed", :seed_keygen do
        let!(:key) { JWT::PQ::Key.generate(alg) } # built with a seed, before the stub
        let(:seed_pem) { key.private_to_pem }
        let(:both_pem) do
          pem_of(build_doc(alg, builder.tlv(0x30, builder.tlv(0x04, key.seed) + builder.tlv(0x04, key.private_key))))
        end

        before do
          allow(JWT::PQ::Backend).to receive(:ml_dsa).and_wrap_original do |original, *args|
            original.call(*args).tap { |m| allow(m).to receive(:seed_keypair_available?).and_return(false) }
          end
        end

        it "rejects the seed form, with or without the public key" do
          expect { JWT::PQ::Key.from_pem(seed_pem) }.to raise_error(JWT::PQ::KeyError, /holds a seed.*cannot derive/)
          expect { JWT::PQ::Key.from_pem_pair(public_pem: key.to_pem, private_pem: seed_pem) }
            .to raise_error(JWT::PQ::KeyError, /holds a seed.*cannot derive/)
        end

        it "points a both-form PEM without a public key to from_pem_pair" do
          expect { JWT::PQ::Key.from_pem(both_pem) }.to raise_error(JWT::PQ::KeyError, /from_pem_pair/)
        end

        it "loads a both-form PEM from its expanded key, checked against the public PEM" do
          restored = JWT::PQ::Key.from_pem_pair(public_pem: key.to_pem, private_pem: both_pem)

          expect(restored.seed).to be_nil
          expect(restored.private_key).to eq(key.private_key)
          expect(key.verify("m", restored.sign("m"))).to be true
        end

        it "rejects a both-form PEM whose public PEM belongs to another key" do
          other = JWT::PQ::Key.generate(alg)

          expect { JWT::PQ::Key.from_pem_pair(public_pem: other.to_pem, private_pem: both_pem) }
            .to raise_error(JWT::PQ::KeyMismatchError)
        end

        it "rejects a both-form PEM whose expanded key is corrupt" do
          # The flipped bit keeps rho, so only the backend's check catches it.
          skip "the loaded liboqs does not cap its signing loop" if liboqs_without_signing_cap?

          sk = key.private_key.dup.tap { |s| s.setbyte(200, s.getbyte(200) ^ 0x80) }
          corrupt = pem_of(build_doc(alg, builder.tlv(0x30, builder.tlv(0x04, key.seed) + builder.tlv(0x04, sk))))

          expect { JWT::PQ::Key.from_pem_pair(public_pem: key.to_pem, private_pem: corrupt) }
            .to raise_error(JWT::PQ::KeyMismatchError)
        end

        it "rejects a private PEM given as the public one" do
          expect { JWT::PQ::Key.from_pem_pair(public_pem: seed_pem, private_pem: both_pem) }
            .to raise_error(JWT::PQ::KeyError)
        end

        it "still loads the expandedKey form, and generates keys that round-trip through it" do
          expect(JWT::PQ::Key.from_pem(seedless(key).private_to_pem).private_key).to eq(key.private_key)

          fresh = JWT::PQ::Key.generate(alg)
          expect(fresh.seed).to be_nil
          expect(JWT::PQ::Key.from_pem(fresh.private_to_pem).public_key).to eq(fresh.public_key)
        end
      end

      context "with OpenSSL" do
        before { skip "the linked OpenSSL does not support ML-DSA" unless openssl_ml_dsa? }

        it "reads jwt-pq's seed-form PEM and derives the same public key", :seed_keygen do
          expect(OpenSSL::PKey.read(key.private_to_pem).raw_public_key).to eq(key.public_key)
        end

        it "reads jwt-pq's expandedKey-form PEM" do
          expect(OpenSSL::PKey.read(seedless(key).private_to_pem).raw_public_key).to eq(key.public_key)
        end

        it "writes PEMs (both form) that jwt-pq reads, signing what OpenSSL verifies", :seed_keygen do
          theirs = OpenSSL::PKey.generate_key(alg)
          ours = JWT::PQ::Key.from_pem(theirs.private_to_pem)

          expect(ours.public_key).to eq(theirs.raw_public_key)
          expect(ours.seed).not_to be_nil
          expect(theirs.verify(nil, ours.sign("m"), "m")).to be true
        end
      end
    end
  end

  def build_doc(alg, choice)
    m = JWT::PQ::PKCS8
    m.tlv(0x30, m.tlv(0x02, "\x00".b) + m.tlv(0x30, m.tlv(0x06, m::OIDS.fetch(alg))) + m.tlv(0x04, choice))
  end

  describe "malformed documents" do
    let(:key) { JWT::PQ::Key.generate(:ml_dsa_44) }
    let(:good) { der_of(seedless(key).private_to_pem) } # version 1, expandedKey, public key

    it "raises KeyError, never another error, for truncations and bit flips" do
      inputs = (0...good.bytesize).map { |n| good.byteslice(0, n) }
      rng = Random.new(42)
      inputs += Array.new(200) do
        bad = good.dup
        bad.setbyte(rng.rand(bad.bytesize), rng.rand(256))
        bad
      end

      failures = inputs.filter_map do |der|
        JWT::PQ::Key.from_pem(pem_of(der))
        nil
      rescue JWT::PQ::KeyError
        nil
      rescue StandardError => e
        "#{e.class}: #{e.message}"
      end
      expect(failures.uniq).to be_empty
    end

    it "rejects trailing data, a non-minimal length and an unknown version" do
      expect { JWT::PQ::Key.from_pem(pem_of("#{good}\x00")) }.to raise_error(JWT::PQ::KeyError, /Trailing/)

      m = JWT::PQ::PKCS8
      rest = m.tlv(0x30, m.tlv(0x06, m::OIDS.fetch("ML-DSA-44"))) + m.tlv(0x04, m.tlv(0x04, key.private_key))
      non_minimal = m.tlv(0x30, "\x02\x81\x01\x00".b + rest)
      expect { JWT::PQ::Key.from_pem(pem_of(non_minimal)) }.to raise_error(JWT::PQ::KeyError, /non-minimal/)

      expect(good.byteslice(4, 3)).to eq("\x02\x01\x01".b)
      v3 = good.dup
      v3.setbyte(6, 2)
      expect { JWT::PQ::Key.from_pem(pem_of(v3)) }.to raise_error(JWT::PQ::KeyError, /version/)
    end

    it "rejects each malformed part of the document with its own KeyError" do
      m = JWT::PQ::PKCS8
      version = m.tlv(0x02, "\x00".b)
      alg_id = m.tlv(0x30, m.tlv(0x06, m::OIDS.fetch("ML-DSA-44")))
      expanded = m.tlv(0x04, m.tlv(0x04, key.private_key))
      seed = "\x01".b * 32
      doc = ->(*parts) { m.tlv(0x30, parts.join) }
      {
        doc.call(version, alg_id, expanded, m.tlv(0x82, "x")) => "Unexpected data in PKCS#8 document",
        doc.call(version, m.tlv(0x30, m.tlv(0x06, m::OIDS.fetch("ML-DSA-44")) + "\x05\x00".b), expanded) =>
          "ML-DSA AlgorithmIdentifier must not have parameters",
        build_doc("ML-DSA-44", m.tlv(0x02, "\x01".b)) => "Unrecognized ML-DSA private key encoding in PKCS#8",
        build_doc("ML-DSA-44", m.tlv(0x80, seed) + "\x00".b) => "Trailing data after ML-DSA private key",
        build_doc("ML-DSA-44", m.tlv(0x30, m.tlv(0x04, seed) + m.tlv(0x04, key.private_key) + m.tlv(0x04, ""))) =>
          "Trailing data in ML-DSA private key",
        build_doc("ML-DSA-44", m.tlv(0x80, seed.byteslice(0, 31))) => "Invalid ML-DSA seed size in PKCS#8: 31",
        build_doc("ML-DSA-44", m.tlv(0x04, "\x01".b * 200)) => "Invalid ML-DSA-44 private key size in PKCS#8: 200",
        doc.call(version, alg_id, expanded, m.tlv(0x81, "\x01".b + key.public_key)) => "Invalid ML-DSA-44 public key in PKCS#8"
      }.each do |der, message|
        expect { m.parse(der) }.to raise_error(JWT::PQ::KeyError, message)
      end
    end

    it "skips the optional attributes" do
      m = JWT::PQ::PKCS8
      der = m.tlv(0x30, m.tlv(0x02, "\x00".b) + m.tlv(0x30, m.tlv(0x06, m::OIDS.fetch("ML-DSA-44"))) +
                        m.tlv(0x04, m.tlv(0x04, key.private_key)) + m.tlv(0xA0, m.tlv(0x30, "")))

      expect(m.parse(der).expanded_key).to eq(key.private_key)
    end

    it "reads a PEM with text before it, as OpenSSL writes with Bag Attributes" do
      pem = "Bag Attributes\n    localKeyID: 01\n#{seedless(key).private_to_pem}"

      expect(JWT::PQ::Key.from_pem(pem).private_key).to eq(key.private_key)
    end

    it "accepts either PKCS#8 version on read, as OpenSSL does" do
      m = JWT::PQ::PKCS8
      alg_id = m.tlv(0x30, m.tlv(0x06, m::OIDS.fetch("ML-DSA-44")))
      choice = m.tlv(0x04, m.tlv(0x04, key.private_key))
      pk = m.tlv(0x81, "\x00".b + key.public_key)

      v0_with_pk = m.tlv(0x30, m.tlv(0x02, "\x00".b) + alg_id + choice + pk)
      v1_without_pk = m.tlv(0x30, m.tlv(0x02, "\x01".b) + alg_id + choice)
      expect(m.parse(v0_with_pk).public_key).to eq(key.public_key)
      expect(m.parse(v1_without_pk).public_key).to be_nil
    end

    it "decodes a private PEM into a String it can wipe" do
      expect(JWT::PQ::PKCS8.decode_pem(key.private_to_pem)).not_to be_frozen
    end

    it "leaves the decoded DER unshared, so wiping it zeroes the bytes that were parsed" do
      require "objspace"
      der = JWT::PQ::PKCS8.decode_pem(seedless(key).private_to_pem)
      JWT::PQ::PKCS8.parse(der)

      expect(ObjectSpace.dump(der)).not_to include('"shared":true')
    end

    it "raises KeyError for a private PEM passed as the public PEM of from_pem_pair" do
      expect { JWT::PQ::Key.from_pem_pair(public_pem: key.private_to_pem, private_pem: key.private_to_pem) }
        .to raise_error(JWT::PQ::KeyError, /Expected a public key PEM/)
    end

    it "raises KeyError when the probe signature fails on garbage key material" do
      garbage = "\xFF".b * key.private_key.bytesize
      pem = pem_of(build_doc("ML-DSA-44", JWT::PQ::PKCS8.tlv(0x04, garbage)))

      expect { JWT::PQ::Key.from_pem_pair(public_pem: key.to_pem, private_pem: pem) }
        .to raise_error(JWT::PQ::KeyError)
    end

    it "raises KeyError for binary input, an indented PEM body or a missing END line" do
      der = der_of(seedless(key).private_to_pem)
      indented = seedless(key).private_to_pem.lines.map { |l| "  #{l}" }.join
      truncated = seedless(key).private_to_pem.sub("-----END PRIVATE KEY-----", "")

      expect(JWT::PQ::Key.from_pem(indented).private_key).to eq(key.private_key)
      expect { JWT::PQ::Key.from_pem(truncated) }.to raise_error(JWT::PQ::KeyError, /no complete PRIVATE KEY block/)
      expect { JWT::PQ::Key.from_pem("-----BEGIN PRIVATE KEY-----\n#{der}") }.to raise_error(JWT::PQ::KeyError)
    end

    it "reports an RSA private PEM as an unknown OID" do
      rsa = OpenSSL::PKey::RSA.new(2048).private_to_pem

      expect { JWT::PQ::Key.from_pem(rsa) }.to raise_error(JWT::PQ::KeyError, /Unknown OID in PEM: 1\.2\.840\.113549\.1\.1\.1/)
    end

    it "lets errors that are not about the key material through" do
      allow(JWT::PQ::Backend).to receive(:ml_dsa).and_wrap_original do |original, *args|
        original.call(*args).tap { |m| allow(m).to receive(:check_expanded_key).and_raise(JWT::PQ::BackendError, "boom") }
      end

      expect { JWT::PQ::Key.from_pem(seedless(key).private_to_pem) }.to raise_error(JWT::PQ::BackendError, "boom")
    end

    it "rejects many BEGIN markers without an END in linear time" do
      hostile = "#{"-----BEGIN PRIVATE KEY-----a" * 50_000}\n"
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)

      expect { JWT::PQ::Key.from_pem(hostile) }.to raise_error(JWT::PQ::KeyError, /no complete PRIVATE KEY block/)
      expect(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).to be < 1
    end

    it "rejects invalid base64 in the PEM" do
      expect { JWT::PQ::Key.from_pem("-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n") }
        .to raise_error(JWT::PQ::KeyError, /Invalid private key PEM/)
    end
  end
end
