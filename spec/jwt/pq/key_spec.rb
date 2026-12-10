# frozen_string_literal: true

RSpec.describe JWT::PQ::Key do
  JWT::PQ::MlDsa::ALGORITHMS.each_key do |alg_name|
    context "with #{alg_name}" do
      describe ".generate" do
        it "creates a key with both public and private components" do
          key = described_class.generate(alg_name)
          expect(key.public_key).not_to be_nil
          expect(key.private_key).not_to be_nil
          expect(key).to be_private
        end

        it "sets the correct algorithm name" do
          key = described_class.generate(alg_name)
          expect(key.algorithm).to eq(alg_name)
        end
      end

      describe ".generate with symbol alias" do
        let(:symbol_alias) { alg_name.downcase.tr("-", "_").to_sym }

        it "accepts symbol aliases" do
          key = described_class.generate(symbol_alias)
          expect(key.algorithm).to eq(alg_name)
        end
      end

      describe ".from_public_key" do
        let(:full_key) { described_class.generate(alg_name) }

        it "creates a verification-only key" do
          pub_key = described_class.from_public_key(alg_name, full_key.public_key)
          expect(pub_key.public_key).to eq(full_key.public_key)
          expect(pub_key.private_key).to be_nil
          expect(pub_key).not_to be_private
        end

        it "cannot sign" do
          pub_key = described_class.from_public_key(alg_name, full_key.public_key)
          expect { pub_key.sign("data") }.to raise_error(JWT::PQ::KeyError, /Private key/)
        end
      end

      describe "#sign and #verify" do
        let(:key) { described_class.generate(alg_name) }
        let(:message) { "payload to sign" }

        it "produces a verifiable signature" do
          sig = key.sign(message)
          expect(key.verify(message, sig)).to be true
        end

        it "rejects tampered data" do
          sig = key.sign(message)
          expect(key.verify("tampered", sig)).to be false
        end

        it "can verify with a public-key-only instance" do
          sig = key.sign(message)
          pub_only = described_class.from_public_key(alg_name, key.public_key)
          expect(pub_only.verify(message, sig)).to be true
        end
      end
    end
  end

  describe "validation" do
    it "raises KeyError for invalid public key size" do
      expect do
        described_class.new(algorithm: "ML-DSA-44", public_key: "x" * 10)
      end.to raise_error(JWT::PQ::KeyError, /public key size/)
    end

    it "raises KeyError for invalid private key size" do
      valid_pk = "\x00" * 1312
      expect do
        described_class.new(algorithm: "ML-DSA-44", public_key: valid_pk, private_key: "x" * 10)
      end.to raise_error(JWT::PQ::KeyError, /private key size/)
    end

    [nil, 44, Object.new].each do |bad|
      it "raises UnsupportedAlgorithmError for a #{bad.class} algorithm" do
        valid_pk = "\x00" * 1312
        expect { described_class.generate(bad) }.to raise_error(JWT::PQ::UnsupportedAlgorithmError, /#{bad.class}/)
        expect { described_class.new(algorithm: bad, public_key: valid_pk) }
          .to raise_error(JWT::PQ::UnsupportedAlgorithmError, /#{bad.class}/)
        expect { described_class.from_public_key(bad, valid_pk) }
          .to raise_error(JWT::PQ::UnsupportedAlgorithmError, /#{bad.class}/)
        expect { described_class.from_seed(bad, "\x00" * 32) }
          .to raise_error(JWT::PQ::UnsupportedAlgorithmError, /#{bad.class}/)
      end
    end

    [nil, 1312, ["\x00"] * 1312].each do |bad|
      it "raises KeyError for a #{bad.class} public key" do
        expect { described_class.new(algorithm: :ml_dsa_44, public_key: bad) }
          .to raise_error(JWT::PQ::KeyError, /public key.*#{bad.class}/)
        expect { described_class.from_public_key(:ml_dsa_44, bad) }
          .to raise_error(JWT::PQ::KeyError, /public key.*#{bad.class}/)
      end
    end

    [2560, ["\x00"] * 2560].each do |bad|
      it "raises KeyError for a #{bad.class} private key" do
        expect { described_class.new(algorithm: :ml_dsa_44, public_key: "\x00" * 1312, private_key: bad) }
          .to raise_error(JWT::PQ::KeyError, /private key.*#{bad.class}/)
      end
    end
  end

  describe "#inspect" do
    let(:key) { described_class.generate(:ml_dsa_44) }

    it "does not expose private key material" do
      output = key.inspect
      expect(output).to include("ML-DSA-44")
      expect(output).to include("private=true")
      expect(output).not_to include(key.private_key)
    end

    it "works for public-only keys" do
      pub_key = described_class.from_public_key(:ml_dsa_44, key.public_key)
      expect(pub_key.inspect).to include("private=false")
    end

    it "is used by to_s" do
      expect(key.to_s).to eq(key.inspect)
    end
  end

  describe "#destroy!" do
    let(:key) { described_class.generate(:ml_dsa_44) }

    it "zeros and removes the private key" do
      expect(key).to be_private
      key.destroy!
      expect(key).not_to be_private
      expect(key.private_key).to be_nil
    end

    it "prevents signing after destroy" do
      key.destroy!
      expect { key.sign("data") }.to raise_error(JWT::PQ::KeyError, /Private key/)
    end

    it "still allows verification after destroy" do
      sig = key.sign("data")
      key.destroy!
      expect(key.verify("data", sig)).to be true
    end

    it "is safe to call on a public-only key" do
      pub_key = described_class.from_public_key(:ml_dsa_44, key.public_key)
      expect(pub_key.destroy!).to be true
    end

    # String#replace would release the old buffer with the key still in
    # it; the bytes must be overwritten where they are.
    it "overwrites the private key and the seed in place", :seed_keygen do
      private_key = key.private_key
      seed = key.instance_variable_get(:@seed)
      addresses = [private_key, seed].map { |s| [s].pack("p").unpack1("J") }

      key.destroy!

      expect([private_key, seed].map { |s| [s].pack("p").unpack1("J") }).to eq(addresses)
      expect(private_key.bytes.uniq).to eq([0])
      expect(seed.bytes.uniq).to eq([0])
      expect(key.seed).to be_nil
    end

    it "drops a frozen private key it cannot overwrite" do
      frozen = key.private_key.dup.freeze
      frozen_key = described_class.new(algorithm: :ml_dsa_44, public_key: key.public_key, private_key: frozen)

      expect(frozen_key.destroy!).to be true
      expect(frozen_key).not_to be_private
    end
  end

  describe ".from_seed", :seed_keygen do
    let(:seed) { SecureRandom.random_bytes(32) }

    it "derives the same keypair every time for the same seed" do
      a = described_class.from_seed(:ml_dsa_65, seed)
      b = described_class.from_seed(:ml_dsa_65, seed)

      expect(a.public_key).to eq(b.public_key)
      expect(a.private_key).to eq(b.private_key)
      expect(a.seed).to eq(seed)
    end

    it "derives different keys for different parameter sets" do
      expect(described_class.from_seed(:ml_dsa_44, seed).public_key.bytesize).to eq(1312)
      expect(described_class.from_seed(:ml_dsa_87, seed).public_key.bytesize).to eq(2592)
    end

    it "signs tokens that verify under the derived public key" do
      key = described_class.from_seed(:ml_dsa_44, seed)
      verifier = described_class.from_public_key(:ml_dsa_44, key.public_key)
      token = JWT.encode({ "sub" => "x" }, key, "ML-DSA-44")

      expect(JWT.decode(token, verifier, true, algorithms: ["ML-DSA-44"]).first).to eq("sub" => "x")
    end

    it "keeps its own binary copy of the seed" do
      caller_seed = seed.dup.force_encoding(Encoding::UTF_8)
      key = described_class.from_seed(:ml_dsa_44, caller_seed)
      expected = caller_seed.b
      caller_seed.bytesize.times { |i| caller_seed.setbyte(i, 0) }

      expect(key.seed).to eq(expected)
      expect(key.seed.encoding).to eq(Encoding::BINARY)
    end

    it "accepts the canonical algorithm name" do
      expect(described_class.from_seed("ML-DSA-65", seed).algorithm).to eq("ML-DSA-65")
    end

    [31, 33, 0, 64].each do |size|
      it "rejects a #{size}-byte seed" do
        expect { described_class.from_seed(:ml_dsa_44, "\x01" * size) }
          .to raise_error(JWT::PQ::KeyError, /expected 32 bytes, got #{size} bytes/)
      end
    end

    it "rejects a seed that is not a String" do
      expect { described_class.from_seed(:ml_dsa_44, nil) }.to raise_error(JWT::PQ::KeyError, /got NilClass/)
      expect { described_class.from_seed(:ml_dsa_44, [0] * 32) }.to raise_error(JWT::PQ::KeyError, /got Array/)
    end

    it "rejects an unknown algorithm before looking at the seed" do
      expect { described_class.from_seed("ML-DSA-99", "x") }.to raise_error(JWT::PQ::UnsupportedAlgorithmError)
    end

    it "never shows the seed in inspect" do
      key = described_class.from_seed(:ml_dsa_44, seed)

      expect(key.inspect).not_to include(seed.unpack1("H*"))
      expect(key.inspect).to eq("#<JWT::PQ::Key algorithm=ML-DSA-44 private=true>")
    end

    it "raises LiboqsError when the loaded liboqs cannot derive keys from a seed", :liboqs do
      allow(JWT::PQ::LibOQS).to receive(:seed_keypair_function).and_return(nil)

      expect { described_class.from_seed(:ml_dsa_44, seed) }
        .to raise_error(JWT::PQ::LiboqsError, /does not export seeded key generation for ML-DSA-44/)
    end
  end

  describe ".generate" do
    it "wipes its own copy of the random seed", :seed_keygen do
      captured = nil
      allow(SecureRandom).to(receive(:random_bytes).and_wrap_original { |m, n| captured = m.call(n) })

      key = described_class.generate(:ml_dsa_44)

      expect(captured.bytes.uniq).to eq([0])
      expect(key.seed.bytes.uniq).not_to eq([0])
    end

    it "lets a failure of the random source through, not an error from wiping the seed", :seed_keygen do
      allow(SecureRandom).to receive(:random_bytes).and_raise(NotImplementedError, "no entropy source")

      expect { described_class.generate(:ml_dsa_44) }.to raise_error(NotImplementedError, "no entropy source")
    end
  end

  describe ".seed_finalizer_for (GC safety net)" do
    it "returns a proc that zeroes the seed String" do
      seed = "\x01".b * 32
      described_class.send(:seed_finalizer_for, seed).call

      expect(seed.bytes.uniq).to eq([0])
    end

    it "leaves a frozen String as it is instead of raising during garbage collection" do
      seed = ("\x01".b * 32).freeze

      expect { described_class.send(:seed_finalizer_for, seed).call }.not_to raise_error
    end
  end

  describe ".unshared_copy" do
    it "copies into a buffer of its own, which wiping does not move" do
      source = Random.bytes(4096) # large enough to be heap-allocated and shareable
      copy = described_class.send(:unshared_copy, source)
      address = [copy].pack("p").unpack1("J")

      copy.bytesize.times { |i| copy.setbyte(i, 0) }

      expect([copy].pack("p").unpack1("J")).to eq(address)
      expect(copy.encoding).to eq(Encoding::BINARY)
      expect(source).not_to eq(copy)
    end

    it "leaves the source unshared, so wiping the source does not move it either" do
      source = Random.bytes(4096).force_encoding(Encoding::UTF_8)
      described_class.send(:unshared_copy, source)
      address = [source].pack("p").unpack1("J")

      source.bytesize.times { |i| source.setbyte(i, 0) }

      expect([source].pack("p").unpack1("J")).to eq(address)
    end
  end

  describe "#seed copies" do
    it "returns a new copy on each call, which destroy! leaves alone", :seed_keygen do
      key = described_class.generate(:ml_dsa_44)
      copy = key.seed
      original = copy.dup

      expect(key.seed).not_to equal(copy)
      key.destroy!

      expect(copy).to eq(original)
    end
  end

  describe "#dup and #clone" do
    it "refuse to copy a key, which would share its secret buffers" do
      key = described_class.generate(:ml_dsa_44)

      expect { key.dup }.to raise_error(TypeError, /cannot be copied/)
      expect { key.clone }.to raise_error(TypeError, /cannot be copied/)
    end

    it "leave the original working after the discarded copies are garbage collected" do
      key = described_class.generate(:ml_dsa_44)
      seed = key.seed
      20.times { key.dup rescue nil } # rubocop:disable Style/RescueModifier
      3.times { GC.start(full_mark: true, immediate_sweep: true) }

      verifier = described_class.from_public_key(:ml_dsa_44, key.public_key)
      expect(verifier.verify("m", key.sign("m"))).to be true
      expect(key.seed).to eq(seed)
    end

    it "suggest from_seed, which builds an independent key", :seed_keygen do
      key = described_class.generate(:ml_dsa_44)
      copy = described_class.from_seed(key.algorithm, key.seed)

      key.destroy!

      verifier = described_class.from_public_key(:ml_dsa_44, copy.public_key)
      expect(verifier.verify("m", copy.sign("m"))).to be true
    end
  end

  describe "#seed" do
    it "is the seed of a generated key, which from_seed turns back into the same key", :seed_keygen do
      key = described_class.generate(:ml_dsa_65)
      restored = described_class.from_seed(:ml_dsa_65, key.seed)

      expect(key.seed.bytesize).to eq(32)
      expect(restored.public_key).to eq(key.public_key)
      expect(restored.private_key).to eq(key.private_key)
    end

    it "is nil for a key built from an expanded private key" do
      generated = described_class.generate(:ml_dsa_44)
      key = described_class.new(algorithm: :ml_dsa_44, public_key: generated.public_key,
                                private_key: generated.private_key)

      expect(key.seed).to be_nil
      expect(key).to be_private
    end

    it "is nil for a public-only key" do
      public_key = described_class.generate(:ml_dsa_44).public_key

      expect(described_class.from_public_key(:ml_dsa_44, public_key).seed).to be_nil
    end

    it "survives a private PEM round trip", :seed_keygen do
      key = described_class.generate(:ml_dsa_44)

      expect(described_class.from_pem(key.private_to_pem).seed).to eq(key.seed)
    end

    it "is nil for a key restored from a private PEM without a seed" do
      key = described_class.generate(:ml_dsa_44)
      seedless = described_class.new(algorithm: "ML-DSA-44", public_key: key.public_key, private_key: key.private_key)

      expect(described_class.from_pem(seedless.private_to_pem).seed).to be_nil
    end

    it "is nil for a generated key when the loaded liboqs cannot derive keys from a seed", :liboqs do
      allow(JWT::PQ::LibOQS).to receive(:seed_keypair_function).and_return(nil)
      key = described_class.generate(:ml_dsa_44)

      expect(key.seed).to be_nil
      expect(key).to be_private
      expect(key.verify("m", key.sign("m"))).to be true
    end
  end

  describe "#public_key immutability" do
    let(:full) { described_class.generate(:ml_dsa_44) }

    def flip_first_byte(string)
      string.setbyte(0, string.getbyte(0) ^ 1)
    end

    it "returns a frozen, binary String" do
      expect(full.public_key).to be_frozen
      expect(full.public_key.encoding).to eq(Encoding::BINARY)
      expect { flip_first_byte(full.public_key) }.to raise_error(FrozenError)
    end

    it "stores a binary copy of a String given in another encoding" do
      utf8 = full.public_key.dup.force_encoding(Encoding::UTF_8)
      key = described_class.from_public_key(:ml_dsa_44, utf8)

      expect(key.public_key.encoding).to eq(Encoding::BINARY)
      expect(utf8.encoding).to eq(Encoding::UTF_8)
      expect(key.public_key).to eq(full.public_key)
    end

    it "accepts a frozen String" do
      key = described_class.from_public_key(:ml_dsa_44, full.public_key.dup.freeze)

      expect(key.public_key).to eq(full.public_key)
      expect(key.verify("m", full.sign("m"))).to be true
    end

    {
      "Key.new" => ->(alg, pub) { described_class.new(algorithm: alg, public_key: pub) },
      "Key.from_public_key" => ->(alg, pub) { described_class.from_public_key(alg, pub) }
    }.each do |name, build|
      it "is not changed by mutating the String passed to #{name}" do
        input = full.public_key.dup
        key = instance_exec(:ml_dsa_44, input, &build)
        thumbprint = key.jwk_thumbprint
        pem = key.to_pem

        flip_first_byte(input)

        expect(key.public_key).to eq(full.public_key)
        expect(key.jwk_thumbprint).to eq(thumbprint)
        expect(key.to_pem).to eq(pem)
        exported = JWT::PQ::JWK.new(key).export
        expect(exported[:kid]).to eq(JWT::PQ::JWK.compute_thumbprint(key.algorithm, full.public_key))
        expect(JWT::PQ::JWK.import(exported).verify("m", full.sign("m"))).to be true
      end
    end

    it "is frozen for keys from generate, a public PEM and a public JWK" do
      keys = [full, described_class.from_pem(full.to_pem), JWT::PQ::JWK.import(JWT::PQ::JWK.new(full).export)]

      expect(keys.map { |k| k.public_key.frozen? }).to all(be true)
    end

    it "is frozen for keys from from_seed, a private PEM and a private JWK", :seed_keygen do
      keys = [
        described_class.from_seed(:ml_dsa_44, "\x01".b * 32),
        described_class.from_pem(full.private_to_pem),
        JWT::PQ::JWK.import(JWT::PQ::JWK.new(full).export(include_private: true))
      ]

      expect(keys.map { |k| k.public_key.frozen? }).to all(be true)
    end
  end

  describe "private key handle" do
    it "holds no private key for verification-only keys" do
      full = described_class.generate(:ml_dsa_44)
      pub_only = described_class.from_public_key(:ml_dsa_44, full.public_key)
      expect(pub_only.instance_variable_get(:@handle)).not_to be_private
    end
  end

  describe "FIPS 204 context strings" do
    let(:key) { described_class.generate(:ml_dsa_44) }

    it "verifies only with the context that signed" do
      signature = key.sign_with_context("message", "ctx")
      expect(key.verify_with_context("message", signature, "ctx")).to be(true)
      expect(key.verify_with_context("message", signature, "other")).to be(false)
      expect(key.verify("message", signature)).to be(false)
    end

    it "treats an empty context as plain ML-DSA" do
      expect(key.verify_with_context("message", key.sign("message"), "")).to be(true)
      expect(key.verify("message", key.sign_with_context("message", ""))).to be(true)
    end

    it "rejects a context longer than 255 bytes" do
      expect { key.sign_with_context("message", "c" * 256) }.to raise_error(ArgumentError, /255 bytes/)
      expect { key.verify_with_context("message", key.sign("message"), "c" * 256) }.to raise_error(ArgumentError, /255 bytes/)
    end

    it "takes a context of 255 bytes" do
      context = "c" * 255
      expect(key.verify_with_context("message", key.sign_with_context("message", context), context)).to be(true)
    end

    it "raises KeyError without a private key" do
      public_only = described_class.from_public_key(:ml_dsa_44, key.public_key)
      expect { public_only.sign_with_context("message", "ctx") }.to raise_error(JWT::PQ::KeyError)
    end
  end
end
