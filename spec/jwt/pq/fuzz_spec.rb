# frozen_string_literal: true

require "base64"
require "json"
require "openssl"

# Bounded-reproducible fuzz for the untrusted-input parsers.
#
# Anything reaching JWK/JWKS or PEM import from the wire (HTTP, disk,
# configuration, user payload) is attacker-influenced. The contract is
# that malformed input only ever surfaces as JWT::PQ::KeyError — never
# NoMethodError, TypeError, ArgumentError, JSON::ParserError, a PqcAsn1
# error, or an FFI crash.
#
# Deterministic seed so failures are reproducible; batch reporting so
# all broken mutators surface in a single run.
FUZZ_SEED = 42
FUZZ_ITERATIONS = 5

RSpec.describe "Fuzz: parsing untrusted JWK / JWKS / PEM input" do
  let(:rng) { Random.new(FUZZ_SEED) }
  let(:valid_jwk) do
    key = JWT::PQ::Key.generate(:ml_dsa_65)
    JWT::PQ::JWK.new(key).export(include_private: true)
  end

  def random_bytes(prng, count)
    Array.new(count) { prng.rand(256) }.pack("C*")
  end

  def b64(bytes)
    Base64.urlsafe_encode64(bytes, padding: false)
  end

  def run_fuzz(mutators)
    failures = []
    mutators.each_with_index do |mutator, i|
      FUZZ_ITERATIONS.times do |j|
        input = mutator.call
        begin
          yield input
        rescue JWT::PQ::KeyError
          # expected
        rescue StandardError => e
          failures << "mutator=#{i} iter=#{j} input=#{input.inspect[0, 80]} " \
                      "raised #{e.class}: #{e.message.to_s.lines.first&.strip}"
        end
      end
    end
    failures
  end

  describe "JWT::PQ::JWK.import" do
    it "only surfaces JWT::PQ::KeyError for malformed inputs", :seed_keygen do
      base = valid_jwk
      r = rng
      mutators = [
        # Non-Hash inputs
        -> {},
        -> { 42 },
        -> { "string" },
        -> { [] },
        -> { [1, 2, 3] },
        -> { true },
        -> { Object.new },
        -> { JSON.generate(base) },

        # Empty / missing required fields
        -> { {} },
        -> { base.dup.tap { |h| h.delete(:kty) } },
        -> { base.dup.tap { |h| h.delete(:alg) } },
        -> { base.dup.tap { |h| h.delete(:pub) } },

        # Wrong types for kty
        -> { base.merge(kty: r.rand(1_000_000)) },
        -> { base.merge(kty: []) },
        -> { base.merge(kty: {}) },
        -> { base.merge(kty: nil) },

        # Wrong types for alg
        -> { base.merge(alg: r.rand(1_000_000)) },
        -> { base.merge(alg: [base[:alg]]) },
        -> { base.merge(alg: nil) },
        -> { base.merge(alg: {}) },

        # Wrong types for pub
        -> { base.merge(pub: r.rand(1_000_000)) },
        -> { base.merge(pub: nil) },
        -> { base.merge(pub: [base[:pub]]) },
        -> { base.merge(pub: {}) },

        # Invalid values
        -> { base.merge(kty: "RSA") },
        -> { base.merge(alg: "HS256") },
        -> { base.merge(pub: "!@#$%not-base64") },
        -> { base.merge(pub: "") },
        -> { base.merge(priv: "!@#$%not-base64") },
        -> { base.merge(priv: nil) },
        -> { base.merge(priv: []) },

        # Truncation / corruption of pub
        -> { base.merge(pub: base[:pub][0..5]) },
        -> { base.merge(pub: "#{base[:pub]}XYZ") },
        -> { base.merge(pub: b64(random_bytes(r, 10))) },
        -> { base.merge(pub: b64(random_bytes(r, 100_000))) },

        # Unicode / null bytes
        -> { base.merge(alg: "ML-DSA-65\x00") },
        -> { base.merge(alg: "ML-DSA-65\u{1F389}") },
        -> { base.merge(kty: "AKP\x00") },

        # Random noise
        -> { { kty: random_bytes(r, 8), alg: random_bytes(r, 8), pub: random_bytes(r, 32) } }
      ]

      failures = run_fuzz(mutators) { |input| JWT::PQ::JWK.import(input) }
      expect(failures).to be_empty, "Unexpected exceptions:\n#{failures.join("\n")}"
    end
  end

  describe "JWT::PQ::JWKSet.import" do
    it "only surfaces JWT::PQ::KeyError for malformed inputs" do
      jwk = JWT::PQ::JWK.new(JWT::PQ::Key.generate(:ml_dsa_65)).export
      mutators = [
        # Non-Hash/String
        -> {},
        -> { 42 },
        -> { [] },
        -> { Object.new },
        -> { true },

        # Invalid JSON
        -> { "not valid json" },
        -> { "{" },
        -> { '{"keys":' },
        -> { "" },

        # Valid JSON, wrong top-level shape
        -> { "42" },
        -> { "null" },
        -> { "[]" },
        -> { "\"string\"" },
        -> { "true" },

        # Hash but missing / malformed 'keys'
        -> { {} },
        -> { { "keys" => "not an array" } },
        -> { { "keys" => nil } },
        -> { { "keys" => 42 } },
        -> { { "keys" => {} } },

        # keys array with non-Hash members
        -> { { "keys" => [1, 2, 3] } },
        -> { { "keys" => [nil] } },
        -> { { "keys" => ["string1"] } },
        -> { { "keys" => [[]] } },

        # JSON-encoded versions of the above
        -> { '{"keys":[1,2,3]}' },
        -> { '{"keys":[null]}' },
        -> { '{"keys":[{"kty":"RSA"}]}' },
        -> { '{"keys":[{}]}' },

        # Partially valid (mix)
        -> { { "keys" => [jwk, { "kty" => "bad" }] } },
        -> { { "keys" => [jwk, nil] } }
      ]

      failures = run_fuzz(mutators) { |input| JWT::PQ::JWKSet.import(input) }
      expect(failures).to be_empty, "Unexpected exceptions:\n#{failures.join("\n")}"
    end
  end

  describe "JWT::PQ::Key.from_pem and .from_pem_pair" do
    let(:key) { JWT::PQ::Key.generate(:ml_dsa_44) }
    let(:labels) { ["PUBLIC KEY", "PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "RSA PRIVATE KEY", "CERTIFICATE", ""] }
    let(:base64_chars) { [*"A".."Z", *"a".."z", *"0".."9", "+", "/", "=", "!", "-", " ", "\n"] }
    # A well-formed ENCRYPTED PRIVATE KEY PEM, which pqc_asn1 parses into
    # something other than a public or private key info.
    let(:encrypted_pem) do
      OpenSSL::PKey::EC.generate("prime256v1").private_to_pem(OpenSSL::Cipher.new("aes-256-cbc"), "pw")
    end

    def pem_parts(pem)
      lines = pem.lines
      [lines.first, lines[1..-2].join, lines.last]
    end

    # Replace a few characters of the base64 body.
    def flip_body(pem, prng)
      head, body, tail = pem_parts(pem)
      body = body.dup
      prng.rand(1..4).times { body[prng.rand(body.size)] = base64_chars.sample(random: prng) }
      head + body + tail
    end

    # Rewrite the BEGIN and END labels, independently.
    def swap_labels(pem, prng)
      head, body, tail = pem_parts(pem)
      head.sub(/BEGIN .*-----/, "BEGIN #{labels.sample(random: prng)}-----") + body +
        tail.sub(/END .*-----/, "END #{labels.sample(random: prng)}-----")
    end

    # Reencode the DER with a few bytes changed.
    def flip_der(pem, prng, label)
      der = pem_parts(pem)[1].unpack1("m").b
      prng.rand(1..4).times { der.setbyte(prng.rand(der.bytesize), prng.rand(256)) }
      PqcAsn1::PEM.encode(der, label)
    end

    def pem_mutators(pem, label)
      r = rng
      [
        -> { pem[0, r.rand(pem.size)] },
        -> { flip_body(pem, r) },
        -> { swap_labels(pem, r) },
        -> { flip_der(pem, r, label) },
        -> { pem.sub(label, labels.sample(random: r)) },
        -> { pem.delete("-") },
        -> { pem.encode("UTF-16LE") }
      ] + multi_block_mutators(pem, r) + noise_mutators(label, r)
    end

    def multi_block_mutators(pem, prng)
      [
        -> { pem * 2 },
        -> { prepend_block(pem, prng) }
      ]
    end

    # Put a block with another label in front of the valid PEM.
    def prepend_block(pem, prng)
      label = (labels - [""]).sample(random: prng)
      random_block = "-----BEGIN #{label}-----\n#{[random_bytes(prng, 48)].pack("m0")}\n-----END #{label}-----\n"
      [encrypted_pem, random_block].sample(random: prng) + pem
    end

    def noise_mutators(label, prng)
      [
        -> { "-----BEGIN #{label}-----\n#{random_bytes(prng, 64)}\n-----END #{label}-----\n" },
        -> { random_bytes(prng, prng.rand(200)) },
        -> {},
        -> { 42 },
        -> { :pem }
      ]
    end

    it "only surfaces JWT::PQ::KeyError for malformed public PEMs" do
      private_pem = key.private_to_pem
      mutators = pem_mutators(key.to_pem, "PUBLIC KEY")

      failures = run_fuzz(mutators) { |input| JWT::PQ::Key.from_pem(input) }
      failures += run_fuzz(mutators) { |input| JWT::PQ::Key.from_pem_pair(public_pem: input, private_pem: private_pem) }
      expect(failures).to be_empty, "Unexpected exceptions:\n#{failures.join("\n")}"
    end

    it "only surfaces JWT::PQ::KeyError for malformed private PEMs" do
      public_pem = key.to_pem
      mutators = pem_mutators(key.private_to_pem, "PRIVATE KEY")

      failures = run_fuzz(mutators) { |input| JWT::PQ::Key.from_pem(input) }
      failures += run_fuzz(mutators) { |input| JWT::PQ::Key.from_pem_pair(public_pem: public_pem, private_pem: input) }
      expect(failures).to be_empty, "Unexpected exceptions:\n#{failures.join("\n")}"
    end
  end
end
