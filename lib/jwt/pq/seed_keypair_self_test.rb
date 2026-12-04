# frozen_string_literal: true

require "digest"
require "ffi"

module JWT
  module PQ
    # @api private
    #
    # Known-answer self-test for the liboqs seeded key-generation function
    # (see LibOQS::SEED_KEYPAIR_FUNCTIONS). The version check alone trusts
    # that the library is the one checked in CI; this also catches a build
    # of that version whose function behaves differently (another
    # platform, compiler or patch), which then leaves the binding unused.
    module SeedKeypairSelfTest
      # One NIST ACVP ML-DSA keyGen vector per parameter set (the first of
      # each group in spec/fixtures/ml_dsa_acvp_keygen.json): the seed, and
      # the SHA-256 of the public and private keys it must give.
      VECTORS = {
        "ML-DSA-44" => %w[0B12FA1C4D28BC2EE27D7973AE400991B26C7D97497B4F4EEF66D2D945BDD22B
                          a7c7d2055af14cf83f371b775bdc826a1f4c06ff753a141a9e99d15ddf27086b
                          502286ec7f96bab99160a05371903f64c4d01eff35a2f45fb35c261c7560a029],
        "ML-DSA-65" => %w[89FA68C4FB91EF4B99881FEEC9C101B9B58387D20AC49067FCD0948EE63ABDF7
                          2e1ce7bf4fa9e8fe95222ee73e72656b3fda0c15b5f0fc0f5906f4a20254c9e7
                          62d32c82bfb6a82dd8f657c3436b52cdc3101fc93df813d15c3ae6fd35508ad8],
        "ML-DSA-87" => %w[8998D24AC3C5BC14F7A882DB264AD148BDA19CA0245B5FF3619C23886EAAE8E8
                          50fd0cb1bdcec5db75098c5acfd140cd0cf09ebae89b761fab699e549b81f8ef
                          5a4eab3182818d36036fdfc369f8019d136fc404e687f40f65169b5606132ff8]
      }.freeze

      # Public and private key sizes (FIPS 204 Table 2).
      KEY_SIZES = {
        "ML-DSA-44" => [1312, 2560], "ML-DSA-65" => [1952, 4032], "ML-DSA-87" => [2592, 4896]
      }.freeze

      # @param lib [Module] the FFI module the function is attached to.
      # @return [Boolean] true when `function` turns the vector's seed into
      #   the expected key pair.
      def self.pass?(lib, algorithm, function)
        seed_hex, pk_sha, sk_sha = VECTORS.fetch(algorithm)
        pk_len, sk_len = KEY_SIZES.fetch(algorithm)
        pk = FFI::MemoryPointer.new(:uint8, pk_len)
        sk = FFI::MemoryPointer.new(:uint8, sk_len)
        seed = FFI::MemoryPointer.new(:uint8, 32).put_bytes(0, [seed_hex].pack("H*"))
        return false unless lib.public_send(function, pk, sk, seed).zero?

        Digest::SHA256.hexdigest(pk.read_bytes(pk_len)) == pk_sha &&
          Digest::SHA256.hexdigest(sk.read_bytes(sk_len)) == sk_sha
      end
    end
  end
end
