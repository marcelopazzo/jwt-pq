# frozen_string_literal: true

require "json"
require "jwt/pq"

# The persisted keys the throughput benchmarks sign and verify with, so
# that runs stay comparable over time. `bench/generate_fixtures.rb` writes
# the ones that are missing.
module FixtureKeys
  DIR = File.expand_path("fixtures", __dir__)

  # PKCS#8 PEMs for ML-DSA, private JWKs for the composite algorithms.
  FILES = JWT::PQ::MlDsa::ALGORITHMS.keys.to_h { |alg| [alg, "#{alg.downcase.tr("-", "_")}_sk.pem"] }.merge(
    JWT::PQ::CompositeKey::ALGORITHMS.to_h { |alg| [alg, "composite_#{alg.downcase.tr("-", "_")}.jwk.json"] }
  ).freeze

  def self.composite?(alg)
    JWT::PQ::CompositeKey::ALGORITHMS.include?(alg)
  end

  def self.path(alg)
    name = FILES.fetch(alg) { abort "Unknown ALG=#{alg}. Expected one of: #{FILES.keys.join(", ")}" }
    File.join(DIR, name)
  end

  # The private key for `alg` (an `alg` value such as "ML-DSA-65" or
  # "ML-DSA-65-ES256").
  def self.load(alg)
    file = path(alg)
    abort "Missing bench fixture: #{file}" unless File.exist?(file)

    composite?(alg) ? JWT::PQ::JWK.import(JSON.parse(File.read(file))) : JWT::PQ::Key.from_pem(File.read(file))
  end

  # A verification-only key holding the public key of `key`.
  def self.public_only(alg, key)
    (composite?(alg) ? JWT::PQ::CompositeKey : JWT::PQ::Key).from_public_key(alg, key.public_key)
  end

  def self.generate(alg)
    return JSON.pretty_generate(JWT::PQ::JWK.new(JWT::PQ::CompositeKey.generate(alg)).export(include_private: true)) << "\n" if composite?(alg)

    JWT::PQ::Key.generate(alg).private_to_pem
  end
end
