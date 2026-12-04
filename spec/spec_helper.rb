# frozen_string_literal: true

require "simplecov"
if ENV["CI"]
  require "simplecov-cobertura"
  SimpleCov.formatter = SimpleCov::Formatter::CoberturaFormatter
end
SimpleCov.start do
  add_filter "/spec/"
  enable_coverage :branch
end

require "jwt/pq"

RSpec.configure do |config|
  config.expect_with :rspec do |expectations|
    expectations.include_chain_clauses_in_custom_matcher_descriptions = true
  end

  config.mock_with :rspec do |mocks|
    mocks.verify_partial_doubles = true
  end

  config.shared_context_metadata_behavior = :apply_to_host_groups
  config.filter_run_when_matching :focus
  config.disable_monkey_patching!
  config.order = :random
  Kernel.srand config.seed
end

# Seeded key generation needs the liboqs bundled with jwt-pq. Examples
# tagged :seed_keygen are skipped with a system or OQS_LIB library that
# does not provide it, but never with the bundled one: there a missing
# binding is a bug the keyGen KATs must catch.
SEED_KEYGEN_AVAILABLE = JWT::PQ::MlDsa::ALGORITHMS.keys.all? { |alg| JWT::PQ::MlDsa.new(alg).seed_keypair_available? }
RSpec.configure do |config|
  config.before(:each, :seed_keygen) do
    next if SEED_KEYGEN_AVAILABLE || JWT::PQ::LibOQS.bundled?

    skip "the loaded liboqs does not export seeded key generation"
  end
end
