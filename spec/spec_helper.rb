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

# The suite runs once per backend (JWT_PQ_BACKEND=liboqs|openssl in CI).
# Selecting it here loads liboqs when that is the backend. Examples
# tagged :liboqs exercise the FFI layer itself and are skipped on the
# OpenSSL backend; examples tagged :openssl are skipped on liboqs.
JWT_PQ_BACKEND = JWT::PQ.backend
RSpec.configure do |config|
  config.before(:each, :liboqs) { skip "liboqs backend only" unless JWT_PQ_BACKEND == :liboqs }
  config.before(:each, :openssl) { skip "OpenSSL backend only" unless JWT_PQ_BACKEND == :openssl }
end

# Helpers for the per-algorithm backend instances that Key builds through
# JWT::PQ::Backend.ml_dsa, on either backend.
module BackendHelpers
  # Record calls to `method` on every backend instance built from now on.
  # Returns a lambda telling whether it was called.
  def watch_backend(method)
    called = false
    allow(JWT::PQ::Backend).to receive(:ml_dsa).and_wrap_original do |original, *args|
      original.call(*args).tap do |m|
        allow(m).to(receive(method).and_wrap_original { |orig, *a| (called = true) && orig.call(*a) })
      end
    end
    -> { called }
  end

  # Replace `method` on every backend instance built from now on.
  def stub_backend(method, &block)
    allow(JWT::PQ::Backend).to receive(:ml_dsa).and_wrap_original do |original, *args|
      original.call(*args).tap { |m| allow(m).to receive(method, &block) }
    end
  end

  # liboqs older than 0.16.0 has no cap on its signing loop, so jwt-pq
  # checks an imported expanded key by rho only. OpenSSL always checks it.
  def liboqs_without_signing_cap?
    JWT_PQ_BACKEND == :liboqs && !JWT::PQ::LibOQS.bounded_signing?
  end
end
RSpec.configure { |config| config.include BackendHelpers }

# Seeded key generation needs the liboqs bundled with jwt-pq. Examples
# tagged :seed_keygen are skipped with a system or OQS_LIB library that
# does not provide it, but never with the bundled one: there a missing
# binding is a bug the keyGen KATs must catch.
SEED_KEYGEN_AVAILABLE = JWT::PQ.seed_keygen_available?
RSpec.configure do |config|
  config.before(:each, :seed_keygen) do
    next if SEED_KEYGEN_AVAILABLE || (JWT_PQ_BACKEND == :liboqs && JWT::PQ::LibOQS.bundled?)

    skip "the loaded liboqs does not export seeded key generation"
  end
end
