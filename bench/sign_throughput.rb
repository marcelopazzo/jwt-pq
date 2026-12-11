# frozen_string_literal: true

require "benchmark/ips"
require "jwt"
require_relative "fixture_keys"

# ML-DSA-44, ML-DSA-65, ML-DSA-87 or a composite algorithm such as ML-DSA-65-ES256.
ALG = ENV.fetch("ALG", "ML-DSA-65")

PAYLOAD = { sub: "user-123", iat: 1_700_000_000, exp: 1_700_003_600 }.freeze

key = FixtureKeys.load(ALG)

100.times { JWT.encode(PAYLOAD, key, ALG) }

report = Benchmark.ips(quiet: true) do |x|
  x.config(time: 5, warmup: 2)
  x.report("sign") { JWT.encode(PAYLOAD, key, ALG) }
end

entry = report.entries.first
ips = entry.stats.central_tendency
us_per_op = 1_000_000.0 / ips

puts "METRIC algorithm=#{ALG}"
puts "METRIC backend=#{JWT::PQ.backend}"
puts "METRIC sigs_per_sec=#{ips.round(2)}"
puts "METRIC us_per_sig=#{us_per_op.round(2)}"
