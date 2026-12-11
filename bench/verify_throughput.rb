# frozen_string_literal: true

require "benchmark/ips"
require "jwt"
require_relative "fixture_keys"

# ML-DSA-44, ML-DSA-65, ML-DSA-87 or a composite algorithm such as ML-DSA-65-ES256.
ALG = ENV.fetch("ALG", "ML-DSA-65")

PAYLOAD = { sub: "user-123", iat: 1_700_000_000, exp: 1_700_003_600 }.freeze

key = FixtureKeys.load(ALG)
pub_key = FixtureKeys.public_only(ALG, key)

TOKEN = JWT.encode(PAYLOAD, key, ALG)

100.times { JWT.decode(TOKEN, pub_key, true, algorithms: [ALG], verify_expiration: false) }

report = Benchmark.ips(quiet: true) do |x|
  x.config(time: 5, warmup: 2)
  x.report("verify") { JWT.decode(TOKEN, pub_key, true, algorithms: [ALG], verify_expiration: false) }
end

entry = report.entries.first
ips = entry.stats.central_tendency
us_per_op = 1_000_000.0 / ips

puts "METRIC algorithm=#{ALG}"
puts "METRIC backend=#{JWT::PQ.backend}"
puts "METRIC verifies_per_sec=#{ips.round(2)}"
puts "METRIC us_per_verify=#{us_per_op.round(2)}"
