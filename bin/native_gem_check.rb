#!/usr/bin/env ruby
# frozen_string_literal: true

# Checks an installed precompiled platform gem of jwt-pq: run it after
# installing one, outside the checkout, on a host that cannot build
# anything, with JWT_PQ_BACKEND and OQS_LIB unset. It must load the
# liboqs shipped inside the gem, on the default backend, and then pass
# bin/smoke.rb.

require "jwt/pq"

def check(what)
  abort "native gem check failed: #{what}" unless yield
  puts "#{what}: OK"
end

spec = Gem.loaded_specs.fetch("jwt-pq")
puts "jwt-pq #{spec.version} (#{spec.platform}) from #{spec.gem_dir}"

check("a platform gem, not the source gem") { spec.platform.to_s != Gem::Platform::RUBY }
check("a gem RubyGems selects for this platform (#{Gem::Platform.local})") { Gem::Platform.match_spec?(spec) }
check("no extension") { spec.extensions.empty? }
check("default backend is liboqs") { JWT::PQ.backend == :liboqs }

loaded = JWT::PQ::LibOQS.ffi_libraries.map(&:name)
puts "liboqs loaded from #{loaded.join(", ")}"
check("liboqs loaded from the gem") do
  gem_dir = File.realpath(spec.gem_dir)
  loaded.size == 1 && File.realpath(loaded.first).start_with?("#{gem_dir}/")
end
pinned = File.read(File.expand_path("../ext/jwt/pq/build.rb", __dir__), encoding: "UTF-8")[/^LIBOQS_VERSION = "([^"]+)"/, 1]
check("liboqs is the pinned version (#{pinned})") { JWT::PQ::LibOQS.OQS_version == pinned }
check("liboqs license notices next to the library") do
  %w[LICENSE.txt README.md Apache-2.0.txt NOTICE.txt].all? do |name|
    File.size?(File.join(spec.gem_dir, "lib/jwt/pq/vendor/licenses/liboqs", name))
  end
end
check("seeded key generation available") { JWT::PQ.seed_keygen_available? }

load File.expand_path("smoke.rb", __dir__)
