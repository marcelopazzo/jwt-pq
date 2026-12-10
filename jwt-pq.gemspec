# frozen_string_literal: true

require_relative "lib/jwt/pq/version"

Gem::Specification.new do |spec|
  spec.name = "jwt-pq"
  spec.version = JWT::PQ::VERSION
  spec.authors = ["Marcelo Almeida"]
  spec.email = ["contact@marcelopazzo.com"]

  spec.summary = "Post-quantum JWT signatures (ML-DSA / FIPS 204) for Ruby"
  spec.description = "Adds ML-DSA-44, ML-DSA-65, and ML-DSA-87 post-quantum signature " \
                     "algorithms to the ruby-jwt ecosystem, with experimental PQ/T " \
                     "hybrid signatures (composite ML-DSA with ECDSA or Ed25519). " \
                     "Uses liboqs via FFI, or the ML-DSA in OpenSSL 3.5+."
  spec.homepage = "https://jwt-pq.marcelopazzo.com"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.2"

  github_uri = "https://github.com/marcelopazzo/jwt-pq"
  spec.metadata = {
    "homepage_uri" => spec.homepage,
    "source_code_uri" => github_uri,
    "changelog_uri" => "#{github_uri}/blob/main/CHANGELOG.md",
    "bug_tracker_uri" => "#{github_uri}/issues",
    "documentation_uri" => "https://docs.jwt-pq.marcelopazzo.com",
    "rubygems_mfa_required" => "true"
  }

  spec.requirements = [
    "C compiler (gcc or clang) and cmake >= 3.15, unless JWT_PQ_BACKEND=openssl " \
    "(Ruby linked against OpenSSL >= 3.5, openssl gem >= 4.0)"
  ]

  spec.post_install_message = <<~MSG
    By default jwt-pq compiles liboqs from source during installation
    (needs cmake).
    To use a system liboqs:
      gem install jwt-pq -- JWT_PQ_USE_SYSTEM_LIBRARIES=1
    To use the ML-DSA in OpenSSL 3.5+ instead of liboqs, set
    JWT_PQ_BACKEND=openssl for the install (it skips the liboqs build, so
    no cmake is needed) and at runtime. That also needs the openssl gem
    4.0 or later: Ruby 4.0 ships it; on Ruby 3.2 to 3.4 add
    gem "openssl", ">= 4.0" to your Gemfile. JWT::PQ.backend says which
    one is in use.
    For ML-DSA-44-Ed25519 (and the deprecated EdDSA+ML-DSA-* mode), add
    'ed25519' to your Gemfile.
  MSG

  spec.files = Dir.chdir(__dir__) do
    `git ls-files -z`.split("\x0").reject do |f|
      f.start_with?("spec/", "vendor/", ".github/", "bench/", "bin/", "gemfiles/", "rakelib/") ||
        f.match?(/\A(?:\.git|\.rspec|\.rubocop|\.tool-versions|jwt-pq-plan|CLAUDE\.md|Rakefile\z)/)
    end
  end

  # A Rakefile, not extconf.rb: RubyGems then runs no make, so a host that
  # builds nothing (JWT_PQ_BACKEND=openssl) needs no build tools.
  spec.extensions = ["ext/jwt/pq/Rakefile"]
  spec.require_paths = ["lib"]

  spec.add_dependency "ffi", "~> 1.15"
  spec.add_dependency "jwt", "~> 3.2"
  # Runs the extension's Rakefile at install.
  spec.add_dependency "rake", "~> 13.0"
end
