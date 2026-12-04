# frozen_string_literal: true

require_relative "lib/jwt/pq/version"

Gem::Specification.new do |spec|
  spec.name = "jwt-pq"
  spec.version = JWT::PQ::VERSION
  spec.authors = ["Marcelo Almeida"]
  spec.email = ["contact@marcelopazzo.com"]

  spec.summary = "Post-quantum JWT signatures (ML-DSA / FIPS 204) for Ruby"
  spec.description = "Adds ML-DSA-44, ML-DSA-65, and ML-DSA-87 post-quantum signature " \
                     "algorithms to the ruby-jwt ecosystem, with optional hybrid " \
                     "EdDSA + ML-DSA mode. Uses liboqs via FFI."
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
    "C compiler (gcc or clang)",
    "cmake >= 3.15, unless Ruby is linked against OpenSSL >= 3.5 and loads the openssl gem >= 4.0"
  ]

  spec.post_install_message = <<~MSG
    jwt-pq compiles liboqs from source during installation when cmake is
    available. Without cmake, it uses the ML-DSA in OpenSSL 3.5+ instead,
    which also needs the openssl gem 4.0 or later: Ruby 4.0 ships it; on
    Ruby 3.2 to 3.4 add gem "openssl", ">= 4.0" to your Gemfile. Check
    which one is used with JWT::PQ.backend. To use a system liboqs:
      gem install jwt-pq -- --use-system-libraries
    To skip building liboqs even when cmake is present:
      JWT_PQ_SKIP_LIBOQS=1 gem install jwt-pq
    (a system liboqs is still preferred at runtime if one is found;
    set JWT_PQ_BACKEND=openssl to always use OpenSSL).
    For hybrid EdDSA+ML-DSA mode, add 'jwt-eddsa' to your Gemfile.
  MSG

  spec.files = Dir.chdir(__dir__) do
    `git ls-files -z`.split("\x0").reject do |f|
      f.start_with?("spec/", "vendor/", ".github/", "bench/", "bin/", "gemfiles/") ||
        f.match?(/\A(?:\.git|\.rspec|\.rubocop|jwt-pq-plan)/)
    end
  end

  spec.extensions = ["ext/jwt/pq/extconf.rb"]
  spec.require_paths = ["lib"]

  spec.add_dependency "ffi", "~> 1.15"
  spec.add_dependency "jwt", "~> 3.0"
  # Pre-1.0 crypto dependency: tightened to `~> 0.1.0` (patch-only) so a
  # 0.2.0 release with a potential API break does not silently upgrade.
  # Bump manually after vetting each new minor.
  spec.add_dependency "pqc_asn1", "~> 0.1.0"
end
