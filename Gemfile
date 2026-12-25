# frozen_string_literal: true

source "https://rubygems.org"

gemspec

group :development, :test do
  gem "benchmark-ips", "~> 2.14"
  gem "rake"
  gem "rspec", "~> 3.13"
  gem "rubocop", "~> 1.75"
  gem "rubocop-rspec", "~> 3.0"
  gem "yard", "~> 0.9"
end

group :test do
  gem "jwt-eddsa", "~> 2.0"
  # simplecov 1.3.3 fixes GHSA-22cm-mw22-5p4v, GHSA-4cj5-hmwx-r888 and
  # GHSA-v34c-wjr3-v6v9 but needs Ruby 3.3; Ruby 3.2 has no fixed release.
  gem "simplecov", Gem::Version.new(RUBY_VERSION) >= Gem::Version.new("3.3") ? ">= 1.3.3" : ">= 1.0", require: false
  gem "simplecov-cobertura", require: false
end
