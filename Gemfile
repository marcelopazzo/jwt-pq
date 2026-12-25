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
  gem "simplecov", ">= 1.3.3", require: false
  gem "simplecov-cobertura", require: false
end
