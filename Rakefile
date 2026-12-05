# frozen_string_literal: true

require "bundler/gem_tasks"
require "rspec/core/rake_task"
require_relative "lib/jwt/pq/version"
require_relative "rakelib/native_gem"

RSpec::Core::RakeTask.new(:spec)

desc "Build the bundled liboqs into lib/jwt/pq/vendor"
task :compile do
  ruby "ext/jwt/pq/build.rb"
end

namespace :gem do
  desc "Build the precompiled gem for PLATFORM from the compiled liboqs (run rake compile first)"
  task :native, [:platform] do |_task, args|
    platform = args[:platform] or raise NativeGem::Error, "usage: rake \"gem:native[PLATFORM]\" (#{NativeGem::PLATFORMS.join(", ")})"
    NativeGem.check_host!(platform)
    puts NativeGem.build(platform)
  end
end

namespace :release do
  desc "Push the precompiled platform gems in pkg/ to RubyGems"
  task :native_gems do
    # Bundler skips its own push for these values of gem_push.
    next if %w[n no nil false off 0].include?(ENV["gem_push"].to_s.downcase)

    NativeGem.push_all(JWT::PQ::VERSION)
  end
end

# `rake release` publishes the platform gems first and the source gem
# last. The release workflow puts them in pkg/; without all of them the
# release stops before any gem is pushed (the git tag, which Bundler
# pushes earlier, already exists when the workflow runs).
Rake::Task["release:rubygem_push"].enhance(["release:native_gems"])

task default: :spec
