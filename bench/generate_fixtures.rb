# frozen_string_literal: true

# Regenerate the bench fixture keys. Idempotent: skips existing files.
# Keys are random, so they are generated once and persisted to keep
# benchmark runs comparable over time.

require "fileutils"
require_relative "fixture_keys"

FileUtils.mkdir_p(FixtureKeys::DIR)

FixtureKeys::FILES.each do |alg, filename|
  path = File.join(FixtureKeys::DIR, filename)
  if File.exist?(path)
    puts "skip  #{filename} (exists)"
    next
  end

  File.write(path, FixtureKeys.generate(alg))
  puts "wrote #{filename} (#{alg})"
end
