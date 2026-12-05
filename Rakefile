# frozen_string_literal: true

require "bundler/gem_tasks"
require "rspec/core/rake_task"

RSpec::Core::RakeTask.new(:spec)

desc "Build the bundled liboqs into lib/jwt/pq/vendor"
task :compile do
  ruby "ext/jwt/pq/build.rb"
end

task default: :spec
