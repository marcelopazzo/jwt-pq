# frozen_string_literal: true

require "fileutils"
require "open3"
require "rubygems/package"
require "tmpdir"

# Builds and publishes the precompiled platform gems: jwt-pq with the
# liboqs shared library already inside, so that installing one builds
# nothing and needs no cmake or compiler.
#
# jwt-pq has no Ruby C extension (it calls liboqs through FFI), so one
# library per platform serves every Ruby version. The library is the one
# `rake compile` builds, from the same pinned and checksummed source as
# an install from the source gem.
#
# Used by the gem:native and release:native_gems rake tasks. Not shipped
# in the gem.
module NativeGem # rubocop:disable Metrics/ModuleLength
  class Error < StandardError; end

  # The platforms a precompiled gem is published for, as RubyGems names
  # them. Every other platform installs the source gem and builds liboqs.
  PLATFORMS = %w[
    x86_64-linux-gnu
    aarch64-linux-gnu
    x86_64-linux-musl
    aarch64-linux-musl
    arm64-darwin
  ].freeze

  ROOT = File.expand_path("..", __dir__)
  GEMSPEC = File.join(ROOT, "jwt-pq.gemspec")

  # Where JWT::PQ::LibOQS looks for the bundled library.
  VENDORED_LIB_DIR = "lib/jwt/pq/vendor/lib"

  # The notices `rake compile` takes from the liboqs source (build.rb). A
  # platform gem distributes the built library, so they go with it.
  LICENSES_DIR = "lib/jwt/pq/vendor/licenses/liboqs"
  LICENSE_FILES = %w[LICENSE.txt README.md Apache-2.0.txt NOTICE.txt].freeze

  REPUSH_MESSAGE = "Repushing of gem versions is not allowed"

  # The signer rubygems/release-gem uses for the source gem.
  SIGSTORE_CLI = "sigstore-cli:0.2.3"

  module_function

  # The file name JWT::PQ::LibOQS expects on that platform.
  def library_name(platform)
    Gem::Platform.new(platform).os == "darwin" ? "liboqs.dylib" : "liboqs.so"
  end

  # The path of the bundled library inside the gem for that platform.
  def library_path(platform)
    File.join(VENDORED_LIB_DIR, library_name(platform))
  end

  # The paths of the liboqs license notices inside the gem.
  def license_paths
    LICENSE_FILES.map { |name| File.join(LICENSES_DIR, name) }
  end

  def check_platform!(platform)
    return if PLATFORMS.include?(platform)

    raise Error, "unknown platform #{platform.inspect}; expected one of: #{PLATFORMS.join(", ")}"
  end

  # A library built here only belongs in the gem for a platform this host
  # is: packaging it under another name would publish a gem that cannot
  # load its library. The CPU must be the same: RubyGems lets a
  # "universal" CPU match any other, and a universal Ruby says nothing
  # about the architecture the library was built for.
  def check_host!(platform, local = Gem::Platform.local)
    check_platform!(platform)
    target = Gem::Platform.new(platform)
    return if target.cpu == local.cpu && target === local # rubocop:disable Style/CaseEquality

    raise Error, "this host is #{local}; it cannot build the #{platform} gem"
  end

  # The gemspec of the platform gem: the source gem's, without the
  # extension (nothing is built at install), without what only the
  # extension needs, and with the library and its license notices.
  def spec_for(platform)
    check_platform!(platform)
    spec = Gem::Specification.load(GEMSPEC).dup
    spec.platform = Gem::Platform.new(platform)
    spec.extensions = []
    spec.files = spec.files.reject { |file| file.start_with?("ext/") } + [library_path(platform)] + license_paths
    spec.dependencies.reject! { |dependency| dependency.name == "rake" }
    spec.requirements = []
    spec.post_install_message = nil
    spec
  end

  # The library `rake compile` built in this checkout. cmake installs it
  # as a versioned file behind symlinks; the gem gets the file itself.
  def vendored_library(platform)
    path = File.join(ROOT, library_path(platform))
    raise Error, "#{path} not found; run `rake compile` first" unless File.exist?(path)

    File.realpath(path)
  end

  # The directory of license notices `rake compile` wrote in this checkout.
  def vendored_licenses
    File.join(ROOT, LICENSES_DIR)
  end

  # Builds the platform gem into output_dir and returns its path.
  def build(platform, library: vendored_library(platform), licenses: vendored_licenses, output_dir: File.join(ROOT, "pkg"))
    spec = spec_for(platform)
    raise Error, "#{library} is not a file" unless File.file?(library)

    missing = LICENSE_FILES.reject { |name| File.file?(File.join(licenses, name)) }
    raise Error, "liboqs license notices missing in #{licenses}: #{missing.join(", ")}; run `rake compile`" unless missing.empty?

    Dir.mktmpdir("jwt-pq-native") do |stage|
      stage_files(spec, { library_path(platform) => library }.merge(license_sources(licenses)), stage)
      gem_file = Dir.chdir(stage) { Gem::Package.build(spec) }
      FileUtils.mkdir_p(output_dir)
      FileUtils.mv(File.join(stage, gem_file), output_dir)
      File.join(output_dir, gem_file)
    end
  end

  def license_sources(licenses)
    LICENSE_FILES.to_h { |name| [File.join(LICENSES_DIR, name), File.join(licenses, name)] }
  end
  private_class_method :license_sources

  # built: the files that come from the build instead of the checkout.
  def stage_files(spec, built, stage)
    sources = spec.files.to_h { |file| [file, File.join(ROOT, file)] }.merge(built)
    sources.each do |file, source|
      target = File.join(stage, file)
      FileUtils.mkdir_p(File.dirname(target))
      FileUtils.cp(source, target, preserve: true)
    end
  end
  private_class_method :stage_files

  # The file of each platform gem of that version in dir.
  def release_files(version, dir)
    PLATFORMS.to_h { |platform| [platform, File.join(dir, "jwt-pq-#{version}-#{platform}.gem")] }
  end

  # Checks that a file is the platform gem it is named after: a release
  # must not publish a gem of another version, or one without its library
  # or the license notices that have to go with it.
  def verify!(file, version, platform)
    raise Error, "#{file} not found: a release publishes every platform gem (#{PLATFORMS.join(", ")})" unless File.file?(file)

    spec = Gem::Package.new(file).spec
    actual = [spec.name, spec.version.to_s, spec.platform.to_s]
    raise Error, "#{file} is #{actual.join(" ")}, not jwt-pq #{version} #{platform}" unless actual == ["jwt-pq", version, platform]
    raise Error, "#{file} has an extension to build" unless spec.extensions.empty?

    missing = [library_path(platform), *license_paths] - spec.files
    raise Error, "#{file} lacks #{missing.join(", ")}" unless missing.empty?
  end

  # Pushes every platform gem of that version to RubyGems. All of them are
  # checked before the first push. A gem that is already there is skipped,
  # so that the failed jobs of a release can be run again.
  def push_all(version, dir: File.join(ROOT, "pkg"))
    files = release_files(version, dir)
    files.each { |platform, file| verify!(file, version, platform) }
    files.each_value { |file| push(file) }
  end

  # Signs the gem with Sigstore, using the workflow's OIDC identity, and
  # returns the path of the bundle. A gem that cannot be signed is not
  # pushed: a published version cannot be given an attestation later.
  def attest(file)
    bundle = "#{file}.sigstore.json"
    env = defined?(Bundler) ? Bundler.unbundled_env : ENV.to_h
    # unsetenv_others: the hash would otherwise be merged into this
    # process's environment, and the signer would inherit Bundler's RUBYOPT.
    output, status = Open3.capture2e(env, "gem", "exec", SIGSTORE_CLI, "sign", file, "--bundle", bundle, unsetenv_others: true)
    puts output
    raise Error, "could not sign #{file} with Sigstore; nothing was pushed for it" unless status.success? && File.file?(bundle)

    bundle
  end

  def push(file)
    output, status = Open3.capture2e("gem", "push", file, "--attestation", attest(file))
    puts output
    return if status.success?
    return puts("#{File.basename(file)} is already on RubyGems; skipped.") if output.include?(REPUSH_MESSAGE)

    raise Error, "gem push #{file} failed"
  end
end
