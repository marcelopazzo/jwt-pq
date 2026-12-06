# frozen_string_literal: true

require "fileutils"
require "open3"
require "rubygems/package"
require "stringio"
require "tmpdir"
require_relative "../rakelib/native_gem"

# The precompiled platform gems (rakelib/native_gem.rb). Building one
# reads the gemspec, whose file list comes from `git ls-files`.
RSpec.describe NativeGem do
  let(:version) { JWT::PQ::VERSION }

  around do |example|
    Dir.mktmpdir("jwt-pq-native-spec") do |dir|
      @tmp = dir
      example.run
    end
  end

  attr_reader :tmp

  def fake_library(content = "not really liboqs")
    path = File.join(tmp, "liboqs.so.0.16.0")
    File.binwrite(path, content)
    path
  end

  def fake_licenses(names = described_class::LICENSE_FILES)
    dir = File.join(tmp, "licenses-#{names.size}")
    FileUtils.mkdir_p(dir)
    names.each { |name| File.write(File.join(dir, name), "notice: #{name}") }
    dir
  end

  def build(platform, library: fake_library, licenses: fake_licenses, output_dir: File.join(tmp, "pkg"))
    # Gem::Package.build reports each gem it builds.
    Gem::DefaultUserInteraction.use_ui(Gem::SilentUI.new) do
      described_class.build(platform, library: library, licenses: licenses, output_dir: output_dir)
    end
  end

  describe ".spec_for" do
    let(:spec) { described_class.spec_for("x86_64-linux-gnu") }

    it "sets the platform" do
      expect(spec.platform).to eq(Gem::Platform.new("x86_64-linux-gnu"))
      expect(spec.full_name).to eq("jwt-pq-#{version}-x86_64-linux-gnu")
    end

    it "has no extension and ships none of the extension's files" do
      expect(spec.extensions).to be_empty
      expect(spec.files.grep(%r{\Aext/})).to be_empty
    end

    it "drops rake, which only runs the extension, and keeps the runtime dependencies" do
      names = spec.runtime_dependencies.map(&:name)
      expect(names).not_to include("rake")
      expect(names).to include("ffi", "jwt")
    end

    it "drops the build requirements and the build-oriented install message" do
      expect(spec.requirements).to be_empty
      expect(spec.post_install_message).to be_nil
    end

    it "ships the library where JWT::PQ::LibOQS looks for it" do
      expect(spec.files).to include("lib/jwt/pq/vendor/lib/liboqs.so")
      expect(described_class.spec_for("arm64-darwin").files).to include("lib/jwt/pq/vendor/lib/liboqs.dylib")
    end

    it "keeps every other file of the source gem" do
      source = Gem::Specification.load(described_class::GEMSPEC)
      expected = source.files.reject { |file| file.start_with?("ext/") } + ["lib/jwt/pq/vendor/lib/liboqs.so"] + described_class.license_paths
      expect(spec.files).to match_array(expected)
      expect(spec.files).to include("lib/jwt/pq.rb", "lib/jwt/pq/liboqs.rb", "LICENSE")
    end

    it "does not change the source gemspec" do
      source = Gem::Specification.load(described_class::GEMSPEC)
      before = [source.platform, source.extensions.dup, source.dependencies.map(&:name), source.files.dup,
                source.requirements.dup, source.post_install_message]

      described_class::PLATFORMS.each { |platform| described_class.spec_for(platform) }

      source = Gem::Specification.load(described_class::GEMSPEC)
      expect([source.platform, source.extensions, source.dependencies.map(&:name), source.files,
              source.requirements, source.post_install_message]).to eq(before)
      expect(source.extensions).to eq(["ext/jwt/pq/Rakefile"])
      expect(source.dependencies.map(&:name)).to include("rake")
    end

    it "rejects a platform it does not publish" do
      expect { described_class.spec_for("x64-mingw-ucrt") }.to raise_error(NativeGem::Error, /unknown platform/)
    end
  end

  describe "the files of a checkout" do
    before { stub_const("NativeGem::ROOT", tmp) }

    it "asks for rake compile when there is no vendored library" do
      expect { described_class.vendored_library("x86_64-linux-gnu") }
        .to raise_error(NativeGem::Error, /liboqs\.so not found; run `rake compile` first/)
    end

    it "resolves the vendored library, which cmake installs behind symlinks" do
      lib_dir = File.join(tmp, described_class::VENDORED_LIB_DIR)
      FileUtils.mkdir_p(lib_dir)
      File.write(File.join(lib_dir, "liboqs.0.16.0.dylib"), "library")
      File.symlink("liboqs.0.16.0.dylib", File.join(lib_dir, "liboqs.dylib"))

      expect(described_class.vendored_library("arm64-darwin")).to eq(File.realpath(File.join(lib_dir, "liboqs.0.16.0.dylib")))
    end

    it "takes the license notices from the vendor directory" do
      expect(described_class.vendored_licenses).to eq(File.join(tmp, "lib/jwt/pq/vendor/licenses/liboqs"))
    end
  end

  describe ".build" do
    it "packages the library as a regular file, with the gem's other files" do
      path = build("x86_64-linux-gnu")
      expect(File.basename(path)).to eq("jwt-pq-#{version}-x86_64-linux-gnu.gem")

      package = Gem::Package.new(path)
      expect(package.spec.platform.to_s).to eq("x86_64-linux-gnu")
      expect(package.contents).to match_array(package.spec.files)

      extracted = File.join(tmp, "extracted")
      package.extract_files(extracted)
      library = File.join(extracted, "lib/jwt/pq/vendor/lib/liboqs.so")
      expect(File.symlink?(library)).to be false
      expect(File.file?(library)).to be true
      expect(File.binread(library)).to eq("not really liboqs")
      expect(Dir.exist?(File.join(extracted, "ext"))).to be false
    end

    it "packages the file a symlink points to" do
      link = File.join(tmp, "liboqs.so")
      File.symlink(fake_library("the real file"), link)
      path = build("arm64-darwin", library: link)

      extracted = File.join(tmp, "extracted")
      Gem::Package.new(path).extract_files(extracted)
      library = File.join(extracted, "lib/jwt/pq/vendor/lib/liboqs.dylib")
      expect(File.symlink?(library)).to be false
      expect(File.binread(library)).to eq("the real file")
    end

    it "packages the liboqs license notices next to the library" do
      path = build("x86_64-linux-musl")

      extracted = File.join(tmp, "extracted")
      Gem::Package.new(path).extract_files(extracted)
      described_class::LICENSE_FILES.each do |name|
        expect(File.read(File.join(extracted, "lib/jwt/pq/vendor/licenses/liboqs", name))).to eq("notice: #{name}")
      end
    end

    it "refuses to build without every license notice" do
      expect do
        build("x86_64-linux-gnu", licenses: fake_licenses(%w[LICENSE.txt README.md]))
      end.to raise_error(NativeGem::Error, /license notices missing .*Apache-2\.0\.txt, NOTICE\.txt/)
    end

    it "refuses a library that does not exist" do
      expect do
        build("x86_64-linux-gnu", library: File.join(tmp, "missing.so"))
      end.to raise_error(NativeGem::Error, /is not a file/)
    end
  end

  describe ".check_host!" do
    def check(platform, local)
      described_class.check_host!(platform, Gem::Platform.new(local))
    end

    it "accepts the platform of the host" do
      expect { check("x86_64-linux-gnu", "x86_64-linux") }.not_to raise_error
      expect { check("x86_64-linux-gnu", "x86_64-linux-gnu") }.not_to raise_error
      expect { check("aarch64-linux-musl", "aarch64-linux-musl") }.not_to raise_error
      expect { check("arm64-darwin", "arm64-darwin-24") }.not_to raise_error
    end

    it "rejects gnu on a musl host and musl on a gnu host" do
      expect { check("x86_64-linux-gnu", "x86_64-linux-musl") }.to raise_error(NativeGem::Error, /cannot build/)
      expect { check("x86_64-linux-musl", "x86_64-linux") }.to raise_error(NativeGem::Error, /cannot build/)
    end

    it "rejects another CPU" do
      expect { check("aarch64-linux-gnu", "x86_64-linux") }.to raise_error(NativeGem::Error, /cannot build/)
      expect { check("arm64-darwin", "x86_64-darwin-24") }.to raise_error(NativeGem::Error, /cannot build/)
    end

    it "rejects a universal Ruby, which says nothing about the library's CPU" do
      expect { check("arm64-darwin", "universal-darwin-24") }.to raise_error(NativeGem::Error, /cannot build/)
    end

    it "rejects another OS" do
      expect { check("arm64-darwin", "aarch64-linux") }.to raise_error(NativeGem::Error, /cannot build/)
      expect { check("x86_64-linux-gnu", "x64-mingw-ucrt") }.to raise_error(NativeGem::Error, /cannot build/)
    end

    it "rejects a platform it does not publish" do
      expect { check("x86_64-darwin", "x86_64-darwin-24") }.to raise_error(NativeGem::Error, /unknown platform/)
    end
  end

  describe ".push_all" do
    let(:pkg) { File.join(tmp, "pkg") }
    let(:success) { instance_double(Process::Status, success?: true) }
    let(:failure) { instance_double(Process::Status, success?: false) }
    let(:pushed) { [] }
    let(:signed) { [] }
    let(:sign_calls) { [] }
    let(:push_results) { {} }
    let(:unsignable) { [] }

    before do
      described_class::PLATFORMS.each { |platform| build(platform, output_dir: pkg) }
      # Stands in for `gem exec sigstore-cli sign` and `gem push`.
      allow(Open3).to receive(:capture2e) do |*command, **options|
        environment = command.shift if command.first.is_a?(Hash)
        if command[0, 2] == %w[gem exec]
          sign_calls << [environment, options]
          sign(command)
        else
          pushed << command
          push_results.fetch(command[2], ["Successfully registered gem", success])
        end
      end
    end

    def sign(command)
      file = command[4]
      signed << command
      return ["no ambient credentials", failure] if unsignable.include?(file)

      File.write(command[6], "{}")
      ["signed", success]
    end

    def capture_stdout
      original = $stdout
      $stdout = StringIO.new
      yield
      $stdout.string
    ensure
      $stdout = original
    end

    def gem_path(platform, gem_version = version)
      File.join(pkg, "jwt-pq-#{gem_version}-#{platform}.gem")
    end

    def push_command(platform)
      ["gem", "push", gem_path(platform), "--attestation", "#{gem_path(platform)}.sigstore.json"]
    end

    def rewrite_spec(platform)
      spec = Gem::Package.new(gem_path(platform)).spec
      yield spec
      Dir.mktmpdir("jwt-pq-native-rewrite") do |stage|
        spec.files.each do |file|
          FileUtils.mkdir_p(File.dirname(File.join(stage, file)))
          File.write(File.join(stage, file), "")
        end
        built = Gem::DefaultUserInteraction.use_ui(Gem::SilentUI.new) { Dir.chdir(stage) { Gem::Package.build(spec) } }
        FileUtils.mv(File.join(stage, built), gem_path(platform))
      end
    end

    it "signs and pushes every platform gem, each with its attestation" do
      expect { described_class.push_all(version, dir: pkg) }.to output.to_stdout

      expect(pushed).to eq(described_class::PLATFORMS.map { |platform| push_command(platform) })
      expect(signed).to eq(described_class::PLATFORMS.map do |platform|
        ["gem", "exec", "sigstore-cli:0.2.3", "sign", gem_path(platform), "--bundle", "#{gem_path(platform)}.sigstore.json"]
      end)
    end

    it "runs the signer with only the unbundled environment" do
      expect { described_class.push_all(version, dir: pkg) }.to output.to_stdout

      expect(sign_calls).to all(match([a_hash_including("PATH"), { unsetenv_others: true }]))
    end

    it "runs the signer with this process's environment when Bundler is not loaded" do
      hide_const("Bundler")
      expect { described_class.push_all(version, dir: pkg) }.to output.to_stdout

      expect(sign_calls).to all(match([ENV.to_h, { unsetenv_others: true }]))
    end

    it "does not push a gem it could not sign" do
      unsignable << gem_path("aarch64-linux-gnu")

      printed = capture_stdout do
        expect { described_class.push_all(version, dir: pkg) }
          .to raise_error(NativeGem::Error, /could not sign .*aarch64-linux-gnu\.gem/)
      end
      expect(printed).to include("no ambient credentials")
      expect(pushed).to eq([push_command("x86_64-linux-gnu")])
    end

    it "pushes nothing when a platform gem is missing" do
      File.delete(gem_path("arm64-darwin"))

      expect { described_class.push_all(version, dir: pkg) }
        .to raise_error(NativeGem::Error, /jwt-pq-#{Regexp.escape(version)}-arm64-darwin\.gem not found/)
      expect(pushed + signed).to be_empty
    end

    it "pushes nothing when a file holds a gem of another version" do
      described_class::PLATFORMS.each { |platform| FileUtils.cp(gem_path(platform), gem_path(platform, "99.0.0")) }

      expect { described_class.push_all("99.0.0", dir: pkg) }
        .to raise_error(NativeGem::Error, /is jwt-pq #{Regexp.escape(version)} x86_64-linux-gnu, not jwt-pq 99\.0\.0/)
      expect(pushed + signed).to be_empty
    end

    it "pushes nothing when a later file holds the gem of another platform" do
      FileUtils.cp(gem_path("x86_64-linux-musl"), gem_path("arm64-darwin"))

      expect { described_class.push_all(version, dir: pkg) }
        .to raise_error(NativeGem::Error, /x86_64-linux-musl, not jwt-pq #{Regexp.escape(version)} arm64-darwin/)
      expect(pushed + signed).to be_empty
    end

    it "pushes nothing when a gem has an extension to build" do
      rewrite_spec("arm64-darwin") { |spec| spec.extensions = ["ext/jwt/pq/Rakefile"] }

      expect { described_class.push_all(version, dir: pkg) }.to raise_error(NativeGem::Error, /has an extension to build/)
      expect(pushed + signed).to be_empty
    end

    it "pushes nothing when a gem lacks its library" do
      rewrite_spec("arm64-darwin") { |spec| spec.files -= [described_class.library_path("arm64-darwin")] }

      expect { described_class.push_all(version, dir: pkg) }.to raise_error(NativeGem::Error, /lacks .*liboqs\.dylib/)
      expect(pushed + signed).to be_empty
    end

    it "pushes nothing when a gem lacks the liboqs license notices" do
      rewrite_spec("arm64-darwin") { |spec| spec.files -= [File.join(described_class::LICENSES_DIR, "NOTICE.txt")] }

      expect { described_class.push_all(version, dir: pkg) }.to raise_error(NativeGem::Error, /lacks .*NOTICE\.txt/)
      expect(pushed + signed).to be_empty
    end

    it "skips a gem that is already on RubyGems, so a failed release can run again" do
      push_results[gem_path("x86_64-linux-gnu")] = ["Repushing of gem versions is not allowed.", failure]

      expect { described_class.push_all(version, dir: pkg) }.to output(/already on RubyGems; skipped/).to_stdout
      expect(pushed.size).to eq(described_class::PLATFORMS.size)
    end

    it "stops at a push that fails for another reason" do
      push_results[gem_path("aarch64-linux-gnu")] = ["Access Denied.", failure]

      printed = capture_stdout do
        expect { described_class.push_all(version, dir: pkg) }
          .to raise_error(NativeGem::Error, /gem push .*aarch64-linux-gnu\.gem failed/)
      end
      expect(printed).to include("Access Denied")
      expect(pushed).to eq([push_command("x86_64-linux-gnu"), push_command("aarch64-linux-gnu")])
    end
  end

  describe "rake release" do
    it "pushes the platform gems before the source gem" do
      output, status = Open3.capture2e(Gem.ruby, "-S", "rake", "--prereqs", chdir: File.expand_path("..", __dir__))

      expect(status).to be_success, output
      expect(output[/^rake release:rubygem_push\n(?: .*\n)*/]).to include("release:native_gems")
    end
  end
end
