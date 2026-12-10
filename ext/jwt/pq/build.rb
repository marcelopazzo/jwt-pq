# frozen_string_literal: true

# Builds the pinned liboqs into lib/jwt/pq/vendor, or skips the build.
# RubyGems runs it at install through ext/jwt/pq/Rakefile; `rake compile`
# runs it in a checkout. jwt-pq compiles nothing for Ruby itself, so no
# Makefile is written and neither make nor mkmf is used.
#
# Settings are environment variables. At install they can also be given
# as rake arguments, which rake turns into environment variables:
#   gem install jwt-pq -- JWT_PQ_USE_SYSTEM_LIBRARIES=1

require "fileutils"
require "net/http"
require "uri"
require "digest"
require "rubygems/package"
require "zlib"
require "etc"
require "tmpdir"

LIBOQS_VERSION = "0.17.0"
LIBOQS_SHA256 = "1f80061524a1db057e18197492cb5dc7aeea6210d24050fb314e2c94c22e11e7"
LIBOQS_URL = "https://github.com/open-quantum-safe/liboqs/archive/refs/tags/#{LIBOQS_VERSION}.tar.gz"

PACKAGE_ROOT_DIR = File.expand_path("../../..", __dir__)
VENDOR_DIR = File.join(PACKAGE_ROOT_DIR, "lib", "jwt", "pq", "vendor")

# The path of an executable on PATH, or nil.
def find_executable(name)
  ENV.fetch("PATH", "").split(File::PATH_SEPARATOR).each do |dir|
    path = File.join(dir, name)
    return path if File.file?(path) && File.executable?(path)
  end
  nil
end

# A JWT_PQ_BACKEND that names no backend is treated as liboqs, as at
# runtime. Say so: a typo of "openssl" would otherwise build liboqs, or
# fail asking for cmake, without a word about the variable.
def unknown_backend_notice
  value = ENV.fetch("JWT_PQ_BACKEND", "").strip
  return if value.empty? || %w[liboqs openssl].include?(value.downcase)

  "jwt-pq: WARNING: unknown JWT_PQ_BACKEND=#{value.inspect} (expected liboqs or openssl); treated as liboqs."
end

def use_system_libraries?
  ENV.key?("JWT_PQ_USE_SYSTEM_LIBRARIES")
end

# JWT_PQ_BACKEND=openssl, the variable that selects the OpenSSL backend at
# runtime, also says not to build liboqs here. Nothing else skips the
# build: liboqs is the default backend, so without it the install fails.
def openssl_backend_forced?
  ENV.fetch("JWT_PQ_BACKEND", "").strip.downcase == "openssl"
end

OPENSSL_MIN_GEM_VERSION = "4.0"

# Whether the OpenSSL library this Ruby links has ML-DSA. Only the
# library matters here: the openssl gem the application loads at runtime
# is chosen by its Gemfile, not by the install, and JWT::PQ::Backend
# checks it then. Even the old gems that cannot import raw ML-DSA keys
# can generate one, which is enough to see the library has it.
def openssl_ml_dsa?
  require "openssl"
  !OpenSSL::PKey.generate_key("ML-DSA-44").nil?
rescue LoadError, StandardError
  false
end

# Whether the openssl gem this Ruby loads now can do the whole round trip
# jwt-pq needs (raw key import), as JWT::PQ::OpenSSLMlDsa.supported? does.
def openssl_gem_ready?
  require "openssl"
  key = OpenSSL::PKey.generate_key("ML-DSA-44")
  imported = OpenSSL::PKey.new_raw_private_key("ML-DSA-44", key.raw_private_key)
  public_key = OpenSSL::PKey.new_raw_public_key("ML-DSA-44", key.raw_public_key)
  public_key.verify(nil, imported.sign(nil, "jwt-pq"), "jwt-pq")
rescue LoadError, StandardError
  false
end

def openssl_version
  require "openssl"
  OpenSSL::OPENSSL_LIBRARY_VERSION
rescue LoadError
  "no openssl extension"
end

def skip_build_for_openssl(reason)
  $stdout.puts "jwt-pq: #{reason}; not building liboqs. ML-DSA will use OpenSSL (#{openssl_version})."
  unless openssl_gem_ready?
    $stdout.puts <<~MSG
      jwt-pq: WARNING: the openssl gem this Ruby loads (#{OpenSSL::VERSION}) cannot import
      raw ML-DSA keys. At runtime jwt-pq needs openssl gem #{OPENSSL_MIN_GEM_VERSION} or later
      (Ruby 4.0 ships it). Add to your Gemfile:
        gem "openssl", ">= #{OPENSSL_MIN_GEM_VERSION}"
      or install cmake and reinstall jwt-pq to build liboqs.
    MSG
  end
  exit 0
end

def check_cmake!
  cmake = find_executable("cmake")
  unless cmake
    openssl_note =
      if openssl_ml_dsa?
        "This Ruby's OpenSSL (#{openssl_version}) has ML-DSA, so that works here."
      else
        "This Ruby's OpenSSL (#{openssl_version}) has no ML-DSA, so that does not work here."
      end
    abort <<~MSG
      ERROR: cmake is required to compile liboqs for jwt-pq.

      Install it with:
        macOS:  brew install cmake
        Ubuntu: sudo apt-get install cmake

      Alternatively:
      - install liboqs yourself and use
          gem install jwt-pq -- JWT_PQ_USE_SYSTEM_LIBRARIES=1
      - or use the ML-DSA in OpenSSL 3.5+ instead of liboqs: set
          JWT_PQ_BACKEND=openssl
        for this install and at runtime (needs the openssl gem
        #{OPENSSL_MIN_GEM_VERSION} or later).
        #{openssl_note}
    MSG
  end
  cmake
end

def download_via_http(url, dest_path, redirect_limit = 5)
  abort "ERROR: too many redirects downloading liboqs" if redirect_limit.zero?

  uri = URI.parse(url)
  response = Net::HTTP.get_response(uri)

  case response
  when Net::HTTPSuccess
    File.binwrite(dest_path, response.body)
  when Net::HTTPRedirection
    download_via_http(response["location"], dest_path, redirect_limit - 1)
  else
    abort "ERROR: failed to download liboqs (HTTP #{response.code}): #{uri}"
  end
end

def download_source(dest_dir)
  tarball_path = File.join(dest_dir, "liboqs-#{LIBOQS_VERSION}.tar.gz")

  # Support local tarball via env var (for air-gapped environments)
  source = ENV.fetch("JWT_PQ_LIBOQS_SOURCE", LIBOQS_URL)

  $stdout.puts "jwt-pq: downloading liboqs #{LIBOQS_VERSION}..."
  if source.start_with?("http")
    download_via_http(source, tarball_path)
  else
    FileUtils.cp(source, tarball_path)
  end

  # Verify checksum
  actual = Digest::SHA256.file(tarball_path).hexdigest
  unless actual == LIBOQS_SHA256
    abort "ERROR: SHA-256 mismatch for liboqs tarball.\n" \
          "  Expected: #{LIBOQS_SHA256}\n" \
          "  Got:      #{actual}"
  end

  tarball_path
end

def extract_tarball(tarball_path, dest_dir)
  $stdout.puts "jwt-pq: extracting liboqs #{LIBOQS_VERSION}..."
  File.open(tarball_path, "rb") do |file|
    Zlib::GzipReader.wrap(file) do |gz|
      Gem::Package::TarReader.new(gz) do |tar|
        tar.each do |entry|
          dest = File.expand_path(File.join(dest_dir, entry.full_name))
          unless dest.start_with?("#{File.expand_path(dest_dir)}/")
            abort "ERROR: path traversal detected in tarball: #{entry.full_name}"
          end

          if entry.directory?
            FileUtils.mkdir_p(dest)
          elsif entry.file?
            FileUtils.mkdir_p(File.dirname(dest))
            File.binwrite(dest, entry.read)
            File.chmod(entry.header.mode, dest) if entry.header.mode && entry.header.mode > 0
          end
        end
      end
    end
  end

  File.join(dest_dir, "liboqs-#{LIBOQS_VERSION}")
end

def build_liboqs(source_dir)
  build_dir = File.join(source_dir, "build")
  FileUtils.mkdir_p(build_dir)
  FileUtils.mkdir_p(VENDOR_DIR)

  nproc = begin
    Etc.nprocessors
  rescue StandardError
    2
  end

  # CMAKE_INSTALL_LIBDIR: cmake installs into lib64 on RHEL, Fedora and
  # their relatives, where neither this script nor JWT::PQ::LibOQS looks.
  # Semicolons are cmake list separators (safe here — system() uses execvp, no shell)
  cmake_args = %W[
    -DBUILD_SHARED_LIBS=ON
    -DOQS_MINIMAL_BUILD=SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87
    -DOQS_BUILD_ONLY_LIB=ON
    -DOQS_USE_OPENSSL=OFF
    -DCMAKE_BUILD_TYPE=Release
    -DCMAKE_INSTALL_PREFIX=#{VENDOR_DIR}
    -DCMAKE_INSTALL_LIBDIR=lib
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON
  ]

  # Use Ninja if available (faster), fall back to Make
  if find_executable("ninja")
    cmake_args << "-GNinja"
  end

  $stdout.puts "jwt-pq: configuring liboqs #{LIBOQS_VERSION} (ML-DSA only)..."
  unless system("cmake", "-S", source_dir, "-B", build_dir, *cmake_args)
    abort "ERROR: cmake configure failed for liboqs"
  end

  $stdout.puts "jwt-pq: compiling liboqs (using #{nproc} cores)..."
  unless system("cmake", "--build", build_dir, "--parallel", nproc.to_s)
    abort "ERROR: cmake build failed for liboqs"
  end

  $stdout.puts "jwt-pq: installing liboqs to vendor directory..."
  unless system("cmake", "--install", build_dir)
    abort "ERROR: cmake install failed for liboqs"
  end
end

# The directories of the liboqs source that the minimal ML-DSA build
# compiles from; their license notices go with the library.
NOTICE_SOURCE_DIRS = %w[src/common src/sig/ml_dsa].freeze
LICENSES_DIR = File.join(VENDOR_DIR, "licenses", "liboqs")

# The comment block a source file opens with, where liboqs and the code
# it includes keep their copyright and license notices.
def leading_comment(path)
  lines = []
  in_block = false
  File.foreach(path, encoding: "UTF-8", invalid: :replace) do |line|
    text = line.strip
    unless in_block
      break unless text.empty? || text.start_with?("/*", "//", "#")
      break if text.match?(/\A#\s*(if|ifdef|ifndef|define|include|pragma)\b/)
    end

    lines << line.rstrip
    in_block = true if text.start_with?("/*")
    in_block = false if text.end_with?("*/")
  end
  lines.join("\n").strip
end

# A precompiled gem distributes the built library, so the notices the
# licenses ask to keep with copies must be next to it: liboqs's own
# license and its list of differently licensed parts, the Apache License
# text, and every distinct copyright header of the files compiled.
def install_license_notices(source_dir)
  FileUtils.rm_rf(LICENSES_DIR)
  FileUtils.mkdir_p(LICENSES_DIR)
  FileUtils.cp(File.join(source_dir, "LICENSE.txt"), File.join(LICENSES_DIR, "LICENSE.txt"))
  FileUtils.cp(File.join(source_dir, "README.md"), File.join(LICENSES_DIR, "README.md"))
  apache = Dir.glob(File.join(source_dir, "src", "sig", "mayo", "*", "LICENSE")).min
  FileUtils.cp(apache, File.join(LICENSES_DIR, "Apache-2.0.txt")) if apache

  headers = Hash.new { |hash, key| hash[key] = [] }
  NOTICE_SOURCE_DIRS.each do |dir|
    Dir.glob(File.join(source_dir, dir, "**", "*")).sort.each do |path|
      next unless File.file?(path)

      header = leading_comment(path)
      headers[header] << path.delete_prefix("#{source_dir}/") if header.match?(/copyright|license/i)
    end
  end

  notice = +"liboqs #{LIBOQS_VERSION}, built by jwt-pq with only ML-DSA enabled.\n" \
            "Source: #{LIBOQS_URL} (SHA-256 #{LIBOQS_SHA256})\n\n" \
            "LICENSE.txt is the license of liboqs; README.md lists the parts under other\n" \
            "licenses. Below are the copyright and license headers of the source files in\n" \
            "#{NOTICE_SOURCE_DIRS.join(" and ")}, each followed by the files that carry it.\n"
  headers.each do |header, files|
    notice << "\n#{"-" * 72}\n#{header}\n\n#{files.map { |file| "  #{file}" }.join("\n")}\n"
  end
  File.write(File.join(LICENSES_DIR, "NOTICE.txt"), notice)
end

def find_vendored_library
  %w[dylib so].each do |ext|
    path = File.join(VENDOR_DIR, "lib", "liboqs.#{ext}")
    return path if File.exist?(path)
  end
  nil
end

# --- Main ---

if use_system_libraries?
  $stdout.puts "jwt-pq: using system liboqs (JWT_PQ_USE_SYSTEM_LIBRARIES)"
  exit 0
end

if openssl_backend_forced?
  unless openssl_ml_dsa?
    abort "ERROR: JWT_PQ_BACKEND=openssl was given, but this Ruby's OpenSSL " \
          "(#{openssl_version}) has no ML-DSA, so jwt-pq would have no backend. OpenSSL 3.5 or later is needed."
  end

  skip_build_for_openssl("JWT_PQ_BACKEND=openssl given")
end

$stdout.puts unknown_backend_notice if unknown_backend_notice
check_cmake!

Dir.mktmpdir("jwt-pq-build") do |tmp_dir|
  tarball = download_source(tmp_dir)
  source_dir = extract_tarball(tarball, tmp_dir)
  build_liboqs(source_dir)
  install_license_notices(source_dir)
end

lib_path = find_vendored_library
if lib_path
  $stdout.puts "jwt-pq: liboqs #{LIBOQS_VERSION} installed at #{lib_path}"
else
  abort "ERROR: liboqs shared library not found after build"
end
