# frozen_string_literal: true

require "mkmf"
require "fileutils"
require "net/http"
require "uri"
require "digest"
require "rubygems/package"
require "zlib"
require "etc"
require "tmpdir"

LIBOQS_VERSION = "0.16.0"
LIBOQS_SHA256 = "162d5b510518ee5f285f82fa1f16402a885176e818bf1b1a4c3c91c9a2f01eae"
LIBOQS_URL = "https://github.com/open-quantum-safe/liboqs/archive/refs/tags/#{LIBOQS_VERSION}.tar.gz"

PACKAGE_ROOT_DIR = File.expand_path("../../..", __dir__)
VENDOR_DIR = File.join(PACKAGE_ROOT_DIR, "lib", "jwt", "pq", "vendor")

def write_dummy_makefile
  File.write("Makefile", <<~MAKEFILE)
    all:
    \t@echo "jwt-pq: nothing to compile"
    install:
    \t@echo "jwt-pq: nothing to install"
    clean:
    \t@echo "jwt-pq: nothing to clean"
  MAKEFILE
end

def use_system_libraries?
  ENV.key?("JWT_PQ_USE_SYSTEM_LIBRARIES") ||
    enable_config("system-libraries", false)
end

# JWT_PQ_BACKEND=openssl, the variable that forces the OpenSSL backend at
# runtime, also says not to build liboqs here.
def openssl_backend_forced?
  ENV.fetch("JWT_PQ_BACKEND", "").strip.downcase == "openssl"
end

def liboqs_backend_forced?
  ENV.fetch("JWT_PQ_BACKEND", "").strip.downcase == "liboqs"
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
  write_dummy_makefile
  exit 0
end

def check_cmake!
  cmake = find_executable("cmake")
  unless cmake
    # JWT_PQ_BACKEND=liboqs refuses OpenSSL at runtime, so it must here too.
    if liboqs_backend_forced?
      abort "ERROR: JWT_PQ_BACKEND=liboqs was given, but cmake is needed to build liboqs and was not found. " \
            "Install cmake, or unset JWT_PQ_BACKEND to let jwt-pq use OpenSSL where it has ML-DSA."
    end
    skip_build_for_openssl("cmake not found") if openssl_ml_dsa?

    abort <<~MSG
      ERROR: jwt-pq needs an ML-DSA backend, and neither is available.

      1. liboqs, compiled during install: needs cmake.
           macOS:  brew install cmake
           Ubuntu: sudo apt-get install cmake
         Or install liboqs yourself and use:
           gem install jwt-pq -- --use-system-libraries

      2. OpenSSL 3.5 or later with ML-DSA, linked into this Ruby
         (this Ruby has #{openssl_version}), and openssl gem
         #{OPENSSL_MIN_GEM_VERSION} or later at runtime. No cmake needed.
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

  # Semicolons are cmake list separators (safe here — system() uses execvp, no shell)
  cmake_args = %W[
    -DBUILD_SHARED_LIBS=ON
    -DOQS_MINIMAL_BUILD=SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87
    -DOQS_BUILD_ONLY_LIB=ON
    -DOQS_USE_OPENSSL=OFF
    -DCMAKE_BUILD_TYPE=Release
    -DCMAKE_INSTALL_PREFIX=#{VENDOR_DIR}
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

def find_vendored_library
  %w[dylib so].each do |ext|
    path = File.join(VENDOR_DIR, "lib", "liboqs.#{ext}")
    return path if File.exist?(path)
  end
  nil
end

# --- Main ---

if use_system_libraries?
  $stdout.puts "jwt-pq: using system liboqs (--use-system-libraries)"
  write_dummy_makefile
  exit 0
end

if openssl_backend_forced?
  unless openssl_ml_dsa?
    abort "ERROR: JWT_PQ_BACKEND=openssl was given, but this Ruby's OpenSSL " \
          "(#{openssl_version}) has no ML-DSA, so jwt-pq would have no backend. OpenSSL 3.5 or later is needed."
  end

  skip_build_for_openssl("JWT_PQ_BACKEND=openssl given")
end

check_cmake!

Dir.mktmpdir("jwt-pq-build") do |tmp_dir|
  tarball = download_source(tmp_dir)
  source_dir = extract_tarball(tarball, tmp_dir)
  build_liboqs(source_dir)
end

lib_path = find_vendored_library
if lib_path
  $stdout.puts "jwt-pq: liboqs #{LIBOQS_VERSION} installed at #{lib_path}"
else
  abort "ERROR: liboqs shared library not found after build"
end

write_dummy_makefile
