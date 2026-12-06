# frozen_string_literal: true

require "fileutils"
require "json"
require "open3"
require "rbconfig"
require "tmpdir"

# These examples exercise the liboqs FFI layer, which is not loaded on
# the OpenSSL backend.
return unless JWT::PQ.backend == :liboqs

RSpec.describe JWT::PQ::LibOQS do
  describe ".lib_path" do
    around do |example|
      original = ENV.delete("OQS_LIB")
      example.run
    ensure
      original ? ENV["OQS_LIB"] = original : ENV.delete("OQS_LIB")
    end

    it "returns OQS_LIB when set" do
      ENV["OQS_LIB"] = "/custom/liboqs.dylib"
      expect(described_class.lib_path).to eq("/custom/liboqs.dylib")
    end

    it "uses a nonblank OQS_LIB verbatim, including surrounding whitespace" do
      ENV["OQS_LIB"] = " build/liboqs.so "
      expect(described_class.lib_path).to eq(" build/liboqs.so ")
    end

    it "ignores an empty OQS_LIB and uses the vendored library" do
      ENV["OQS_LIB"] = ""
      allow(described_class).to receive(:vendored_lib_path).and_return("/vendored/liboqs.dylib")
      expect(described_class.lib_path).to eq("/vendored/liboqs.dylib")
    end

    it "ignores a whitespace-only OQS_LIB" do
      ENV["OQS_LIB"] = "  "
      allow(described_class).to receive(:vendored_lib_path).and_return(nil)
      expect(described_class.lib_path).to eq("oqs")
    end

    it "returns the vendored path when present" do
      allow(described_class).to receive(:vendored_lib_path).and_return("/vendored/liboqs.dylib")
      expect(described_class.lib_path).to eq("/vendored/liboqs.dylib")
    end

    it "falls back to the system library name" do
      allow(described_class).to receive(:vendored_lib_path).and_return(nil)
      expect(described_class.lib_path).to eq("oqs")
    end
  end

  describe "load failure messages" do
    around do |example|
      original = ENV.delete("OQS_LIB")
      example.run
    ensure
      original ? ENV["OQS_LIB"] = original : ENV.delete("OQS_LIB")
    end

    let(:error) { StandardError.new("dlopen failed") }

    context "when OQS_LIB names the library" do
      before { ENV["OQS_LIB"] = "/typo/liboqs.so" }

      it "blames the OQS_LIB path when the library cannot be loaded" do
        message = described_class.load_error_message(error)
        expect(message).to include("OQS_LIB", "/typo/liboqs.so", "dlopen failed")
        expect(message).not_to include("may not have been compiled")
      end

      it "points at OQS_LIB when the library lacks the signature API" do
        message = described_class.missing_symbol_message(error)
        expect(message).to include("/typo/liboqs.so", "OQS_LIB")
        expect(message).not_to include("vendored")
      end
    end

    context "when the vendored library is used" do
      before { allow(described_class).to receive(:vendored_lib_path).and_return("/vendored/liboqs.so") }

      it "suggests rebuilding when the library cannot be loaded" do
        expect(described_class.load_error_message(error)).to include("vendored", "reinstall", "dlopen failed")
      end

      it "names the bundled library it could not load, instead of saying it is missing" do
        message = described_class.load_error_message(error)
        expect(message).to include("Could not load the liboqs library bundled with jwt-pq (/vendored/liboqs.so)")
        expect(message).not_to include("not found", "may not have been compiled")
      end

      it "explains how to install from source when a precompiled gem cannot load it" do
        message = described_class.load_error_message(error)
        expect(message).to include("precompiled", "C library of this system is older",
                                   "gem install jwt-pq --platform ruby", "force_ruby_platform: true")
      end

      it "names the vendored library when it lacks the signature API" do
        message = described_class.missing_symbol_message(error)
        expect(message).to include("/vendored/liboqs.so", "Reinstall jwt-pq")
        expect(message).not_to include("Check OQS_LIB")
      end
    end

    context "when the system library is used" do
      before { allow(described_class).to receive(:vendored_lib_path).and_return(nil) }

      it "says the vendored library may not have been compiled when no library loads" do
        message = described_class.load_error_message(error)
        expect(message).to include("liboqs not found", "may not have been compiled", "dlopen failed")
        expect(message).not_to include("precompiled")
      end

      it "names the system library when it lacks the signature API" do
        message = described_class.missing_symbol_message(error)
        expect(message).to include("system liboqs")
        expect(message).not_to include("Check OQS_LIB")
      end
    end
  end

  describe ".vendored_lib_path" do
    it "returns nil when no vendored library exists" do
      allow(File).to receive(:exist?).and_return(false)
      expect(described_class.send(:vendored_lib_path)).to be_nil
    end

    it "returns the dylib path when present" do
      allow(File).to receive(:exist?) do |path|
        path.end_with?("liboqs.dylib")
      end
      expect(described_class.send(:vendored_lib_path)).to end_with("liboqs.dylib")
    end
  end

  # The library is bound when the file is first required, so these run a
  # fresh interpreter with OQS_LIB pointing somewhere unusable and check
  # that the failure surfaces as a jwt-pq error, not a raw FFI one.
  describe "loading in a fresh process" do
    def load_with(oqs_lib, lib_dir: File.expand_path("../../../lib", __dir__))
      script = <<~'SCRIPT'
        begin
          require "jwt/pq"
          JWT::PQ::Backend.use!(:liboqs)
          puts "LOADED"
        rescue JWT::PQ::LiboqsError => e
          puts "LiboqsError: #{e.message}"
        rescue Exception => e
          puts "#{e.class}: #{e.message}"
        end
      SCRIPT
      output, = Open3.capture2e({ "OQS_LIB" => oqs_lib }, RbConfig.ruby, "-I", lib_dir, "-e", script)
      output
    end

    it "raises LiboqsError naming OQS_LIB when the path cannot be loaded" do
      output = load_with("/nonexistent/liboqs.so")
      expect(output).to start_with("LiboqsError: Could not load the liboqs library named by OQS_LIB")
    end

    it "raises LiboqsError when the library lacks the OQS_SIG functions" do
      # libc loads everywhere and has no OQS symbols.
      output = load_with(FFI::Library::LIBC)
      expect(output).to start_with("LiboqsError: liboqs was loaded from the library named by OQS_LIB")
      expect(output).to include("OQS_SIG_new")
    end

    # A copy of lib/ whose vendored library is not a loadable library, as
    # a precompiled gem for another platform or a newer C library would be.
    it "raises LiboqsError naming the vendored library when it cannot be loaded" do
      Dir.mktmpdir("jwt-pq-lib") do |tmp|
        # The child reports the resolved path: on macOS /var is a symlink.
        dir = File.realpath(tmp)
        lib_dir = File.expand_path("../../../lib", __dir__)
        FileUtils.cp_r(Dir.glob(File.join(lib_dir, "*")), dir)
        vendor_lib = File.join(dir, "jwt", "pq", "vendor", "lib")
        FileUtils.rm_rf(File.join(dir, "jwt", "pq", "vendor"))
        FileUtils.mkdir_p(vendor_lib)
        File.write(File.join(vendor_lib, "liboqs.so"), "not a shared library")

        # Under bundle exec the checkout's lib/ is on the load path too, and
        # Ruby warns about constants defined twice before the result.
        output = load_with("", lib_dir: dir)
        expect(output[/^\w+Error: .*/m]).to start_with("LiboqsError: Could not load the liboqs library bundled with jwt-pq " \
                                                       "(#{File.join(vendor_lib, "liboqs.so")})")
        expect(output).to include("gem install jwt-pq --platform ruby")
      end
    end

    it "loads the vendored library when OQS_LIB is empty" do
      skip "no vendored liboqs in this checkout" unless described_class.send(:vendored_lib_path)

      expect(load_with("")).to start_with("LOADED")
    end
  end

  describe ".bounded_signing?" do
    it "is true for liboqs 0.16.0 and later, whose signing loop has a cap" do
      allow(described_class).to receive(:OQS_version).and_return("0.16.0", "0.17.1", "0.15.0", "0.10.1", "garbage!")

      expect(Array.new(5) { described_class.bounded_signing? }).to eq([true, true, false, false, false])
    end

    it "is true for the bundled library" do
      skip "not the bundled liboqs" unless described_class.bundled?

      expect(described_class.bounded_signing?).to be true
    end
  end

  describe "seeded key generation binding" do
    it "is bound for the pinned liboqs version" do
      skip "not the bundled liboqs" unless described_class.bundled?

      expect(described_class.OQS_version).to eq("0.16.0")
      %w[ML-DSA-44 ML-DSA-65 ML-DSA-87].each do |alg|
        expect(described_class.seed_keypair_function(alg)).to eq(:"PQCP_MLDSA_NATIVE_MLDSA#{alg[-2, 2]}_C_keypair_internal")
      end
    end

    it "has been checked against the liboqs version the gem builds" do
      build = File.read(File.expand_path("../../../ext/jwt/pq/build.rb", __dir__))
      pinned = build[/^LIBOQS_VERSION = "([^"]+)"/, 1]

      expect(described_class::SEED_KEYPAIR_LIBOQS_VERSIONS).to include(pinned),
                                                               "bumping liboqs: run the keyGen KATs and add #{pinned} " \
                                                               "to LibOQS::SEED_KEYPAIR_LIBOQS_VERSIONS"
    end

    it "is not bound for a liboqs version it was not checked against" do
      script = <<~SCRIPT
        require "ffi"
        module FFI::Library
          alias_method :orig_attach_function, :attach_function
          def attach_function(name, *args)
            return orig_attach_function(name, *args) unless name == :OQS_version

            define_singleton_method(:OQS_version) { "9.9.9" }
          end
        end
        require "jwt/pq"
        JWT::PQ::Backend.use!(:liboqs)
        print JWT::PQ::MlDsa.new("ML-DSA-44").seed_keypair_available?
      SCRIPT
      out, status = Open3.capture2e(RbConfig.ruby, "-Ilib", "-e", script)

      expect(status).to be_success, out
      expect(out).to eq("false")
    end

    {
      "does not export the function" => "raise FFI::NotFoundError.new(\"missing\", ffi_libraries)",
      "makes the self-test raise" => "define_singleton_method(name) { |*| raise TypeError, \"boom\" }"
    }.each do |what, action|
      it "still loads, without seeded keygen for that parameter set, when the library #{what}" do
        skip "not the bundled liboqs" unless described_class.bundled?

        script = <<~SCRIPT
          require "ffi"
          module FFI::Library
            alias_method :orig_attach_function, :attach_function
            def attach_function(name, *args)
              result = orig_attach_function(name, *args)
              return result unless name.to_s.include?("MLDSA65_C_keypair_internal")

              #{action}
              result
            end
          end
          require "jwt/pq"
          JWT::PQ::Backend.use!(:liboqs)
          print %w[ML-DSA-44 ML-DSA-65 ML-DSA-87].map { |a| JWT::PQ::MlDsa.new(a).seed_keypair_available? }.join(",")
          key = JWT::PQ::Key.generate(:ml_dsa_65)
          print " ", key.seed.nil?, " ", key.verify("m", key.sign("m"))
        SCRIPT
        out, status = Open3.capture2e(RbConfig.ruby, "-Ilib", "-e", script)

        expect(status).to be_success, out
        expect(out).to eq("true,false,true true true")
      end
    end

    it "self-tests with the first NIST keyGen vector of each parameter set" do
      fixture = JSON.parse(File.read(File.expand_path("../../fixtures/ml_dsa_acvp_keygen.json", __dir__)))
      fixture["groups"].each do |group|
        first = group["tests"].first

        expect(JWT::PQ::SeedKeypairSelfTest::VECTORS.fetch(group["parameterSet"]))
          .to eq([first["seed"], first["pkSha256"], first["skSha256"]])
        expect(JWT::PQ::SeedKeypairSelfTest::KEY_SIZES.fetch(group["parameterSet"]))
          .to eq([first["pkBytes"], first["skBytes"]])
      end
    end

    it "is not used when the function gives the wrong keys for the self-test vector" do
      skip "not the bundled liboqs" unless described_class.bundled?

      script = <<~SCRIPT
        require "ffi"
        module FFI::Library
          alias_method :orig_attach_function, :attach_function
          def attach_function(name, *args)
            result = orig_attach_function(name, *args)
            return result unless name.to_s.include?("MLDSA65_C_keypair_internal")

            original = method(name)
            define_singleton_method(name) do |pk, sk, seed|
              original.call(pk, sk, seed).tap { pk.put_uint8(0, pk.get_uint8(0) ^ 1) }
            end
            result
          end
        end
        require "jwt/pq"
        JWT::PQ::Backend.use!(:liboqs)
        print %w[ML-DSA-44 ML-DSA-65 ML-DSA-87].map { |a| JWT::PQ::MlDsa.new(a).seed_keypair_available? }.join(",")
      SCRIPT
      out, status = Open3.capture2e(RbConfig.ruby, "-Ilib", "-e", script)

      expect(status).to be_success, out
      expect(out).to eq("true,false,true")
    end

    it "fails the self-test when the function reports an error, even with the right keys" do
      skip "not the bundled liboqs" unless described_class.bundled?

      oqs = described_class
      function = oqs.seed_keypair_function("ML-DSA-44")
      failing = Module.new
      failing.define_singleton_method(:keypair) { |pk, sk, seed| oqs.public_send(function, pk, sk, seed) && oqs::OQS_ERROR }

      expect(JWT::PQ::SeedKeypairSelfTest.pass?(oqs, "ML-DSA-44", function)).to be true
      expect(JWT::PQ::SeedKeypairSelfTest.pass?(failing, "ML-DSA-44", :keypair)).to be false
    end
  end
end
