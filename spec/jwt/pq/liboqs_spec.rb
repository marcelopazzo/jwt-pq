# frozen_string_literal: true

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

      it "names the vendored library when it lacks the signature API" do
        message = described_class.missing_symbol_message(error)
        expect(message).to include("/vendored/liboqs.so", "Reinstall jwt-pq")
        expect(message).not_to include("Check OQS_LIB")
      end
    end

    context "when the system library is used" do
      before { allow(described_class).to receive(:vendored_lib_path).and_return(nil) }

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
end
