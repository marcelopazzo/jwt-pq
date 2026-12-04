# frozen_string_literal: true

RSpec.describe JWT::PQ::Backend do
  # Selection is process-wide; put back whatever the suite was using.
  around do |example|
    saved = described_class.instance_variable_get(:@current)
    example.run
  ensure
    described_class.instance_variable_set(:@current, saved)
  end

  def select_with(env_value)
    described_class.reset!
    allow(ENV).to receive(:fetch).and_call_original
    allow(ENV).to receive(:fetch).with(described_class::ENV_VAR, "").and_return(env_value)
    described_class.current
  end

  describe "JWT::PQ.backend" do
    it "names the active backend" do
      expect(JWT::PQ.backend).to eq(JWT_PQ_BACKEND)
    end
  end

  def with_oqs_lib(value)
    saved = ENV.fetch("OQS_LIB", nil)
    ENV["OQS_LIB"] = value
    yield
  ensure
    ENV["OQS_LIB"] = saved
  end

  describe "default selection" do
    it "prefers liboqs when it loads" do
      allow(described_class).to receive(:load_liboqs).and_return(nil)

      expect(select_with("")).to eq(JWT::PQ::MlDsa)
    end

    it "falls back to OpenSSL when liboqs cannot be loaded" do
      allow(described_class).to receive(:load_liboqs).and_return(JWT::PQ::LiboqsError.new("liboqs not found"))
      allow(JWT::PQ::OpenSSLMlDsa).to receive(:supported?).and_return(true)

      expect(select_with("")).to eq(JWT::PQ::OpenSSLMlDsa)
    end

    it "raises the liboqs error instead of falling back when OQS_LIB names a library that does not load" do
      allow(described_class).to receive(:load_liboqs).and_return(JWT::PQ::LiboqsError.new("OQS_LIB is wrong"))
      allow(JWT::PQ::OpenSSLMlDsa).to receive(:supported?).and_return(true)

      with_oqs_lib("/opt/oqs/liboqs.so") do
        expect { select_with("") }.to raise_error(JWT::PQ::LiboqsError, "OQS_LIB is wrong")
      end
    end

    it "falls back to OpenSSL when OQS_LIB is blank" do
      allow(described_class).to receive(:load_liboqs).and_return(JWT::PQ::LiboqsError.new("liboqs not found"))
      allow(JWT::PQ::OpenSSLMlDsa).to receive(:supported?).and_return(true)

      with_oqs_lib("  ") { expect(select_with("")).to eq(JWT::PQ::OpenSSLMlDsa) }
    end

    it "raises BackendError naming both ways out when neither is usable" do
      allow(described_class).to receive(:load_liboqs).and_return(JWT::PQ::LiboqsError.new("liboqs not found"))
      allow(JWT::PQ::OpenSSLMlDsa).to receive(:unsupported_reason).and_return("openssl gem too old")

      expect { select_with("") }.to raise_error(JWT::PQ::BackendError) { |e|
        expect(e.message).to include("liboqs not found", "cmake", "openssl gem too old")
      }
    end
  end

  describe "JWT_PQ_BACKEND" do
    it "forces liboqs, and raises its load error when it is missing" do
      allow(described_class).to receive(:load_liboqs).and_return(JWT::PQ::LiboqsError.new("liboqs not found"))
      allow(JWT::PQ::OpenSSLMlDsa).to receive(:supported?).and_return(true)

      expect { select_with("liboqs") }.to raise_error(JWT::PQ::LiboqsError, /liboqs not found/)
    end

    it "raises a new error each time, so a later failure has its own backtrace" do
      remembered = JWT::PQ::LiboqsError.new("liboqs not found")
      allow(described_class).to receive(:load_liboqs).and_return(remembered)

      errors = Array.new(2) { select_with("liboqs") rescue $ERROR_INFO } # rubocop:disable Style/RescueModifier

      expect(errors.map(&:message)).to eq(["liboqs not found"] * 2)
      expect(errors.map(&:class)).to eq([JWT::PQ::LiboqsError] * 2)
      expect(errors).to all(satisfy { |e| !e.equal?(remembered) })
    end

    it "forces OpenSSL even when liboqs loads" do
      allow(described_class).to receive(:load_liboqs).and_return(nil)
      allow(JWT::PQ::OpenSSLMlDsa).to receive(:supported?).and_return(true)

      expect(select_with(" OpenSSL ")).to eq(JWT::PQ::OpenSSLMlDsa)
    end

    it "raises BackendError saying why when OpenSSL is forced but cannot be used" do
      allow(JWT::PQ::OpenSSLMlDsa).to receive(:unsupported_reason).and_return("the OpenSSL library has no ML-DSA")

      expect { select_with("openssl") }
        .to raise_error(JWT::PQ::BackendError, "JWT_PQ_BACKEND=openssl, but OpenSSL cannot be used: the OpenSSL library has no ML-DSA")
    end

    it "rejects an unknown name" do
      expect { select_with("botan") }.to raise_error(JWT::PQ::BackendError, /Unknown ML-DSA backend "botan"/)
    end
  end

  describe ".available?" do
    it "accepts names the way JWT_PQ_BACKEND does, and is false for anything else" do
      allow(JWT::PQ::OpenSSLMlDsa).to receive(:supported?).and_return(true)

      expect(described_class.available?(" OpenSSL ")).to be true
      expect(described_class.available?(nil)).to be false
      expect(described_class.available?("botan")).to be false
    end
  end

  describe ".use!" do
    it "switches the backend for keys built afterwards" do
      allow(JWT::PQ::OpenSSLMlDsa).to receive(:supported?).and_return(true)

      expect(described_class.use!(:openssl)).to eq(:openssl)
      expect(described_class.current).to eq(JWT::PQ::OpenSSLMlDsa)
    end
  end

  describe "LiboqsError" do
    it "is a BackendError, so one rescue covers both backends" do
      expect(JWT::PQ::LiboqsError.ancestors).to include(JWT::PQ::BackendError, JWT::PQ::Error)
    end
  end
end
