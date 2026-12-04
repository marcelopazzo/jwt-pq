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

  describe "selection" do
    let(:liboqs_missing) { JWT::PQ::LiboqsError.new("liboqs not found") }

    it "uses liboqs when JWT_PQ_BACKEND is unset" do
      allow(described_class).to receive(:load_liboqs).and_return(nil)

      expect(select_with("")).to eq(JWT::PQ::MlDsa)
    end

    it "uses liboqs when JWT_PQ_BACKEND=liboqs" do
      allow(described_class).to receive(:load_liboqs).and_return(nil)

      expect(select_with(" LibOQS ")).to eq(JWT::PQ::MlDsa)
    end

    it "raises, and does not switch to OpenSSL, when liboqs cannot be loaded" do
      allow(described_class).to receive(:load_liboqs).and_return(liboqs_missing)
      allow(JWT::PQ::OpenSSLMlDsa).to receive(:supported?).and_return(true)

      ["", "liboqs"].each do |value|
        expect { select_with(value) }
          .to raise_error(JWT::PQ::LiboqsError, /liboqs not found.*set JWT_PQ_BACKEND=openssl/)
      end
    end

    it "does not suggest OpenSSL where it cannot be used, or when OQS_LIB names a library" do
      allow(described_class).to receive(:load_liboqs).and_return(liboqs_missing)
      allow(JWT::PQ::OpenSSLMlDsa).to receive(:supported?).and_return(false)
      expect { select_with("") }.to raise_error(JWT::PQ::LiboqsError, "liboqs not found")

      allow(JWT::PQ::OpenSSLMlDsa).to receive(:supported?).and_return(true)
      allow(ENV).to receive(:fetch).with("OQS_LIB", "").and_return("/opt/oqs/liboqs.so")
      described_class.reset!
      expect { described_class.current }.to raise_error(JWT::PQ::LiboqsError, "liboqs not found")
    end

    it "raises a new error each time, so a later failure has its own backtrace" do
      allow(described_class).to receive(:load_liboqs).and_return(liboqs_missing)

      errors = Array.new(2) { select_with("liboqs") rescue $ERROR_INFO } # rubocop:disable Style/RescueModifier

      expect(errors.map(&:class)).to eq([JWT::PQ::LiboqsError] * 2)
      expect(errors[0]).not_to equal(errors[1])
      expect(errors).to all(satisfy { |e| !e.equal?(liboqs_missing) })
    end

    it "uses OpenSSL when JWT_PQ_BACKEND=openssl, even when liboqs loads" do
      allow(described_class).to receive(:load_liboqs).and_return(nil)
      allow(JWT::PQ::OpenSSLMlDsa).to receive(:supported?).and_return(true)

      expect(select_with(" OpenSSL ")).to eq(JWT::PQ::OpenSSLMlDsa)
    end

    it "raises BackendError saying why, and does not switch to liboqs, when OpenSSL cannot be used" do
      allow(described_class).to receive(:load_liboqs).and_return(nil)
      allow(JWT::PQ::OpenSSLMlDsa).to receive(:unsupported_reason).and_return("the OpenSSL library has no ML-DSA")

      expect { select_with("openssl") }
        .to raise_error(JWT::PQ::BackendError, "JWT_PQ_BACKEND=openssl, but OpenSSL cannot be used: the OpenSSL library has no ML-DSA")
    end

    it "treats any other value as liboqs" do
      allow(described_class).to receive(:load_liboqs).and_return(nil)
      allow(JWT::PQ::OpenSSLMlDsa).to receive(:supported?).and_return(true)

      expect(select_with("botan")).to eq(JWT::PQ::MlDsa)
    end
  end

  describe ".warn_about_unknown_name" do
    around do |example|
      saved = described_class.instance_variable_get(:@warned_name)
      described_class.instance_variable_set(:@warned_name, nil)
      example.run
    ensure
      described_class.instance_variable_set(:@warned_name, saved)
    end

    def with_env(value)
      allow(ENV).to receive(:fetch).and_call_original
      allow(ENV).to receive(:fetch).with(described_class::ENV_VAR, "").and_return(value)
    end

    it "warns about a value that names no backend, and says liboqs is used" do
      with_env("opensl")

      expect { described_class.warn_about_unknown_name }
        .to output(%(jwt-pq: unknown JWT_PQ_BACKEND="opensl" (expected one of: liboqs, openssl). Using liboqs.\n)).to_stderr
    end

    it "says nothing for liboqs, openssl, or an unset or blank variable" do
      ["", "  ", "liboqs", " OpenSSL "].each do |value|
        with_env(value)
        expect { described_class.warn_about_unknown_name }.not_to output.to_stderr
      end
    end

    it "warns at selection when the variable was set after the require, once per value" do
      allow(described_class).to receive(:load_liboqs).and_return(nil)

      expect { select_with("opensl") }.to output(/unknown JWT_PQ_BACKEND="opensl"/).to_stderr
      expect { select_with("opensl") }.not_to output.to_stderr
    end

    it "runs when jwt-pq is required, even with warnings off" do
      out = IO.popen({ "JWT_PQ_BACKEND" => "opensl" },
                     [RbConfig.ruby, "-W0", "-I#{File.expand_path("../../../lib", __dir__)}", "-e", 'require "jwt/pq"'],
                     err: %i[child out], &:read)

      expect(out).to include('unknown JWT_PQ_BACKEND="opensl"')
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

    it "rejects an unknown name" do
      expect { described_class.use!(:botan) }.to raise_error(JWT::PQ::BackendError, "Unknown ML-DSA backend :botan. Use one of: liboqs, openssl")
    end
  end

  describe "LiboqsError" do
    it "is a BackendError, so one rescue covers both backends" do
      expect(JWT::PQ::LiboqsError.ancestors).to include(JWT::PQ::BackendError, JWT::PQ::Error)
    end
  end
end
