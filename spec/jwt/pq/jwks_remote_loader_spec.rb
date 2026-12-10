# frozen_string_literal: true

require "json"
require "net/http"
require "openssl"
require "timeout"

RSpec.describe JWT::PQ::JWKSet::RemoteLoader do
  let(:url) { "https://issuer.example/.well-known/jwks.json" }
  let(:loader) { JWT::PQ::JWKSet::Loader.default }
  let(:clock) { { now: 1_000 } }
  let(:key) { JWT::PQ::Key.generate(:ml_dsa_65) }
  let(:rotated) { JWT::PQ::Key.generate(:ml_dsa_65) }
  let(:algorithms) { %w[ML-DSA-44 ML-DSA-65 EdDSA RS256 ES256] }
  # What the stubbed endpoint serves: `keys` is the document's member
  # list, `etag` changes with it, `fail` makes every request fail.
  let(:endpoint) { { keys: [akp(key)], version: 1, fail: false, requests: [] } }

  def akp(pq_key, **extra)
    JWT::PQ::JWK.new(pq_key).export.transform_keys(&:to_s).merge(extra.transform_keys(&:to_s))
  end

  def publish(*members)
    endpoint[:keys] = members
    endpoint[:version] += 1
  end

  def response(klass, code, message, body: nil, headers: {})
    resp = klass.new("1.1", code, message)
    resp.instance_variable_set(:@read, true)
    headers.each { |k, v| resp[k] = v }
    resp.define_singleton_method(:read_body) { |&block| block ? block.call(body) : body } if body
    resp
  end

  def serve(etag)
    current = %("v#{endpoint[:version]}")
    endpoint[:requests] << etag
    raise Errno::ECONNREFUSED if endpoint[:fail]
    return response(Net::HTTPNotModified, "304", "Not Modified") if etag == current

    body = JSON.generate({ keys: endpoint[:keys] })
    body = JSON.generate(body) if endpoint[:double_encoded]
    response(Net::HTTPOK, "200", "OK", body: body, headers: { "ETag" => current })
  end

  def token(pq_key, kid: pq_key.jwk_thumbprint, payload: { "sub" => "user" })
    JWT.encode(payload, pq_key, pq_key.algorithm, { kid: kid })
  end

  def decode(token, jwks)
    JWT.decode(token, nil, true, algorithms: algorithms, jwks: jwks)
  end

  def advance(seconds)
    clock[:now] += seconds
  end

  before do
    JWT::PQ::JWKSet::Loader.reset_default!
    allow(loader).to receive(:now) { clock[:now] }
    allow(loader).to receive(:perform_request) { |_uri, etag, *, &block| block.call(serve(etag)) }
  end

  after { JWT::PQ::JWKSet::Loader.reset_default! }

  describe ".loader" do
    it "returns a callable for the jwks: option" do
      jwks = JWT::PQ::JWKSet.loader(url)
      expect(jwks).to be_a(described_class).and respond_to(:call)
      expect(jwks.url).to eq(url)
    end

    it "verifies composite ML-DSA tokens with a remote composite key, without its private members", :seed_keygen do
      composite = JWT::PQ::CompositeKey.generate("ML-DSA-65-ES256")
      publish(akp(key), JWT::PQ::JWK.new(composite).export(include_private: true).transform_keys(&:to_s))
      jwks = JWT::PQ::JWKSet.loader(url)

      payload, = JWT.decode(token(composite), nil, true, algorithms: ["ML-DSA-65-ES256"], jwks: jwks)
      expect(payload).to eq("sub" => "user")
      expect(JWT::PQ::JWKSet.fetch(url).find(composite.jwk_thumbprint)).not_to be_private
    end

    it "makes no request until the first decode" do
      JWT::PQ::JWKSet.loader(url)
      expect(endpoint[:requests]).to be_empty
    end

    it "rejects a non-HTTPS URL at once" do
      expect { JWT::PQ::JWKSet.loader("http://issuer.example/jwks.json") }
        .to raise_error(JWT::PQ::JWKSFetchError, /non-HTTPS/)
    end

    it "accepts a plain http URL with allow_http: true" do
      expect { JWT::PQ::JWKSet.loader("http://issuer.example/jwks.json", allow_http: true) }.not_to raise_error
    end

    it "rejects an invalid URL at once" do
      expect { JWT::PQ::JWKSet.loader("not a url") }.to raise_error(JWT::PQ::JWKSFetchError, /Invalid URL/)
    end

    it "rejects an unknown option at once" do
      expect { JWT::PQ::JWKSet.loader(url, cache_tll: 60) }.to raise_error(ArgumentError, /unknown keyword: :cache_tll/)
      expect { JWT::PQ::JWKSet.loader(url, cache_tll: 60, timout: 5) }
        .to raise_error(ArgumentError, "unknown keywords: :cache_tll, :timout")
    end

    it "rejects a bad fetch option at once" do
      expect { JWT::PQ::JWKSet.loader(url, stale_if_error: -1) }.to raise_error(ArgumentError, /stale_if_error/)
      expect { JWT::PQ::JWKSet.loader(url, on_stale: 1) }.to raise_error(ArgumentError, /on_stale/)
      expect { JWT::PQ::JWKSet.loader(url, cache_ttl: "300") }.to raise_error(ArgumentError, /cache_ttl/)
    end

    it "rejects bad timeouts and body caps at once" do
      [{ timeout: nil }, { open_timeout: 0 }, { timeout: Float::NAN }, { max_body_bytes: nil },
       { max_body_bytes: 1.5 }, { max_body_bytes: 0 }].each do |options|
        expect { JWT::PQ::JWKSet.loader(url, **options) }
          .to raise_error(ArgumentError, /#{options.keys.first} must be/)
      end
    end

    it "rejects a bad min_refresh_interval at once" do
      [0, -1, Float::INFINITY, "10", nil].each do |value|
        expect { JWT::PQ::JWKSet.loader(url, min_refresh_interval: value) }
          .to raise_error(ArgumentError, /min_refresh_interval/)
      end
    end

    it "does not leak options or key material through #inspect" do
      expect(JWT::PQ::JWKSet.loader(url).inspect).to eq("#<#{described_class} url=#{url.inspect}>")
    end
  end

  describe "#call" do
    let(:jwks) { JWT::PQ::JWKSet.loader(url) }

    it "returns a JWT::JWK::Set" do
      set = jwks.call
      expect(set).to be_a(JWT::JWK::Set)
      expect(set.map(&:class)).to eq([JWT::PQ::JWK::AKP])
    end

    it "returns a new set on each call, sharing the members" do
      first = jwks.call
      second = jwks.call
      expect(second).not_to equal(first)
      expect(second.keys).not_to equal(first.keys)
      expect(second.keys.first).to equal(first.keys.first)
    end

    it "is not affected by changes to a set it returned" do
      jwks.call.keys.clear
      jwks.call.reject! { true }
      expect(decode(token(key), jwks).first).to eq("sub" => "user")
    end

    it "keeps the document's kid" do
      publish(akp(key, kid: "custom-kid"))
      expect(decode(token(key, kid: "custom-kid"), jwks).first).to eq("sub" => "user")
    end
  end

  describe "with JWT.decode(jwks:)" do
    let(:jwks) { JWT::PQ::JWKSet.loader(url, cache_ttl: 300) }

    it "verifies a token whose kid is in the cached set with no request" do
      decode(token(key), jwks)
      expect(endpoint[:requests].size).to eq(1)

      expect(decode(token(key), jwks).first).to eq("sub" => "user")
      expect(endpoint[:requests].size).to eq(1)
    end

    it "verifies a key added after the first fetch inside cache_ttl, with one forced refetch" do
      decode(token(key), jwks)
      publish(akp(key), akp(rotated))
      advance(30)

      expect(decode(token(rotated), jwks).first).to eq("sub" => "user")
      expect(endpoint[:requests]).to eq([nil, '"v1"'])
    end

    it "revalidates with a conditional GET, so an unchanged document costs a 304" do
      decode(token(key), jwks)
      advance(30)

      expect { decode(token(rotated), jwks) }.to raise_error(JWT::DecodeError, /Could not find public key/)
      expect(endpoint[:requests]).to eq([nil, '"v1"'])
      expect(decode(token(key), jwks).first).to eq("sub" => "user")
      expect(endpoint[:requests].size).to eq(2)
    end

    it "makes at most one request for repeated unknown kids inside the minimum interval" do
      decode(token(key), jwks)
      advance(30)

      5.times do |i|
        expect { decode(token(rotated, kid: "forged-#{i}"), jwks) }.to raise_error(JWT::DecodeError)
        advance(1)
      end
      expect(endpoint[:requests].size).to eq(2)
    end

    it "forces another refresh once the minimum interval has passed" do
      decode(token(key), jwks)
      advance(30)
      expect { decode(token(rotated), jwks) }.to raise_error(JWT::DecodeError)
      publish(akp(key), akp(rotated))
      advance(9)
      expect { decode(token(rotated), jwks) }.to raise_error(JWT::DecodeError)

      advance(1)
      expect(decode(token(rotated), jwks).first).to eq("sub" => "user")
      expect(endpoint[:requests].size).to eq(3)
    end

    it "honours a custom min_refresh_interval" do
      jwks = JWT::PQ::JWKSet.loader(url, min_refresh_interval: 60)
      decode(token(key), jwks)
      publish(akp(key), akp(rotated))
      advance(59)
      expect { decode(token(rotated), jwks) }.to raise_error(JWT::DecodeError)
      advance(1)
      expect(decode(token(rotated), jwks).first).to eq("sub" => "user")
    end

    it "makes one request on a cold cache for an unknown kid" do
      expect { decode(token(rotated), jwks) }.to raise_error(JWT::DecodeError, /Could not find public key/)
      expect(endpoint[:requests].size).to eq(1)
    end

    it "counts a refresh at expiry against the interval" do
      decode(token(key), jwks)
      advance(300)

      expect { decode(token(rotated), jwks) }.to raise_error(JWT::DecodeError)
      expect(endpoint[:requests]).to eq([nil, '"v1"'])
    end

    it "shares the rate limit between loaders for the same URL" do
      other = JWT::PQ::JWKSet.loader(url, cache_ttl: 300)
      strict = JWT::PQ::JWKSet.loader(url, cache_ttl: 300, strict: true)
      decode(token(key), jwks)
      decode(token(key), strict)
      advance(30)

      expect { decode(token(rotated), jwks) }.to raise_error(JWT::DecodeError)
      expect { decode(token(rotated), other) }.to raise_error(JWT::DecodeError)
      expect { decode(token(rotated), strict) }.to raise_error(JWT::DecodeError)
      expect(endpoint[:requests].size).to eq(3)
    end

    it "is not starved of forced refreshes by fetches of the URL in another mode" do
      decode(token(key), jwks)
      publish(akp(key), akp(rotated))
      6.times do
        advance(4)
        JWT::PQ::JWKSet.fetch(url, strict: true, cache_ttl: 3)
      end

      expect(decode(token(rotated), jwks).first).to eq("sub" => "user")
    end

    it "makes one request for an unknown kid with cache_ttl: 0" do
      jwks = JWT::PQ::JWKSet.loader(url, cache_ttl: 0)
      expect { decode(token(rotated), jwks) }.to raise_error(JWT::DecodeError, /Could not find public key/)
      expect(endpoint[:requests].size).to eq(1)

      advance(1)
      expect(decode(token(key), jwks).first).to eq("sub" => "user")
      expect(endpoint[:requests].size).to eq(2)
    end

    it "still forces a refresh with cache_ttl: 0 once the interval has passed" do
      jwks = JWT::PQ::JWKSet.loader(url, cache_ttl: 0)
      decode(token(key), jwks)
      publish(akp(key), akp(rotated))
      advance(10)
      expect(decode(token(rotated), jwks).first).to eq("sub" => "user")
    end

    it "leaves the cached set usable when a forced refetch fails" do
      on_stale = []
      jwks = JWT::PQ::JWKSet.loader(url, stale_if_error: 600, on_stale: ->(*args) { on_stale << args })
      decode(token(key), jwks)
      endpoint[:fail] = true
      advance(30)

      expect { decode(token(rotated), jwks) }.to raise_error(JWT::DecodeError, /Could not find public key/)
      expect(decode(token(key), jwks).first).to eq("sub" => "user")
      expect(endpoint[:requests].size).to eq(2)
      expect(on_stale).to be_empty
    end

    it "leaves the cached set usable when a forced refetch fails without stale_if_error" do
      decode(token(key), jwks)
      endpoint[:fail] = true
      advance(30)

      expect { decode(token(rotated), jwks) }.to raise_error(JWT::DecodeError, /Could not find public key/)
      expect(decode(token(key), jwks).first).to eq("sub" => "user")
    end

    it "falls back as at expiry when the cached set expires during a forced refetch that fails" do
      on_stale = []
      jwks = JWT::PQ::JWKSet.loader(url, cache_ttl: 300, stale_if_error: 600, on_stale: ->(*args) { on_stale << args })
      decode(token(key), jwks)
      advance(290)
      endpoint[:fail] = true
      # The request outlasts what was left of the TTL.
      allow(loader).to receive(:perform_request) do |_uri, etag, *, &block|
        advance(20)
        block.call(serve(etag))
      end

      expect { decode(token(rotated), jwks) }.to raise_error(JWT::DecodeError, /Could not find public key/)
      expect(endpoint[:requests].size).to eq(2)
      expect(on_stale.size).to eq(1)
    end

    it "raises KeyError for a JSON string holding a JWKS, from the loader and from fetch" do
      endpoint[:double_encoded] = true
      expect { jwks.call }.to raise_error(JWT::PQ::KeyError, /Expected Hash for JWKS body, got String/)
      expect { JWT::PQ::JWKSet.fetch(url) }.to raise_error(JWT::PQ::KeyError, /got String/)
    end

    it "keeps the cached set when a forced refetch returns a JSON string holding a JWKS" do
      decode(token(key), jwks)
      publish(akp(key), akp(rotated))
      endpoint[:double_encoded] = true
      advance(30)

      expect { decode(token(rotated), jwks) }.to raise_error(JWT::DecodeError, /Could not find public key/)
      expect(decode(token(key), jwks).first).to eq("sub" => "user")
    end

    it "leaves the cached set usable when a forced refetch returns a malformed document" do
      decode(token(key), jwks)
      publish(akp(key).merge("pub" => "!!"))
      advance(30)

      expect { decode(token(rotated), jwks) }.to raise_error(JWT::DecodeError, /Could not find public key/)
      expect(decode(token(key), jwks).first).to eq("sub" => "user")
    end

    it "applies stale_if_error and on_stale once the set has expired" do
      on_stale = []
      jwks = JWT::PQ::JWKSet.loader(url, cache_ttl: 300, stale_if_error: 600,
                                         on_stale: ->(error, age) { on_stale << [error.class, age] })
      decode(token(key), jwks)
      endpoint[:fail] = true
      advance(400)

      expect(decode(token(key), jwks).first).to eq("sub" => "user")
      expect(on_stale).to eq([[JWT::PQ::JWKSFetchError, 400]])
    end

    it "raises once the set has expired, without stale_if_error" do
      decode(token(key), jwks)
      endpoint[:fail] = true
      advance(300)

      expect { decode(token(key), jwks) }.to raise_error(JWT::PQ::JWKSFetchError)
    end

    it "shares its cache with JWKSet.fetch" do
      decode(token(key), jwks)
      expect(JWT::PQ::JWKSet.fetch(url)[key.jwk_thumbprint]).not_to be_nil
      expect(endpoint[:requests].size).to eq(1)
    end

    it "keeps a cache entry apart from JWKSet.fetch(strict: true) under strict: true" do
      JWT::PQ::JWKSet.fetch(url, strict: true)
      decode(token(key), JWT::PQ::JWKSet.loader(url, strict: true))
      expect(endpoint[:requests].size).to eq(2)
    end

    it "does not build ruby-jwt JWKs for JWKSet.fetch, and builds them on the loader's first call" do
      allow(JWT::JWK).to receive(:new).and_call_original
      JWT::PQ::JWKSet.fetch(url)
      expect(JWT::JWK).not_to have_received(:new)

      expect(decode(token(key), jwks).first).to eq("sub" => "user")
      expect(endpoint[:requests].size).to eq(1)
    end

    it "keeps the cached set when a custom kid_generator fails on a new AKP member" do
      decode(token(key), jwks)
      publish(akp(key), akp(rotated).except("kid"))
      failing = Class.new do
        def initialize(_jwk) = raise(NoMethodError, "undefined method 'to_der'")
      end
      allow(JWT.configuration.jwk).to receive(:kid_generator).and_return(failing)
      advance(30)

      expect { decode(token(rotated), jwks) }.to raise_error(JWT::DecodeError, /Could not find public key/)
      expect(decode(token(key), jwks).first).to eq("sub" => "user")
    end

    it "builds each JWK once per document" do
      decode(token(key), jwks)
      allow(JWT::PQ::JWK::AKP).to receive(:new).and_call_original
      decode(token(key), jwks)
      expect(JWT::PQ::JWK::AKP).not_to have_received(:new)
    end

    it "builds the JWKs again when the document changes" do
      first = jwks.call.keys.first
      publish(akp(key, kid: "renamed"))
      advance(300)
      expect(jwks.call.keys.first).not_to equal(first)
      expect(jwks.call.keys.first[:kid]).to eq("renamed")
    end

    it "keeps the built JWKs across a 304" do
      first = jwks.call.keys.first
      advance(300)
      expect(jwks.call.keys.first).to equal(first)
      expect(endpoint[:requests]).to eq([nil, '"v1"'])
    end
  end

  describe "thread safety" do
    let(:jwks) { JWT::PQ::JWKSet.loader(url) }

    it "makes one forced request and answers the other callers from the cache meanwhile" do
      jwks.call
      advance(30)
      entered = Queue.new
      release = Queue.new
      allow(loader).to receive(:perform_request) do |_uri, etag, *, &block|
        entered << true
        release.pop(timeout: 5)
        block.call(serve(etag))
      end

      forcing = Thread.new { jwks.call(invalidate: true, kid_not_found: true, kid: "x") }
      expect(entered.pop(timeout: 5)).to be(true)
      others = Array.new(4) { Thread.new { jwks.call(invalidate: true, kid_not_found: true, kid: "y") } }
      results = others.map(&:value)
      release << true
      forcing.join

      expect(results.map(&:size)).to all(eq(1))
      expect(endpoint[:requests].size).to eq(2)
    end
  end

  describe "the set it builds" do
    let(:jwks) { JWT::PQ::JWKSet.loader(url) }
    let(:rsa) { JWT::JWK.new(OpenSSL::PKey::RSA.generate(2048), kid: "rsa-1") }
    let(:ec) { JWT::JWK.new(OpenSSL::PKey::EC.generate("prime256v1"), kid: "ec-1") }

    def members(set)
      set.keys.map { |jwk| [jwk.class, jwk[:kid]] }
    end

    it "keeps classical members next to the ML-DSA ones" do
      publish(rsa.export.transform_keys(&:to_s), akp(key), ec.export.transform_keys(&:to_s))
      expect(members(jwks.call)).to eq([[JWT::JWK::RSA, "rsa-1"], [JWT::PQ::JWK::AKP, key.jwk_thumbprint],
                                        [JWT::JWK::EC, "ec-1"]])
    end

    it "verifies RSA, EC and ML-DSA tokens from one document" do
      publish(rsa.export, akp(key), ec.export)
      expect(decode(JWT.encode({ "a" => "rsa" }, rsa.signing_key, "RS256", { kid: "rsa-1" }), jwks).first)
        .to eq("a" => "rsa")
      expect(decode(JWT.encode({ "a" => "ec" }, ec.signing_key, "ES256", { kid: "ec-1" }), jwks).first)
        .to eq("a" => "ec")
      expect(decode(token(key), jwks).first).to eq("sub" => "user")
    end

    it "drops private key members, so remote keys are verification keys only" do
      private_akp = akp(key).merge("priv" => JWT::PQ::JWK.new(key).export(include_private: true)[:priv])
      publish(rsa.export(include_private: true), private_akp, ec.export(include_private: true))

      set = jwks.call
      expect(loader.instance_variable_get(:@cache).inspect).not_to include(private_akp["priv"])
      expect(set.keys.map(&:private?)).to all(be(false))
      expect(set.keys.map { |jwk| jwk.export(include_private: true) }.flat_map(&:keys))
        .not_to include(:d, :p, :q, :dp, :dq, :qi, :priv)
    end

    it "leaves out symmetric (oct) members" do
      secret = "a shared secret that must never verify a token"
      publish({ "kty" => "oct", "k" => Base64.urlsafe_encode64(secret, padding: false), "kid" => "hmac" }, akp(key))

      expect(members(jwks.call)).to eq([[JWT::PQ::JWK::AKP, key.jwk_thumbprint]])
      expect(loader.instance_variable_get(:@cache).inspect).not_to include(Base64.urlsafe_encode64(secret, padding: false))
      forged = JWT.encode({ "sub" => "admin" }, secret, "HS256", { kid: "hmac" })
      expect { JWT.decode(forged, nil, true, algorithms: %w[HS256], jwks: jwks) }
        .to raise_error(JWT::DecodeError, /Could not find public key/)
    end

    it "leaves out members ruby-jwt does not support" do
      publish({ "kty" => "XYZ", "kid" => "x" }, { "kid" => "no-kty" }, { "kty" => 1 }, "not an object", akp(key))
      expect(members(jwks.call)).to eq([[JWT::PQ::JWK::AKP, key.jwk_thumbprint]])
    end

    it "leaves out a malformed classical member and still verifies the ML-DSA ones" do
      rsa_n = rsa.export.transform_keys(&:to_s)
      mistyped = [rsa_n.merge("n" => 5, "kid" => "n-number"), rsa_n.except("e").merge("kid" => "no-e")]
      broken_rsa = rsa.export.transform_keys(&:to_s).merge("n" => "!!not base64!!", "kid" => "broken-rsa")
      broken_ec = ec.export.transform_keys(&:to_s).merge("crv" => "P-999", "kid" => "broken-ec")
      bad_point = ec.export.transform_keys(&:to_s).merge("x" => Base64.urlsafe_encode64("\x01" * 32), "kid" => "bad-point")
      publish(broken_rsa, broken_ec, bad_point, *mistyped, akp(key))

      expect(members(jwks.call)).to eq([[JWT::PQ::JWK::AKP, key.jwk_thumbprint]])
      expect(decode(token(key), jwks).first).to eq("sub" => "user")
    end

    it "ignores a kid_generator member" do
      publish(akp(key).except("kid").merge("kid_generator" => "Kernel"),
              rsa.export.transform_keys(&:to_s).except("kid").merge("kid_generator" => "Kernel"))
      expect(jwks.call.keys.map(&:class)).to eq([JWT::PQ::JWK::AKP, JWT::JWK::RSA])
      expect(decode(token(key), jwks).first).to eq("sub" => "user")
    end

    it "lets a caller's deadline through while it builds a member" do
      publish(rsa.export, akp(key))
      allow(JWT::JWK::RSA).to receive(:new).and_raise(Timeout::Error)
      expect { jwks.call }.to raise_error(Timeout::Error)
    end

    it "keeps the cached set when a new document has an AKP member ruby-jwt rejects" do
      decode(token(key), jwks)
      publish(akp(key), akp(rotated))
      allow(JWT::PQ::JWK::AKP).to receive(:new).and_raise(JWT::JWKError, "rejected")
      advance(30)

      expect { decode(token(rotated), jwks) }.to raise_error(JWT::DecodeError, /Could not find public key/)
      expect(endpoint[:requests].size).to eq(2)
    end

    it "raises on a malformed AKP member, as JWKSet.import does" do
      publish(akp(key).merge("pub" => "!!"))
      expect { jwks.call }.to raise_error(JWT::PQ::KeyError)
    end

    it "leaves out an AKP member with an unsupported alg" do
      publish(akp(key).merge("alg" => "ML-DSA-1024"), akp(rotated))
      expect(members(jwks.call)).to eq([[JWT::PQ::JWK::AKP, rotated.jwk_thumbprint]])
    end

    it "under strict: true, raises on an AKP member with an unsupported alg" do
      publish(akp(key).merge("alg" => "ML-DSA-1024"), akp(rotated))
      expect { JWT::PQ::JWKSet.loader(url, strict: true).call }
        .to raise_error(JWT::PQ::KeyError, /ML-DSA-1024/)
    end

    it "under strict: true, still keeps classical members and leaves out unsupported ones" do
      publish(rsa.export, { "kty" => "XYZ" }, akp(key))
      expect(members(JWT::PQ::JWKSet.loader(url, strict: true).call))
        .to eq([[JWT::JWK::RSA, "rsa-1"], [JWT::PQ::JWK::AKP, key.jwk_thumbprint]])
    end

    context "when a JWK class is loaded after the first call" do
      # Every JWK class registers itself in JWT::JWK.classes when it is
      # defined, and stub_const removes only the constant, so each class
      # is taken out of ruby-jwt's registry again after the example.
      let(:jwk_classes) { [] }

      after { jwk_classes.each { |klass| JWT::JWK.classes.delete(klass) } }

      def jwk_class(kty, parent = JWT::JWK::KeyBase)
        klass = Class.new(parent) do
          def initialize(key, params = nil, options = {})
            super(options, key.transform_keys(&:to_sym).merge(params || {}))
          end

          def verify_key = :spec_key
          def members = { kty: self[:kty] }
          def key_digest = "spec"
        end
        jwk_classes << klass
        klass.const_set(:KTYS, [kty].freeze)
        klass
      end

      it "builds the set again when a JWK extension is loaded" do
        publish({ "kty" => "X-JWT-PQ-SPEC", "kid" => "ext-1" }, akp(key))
        expect(members(jwks.call)).to eq([[JWT::PQ::JWK::AKP, key.jwk_thumbprint]])
        first = jwks.call.keys.first

        extension = jwk_class("X-JWT-PQ-SPEC")

        expect(members(jwks.call)).to eq([[extension, "ext-1"], [JWT::PQ::JWK::AKP, key.jwk_thumbprint]])
        expect(jwks.call.keys.last).not_to equal(first)
        expect(endpoint[:requests].size).to eq(1)
      end

      it "builds the set again when the new class subclasses another JWK class" do
        base = jwk_class("X-JWT-PQ-SPEC-BASE")
        publish({ "kty" => "X-JWT-PQ-SPEC-CHILD", "kid" => "child-1" }, akp(key))
        expect(members(jwks.call)).to eq([[JWT::PQ::JWK::AKP, key.jwk_thumbprint]])

        child = jwk_class("X-JWT-PQ-SPEC-CHILD", base)

        expect(members(jwks.call)).to eq([[child, "child-1"], [JWT::PQ::JWK::AKP, key.jwk_thumbprint]])
      end
    end

    it "keeps members marked use: enc, as JWKSet.import does" do
      publish(akp(key, use: "enc"))
      expect(JWT::PQ::JWKSet.fetch(url).size).to eq(1)
      expect(decode(token(key), jwks).first).to eq("sub" => "user")
    end

    it "gives an AKP member without kid its RFC 7638 thumbprint" do
      publish(akp(key).except("kid"))
      expect(decode(token(key), jwks).first).to eq("sub" => "user")
    end

    it "gives a classical member without kid ruby-jwt's default kid, not its thumbprint" do
      publish(rsa.export.transform_keys(&:to_s).except("kid"))
      expect(jwks.call.keys.first[:kid]).not_to eq(JWT::JWK::Thumbprint.new(rsa).to_s)
    end

    it "does not match the RFC 9278 thumbprint URI form of a kid" do
      expect { decode(token(key, kid: key.jwk_thumbprint_uri), jwks) }
        .to raise_error(JWT::DecodeError, /Could not find public key/)
    end
  end

  context "with a mixed OKP + AKP document" do
    before { require "jwt/eddsa" }

    let(:jwks) { JWT::PQ::JWKSet.loader(url) }
    let(:ed_key) { Ed25519::SigningKey.generate }
    let(:okp) { JWT::JWK.new(ed_key).export.transform_keys(&:to_s) }

    def ed_token(kid: okp["kid"])
      JWT.encode({ "k" => "ed" }, ed_key, "EdDSA", { kid: kid })
    end

    it "verifies tokens of both kinds" do
      publish(okp, akp(key))
      expect(decode(ed_token, jwks).first).to eq("k" => "ed")
      expect(decode(token(key), jwks).first).to eq("sub" => "user")
    end

    it "verifies an OKP key rotated in inside cache_ttl" do
      decode(token(key), jwks)
      publish(akp(key), okp)
      advance(30)
      expect(decode(ed_token, jwks).first).to eq("k" => "ed")
    end

    it "rejects an ML-DSA token whose kid names the Ed25519 key" do
      publish(okp, akp(key))
      expect { decode(token(key, kid: okp["kid"]), jwks) }.to raise_error(JWT::DecodeError)
    end

    it "rejects an EdDSA token whose kid names the ML-DSA key" do
      publish(okp, akp(key))
      expect { decode(ed_token(kid: key.jwk_thumbprint), jwks) }.to raise_error(JWT::DecodeError)
    end

    context "when an OKP and an AKP member share a kid" do
      it "verifies only the first member's tokens, OKP first" do
        publish(okp.merge("kid" => "shared"), akp(key, kid: "shared"))
        expect(decode(ed_token(kid: "shared"), jwks).first).to eq("k" => "ed")
        expect { decode(token(key, kid: "shared"), jwks) }.to raise_error(JWT::DecodeError)
      end

      it "verifies only the first member's tokens, AKP first" do
        publish(akp(key, kid: "shared"), okp.merge("kid" => "shared"))
        expect(decode(token(key, kid: "shared"), jwks).first).to eq("sub" => "user")
        expect { decode(ed_token(kid: "shared"), jwks) }.to raise_error(JWT::DecodeError)
      end
    end
  end
end
