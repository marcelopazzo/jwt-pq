# frozen_string_literal: true

require "net/http"

RSpec.describe JWT::PQ::JWKSet::Loader do
  let(:url) { "https://issuer.example/.well-known/jwks.json" }
  let(:key) { JWT::PQ::Key.generate(:ml_dsa_65) }
  let(:jwks_json) { JWT::PQ::JWKSet.new([key]).to_json }
  let(:loader) { described_class.new }

  def build_response(klass, code, message, body: nil, headers: {})
    resp = klass.new("1.1", code, message)
    resp.instance_variable_set(:@body, body) if body
    resp.instance_variable_set(:@read, true)
    headers.each { |k, v| resp[k] = v }
    if body
      resp.define_singleton_method(:read_body) do |&block|
        block ? block.call(body) : body
      end
    end
    resp
  end

  def ok(body:, headers: {})
    build_response(Net::HTTPOK, "200", "OK", body: body, headers: headers)
  end

  def not_modified
    build_response(Net::HTTPNotModified, "304", "Not Modified")
  end

  def redirect(location:)
    build_response(Net::HTTPFound, "302", "Found", headers: { "Location" => location })
  end

  def server_error
    build_response(Net::HTTPInternalServerError, "500", "Internal Server Error")
  end

  # Stub perform_request so it yields the response to the streaming
  # block, mirroring the real Net::HTTP block form.
  def stub_http(response)
    allow(loader).to receive(:perform_request).and_yield(response)
  end

  describe "#fetch on first hit" do
    before { stub_http(ok(body: jwks_json)) }

    it "returns a parsed JWKSet" do
      result = loader.fetch(url)
      expect(result).to be_a(JWT::PQ::JWKSet)
      expect(result.size).to eq(1)
    end

    it "looks up by kid using the original key's thumbprint" do
      result = loader.fetch(url)
      expect(result[key.jwk_thumbprint]).not_to be_nil
    end

    it "populates the cache" do
      loader.fetch(url)
      expect(loader.cached?(url)).to be(true)
    end

    it "sends no If-None-Match header on the first request" do
      loader.fetch(url)
      expect(loader).to have_received(:perform_request).with(anything, nil, anything, anything)
    end
  end

  describe "cache behaviour" do
    it "returns the cached set without hitting HTTP within the TTL" do
      stub_http(ok(body: jwks_json))
      first = loader.fetch(url, cache_ttl: 300)
      second = loader.fetch(url, cache_ttl: 300)
      expect(loader).to have_received(:perform_request).once
      expect(second).to equal(first)
    end

    it "re-fetches after the TTL expires, forwarding the stored ETag" do
      stub_http(ok(body: jwks_json, headers: { "ETag" => '"v1"' }))
      loader.fetch(url, cache_ttl: 0)
      loader.fetch(url, cache_ttl: 0)

      expect(loader).to have_received(:perform_request).with(anything, '"v1"', anything, anything)
    end

    it "reuses the cached JWKSet on a 304 Not Modified response" do
      stub_http(ok(body: jwks_json, headers: { "ETag" => '"v1"' }))
      first = loader.fetch(url, cache_ttl: 0)

      stub_http(not_modified)
      second = loader.fetch(url, cache_ttl: 0)

      expect(second).to equal(first)
    end

    it "#clear drops all cached entries" do
      stub_http(ok(body: jwks_json))
      loader.fetch(url)
      loader.clear
      expect(loader.cached?(url)).to be(false)
    end
  end

  describe "URL validation" do
    it "rejects non-HTTP schemes" do
      expect { loader.fetch("ftp://issuer.example/jwks.json") }
        .to raise_error(JWT::PQ::JWKSFetchError, /Invalid URL/)
    end

    it "rejects plain http:// by default" do
      expect { loader.fetch("http://issuer.example/jwks.json") }
        .to raise_error(JWT::PQ::JWKSFetchError, /non-HTTPS/)
    end

    it "allows plain http:// when allow_http: true" do
      stub_http(ok(body: jwks_json))
      expect { loader.fetch("http://issuer.example/jwks.json", allow_http: true) }
        .not_to raise_error
    end

    it "rejects a URL with no host" do
      expect { loader.fetch("https:/issuer.example/jwks.json") }
        .to raise_error(JWT::PQ::JWKSFetchError, /no host/)
    end

    it "rejects a syntactically invalid URL" do
      expect { loader.fetch("not a url") }
        .to raise_error(JWT::PQ::JWKSFetchError, /Invalid URL/)
    end
  end

  describe "response handling" do
    it "refuses to follow redirects" do
      stub_http(redirect(location: "https://elsewhere.example/jwks.json"))
      expect { loader.fetch(url) }
        .to raise_error(JWT::PQ::JWKSFetchError, /Refusing to follow redirect/)
    end

    it "raises on non-2xx responses" do
      stub_http(server_error)
      expect { loader.fetch(url) }
        .to raise_error(JWT::PQ::JWKSFetchError, /HTTP 500/)
    end

    it "surfaces malformed JWKS bodies as KeyError" do
      stub_http(ok(body: '{"keys":"nope"}'))
      expect { loader.fetch(url) }
        .to raise_error(JWT::PQ::KeyError)
    end

    it "tolerates mixed classical+PQ JWKS by default (skips unknown kty)" do
      mixed = JSON.generate(
        keys: [
          { kty: "RSA", kid: "rsa-1", n: "...", e: "AQAB" },
          JWT::PQ::JWK.new(key).export
        ]
      )
      stub_http(ok(body: mixed))

      set = loader.fetch(url)
      expect(set.size).to eq(1)
      expect(set[key.jwk_thumbprint]).not_to be_nil
    end

    it "imports members as public keys, ignoring any priv, without signing with it" do
      private_member = JWT::PQ::JWK.new(key).export.merge(priv: Base64.urlsafe_encode64(key.private_key, padding: false))
      stub_http(ok(body: JSON.generate(keys: [private_member])))
      allow(JWT::PQ::Key).to receive(:new).and_call_original

      set = loader.fetch(url)

      expect(set[key.jwk_thumbprint]).not_to be_private
      expect(JWT::PQ::Key).not_to have_received(:new).with(hash_including(:private_key))
    end

    it "forwards strict: to JWKSet.import so unknown kty raises" do
      mixed = JSON.generate(
        keys: [{ kty: "RSA", kid: "rsa-1", n: "...", e: "AQAB" }, JWT::PQ::JWK.new(key).export]
      )
      stub_http(ok(body: mixed))

      expect { loader.fetch(url, strict: true) }
        .to raise_error(JWT::PQ::KeyError, /kty/)
    end
  end

  describe "body size enforcement" do
    it "rejects a response whose Content-Length exceeds the cap" do
      stub_http(ok(body: jwks_json, headers: { "Content-Length" => "10000000" }))
      expect { loader.fetch(url, max_body_bytes: 1024) }
        .to raise_error(JWT::PQ::JWKSFetchError, /Content-Length/)
    end

    it "rejects an oversized body even without Content-Length" do
      stub_http(ok(body: "x" * 2048))
      expect { loader.fetch(url, max_body_bytes: 1024) }
        .to raise_error(JWT::PQ::JWKSFetchError, /body too large/)
    end

    it "enforces the cap during streaming read when Content-Length is absent" do
      # Server without Content-Length delivers the body in chunks. The
      # cap must trip on the boundary chunk, before the full body is
      # buffered in memory. A post-read check would let all chunks be
      # allocated; this spec verifies the in-stream check fires and the
      # iterator never reaches chunks past the cap.
      response = build_response(Net::HTTPOK, "200", "OK")
      yielded = []

      response.define_singleton_method(:read_body) do |&block|
        4.times do |i|
          yielded << i
          block.call("x" * 400)
        end
      end
      allow(loader).to receive(:perform_request).and_yield(response)

      expect { loader.fetch(url, max_body_bytes: 1024) }
        .to raise_error(JWT::PQ::JWKSFetchError, /exceeded 1024 bytes during streaming read/)

      # Chunks 0, 1, 2 are consumed (800+400 > 1024 trips on chunk 2).
      # Chunk 3 must never be yielded.
      expect(yielded).to eq([0, 1, 2])
    end
  end

  describe "network errors" do
    it "wraps Net::OpenTimeout in JWKSFetchError" do
      allow(loader).to receive(:perform_request).and_raise(Net::OpenTimeout.new("connect timed out"))
      expect { loader.fetch(url) }
        .to raise_error(JWT::PQ::JWKSFetchError, /Timeout/)
    end

    it "wraps Net::ReadTimeout in JWKSFetchError" do
      allow(loader).to receive(:perform_request).and_raise(Net::ReadTimeout.new("read timed out"))
      expect { loader.fetch(url) }
        .to raise_error(JWT::PQ::JWKSFetchError, /Timeout/)
    end

    it "wraps SocketError in JWKSFetchError" do
      allow(loader).to receive(:perform_request).and_raise(SocketError.new("DNS failure"))
      expect { loader.fetch(url) }
        .to raise_error(JWT::PQ::JWKSFetchError, /Network error/)
    end

    it "wraps Errno::ECONNREFUSED in JWKSFetchError" do
      allow(loader).to receive(:perform_request).and_raise(Errno::ECONNREFUSED)
      expect { loader.fetch(url) }
        .to raise_error(JWT::PQ::JWKSFetchError, /Network error/)
    end

    it "wraps OpenSSL::SSL::SSLError in JWKSFetchError" do
      allow(loader).to receive(:perform_request).and_raise(OpenSSL::SSL::SSLError.new("bad cert"))
      expect { loader.fetch(url) }
        .to raise_error(JWT::PQ::JWKSFetchError, /Network error/)
    end
  end

  describe "strict and lenient callers" do
    let(:mixed_json) do
      JSON.generate(keys: [JWT::PQ::JWK.new(key).export, { kty: "RSA", n: "AQAB", e: "AQAB" }])
    end

    before { stub_http(ok(body: mixed_json)) }

    it "does not serve a leniently imported set to a strict caller inside the TTL" do
      loader.fetch(url, cache_ttl: 300)

      expect { loader.fetch(url, cache_ttl: 300, strict: true) }
        .to raise_error(JWT::PQ::KeyError)
    end

    it "caches each mode separately" do
      lenient = loader.fetch(url, cache_ttl: 300)
      stub_http(ok(body: jwks_json))
      strict = loader.fetch(url, cache_ttl: 300, strict: true)

      expect(loader.fetch(url, cache_ttl: 300)).to equal(lenient)
      expect(loader.fetch(url, cache_ttl: 300, strict: true)).to equal(strict)
      expect(loader).to have_received(:perform_request).twice
    end
  end

  describe "stale_if_error" do
    let(:clock) { { now: 1_000 } }

    before do
      allow(loader).to receive(:now) { clock[:now] }
      stub_http(ok(body: jwks_json, headers: { "ETag" => '"v1"' }))
    end

    def prime_cache(**)
      loader.fetch(url, cache_ttl: 300, **)
    end

    def advance(seconds)
      clock[:now] += seconds
    end

    it "serves the cached set when a refresh fails inside the stale window" do
      first = prime_cache(stale_if_error: 3600)
      advance(301)
      stub_http(server_error)

      expect(loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)).to equal(first)
    end

    it "serves the cached set on a network error" do
      first = prime_cache(stale_if_error: 3600)
      advance(301)
      allow(loader).to receive(:perform_request).and_raise(Net::ReadTimeout)

      expect(loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)).to equal(first)
    end

    it "serves the cached set when the refreshed body is not a valid JWKS" do
      first = prime_cache(stale_if_error: 3600)
      advance(301)
      stub_http(ok(body: "<html>bad gateway</html>"))

      expect(loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)).to equal(first)
    end

    it "raises once the entry is older than cache_ttl + stale_if_error" do
      prime_cache(stale_if_error: 3600)
      advance(300 + 3600)
      stub_http(server_error)

      expect { loader.fetch(url, cache_ttl: 300, stale_if_error: 3600) }
        .to raise_error(JWT::PQ::JWKSFetchError, /HTTP 500/)
    end

    it "raises when there is no cached entry" do
      stub_http(server_error)

      expect { loader.fetch(url, stale_if_error: 3600) }
        .to raise_error(JWT::PQ::JWKSFetchError)
    end

    it "is off by default: a failed refresh raises" do
      prime_cache
      advance(301)
      stub_http(server_error)

      expect { loader.fetch(url, cache_ttl: 300) }
        .to raise_error(JWT::PQ::JWKSFetchError)
    end

    it "does not serve a cached http:// set to a caller that did not allow http" do
      http_url = "http://issuer.example/jwks.json"
      loader.fetch(http_url, allow_http: true, cache_ttl: 300, stale_if_error: 3600)
      advance(301)
      stub_http(server_error)

      expect { loader.fetch(http_url, cache_ttl: 300, stale_if_error: 3600) }
        .to raise_error(JWT::PQ::JWKSFetchError, /non-HTTPS/)
    end

    it "rejects a negative stale_if_error" do
      expect { loader.fetch(url, stale_if_error: -1) }
        .to raise_error(ArgumentError, /stale_if_error/)
    end

    it "rejects a nil stale_if_error with ArgumentError" do
      expect { loader.fetch(url, stale_if_error: nil) }
        .to raise_error(ArgumentError, /stale_if_error/)
    end

    [Errno::ECONNRESET, Errno::ETIMEDOUT, Errno::EPIPE, EOFError, Net::HTTPBadResponse,
     Zlib::DataError, OpenSSL::SSL::SSLError, Resolv::ResolvTimeout].each do |error_class|
      it "serves the cached set when the connection fails with #{error_class}" do
        first = prime_cache(stale_if_error: 3600)
        advance(301)
        allow(loader).to receive(:perform_request).and_raise(error_class)

        expect(loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)).to equal(first)
      end
    end

    it "serves the cached set when strict: rejects the refreshed document" do
      first = prime_cache(stale_if_error: 3600, strict: true)
      advance(301)
      mixed = JSON.generate(keys: [JWT::PQ::JWK.new(key).export, { kty: "RSA", n: "AQAB", e: "AQAB" }])
      stub_http(ok(body: mixed))
      errors = []

      result = loader.fetch(url, cache_ttl: 300, stale_if_error: 3600, strict: true, on_stale: ->(e, _) { errors << e })

      expect(result).to equal(first)
      expect(errors.first).to be_a(JWT::PQ::KeyError)
    end

    it "still returns the stale set when on_stale raises, and warns about it" do
      first = prime_cache(stale_if_error: 3600)
      advance(301)
      stub_http(server_error)
      result = nil

      expect do
        result = loader.fetch(url, cache_ttl: 300, stale_if_error: 3600, on_stale: ->(*) { raise "metrics down" })
      end.to output(/on_stale callback raised RuntimeError: metrics down/).to_stderr

      expect(result).to equal(first)
    end

    it "warns when on_stale takes the wrong number of arguments" do
      prime_cache(stale_if_error: 3600)
      advance(301)
      stub_http(server_error)

      expect { loader.fetch(url, cache_ttl: 300, stale_if_error: 3600, on_stale: ->(error) { error }) }
        .to output(/on_stale callback raised ArgumentError/).to_stderr
    end

    it "rejects an on_stale that is not callable" do
      expect { loader.fetch(url, stale_if_error: 3600, on_stale: :log) }
        .to raise_error(ArgumentError, /on_stale/)
    end

    it "rejects a NaN stale_if_error" do
      expect { loader.fetch(url, stale_if_error: Float::NAN) }
        .to raise_error(ArgumentError, /stale_if_error/)
    end

    it "pauses after a refresh that returned an unusable body, too" do
      first = prime_cache(stale_if_error: 3600)
      advance(301)
      stub_http(ok(body: "<html>bad gateway</html>"))
      loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)
      advance(described_class::STALE_RETRY_INTERVAL - 1)

      expect(loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)).to equal(first)
      # Prime plus one failed refresh; the second stale read made no request.
      expect(loader).to have_received(:perform_request).twice
    end

    it "counts the pause from the failure, not from the start of a slow request" do
      first = prime_cache(stale_if_error: 3600)
      advance(301)
      allow(loader).to receive(:perform_request) do
        advance(20) # the request hangs for 20 seconds before failing
        raise Net::ReadTimeout
      end
      loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)
      advance(described_class::STALE_RETRY_INTERVAL - 1)

      expect(loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)).to equal(first)
      expect(loader).to have_received(:perform_request).twice
    end

    it "does not serve another caller's set once it is past this caller's stale window" do
      prime_cache(stale_if_error: 10)
      advance(301)
      allow(loader).to receive(:perform_request) do
        # Another caller refreshes, then this request hangs past the window.
        allow(loader).to receive(:perform_request).and_yield(ok(body: jwks_json))
        loader.fetch(url, cache_ttl: 300)
        advance(400)
        raise Net::ReadTimeout
      end

      expect { loader.fetch(url, cache_ttl: 300, stale_if_error: 10) }
        .to raise_error(JWT::PQ::JWKSFetchError)
    end

    it "reports another caller's set through on_stale when it is already expired for this caller" do
      calls = []
      prime_cache(stale_if_error: 3600)
      advance(301)
      allow(loader).to receive(:perform_request) do
        allow(loader).to receive(:perform_request).and_yield(ok(body: jwks_json))
        loader.fetch(url, cache_ttl: 300)
        advance(350)
        raise Net::ReadTimeout
      end

      loader.fetch(url, cache_ttl: 300, stale_if_error: 3600, on_stale: ->(_error, age) { calls << age })

      expect(calls).to eq([350])
    end

    it "accepts a Rational stale_if_error" do
      first = prime_cache(stale_if_error: 3600r)
      advance(301)
      stub_http(server_error)

      expect(loader.fetch(url, cache_ttl: 300, stale_if_error: 3600r)).to equal(first)
    end

    it "does not hand another caller's newer set to a caller that did not opt in" do
      prime_cache
      advance(301)
      rotated_json = JWT::PQ::JWKSet.new([JWT::PQ::Key.generate(:ml_dsa_44)]).to_json
      allow(loader).to receive(:perform_request) do
        allow(loader).to receive(:perform_request).and_yield(ok(body: rotated_json))
        loader.fetch(url, cache_ttl: 300)
        raise Net::ReadTimeout
      end

      expect { loader.fetch(url, cache_ttl: 300) }.to raise_error(JWT::PQ::JWKSFetchError)
    end

    it "does not serve a set that was cleared while the refresh was in flight" do
      prime_cache(stale_if_error: 3600)
      advance(301)
      allow(loader).to receive(:perform_request) do
        loader.clear
        raise Net::ReadTimeout
      end

      expect { loader.fetch(url, cache_ttl: 300, stale_if_error: 3600) }
        .to raise_error(JWT::PQ::JWKSFetchError)
    end

    it "retries after the interval when an earlier attempt never finished" do
      first = prime_cache(stale_if_error: 3600)
      advance(301)
      stub_http(server_error)
      loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)
      advance(described_class::STALE_RETRY_INTERVAL)
      # A retry whose thread no longer exists, as in a worker forked mid-request.
      loader.send(:lookup, [url, false], 300, 3900)

      expect(loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)).to equal(first)
      advance(described_class::STALE_RETRY_INTERVAL)
      loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)

      # Prime, the first failure, and one retry once the interval was over.
      expect(loader).to have_received(:perform_request).exactly(3).times
    end

    it "gives a strict caller its own previous set, not one another caller imported leniently" do
      first = prime_cache(stale_if_error: 3600, strict: true)
      advance(301)
      mixed = JSON.generate(keys: [JWT::PQ::JWK.new(JWT::PQ::Key.generate(:ml_dsa_44)).export,
                                   { kty: "RSA", n: "AQAB", e: "AQAB" }])
      errors = []
      allow(loader).to receive(:perform_request) do |*_args, &block|
        # A lenient caller stores the same document while this request is open.
        allow(loader).to receive(:perform_request).and_yield(ok(body: mixed))
        loader.fetch(url, cache_ttl: 300)
        block.call(ok(body: mixed))
      end

      result = loader.fetch(url, cache_ttl: 300, stale_if_error: 3600, strict: true, on_stale: ->(e, _) { errors << e })

      expect(result).to equal(first)
      expect(errors.first).to be_a(JWT::PQ::KeyError)
    end

    it "fetches the document in full when the cache was cleared during a 304 revalidation" do
      first = prime_cache
      advance(301)
      allow(loader).to receive(:perform_request) do |*_args, &block|
        loader.clear
        allow(loader).to receive(:perform_request).and_yield(ok(body: jwks_json))
        block.call(not_modified)
      end

      result = loader.fetch(url, cache_ttl: 300)

      expect(result).not_to equal(first)
      expect(loader).to have_received(:perform_request).with(anything, nil, anything, anything).at_least(:once)
    end

    it "honours a fractional stale_if_error" do
      first = prime_cache(stale_if_error: 0.5)
      advance(300)
      stub_http(server_error)

      # 300 s old: expired, but inside the 300.5 s limit.
      expect(loader.fetch(url, cache_ttl: 300, stale_if_error: 0.5)).to equal(first)

      advance(1)
      expect { loader.fetch(url, cache_ttl: 300, stale_if_error: 0.5) }
        .to raise_error(JWT::PQ::JWKSFetchError)
    end

    it "does not turn a caller's own Timeout::Error into a stale hit" do
      prime_cache(stale_if_error: 3600)
      advance(301)
      allow(loader).to receive(:perform_request).and_raise(Timeout::Error)

      expect { loader.fetch(url, cache_ttl: 300, stale_if_error: 3600) }
        .to raise_error(Timeout::Error)
    end

    it "keeps the retry pause when a retry is interrupted during an outage" do
      first = prime_cache(stale_if_error: 3600)
      advance(301)
      stub_http(server_error)
      loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)
      advance(described_class::STALE_RETRY_INTERVAL)

      # The retry is cut off by the caller's own deadline.
      allow(loader).to receive(:perform_request).and_raise(Timeout::Error)
      expect { loader.fetch(url, cache_ttl: 300, stale_if_error: 3600) }.to raise_error(Timeout::Error)

      # It still counted as this interval's attempt: the next caller gets the stale set.
      expect(loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)).to equal(first)
      expect(loader).to have_received(:perform_request).exactly(3).times
    end

    it "treats strict: nil and strict: false as the same cache entry" do
      first = loader.fetch(url, cache_ttl: 300, strict: nil)

      expect(loader.fetch(url, cache_ttl: 300, strict: false)).to equal(first)
      expect(loader).to have_received(:perform_request).once
    end

    it "is not affected by the caller mutating its URL string afterwards" do
      mutable = +"https://issuer.example/.well-known/jwks.json"
      first = loader.fetch(mutable, cache_ttl: 300)
      mutable.replace("https://other.example/jwks.json")

      expect(loader.fetch(url, cache_ttl: 300)).to equal(first)
      expect(loader.cached?("https://other.example/jwks.json")).to be(false)
    end

    it "rejects a nil cache_ttl with ArgumentError" do
      expect { loader.fetch(url, cache_ttl: nil) }
        .to raise_error(ArgumentError, /cache_ttl/)
    end

    it "still accepts an infinite cache_ttl and a negative one" do
      first = loader.fetch(url, cache_ttl: Float::INFINITY)
      advance(1_000_000)

      expect(loader.fetch(url, cache_ttl: Float::INFINITY)).to equal(first)
      expect(loader.fetch(url, cache_ttl: -1)).to be_a(JWT::PQ::JWKSet)
      # Prime, then the forced refresh; the infinite TTL made no request.
      expect(loader).to have_received(:perform_request).twice
    end

    it "keeps the retry pause when an interrupted caller had not opted in" do
      first = prime_cache(stale_if_error: 3600)
      advance(301)
      stub_http(server_error)
      loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)

      # A caller without a stale window is cut off by its own deadline.
      allow(loader).to receive(:perform_request).and_raise(Timeout::Error)
      expect { loader.fetch(url, cache_ttl: 300) }.to raise_error(Timeout::Error)

      # The pause from the earlier failure still holds: no third request.
      expect(loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)).to equal(first)
      expect(loader).to have_received(:perform_request).exactly(3).times
    end

    it "reports a 304 to an unconditional request as a fetch error" do
      loader.clear
      stub_http(not_modified)

      expect { loader.fetch("https://fresh.example/jwks.json") }
        .to raise_error(JWT::PQ::JWKSFetchError, /Unexpected 304/)
    end

    it "lets the next caller refresh once an in-flight refresh has finished" do
      prime_cache(stale_if_error: 3600)
      advance(301)
      loader.fetch(url, cache_ttl: 0, stale_if_error: 3600)
      loader.fetch(url, cache_ttl: 0, stale_if_error: 3600)

      # Prime plus two revalidations: a successful refresh leaves no pause behind.
      expect(loader).to have_received(:perform_request).exactly(3).times
    end

    it "lets only one caller retry while a retry is in flight during an outage" do
      first = prime_cache(stale_if_error: 3600)
      advance(301)
      stub_http(server_error)
      loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)
      advance(described_class::STALE_RETRY_INTERVAL)
      during_retry = nil
      allow(loader).to receive(:perform_request) do
        # A second caller arrives while the retry is still open.
        during_retry = loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)
        raise Net::ReadTimeout
      end

      loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)

      expect(during_retry).to equal(first)
      # Prime, the first failure, and one retry; the nested caller made no request.
      expect(loader).to have_received(:perform_request).exactly(3).times
    end

    it "does not serve the expired set while a refresh is in flight on a healthy endpoint" do
      first = prime_cache(stale_if_error: 3600)
      advance(301)
      rotated = JWT::PQ::Key.generate(:ml_dsa_44)
      rotated_json = JWT::PQ::JWKSet.new([rotated]).to_json
      concurrent = nil
      allow(loader).to receive(:perform_request) do |*_args, &block|
        # A second caller arrives while this request is open, and refreshes too.
        allow(loader).to receive(:perform_request).and_yield(ok(body: rotated_json))
        concurrent = loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)
        block.call(ok(body: rotated_json))
      end

      loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)

      expect(concurrent).not_to equal(first)
      expect(concurrent[rotated.jwk_thumbprint]).not_to be_nil
    end

    it "does not accept a 304 for an entry that was cached without an ETag" do
      stub_http(ok(body: jwks_json))
      loader.fetch("https://noetag.example/jwks.json", cache_ttl: 300)
      advance(301)
      stub_http(not_modified)

      expect { loader.fetch("https://noetag.example/jwks.json", cache_ttl: 300) }
        .to raise_error(JWT::PQ::JWKSFetchError, /Unexpected 304/)
    end

    it "lets a local resource error surface as itself" do
      prime_cache(stale_if_error: 3600)
      advance(301)
      allow(loader).to receive(:perform_request).and_raise(Errno::EMFILE)

      expect { loader.fetch(url, cache_ttl: 300, stale_if_error: 3600) }
        .to raise_error(Errno::EMFILE)
    end

    it "lets a local jwt-pq error raised while importing the refreshed set surface" do
      prime_cache(stale_if_error: 3600)
      advance(301)
      allow(JWT::PQ::JWKSet).to receive(:import).and_raise(JWT::PQ::LiboqsError, "boom")

      expect { loader.fetch(url, cache_ttl: 300, stale_if_error: 3600) }
        .to raise_error(JWT::PQ::LiboqsError)
    end

    it "serves the cached set when the connection is closed mid-response" do
      first = prime_cache(stale_if_error: 3600)
      advance(301)
      allow(loader).to receive(:perform_request).and_raise(IOError, "closed stream")

      expect(loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)).to equal(first)
    end

    it "does not swallow the caller's own Timeout.timeout deadline while on_stale is running" do
      prime_cache(stale_if_error: 3600)
      advance(301)
      stub_http(server_error)

      expect do
        Timeout.timeout(0.05) do
          loader.fetch(url, cache_ttl: 300, stale_if_error: 3600, on_stale: ->(*) { sleep 5 })
        end
      end.to raise_error(Timeout::Error)
    end

    # The documented cost of never letting a callback failure fail the
    # fetch: a deadline that reaches the callback as a StandardError is
    # indistinguishable from the callback's own timeout, and is dropped.
    it "drops a caller deadline with an explicit exception class that fires inside on_stale" do
      first = prime_cache(stale_if_error: 3600)
      advance(301)
      stub_http(server_error)
      result = nil

      expect do
        # The refresh is stubbed and returns at once, so the deadline can
        # only fire inside the sleeping callback.
        Timeout.timeout(0.5, Timeout::Error) do
          result = loader.fetch(url, cache_ttl: 300, stale_if_error: 3600, on_stale: ->(*) { sleep 5 })
        end
      end.to output(/on_stale callback raised Timeout::Error/).to_stderr

      expect(result).to equal(first)
    end

    it "still returns the stale set when on_stale fails with a timeout class of its own" do
      first = prime_cache(stale_if_error: 3600)
      advance(301)
      stub_http(server_error)
      pool_timeout = Class.new(Timeout::Error)
      result = nil

      expect do
        result = loader.fetch(url, cache_ttl: 300, stale_if_error: 3600, on_stale: ->(*) { raise pool_timeout })
      end.to output(/on_stale callback raised/).to_stderr

      expect(result).to equal(first)
    end

    it "still returns the stale set when on_stale raises and $stderr cannot be written to" do
      first = prime_cache(stale_if_error: 3600)
      advance(301)
      stub_http(server_error)
      allow($stderr).to receive(:puts).and_raise(IOError, "closed stream")

      result = loader.fetch(url, cache_ttl: 300, stale_if_error: 3600, on_stale: ->(*) { raise "metrics down" })

      expect(result).to equal(first)
    end

    it "does not let a negative cache_ttl shorten the stale window" do
      first = loader.fetch(url, cache_ttl: -100, stale_if_error: 60)
      advance(30)
      stub_http(server_error)

      expect(loader.fetch(url, cache_ttl: -100, stale_if_error: 60)).to equal(first)
    end

    it "reports a resolver timeout as a timeout" do
      allow(loader).to receive(:perform_request).and_raise(Resolv::ResolvTimeout)

      expect { loader.fetch("https://dns.example/jwks.json") }
        .to raise_error(JWT::PQ::JWKSFetchError, /Timeout fetching JWKS/)
    end

    it "lets a local OpenSSL error that is not a TLS failure surface as itself" do
      prime_cache(stale_if_error: 3600)
      advance(301)
      allow(loader).to receive(:perform_request).and_raise(OpenSSL::X509::StoreError)

      expect { loader.fetch(url, cache_ttl: 300, stale_if_error: 3600) }
        .to raise_error(OpenSSL::X509::StoreError)
    end

    it "uses another caller's fresh replacement after a 304 instead of fetching again" do
      prime_cache
      advance(301)
      rotated = JWT::PQ::Key.generate(:ml_dsa_44)
      rotated_json = JWT::PQ::JWKSet.new([rotated]).to_json
      requests = 0
      allow(loader).to receive(:perform_request) do |*_args, &block|
        requests += 1
        allow(loader).to receive(:perform_request) do |*_a, &inner|
          requests += 1
          inner.call(ok(body: rotated_json, headers: { "ETag" => '"v2"' }))
        end
        loader.fetch(url, cache_ttl: 300)
        block.call(not_modified)
      end

      result = loader.fetch(url, cache_ttl: 300)

      expect(result[rotated.jwk_thumbprint]).not_to be_nil
      expect(requests).to eq(2)
    end

    it "still returns the stale set when on_stale hits a network timeout of its own" do
      first = prime_cache(stale_if_error: 3600)
      advance(301)
      stub_http(server_error)
      result = nil

      expect do
        result = loader.fetch(url, cache_ttl: 300, stale_if_error: 3600, on_stale: ->(*) { raise Net::ReadTimeout })
      end.to output(/on_stale callback raised Net::ReadTimeout/).to_stderr

      expect(result).to equal(first)
    end

    it "refetches in full when another caller's replacement has itself expired during a 304 revalidation" do
      prime_cache
      advance(301)
      rotated = JWT::PQ::Key.generate(:ml_dsa_44)
      rotated_json = JWT::PQ::JWKSet.new([rotated]).to_json
      etags = []
      allow(loader).to receive(:perform_request) do |_uri, etag, *_rest, &block|
        etags << etag
        # Another caller stores a new entry, which then ages past the TTL
        # while this conditional request is still open.
        allow(loader).to receive(:perform_request) do |_u, inner_etag, *_r, &inner|
          etags << inner_etag
          inner.call(ok(body: rotated_json, headers: { "ETag" => '"v2"' }))
        end
        loader.fetch(url, cache_ttl: 300)
        advance(400)
        block.call(not_modified)
      end

      result = loader.fetch(url, cache_ttl: 300)

      # The last request was unconditional, and its result is what was returned.
      expect(etags).to eq(['"v1"', '"v1"', nil])
      expect(result[rotated.jwk_thumbprint]).not_to be_nil
    end

    it "does not mark a set another caller has just fetched as failing" do
      prime_cache(stale_if_error: 3600)
      advance(301)
      rotated_json = JWT::PQ::JWKSet.new([JWT::PQ::Key.generate(:ml_dsa_44)]).to_json
      allow(loader).to receive(:perform_request) do
        # Another caller refreshes successfully while this request hangs.
        allow(loader).to receive(:perform_request).and_yield(ok(body: rotated_json))
        loader.fetch(url, cache_ttl: 0, stale_if_error: 3600)
        advance(5)
        raise Net::ReadTimeout
      end
      loader.fetch(url, cache_ttl: 0, stale_if_error: 3600)

      # The endpoint is healthy, so the next caller revalidates instead of being held back:
      # prime, the hanging request, the other caller's refresh, and this one.
      loader.fetch(url, cache_ttl: 0, stale_if_error: 3600)
      expect(loader).to have_received(:perform_request).exactly(4).times
    end

    it "does not mark a set another caller has just revalidated with a 304 as failing" do
      first = prime_cache(stale_if_error: 3600)
      advance(301)
      allow(loader).to receive(:perform_request) do
        # Another caller revalidates successfully while this request hangs.
        allow(loader).to receive(:perform_request).and_yield(not_modified)
        loader.fetch(url, cache_ttl: 0, stale_if_error: 3600)
        advance(5)
        raise Net::ReadTimeout
      end
      expect(loader.fetch(url, cache_ttl: 0, stale_if_error: 3600)).to equal(first)

      # The endpoint is healthy, so the next caller revalidates instead of being held back:
      # prime, the hanging request, the other caller's 304, and this one.
      loader.fetch(url, cache_ttl: 0, stale_if_error: 3600)
      expect(loader).to have_received(:perform_request).exactly(4).times
    end

    it "does not download the document again when two callers both get a 304 for it" do
      first = prime_cache
      advance(301)
      etags = []
      allow(loader).to receive(:perform_request) do |_uri, etag, *_rest, &block|
        etags << etag
        # A second caller revalidates the same entry while this request is open.
        allow(loader).to receive(:perform_request) do |_u, inner_etag, *_r, &inner|
          etags << inner_etag
          inner.call(not_modified)
        end
        loader.fetch(url, cache_ttl: 0)
        block.call(not_modified)
      end

      expect(loader.fetch(url, cache_ttl: 0)).to equal(first)
      # Two conditional requests, and no unconditional one after them.
      expect(etags).to eq(['"v1"', '"v1"'])
    end

    it "reports a kernel-level connect timeout as a timeout" do
      allow(loader).to receive(:perform_request).and_raise(Errno::ETIMEDOUT)

      expect { loader.fetch("https://slow.example/jwks.json") }
        .to raise_error(JWT::PQ::JWKSFetchError, /Timeout fetching JWKS/)
    end

    it "rejects a NaN cache_ttl" do
      expect { loader.fetch(url, cache_ttl: Float::NAN) }
        .to raise_error(ArgumentError, /cache_ttl/)
    end

    it "returns the newer set if another caller refreshed while this refresh was failing" do
      prime_cache(stale_if_error: 3600)
      advance(301)
      rotated = JWT::PQ::Key.generate(:ml_dsa_44)
      rotated_json = JWT::PQ::JWKSet.new([rotated]).to_json
      calls = []
      allow(loader).to receive(:perform_request) do
        # Another caller, with no stale window, refreshes successfully first.
        allow(loader).to receive(:perform_request).and_yield(ok(body: rotated_json))
        loader.fetch(url, cache_ttl: 300)
        raise Net::ReadTimeout
      end

      result = loader.fetch(url, cache_ttl: 300, stale_if_error: 3600, on_stale: ->(*args) { calls << args })

      expect(result[rotated.jwk_thumbprint]).not_to be_nil
      expect(calls).to be_empty
    end

    it "does not retry the endpoint for a short period after a failed refresh" do
      prime_cache(stale_if_error: 3600)
      advance(301)
      stub_http(server_error)
      loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)
      advance(described_class::STALE_RETRY_INTERVAL - 1)
      loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)

      # One request primed the cache and one refresh failed; the second
      # stale read did not touch the network.
      expect(loader).to have_received(:perform_request).twice
    end

    it "retries after the back-off and picks up a recovered endpoint" do
      prime_cache(stale_if_error: 3600)
      advance(301)
      stub_http(server_error)
      loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)

      advance(described_class::STALE_RETRY_INTERVAL)
      other = JWT::PQ::Key.generate(:ml_dsa_44)
      stub_http(ok(body: JWT::PQ::JWKSet.new([other]).to_json))
      refreshed = loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)

      expect(refreshed[other.jwk_thumbprint]).not_to be_nil
    end

    it "does not hold back a caller that passes no stale window during the back-off" do
      prime_cache(stale_if_error: 3600)
      advance(301)
      stub_http(server_error)
      loader.fetch(url, cache_ttl: 300, stale_if_error: 3600)

      expect { loader.fetch(url, cache_ttl: 300) }
        .to raise_error(JWT::PQ::JWKSFetchError)
    end

    it "reports each failed refresh to on_stale with the error and the entry's age" do
      calls = []
      prime_cache(stale_if_error: 3600)
      advance(301)
      stub_http(server_error)
      loader.fetch(url, cache_ttl: 300, stale_if_error: 3600, on_stale: ->(error, age) { calls << [error, age] })

      expect(calls.size).to eq(1)
      expect(calls.first.first).to be_a(JWT::PQ::JWKSFetchError)
      expect(calls.first.last).to eq(301)
    end

    it "does not call on_stale when the refresh succeeds" do
      calls = []
      prime_cache(stale_if_error: 3600)
      advance(301)
      loader.fetch(url, cache_ttl: 300, stale_if_error: 3600, on_stale: ->(*args) { calls << args })

      expect(calls).to be_empty
    end
  end

  describe ".default" do
    after { described_class.reset_default! }

    it "returns a process-global singleton" do
      expect(described_class.default).to equal(described_class.default)
    end

    it "reset_default! clears the singleton" do
      first = described_class.default
      described_class.reset_default!
      expect(described_class.default).not_to equal(first)
    end
  end

  describe "JWT::PQ::JWKSet.fetch" do
    after { described_class.reset_default! }

    it "delegates to the default loader" do
      allow(described_class.default).to receive(:fetch).with(url, cache_ttl: 60).and_return(:ok)
      expect(JWT::PQ::JWKSet.fetch(url, cache_ttl: 60)).to eq(:ok)
      expect(described_class.default).to have_received(:fetch).with(url, cache_ttl: 60)
    end
  end
end
