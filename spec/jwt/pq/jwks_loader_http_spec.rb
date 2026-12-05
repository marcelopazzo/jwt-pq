# frozen_string_literal: true

require "json"
require "socket"
require "zlib"

# A minimal HTTP/1.1 server on an ephemeral loopback port, for running
# the loader's real Net::HTTP path. Each connection is handled on its
# own thread: the handler for the request path (see #route) writes the
# raw response to the socket, and the connection is closed afterwards.
# Every request is recorded with its path and headers (names
# downcased). #stop releases handlers waiting in #hang, closes every
# socket and joins every thread.
class LoopbackHTTPServer
  Request = Struct.new(:verb, :path, :headers)

  attr_reader :port

  def initialize
    @server = TCPServer.new("127.0.0.1", 0)
    @port = @server.addr[1]
    @routes = {}
    @requests = []
    @mutex = Mutex.new
    @threads = []
    @clients = []
    @release_r, @release_w = IO.pipe
    @acceptor = Thread.new { accept_loop }
  end

  def url(path) = "http://127.0.0.1:#{port}#{path}"

  # Serve `path` with the block, called as `block.call(request, socket)`.
  def route(path, &block)
    @mutex.synchronize { @routes[path] = block }
  end

  def requests = @mutex.synchronize { @requests.dup }

  # Block a handler until #stop (or `limit` seconds), without answering.
  def hang(limit = 5)
    @release_r.wait_readable(limit)
  end

  # The raw bytes of a response. Content-Length is added unless
  # `headers` has it or `length: false`.
  def self.response(code, reason, body = "", headers = {}, length: true)
    headers = { "Connection" => "close" }.merge(headers)
    headers["Content-Length"] = body.bytesize.to_s if length && !headers.key?("Content-Length")
    head = headers.map { |name, value| "#{name}: #{value}\r\n" }.join
    "HTTP/1.1 #{code} #{reason}\r\n#{head}\r\n".b + body.b
  end

  def stop
    @release_w.close
    @server.close
    @acceptor.join(2)
    @mutex.synchronize { @clients.each { |c| c.close unless c.closed? } }
    (@threads + [@acceptor]).each { |t| t.join(2) || t.kill }
    @release_r.close
  end

  private

  def accept_loop
    loop do
      client = @server.accept
      @mutex.synchronize do
        @clients << client
        @threads << Thread.new { handle(client) }
      end
    end
  rescue IOError, Errno::EBADF
    nil
  end

  def handle(client)
    request = read_request(client)
    return unless request

    handler = @mutex.synchronize do
      @requests << request
      @routes.fetch(request.path) { ->(_req, io) { io.write(LoopbackHTTPServer.response(404, "Not Found")) } }
    end
    handler.call(request, client)
  rescue IOError, SystemCallError
    nil # the client went away (cap exceeded, timeout) or #stop closed the socket
  ensure
    client.close unless client.closed?
  end

  def read_request(client)
    line = client.gets("\r\n") or return nil
    verb, target, = line.split(" ", 3)
    headers = {}
    while (header = client.gets("\r\n")) && header != "\r\n"
      name, value = header.split(":", 2)
      headers[name.strip.downcase] = value.to_s.strip
    end
    Request.new(verb, target, headers)
  end
end

RSpec.describe "JWT::PQ::JWKSet::Loader over HTTP" do
  let(:server) { LoopbackHTTPServer.new }
  let(:url) { server.url("/jwks.json") }
  let(:key) { JWT::PQ::Key.generate(:ml_dsa_44) }
  let(:document) { JSON.generate({ keys: [akp(key)] }) }

  def akp(pq_key)
    JWT::PQ::JWK.new(pq_key).export.transform_keys(&:to_s)
  end

  def ok(body, headers = {})
    LoopbackHTTPServer.response(200, "OK", body, { "Content-Type" => "application/jwk-set+json" }.merge(headers))
  end

  def serve(raw = nil, &block)
    server.route("/jwks.json", &block || ->(_req, io) { io.write(raw) })
  end

  def fetch(**options)
    JWT::PQ::JWKSet.fetch(url, allow_http: true, timeout: 2, open_timeout: 2, **options)
  end

  def kids(set) = set.keys.map(&:jwk_thumbprint)

  before { JWT::PQ::JWKSet::Loader.reset_default! }

  after do
    server.stop
    JWT::PQ::JWKSet::Loader.reset_default!
  end

  describe "a 200 response" do
    it "returns the set and sends the JWKS Accept header" do
      serve(ok(document))

      set = fetch
      expect(set).to be_a(JWT::PQ::JWKSet)
      expect(kids(set)).to eq([key.jwk_thumbprint])
      expect(server.requests.map { |r| [r.verb, r.path] }).to eq([%w[GET /jwks.json]])
      expect(server.requests.first.headers).to include("accept" => "application/jwk-set+json, application/json")
      expect(server.requests.first.headers).not_to have_key("if-none-match")
    end

    it "is fetched through Loader#fetch too" do
      serve(ok(document))

      set = JWT::PQ::JWKSet::Loader.new.fetch(url, allow_http: true)
      expect(kids(set)).to eq([key.jwk_thumbprint])
    end
  end

  describe "ETag revalidation" do
    it "sends If-None-Match after expiry and keeps the set on a 304" do
      serve do |req, io|
        if req.headers["if-none-match"] == %("v1")
          io.write(LoopbackHTTPServer.response(304, "Not Modified", "", { "ETag" => %("v1") }, length: false))
        else
          io.write(ok(document, "ETag" => %("v1")))
        end
      end

      first = fetch(cache_ttl: 0)
      second = fetch(cache_ttl: 0)
      expect(second).to equal(first)
      expect(server.requests.map { |r| r.headers["if-none-match"] }).to eq([nil, %("v1")])
    end
  end

  describe "a redirect" do
    it "raises and does not request the target" do
      server.route("/target") { |_req, io| io.write(ok(document)) }
      serve(LoopbackHTTPServer.response(302, "Found", "", { "Location" => server.url("/target") }))

      expect { fetch }.to raise_error(JWT::PQ::JWKSFetchError, %r{Refusing to follow redirect to .*/target})
      expect(server.requests.map(&:path)).to eq(["/jwks.json"])
    end
  end

  describe "max_body_bytes" do
    # A valid JWKS padded with JSON whitespace, so that only the cap
    # stands between it and a successful import.
    let(:padded) { document + (" " * 100_000) }

    it "raises when a body without Content-Length streams past the cap" do
      serve do |_req, io|
        io.write(LoopbackHTTPServer.response(200, "OK", "", {}, length: false))
        (0...padded.bytesize).step(8192) { |at| io.write(padded.byteslice(at, 8192)) }
      end

      expect { fetch(max_body_bytes: 20_000) }
        .to raise_error(JWT::PQ::JWKSFetchError, /exceeded 20000 bytes during streaming read/)
    end

    it "accepts the same streamed body under a larger cap" do
      serve do |_req, io|
        io.write(LoopbackHTTPServer.response(200, "OK", "", {}, length: false))
        (0...padded.bytesize).step(8192) { |at| io.write(padded.byteslice(at, 8192)) }
      end

      expect(kids(fetch(max_body_bytes: 200_000))).to eq([key.jwk_thumbprint])
    end

    it "raises when Content-Length is over the cap" do
      serve(ok(padded))

      expect { fetch(max_body_bytes: 20_000) }
        .to raise_error(JWT::PQ::JWKSFetchError, /Content-Length #{padded.bytesize} > 20000/)
    end

    it "applies to the decompressed bytes of a gzip response" do
      compressed = Zlib.gzip(padded)
      expect(compressed.bytesize).to be < 20_000
      serve(ok(compressed, "Content-Encoding" => "gzip"))

      expect { fetch(max_body_bytes: 20_000) }
        .to raise_error(JWT::PQ::JWKSFetchError, /exceeded 20000 bytes during streaming read/)
      expect(server.requests.first.headers["accept-encoding"]).to include("gzip")
    end

    it "accepts a small gzip-encoded JWKS" do
      serve(ok(Zlib.gzip(document), "Content-Encoding" => "gzip"))

      expect(kids(fetch)).to eq([key.jwk_thumbprint])
    end
  end

  describe "an error status" do
    it "raises naming a 404" do
      expect { fetch }.to raise_error(JWT::PQ::JWKSFetchError, "HTTP 404 Not Found")
    end

    it "raises naming a 500" do
      serve(LoopbackHTTPServer.response(500, "Internal Server Error", "oops"))

      expect { fetch }.to raise_error(JWT::PQ::JWKSFetchError, "HTTP 500 Internal Server Error")
    end
  end

  describe "network failures" do
    it "raises when the connection is refused" do
      closed = TCPServer.new("127.0.0.1", 0)
      port = closed.addr[1]
      closed.close

      expect { JWT::PQ::JWKSet.fetch("http://127.0.0.1:#{port}/jwks.json", allow_http: true) }
        .to raise_error(JWT::PQ::JWKSFetchError, /Network error fetching JWKS/)
    end

    it "raises on a read timeout without retrying the request" do
      serve { |_req, _io| server.hang }

      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      expect { fetch(timeout: 0.2) }.to raise_error(JWT::PQ::JWKSFetchError, /Timeout fetching JWKS/)
      expect(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).to be < 1.5
      expect(server.requests.size).to eq(1)
    end

    it "raises on a corrupt gzip body" do
      serve(ok("this is not gzip data", "Content-Encoding" => "gzip"))

      expect { fetch }.to raise_error(JWT::PQ::JWKSFetchError, /Network error fetching JWKS/)
    end

    it "raises on a response that is not HTTP" do
      serve("SSH-2.0-OpenSSH_9.9\r\n")

      expect { fetch }.to raise_error(JWT::PQ::JWKSFetchError, /Network error fetching JWKS/)
    end
  end

  describe "JWKSet.loader with JWT.decode" do
    let(:rotated) { JWT::PQ::Key.generate(:ml_dsa_44) }
    let(:published) { { keys: [akp(key)], version: 1 } }
    let(:clock) { { now: 1_000 } }
    let(:jwks) { JWT::PQ::JWKSet.loader(url, allow_http: true, cache_ttl: 300, min_refresh_interval: 10) }

    def token(pq_key) = JWT.encode({ "sub" => "user" }, pq_key, pq_key.algorithm, { kid: pq_key.jwk_thumbprint })

    def decode(token) = JWT.decode(token, nil, true, algorithms: %w[ML-DSA-44], jwks: jwks)

    before do
      allow(JWT::PQ::JWKSet::Loader.default).to receive(:now) { clock[:now] }
      serve do |req, io|
        etag = %("v#{published[:version]}")
        if req.headers["if-none-match"] == etag
          io.write(LoopbackHTTPServer.response(304, "Not Modified", "", { "ETag" => etag }, length: false))
        else
          io.write(ok(JSON.generate({ keys: published[:keys] }), "ETag" => etag))
        end
      end
    end

    it "verifies a token whose key is served" do
      payload, header = decode(token(key))
      expect(payload).to eq("sub" => "user")
      expect(header["kid"]).to eq(key.jwk_thumbprint)
      expect(server.requests.size).to eq(1)
    end

    it "picks up a key published later once min_refresh_interval allows a forced refresh" do
      decode(token(key))
      published[:keys] = [akp(key), akp(rotated)]
      published[:version] = 2

      expect { decode(token(rotated)) }.to raise_error(JWT::DecodeError, /Could not find public key/)
      expect(server.requests.size).to eq(1)

      clock[:now] += 10
      expect(decode(token(rotated)).first).to eq("sub" => "user")
      expect(server.requests.map { |r| r.headers["if-none-match"] }).to eq([nil, %("v1")])
    end
  end
end
