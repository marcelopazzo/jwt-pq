#!/usr/bin/env ruby
# frozen_string_literal: true

# For each composite algorithm of draft-ietf-jose-pq-composite-sigs-07:
# generate a key with jwt-pq, export the public and private JWKs, and
# issue a compact JWT with JWT.encode. Writes one <alg>.composite.json
# per algorithm for the Go verifier (go/main.go, jwx-go/compsig).

require "jwt/pq"
require "fileutils"
require "json"
require_relative "common"

out_dir = ARGV[0] || "interop_out"
FileUtils.mkdir_p(out_dir)

INTEROP_COMPOSITE_ALGORITHMS.each do |name|
  key = JWT::PQ::CompositeKey.generate(name)
  jwk = JWT::PQ::JWK.new(key).export
  claims = { "iss" => "jwt-pq", "sub" => "interop-#{name}", "exp" => Time.now.to_i + 600 }
  token = JWT.encode(claims, key, name, { kid: key.jwk_thumbprint })

  begin
    JWT.decode(token, JWT::PQ::JWK.import(jwk), true, algorithms: [name])
  rescue JWT::DecodeError => e
    interop_fail("#{name}: self-verify failed: #{e.class}: #{e.message}")
  end

  File.write(File.join(out_dir, "#{name}.composite.json"), JSON.pretty_generate(
                                                             alg: name, jwk: jwk, thumbprint: key.jwk_thumbprint,
                                                             privateJwk: JWT::PQ::JWK.new(key).export(include_private: true),
                                                             claims: claims, token: token
                                                           ))

  puts "Ruby issued a #{name} token: #{token.bytesize} bytes, kid=#{key.jwk_thumbprint}"
end

puts "Ruby self-verify: OK (#{out_dir}/)"
