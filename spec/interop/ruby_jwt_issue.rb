#!/usr/bin/env ruby
# frozen_string_literal: true

# For each ML-DSA parameter set: generate a key with jwt-pq, export the
# public JWK, and issue a compact JWT with JWT.encode. Writes one
# <alg>.jwt.json per parameter set for the Node `jose` verifier, with
# the private JWK (RFC 9964 seed `priv`) for jose to import.

require "jwt/pq"
require "fileutils"
require "json"
require_relative "common"

out_dir = ARGV[0] || "interop_out"
FileUtils.mkdir_p(out_dir)

INTEROP_PARAMETER_SETS.each do |name, algorithm|
  key = JWT::PQ::Key.generate(algorithm)
  jwk = JWT::PQ::JWK.new(key).export
  claims = { "iss" => "jwt-pq", "sub" => "interop-#{name}", "exp" => Time.now.to_i + 600 }
  token = JWT.encode(claims, key, key.algorithm, { kid: key.jwk_thumbprint })

  begin
    public_key = JWT::PQ::JWK.import(jwk)
    JWT.decode(token, public_key, true, algorithms: [public_key.algorithm])
  rescue JWT::DecodeError => e
    interop_fail("#{name}: self-verify failed: #{e.class}: #{e.message}")
  end

  File.write(File.join(out_dir, "#{name}.jwt.json"), JSON.pretty_generate(
                                                       alg: name, jwk: jwk, thumbprint: key.jwk_thumbprint,
                                                       privateJwk: JWT::PQ::JWK.new(key).export(include_private: true),
                                                       claims: claims, token: token
                                                     ))

  puts "Ruby issued a #{name} token: #{token.bytesize} bytes, kid=#{key.jwk_thumbprint}"
end

puts "Ruby self-verify: OK (#{out_dir}/)"
