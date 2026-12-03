#!/usr/bin/env ruby
# frozen_string_literal: true

# For each ML-DSA parameter set: generate a keypair with jwt-pq, export
# it as a JWK (RFC 9964 / kty=AKP), sign a fixed message, and write
# jwk.json + msg + sig for Python to verify after parsing the JWK.

require "jwt/pq"
require "fileutils"
require "json"
require_relative "common"

out_dir = ARGV[0] || "interop_out"
FileUtils.mkdir_p(out_dir)

message = "jwt-pq cross-interop JWK test message"

INTEROP_PARAMETER_SETS.each do |name, algorithm|
  key = JWT::PQ::Key.generate(algorithm)
  signature = key.sign(message)
  jwk = JWT::PQ::JWK.new(key).export

  File.write(File.join(out_dir, "#{name}.jwk.json"), JSON.pretty_generate(jwk))
  File.binwrite(File.join(out_dir, "#{name}.jwk_msg.bin"), message)
  File.binwrite(File.join(out_dir, "#{name}.jwk_sig.bin"), signature)

  puts "Ruby exported #{name} JWK and signed #{message.bytesize}-byte message"
  puts "  jwk kty=#{jwk[:kty]} alg=#{jwk[:alg]} pub=#{jwk[:pub].bytesize} chars kid=#{jwk[:kid]}"
  puts "  sig: #{signature.bytesize} bytes"

  interop_fail("#{name}: self-verify failed") unless key.verify(message, signature)
end

puts "Ruby self-verify: OK (#{out_dir}/)"
