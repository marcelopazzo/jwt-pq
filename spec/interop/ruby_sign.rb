#!/usr/bin/env ruby
# frozen_string_literal: true

# For each ML-DSA parameter set: generate a keypair with jwt-pq, sign a
# fixed message, and write raw pk/msg/sig bytes to disk for Python to verify.

require "jwt/pq"
require "fileutils"
require_relative "common"

out_dir = ARGV[0] || "interop_out"
FileUtils.mkdir_p(out_dir)

message = "jwt-pq cross-interop test message"

INTEROP_PARAMETER_SETS.each do |name, algorithm|
  key = JWT::PQ::Key.generate(algorithm)
  signature = key.sign(message)

  File.binwrite(File.join(out_dir, "#{name}.pk.bin"), key.public_key)
  File.binwrite(File.join(out_dir, "#{name}.msg.bin"), message)
  File.binwrite(File.join(out_dir, "#{name}.sig.bin"), signature)

  puts "Ruby signed #{message.bytesize}-byte message with #{name}"
  puts "  pk:  #{key.public_key.bytesize} bytes"
  puts "  sig: #{signature.bytesize} bytes"

  interop_fail("#{name}: self-verify failed") unless key.verify(message, signature)
end

puts "Ruby self-verify: OK (#{out_dir}/)"
