#!/usr/bin/env ruby
# frozen_string_literal: true

# For each ML-DSA parameter set: verify a signature produced by
# dilithium-py (Python) using jwt-pq.

require "jwt/pq"
require_relative "common"

in_dir = ARGV[0] || "interop_out"

INTEROP_PARAMETER_SETS.each do |name, algorithm|
  pk  = File.binread(File.join(in_dir, "#{name}.pk.bin"))
  msg = File.binread(File.join(in_dir, "#{name}.msg.bin"))
  sig = File.binread(File.join(in_dir, "#{name}.sig.bin"))

  puts "Ruby verifying Python-produced #{name} signature"
  puts "  pk:  #{pk.bytesize} bytes"
  puts "  msg: #{msg.bytesize} bytes"
  puts "  sig: #{sig.bytesize} bytes"

  key = JWT::PQ::Key.from_public_key(algorithm, pk)
  interop_fail("#{name}: jwt-pq rejected the signature") unless key.verify(msg, sig)
  interop_fail("#{name}: jwt-pq accepted a signature over a different message") if key.verify("#{msg}!", sig)
end

puts "PASS: Ruby verified Python signatures"
