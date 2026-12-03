#!/usr/bin/env ruby
# frozen_string_literal: true

# For each ML-DSA parameter set: import the public JWK that the Node
# `jose` library exported and verify the JWT it issued, using
# JWT::PQ::JWK.import and JWT.decode. Also checks that a tampered token
# and a key of another parameter set are rejected, and that both sides
# compute the same RFC 7638 thumbprint.

require "jwt/pq"
require "base64"
require "json"
require_relative "common"

in_dir = ARGV[0] || "interop_out"

cases = INTEROP_PARAMETER_SETS.keys.to_h do |name|
  [name, JSON.parse(File.read(File.join(in_dir, "#{name}.jwt.json")))]
end

# Swap the payload for another one, keeping the header and signature.
def tamper(token)
  header, _payload, signature = token.split(".")
  forged = Base64.urlsafe_encode64(JSON.generate("sub" => "attacker", "exp" => Time.now.to_i + 600), padding: false)
  [header, forged, signature].join(".")
end

# True only if the token got as far as the signature check and failed it.
def signature_rejected?(token, key, algorithm)
  JWT.decode(token, key, true, algorithms: [algorithm])
  false
rescue JWT::VerificationError
  true
end

# True if a token is refused when offered a key of another parameter
# set, with the token's own `alg` allowed.
def wrong_key_rejected?(token, key, algorithm)
  JWT.decode(token, key, true, algorithms: [algorithm])
  false
rescue JWT::DecodeError
  true
end

cases.each do |name, data|
  jwk = data.fetch("jwk")
  interop_fail("#{name}: JWK has kty=#{jwk["kty"]} alg=#{jwk["alg"]}") unless jwk["kty"] == "AKP" && jwk["alg"] == name
  interop_fail("#{name}: public JWK carries a priv member") if jwk.key?("priv")

  key = JWT::PQ::JWK.import(jwk)
  interop_fail("#{name}: imported key reports #{key.algorithm}") unless key.algorithm == name
  interop_fail("#{name}: imported key has a private part") if key.private?

  payload, header = JWT.decode(data.fetch("token"), key, true, algorithms: [key.algorithm])
  puts "Ruby verified a Node-issued #{name} token: #{data["token"].bytesize} bytes, kid=#{header["kid"]}"

  interop_fail("#{name}: header alg is #{header["alg"]}") unless header["alg"] == name
  interop_fail("#{name}: claims differ: #{payload.inspect}") unless payload == data.fetch("claims")
  interop_fail("#{name}: token was not issued by jose (iss=#{payload["iss"]})") unless payload["iss"] == "jose"

  unless key.jwk_thumbprint == data.fetch("thumbprint")
    interop_fail("#{name}: thumbprint #{key.jwk_thumbprint} differs from jose's #{data["thumbprint"]}")
  end
  interop_fail("#{name}: kid header is not the thumbprint") unless header["kid"] == key.jwk_thumbprint

  interop_fail("#{name}: tampered token was accepted") unless signature_rejected?(tamper(data["token"]), key, name)

  cases.each do |other_name, other|
    next if other_name == name

    other_key = JWT::PQ::JWK.import(other.fetch("jwk"))
    unless wrong_key_rejected?(data["token"], other_key, name)
      interop_fail("#{name}: token was accepted with a #{other_name} key")
    end
  end
end

puts "PASS: Ruby verified Node tokens, rejected tampered tokens and wrong keys, thumbprints agree"
