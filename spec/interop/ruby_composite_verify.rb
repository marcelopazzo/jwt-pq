#!/usr/bin/env ruby
# frozen_string_literal: true

# For each composite algorithm of draft-ietf-jose-pq-composite-sigs-07:
# import the public JWK that jwx-go/compsig exported and verify the JWT
# it issued, using JWT::PQ::JWK.import and JWT.decode. Also checks that a
# tampered token and a key of another algorithm are rejected, and that
# both sides compute the same RFC 7638 thumbprint. Finally imports
# compsig's private JWK, checks that jwt-pq derives the same key and
# writes back the same `priv`, and signs a token with it that the public
# JWK verifies.

require "jwt/pq"
require "json"
require_relative "common"

in_dir = ARGV[0] || "interop_out"

cases = INTEROP_COMPOSITE_ALGORITHMS.to_h do |name|
  [name, JSON.parse(File.read(File.join(in_dir, "#{name}.composite.json")))]
end

# Swap the payload for another one, keeping the header and signature.
def tamper(token)
  header, _payload, signature = token.split(".")
  forged = JWT::Base64.url_encode(JSON.generate("sub" => "attacker", "exp" => Time.now.to_i + 600))
  [header, forged, signature].join(".")
end

# True only if the token got as far as the signature check and failed
# it. Any other error (an expired token, a refused `alg`, a malformed
# token) propagates, so a negative case cannot pass for the wrong reason.
def signature_rejected?(token, key, algorithm)
  JWT.decode(token, key, true, algorithms: [algorithm])
  false
rescue JWT::VerificationError
  true
end

cases.each do |name, data|
  jwk = data.fetch("jwk")
  interop_fail("#{name}: JWK has kty=#{jwk["kty"]} alg=#{jwk["alg"]}") unless jwk["kty"] == "AKP" && jwk["alg"] == name
  interop_fail("#{name}: public JWK carries a priv member") if jwk.key?("priv")

  key = JWT::PQ::JWK.import(jwk)
  interop_fail("#{name}: imported a #{key.class}") unless key.is_a?(JWT::PQ::CompositeKey)
  interop_fail("#{name}: imported key reports #{key.algorithm}") unless key.algorithm == name
  interop_fail("#{name}: imported key has a private part") if key.private?

  payload, header = JWT.decode(data.fetch("token"), key, true, algorithms: [name])
  puts "Ruby verified a Go-issued #{name} token: #{data["token"].bytesize} bytes, kid=#{header["kid"]}"

  interop_fail("#{name}: header alg is #{header["alg"]}") unless header["alg"] == name
  interop_fail("#{name}: claims differ: #{payload.inspect}") unless payload == data.fetch("claims")
  interop_fail("#{name}: token was not issued by compsig (iss=#{payload["iss"]})") unless payload["iss"] == "compsig"

  unless key.jwk_thumbprint == data.fetch("thumbprint")
    interop_fail("#{name}: thumbprint #{key.jwk_thumbprint} differs from compsig's #{data["thumbprint"]}")
  end
  interop_fail("#{name}: kid header is not the thumbprint") unless header["kid"] == key.jwk_thumbprint

  interop_fail("#{name}: tampered token was accepted") unless signature_rejected?(tamper(data["token"]), key, name)

  cases.each do |other_name, other|
    next if other_name == name

    other_key = JWT::PQ::JWK.import(other.fetch("jwk"))
    # A key of another algorithm, with the token's own `alg` allowed.
    unless signature_rejected?(data["token"], other_key, name)
      interop_fail("#{name}: token was accepted with a #{other_name} key")
    end
  end

  private_jwk = data.fetch("privateJwk")
  private_key = JWT::PQ::JWK.import(private_jwk)
  unless private_key.private? && private_key.public_key == key.public_key
    interop_fail("#{name}: compsig's private JWK did not import as the same key")
  end
  reexported = JWT::PQ::JWK.new(private_key).export(include_private: true)
  interop_fail("#{name}: jwt-pq re-exported a different priv") unless reexported[:priv] == private_jwk["priv"]

  own_token = JWT.encode({ "sub" => "from-compsig-key" }, private_key, name)
  JWT.decode(own_token, key, true, algorithms: [name])
  puts "Ruby imported compsig's #{name} private JWK and signed with it"
end

puts "PASS: Ruby verified Go tokens, rejected tampered tokens and wrong keys, thumbprints agree, private JWKs import"
