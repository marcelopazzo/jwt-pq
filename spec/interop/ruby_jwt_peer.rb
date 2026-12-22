# frozen_string_literal: true

# The other side of spec/jwt/pq/ruby_jwt_interop_spec.rb: an application that
# uses ruby-jwt's own ML-DSA (3.5.0 and later) and has never loaded jwt-pq.
# It must run in its own process, because requiring jwt-pq takes over the
# ML-DSA-* names and the AKP key type.
#
#   ruby ruby_jwt_peer.rb issue ALG   writes keys, a thumbprint and a token
#   ruby ruby_jwt_peer.rb verify ALG  reads jwt-pq's, writes what ruby-jwt made of them
#
# Both sides speak JSON, over stdin and stdout.

require "json"
require "jwt"

# Not `defined?(JWT::PQ)`: Bundler loads jwt-pq's version.rb with the gemspec.
abort "ML-DSA is not ruby-jwt's own here" unless JWT::JWA.resolve("ML-DSA-65").instance_of?(JWT::JWA::MlDsa)

module RubyJwtPeer
  PAYLOAD = { "iss" => "ruby-jwt" }.freeze

  module_function

  def issue(alg)
    key = OpenSSL::PKey.generate_key(alg)
    jwk = JWT::JWK.new(key, { kid: "ruby-jwt-#{alg}" })
    {
      token: JWT.encode(PAYLOAD, key, alg, { kid: jwk.kid }),
      public_jwk: jwk.export, private_jwk: jwk.export(include_private: true),
      public_pem: key.public_to_pem, private_pem: key.private_to_pem,
      thumbprint: thumbprint(jwk)
    }
  end

  def verify(alg, material)
    jwks = { "keys" => [material["public_jwk"]] }
    public_key = OpenSSL::PKey.read(material["public_pem"])
    {
      with_jwks: outcome { decode(material["token"], nil, alg, jwks: jwks) },
      with_pem: outcome { decode(material["token"], public_key, alg) },
      tampered: outcome { decode(material["tampered"], public_key, alg) },
      other_key: outcome { decode(material["token"], OpenSSL::PKey.read(material["other_pem"]), alg) },
      thumbprint: thumbprint(JWT::JWK.import(material["public_jwk"]))
    }.merge(sign_with(alg, material))
  end

  # Tokens signed with the private keys jwt-pq exported, when it could.
  def sign_with(alg, material)
    return {} unless material["private_jwk"]

    {
      signed_with_jwk: JWT.encode(PAYLOAD, JWT::JWK.import(material["private_jwk"]).signing_key, alg),
      signed_with_pem: JWT.encode(PAYLOAD, OpenSSL::PKey.read(material["private_pem"]), alg)
    }
  end

  def decode(token, key, alg, **)
    JWT.decode(token, key, true, algorithms: [alg], **).first
  end

  def outcome
    yield
  rescue JWT::DecodeError => e
    e.class.name
  end

  def thumbprint(jwk)
    JWT::JWK::Thumbprint.new(jwk).to_s
  end
end

command, alg = ARGV
result = case command
         when "issue" then RubyJwtPeer.issue(alg)
         when "verify" then RubyJwtPeer.verify(alg, JSON.parse($stdin.read))
         else abort "unknown command #{command.inspect}"
         end
puts JSON.generate(result)
