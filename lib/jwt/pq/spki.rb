# frozen_string_literal: true

require "openssl"

module JWT
  module PQ
    # @api private
    #
    # Strict DER reader and writer for SubjectPublicKeyInfo (RFC 5280)
    # holding an ML-DSA public key (RFC 9881 §4):
    #
    #   SubjectPublicKeyInfo ::= SEQUENCE {
    #     algorithm         SEQUENCE { algorithm OBJECT IDENTIFIER },
    #     subjectPublicKey  BIT STRING }
    #
    # The reader accepts any well-formed SPKI so the caller can report an
    # unknown algorithm by its OID. The caller matches the OID by its
    # content bytes (PKCS8::OIDS), so only the canonical encoding of an
    # ML-DSA OID is accepted; an ML-DSA AlgorithmIdentifier must not carry
    # parameters.
    module SPKI
      BIT_STRING = 0x03
      OBJECT_IDENTIFIER = 0x06

      # What an SPKI document holds: the algorithm OID's content bytes and
      # its dotted form, whether the AlgorithmIdentifier has parameters,
      # and the public key bytes.
      Info = Struct.new(:oid_bytes, :oid, :parameters, :key, keyword_init: true)

      module_function

      # @return [String] DER bytes.
      def build(algorithm, public_key)
        PKCS8.tlv(PKCS8::SEQUENCE,
                  PKCS8.algorithm_identifier(algorithm) + PKCS8.tlv(BIT_STRING, "\x00".b + public_key))
      end

      # @return [Info]
      # @raise [KeyError] for anything that is not a well-formed SPKI.
      def parse(der)
        reader = PKCS8::Reader.new(der.b, context: "SPKI")
        spki = reader.read(PKCS8::SEQUENCE)
        raise KeyError, "Trailing data after SPKI document" unless reader.done?

        alg_id = spki.read(PKCS8::SEQUENCE)
        oid_bytes = alg_id.read(OBJECT_IDENTIFIER).copy
        oid = dotted(oid_bytes)
        parameters = !alg_id.done?
        bits = spki.read(BIT_STRING)
        raise KeyError, "Unexpected data in SPKI document" unless spki.done?
        raise KeyError, "SPKI public key BIT STRING has unused bits" unless bits.size >= 1 && bits.byte(0).zero?

        Info.new(oid_bytes: oid_bytes, oid: oid, parameters: parameters, key: bits.copy(1))
      end

      def dotted(oid)
        raise KeyError, "malformed OID" if oid.empty?

        OpenSSL::ASN1.decode(PKCS8.tlv(OBJECT_IDENTIFIER, oid)).oid
      rescue OpenSSL::ASN1::ASN1Error
        raise KeyError, "malformed OID"
      end
    end
  end
end
