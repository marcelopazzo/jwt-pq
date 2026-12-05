# frozen_string_literal: true

require "openssl"

module JWT
  module PQ
    # @api private
    #
    # Minimal strict DER reader and writer for ML-DSA PKCS#8 documents
    # (RFC 5958 OneAsymmetricKey) and the RFC 9881 private-key CHOICE
    # inside them.
    #
    #   OneAsymmetricKey ::= SEQUENCE {
    #     version                   INTEGER (0 | 1),
    #     privateKeyAlgorithm       SEQUENCE { algorithm OBJECT IDENTIFIER },
    #     privateKey                OCTET STRING,
    #     attributes            [0] IMPLICIT Attributes OPTIONAL,
    #     publicKey             [1] IMPLICIT BIT STRING OPTIONAL }
    #
    #   ML-DSA-xx-PrivateKey ::= CHOICE {
    #     seed        [0] IMPLICIT OCTET STRING (SIZE (32)),
    #     expandedKey     OCTET STRING,
    #     both            SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING } }
    #
    # jwt-pq before 0.8.0 wrote these documents through pqc_asn1, which
    # wrote `publicKey` without the BIT STRING unused-bits byte (OpenSSL
    # rejects that). Documents written that way are still read: their
    # `privateKey` is the bare expanded key, and their `publicKey` is the
    # bare public key.
    module PKCS8 # rubocop:disable Metrics/ModuleLength
      # OID content bytes for id-ml-dsa-44/65/87 (2.16.840.1.101.3.4.3.17-19).
      OIDS = {
        "ML-DSA-44" => "\x60\x86\x48\x01\x65\x03\x04\x03\x11".b,
        "ML-DSA-65" => "\x60\x86\x48\x01\x65\x03\x04\x03\x12".b,
        "ML-DSA-87" => "\x60\x86\x48\x01\x65\x03\x04\x03\x13".b
      }.freeze

      SEED_TAG = 0x80
      PEM_BEGIN = "-----BEGIN PRIVATE KEY-----"
      PEM_END = "-----END PRIVATE KEY-----"
      OCTET_STRING = 0x04
      SEQUENCE = 0x30

      # What a PKCS#8 document holds, as fresh binary Strings the caller
      # owns. `public_key` is nil when the document does not carry one.
      Contents = Struct.new(:algorithm, :seed, :expanded_key, :public_key, :legacy, keyword_init: true)

      module_function

      # Build a PKCS#8 DER document. Writes version 1 with the public key
      # when `public_key` is given, version 0 without it otherwise.
      #
      # @return [String] DER bytes; the caller wipes them.
      def build(algorithm, seed: nil, expanded_key: nil, public_key: nil)
        choice = seed ? tlv(SEED_TAG, seed) : tlv(OCTET_STRING, expanded_key)
        wrapped = tlv(OCTET_STRING, choice)
        version = public_key ? "\x01".b : "\x00".b
        # Sized up front: growing a String that already holds key material
        # would free its old buffer without zeroing it.
        body = String.new(capacity: wrapped.bytesize + public_key.to_s.bytesize + 64, encoding: Encoding::BINARY)
        body << tlv(0x02, version) << algorithm_identifier(algorithm) << wrapped
        body << tlv(0x81, "\x00".b + public_key) if public_key
        tlv(SEQUENCE, body)
      ensure
        wipe(choice)
        wipe(wrapped)
        wipe(body)
      end

      def algorithm_identifier(algorithm)
        tlv(SEQUENCE, tlv(0x06, OIDS.fetch(algorithm)))
      end

      # Decode the base64 body of a `PRIVATE KEY` PEM into a mutable
      # String the caller wipes.
      def decode_pem(pem)
        body = pem_body(pem.b)
        raise KeyError, "Invalid private key PEM: no complete PRIVATE KEY block" unless body

        base64 = body.delete(" \t\r\n")
        base64.unpack1("m0")
      rescue ArgumentError
        raise KeyError, "Invalid private key PEM: invalid base64"
      ensure
        wipe(body)
        wipe(base64)
      end

      # The text between the first BEGIN marker and the END marker after
      # it, found with String#index, which is linear in the input on any
      # regex engine. (CodeQL flags the lazy regex this replaces as
      # polynomial on many BEGIN markers without an END; Ruby 3.2+ memoizes
      # it, but indexes make that moot.)
      def pem_body(pem)
        start = pem.index(PEM_BEGIN) or return nil
        from = start + PEM_BEGIN.bytesize
        finish = pem.index(PEM_END, from) or return nil
        pem.byteslice(from, finish - from)
      end

      # Parse a PKCS#8 DER document holding an ML-DSA private key.
      #
      # @return [Contents]
      # @raise [KeyError] for anything that is not a well-formed ML-DSA
      #   PKCS#8 document in one of the accepted forms.
      #
      # Elements are read as windows over `der`, and only leaf values are
      # copied out: a byteslice that reaches the end of `der` would make
      # Ruby share its buffer, and the caller's wipe of `der` would then
      # zero a copy instead.
      def parse(der)
        reader = Reader.new(der)
        doc = reader.read(SEQUENCE)
        raise KeyError, "Trailing data after PKCS#8 document" unless reader.done?

        read_version(doc)
        algorithm = read_algorithm(doc)
        private_key, public_key = read_key_fields(doc)
        legacy = private_key.size == MlDsa::ALGORITHMS.fetch(algorithm)[:secret_key]
        public_bytes = read_public_key(algorithm, public_key, legacy: legacy) if public_key

        contents = legacy ? legacy_contents(algorithm, private_key) : read_private_key(algorithm, private_key)
        contents.public_key = public_bytes
        contents
      end

      # privateKey, then the optional attributes (ignored) and publicKey.
      def read_key_fields(doc)
        private_key = doc.read(OCTET_STRING)
        doc.read(0xA0) if doc.peek == 0xA0
        public_key = doc.read(0x81) if doc.peek == 0x81
        raise KeyError, "Unexpected data in PKCS#8 document" unless doc.done?

        [private_key, public_key]
      end

      # RFC 5958 asks writers for version 1 (v2) exactly when the public
      # key is present. Like OpenSSL, the reader accepts either version.
      def read_version(doc)
        version = doc.read(0x02)
        raise KeyError, "Unsupported PKCS#8 version" unless version.size == 1 && version.byte(0) <= 1

        version.byte(0)
      end

      def read_algorithm(doc)
        alg_id = doc.read(SEQUENCE)
        oid = alg_id.read(0x06).copy
        algorithm = OIDS.key(oid) || raise(KeyError, "Unknown OID in PEM: #{dotted(oid)}")
        raise KeyError, "ML-DSA AlgorithmIdentifier must not have parameters" unless alg_id.done?

        algorithm
      end

      # The pre-0.8.0 jwt-pq format: the bare expanded key.
      def legacy_contents(algorithm, private_key)
        Contents.new(algorithm: algorithm, expanded_key: private_key.copy, legacy: true)
      end

      # The RFC 9881 CHOICE. Everything is checked before any key material
      # is copied, so a malformed document leaves no copies behind.
      def read_private_key(algorithm, private_key)
        sk_size = MlDsa::ALGORITHMS.fetch(algorithm)[:secret_key]
        seed, expanded =
          case private_key.peek
          when SEED_TAG then [private_key.read(SEED_TAG), nil]
          when OCTET_STRING then [nil, private_key.read(OCTET_STRING)]
          when SEQUENCE then read_both(private_key.read(SEQUENCE))
          else raise KeyError, "Unrecognized ML-DSA private key encoding in PKCS#8"
          end
        raise KeyError, "Trailing data after ML-DSA private key" unless private_key.done?

        check_sizes!(algorithm, seed, expanded, sk_size)
        Contents.new(algorithm: algorithm, seed: seed&.copy, expanded_key: expanded&.copy, legacy: false)
      end

      def read_both(both)
        seed = both.read(OCTET_STRING)
        expanded = both.read(OCTET_STRING)
        raise KeyError, "Trailing data in ML-DSA private key" unless both.done?

        [seed, expanded]
      end

      def check_sizes!(algorithm, seed, expanded, sk_size)
        raise KeyError, "Invalid ML-DSA seed size in PKCS#8: #{seed.size}" if seed && seed.size != MlDsa::SEED_SIZE
        return unless expanded && expanded.size != sk_size

        raise KeyError, "Invalid #{algorithm} private key size in PKCS#8: #{expanded.size}"
      end

      # RFC 5958 BIT STRING content starts with the unused-bits byte (0).
      # jwt-pq before 0.8.0 wrote the bare key instead.
      def read_public_key(algorithm, public_key, legacy:)
        pk_size = MlDsa::ALGORITHMS.fetch(algorithm)[:public_key]
        return public_key.copy if legacy && public_key.size == pk_size
        return public_key.copy(1) if public_key.size == pk_size + 1 && public_key.byte(0).zero?

        raise KeyError, "Invalid #{algorithm} public key in PKCS#8"
      end

      def tlv(tag, value)
        len = value.bytesize
        header =
          if len < 0x80 then [tag, len].pack("CC")
          elsif len < 0x100 then [tag, 0x81, len].pack("CCC")
          else [tag, 0x82, len].pack("CCn")
          end
        header << value
      end

      def dotted(oid)
        OpenSSL::ASN1.decode(tlv(0x06, oid)).oid
      rescue OpenSSL::ASN1::ASN1Error
        oid.unpack1("H*")
      end

      def wipe(string)
        return if string.nil? || string.frozen?

        string.bytesize.times { |i| string.setbyte(i, 0) }
      end

      # Strict DER TLV reader over a window of one buffer: definite,
      # minimally encoded lengths up to 0xFFFF, which covers every ML-DSA
      # document. It never slices the buffer; {#copy} copies a window out.
      class Reader
        # `context` names the document in error messages.
        def initialize(bytes, from = 0, to = bytes.bytesize, context: "PKCS#8")
          @bytes = bytes
          @from = from
          @to = to
          @pos = from
          @context = context
        end

        def size
          @to - @from
        end

        def done?
          @pos == @to
        end

        def peek
          @bytes.getbyte(@pos) if @pos < @to
        end

        def byte(index)
          @bytes.getbyte(@from + index)
        end

        # A copy of the window from `offset` on, in a buffer of its own.
        def copy(offset = 0)
          @bytes.unpack1("@#{@from + offset}a#{size - offset}") # a new, binary String
        end

        # Read one element with the given tag and return a Reader over its
        # contents.
        def read(tag)
          raise KeyError, "Malformed #{@context}: expected tag 0x#{tag.to_s(16)}" unless peek == tag

          len, header = read_length(@pos + 1)
          start = @pos + 1 + header
          raise KeyError, "Malformed #{@context}: truncated" if start + len > @to

          @pos = start + len
          Reader.new(@bytes, start, start + len, context: @context)
        end

        private

        def read_length(at)
          raise KeyError, "Malformed #{@context}: truncated" if at >= @to

          first = @bytes.getbyte(at)
          return [first, 1] if first < 0x80

          count = first & 0x7F
          raise KeyError, "Malformed #{@context}: unsupported length" unless [1, 2].include?(count)

          [long_length(at + 1, count), 1 + count]
        end

        # A definite long-form length must use the fewest bytes (DER).
        def long_length(at, count)
          raise KeyError, "Malformed #{@context}: truncated" if at + count > @to

          len = count == 1 ? @bytes.getbyte(at) : (@bytes.getbyte(at) << 8) | @bytes.getbyte(at + 1)
          raise KeyError, "Malformed #{@context}: non-minimal length" if len < (count == 1 ? 0x80 : 0x100)

          len
        end
      end
    end
  end
end
