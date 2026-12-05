# frozen_string_literal: true

module JWT
  module PQ
    # @api private
    #
    # RFC 7468 PEM framing for the documents jwt-pq reads and writes.
    # Markers are found with String#index, which is linear in the input on
    # any regex engine.
    module PEM
      LINE_LENGTH = 64
      # Longest label quoted back in an error message: the label comes from
      # the input, which can be large.
      MAX_LABEL_SHOWN = 64

      module_function

      # Wrap DER bytes in a PEM block: base64 in 64-character lines, LF
      # line endings and a final newline. Returns a frozen US-ASCII String.
      #
      # The result is sized up front and filled byte by byte from the
      # intermediate base64 String, which is then wiped: a private key's
      # encoding leaves no other Ruby String holding it.
      def encode(der, label)
        base64 = [der].pack("m0")
        header = "-----BEGIN #{label}-----\n"
        footer = "-----END #{label}-----\n"
        lines = (base64.bytesize + LINE_LENGTH - 1) / LINE_LENGTH
        out = String.new(capacity: header.bytesize + base64.bytesize + lines + 1 + footer.bytesize,
                         encoding: Encoding::US_ASCII)
        out << header
        append_lines(out, base64)
        out << footer
        out.freeze
      ensure
        PKCS8.wipe(base64)
      end

      # Append `base64` to `out` in lines, one byte at a time: a slice
      # would be a new String holding part of it.
      def append_lines(out, base64)
        return out << "\n" if base64.empty?

        base64.each_byte.with_index(1) do |byte, count|
          out.concat(byte)
          out.concat(10) if (count % LINE_LENGTH).zero? || count == base64.bytesize
        end
      end

      # Decode the first PEM block of `pem`, which must carry `label`.
      # `-----BEGIN` and `-----END` markers must start a line and be
      # followed by nothing but spaces or tabs on it. Base64 may be split
      # over lines; any other character, or bad padding, is rejected.
      #
      # @return [String] the DER bytes.
      # @raise [KeyError] with a message naming what is wrong.
      def decode_first(pem, label)
        pem = pem.b
        found, body_from = begin_marker(pem)
        unless found == label
          shown = found.bytesize <= MAX_LABEL_SHOWN ? " #{found.inspect}" : " a longer label"
          raise KeyError, "expected a #{label} block, got#{shown}"
        end

        body_to = line_start_index(pem, "-----END #{label}-----", body_from)
        raise KeyError, "no complete #{label} block" unless body_to
        raise KeyError, "malformed END line" unless blank_rest_of_line?(pem, body_to + "-----END #{label}-----".bytesize)

        decode_base64(pem.byteslice(body_from, body_to - body_from))
      end

      # The label of the first BEGIN marker and the index where its body
      # starts.
      def begin_marker(pem)
        start = line_start_index(pem, "-----BEGIN ", 0)
        raise KeyError, "no PEM BEGIN marker" unless start

        label_from = start + "-----BEGIN ".bytesize
        label_to = pem.index("-----", label_from)
        raise KeyError, "no PEM BEGIN marker" unless label_to && label_to > label_from

        label = pem.byteslice(label_from, label_to - label_from)
        raise KeyError, "malformed PEM label" unless label.match?(/\A[\x20-\x7E]+\z/n)

        line_end = label_to + 5
        raise KeyError, "malformed BEGIN line" unless blank_rest_of_line?(pem, line_end)

        [label, line_end]
      end

      # Index of the first `needle` at or after `from` that starts a line.
      def line_start_index(pem, needle, from)
        while (at = pem.index(needle, from))
          return at if at.zero? || ["\n", "\r"].include?(pem.byteslice(at - 1))

          from = at + 1
        end
        nil
      end

      def blank_rest_of_line?(pem, from)
        stop = [pem.index("\n", from), pem.index("\r", from), pem.bytesize].compact.min
        pem.byteslice(from, stop - from).delete(" \t").empty?
      end

      def decode_base64(body)
        body.delete(" \t\r\n").unpack1("m0")
      rescue ArgumentError
        raise KeyError, "invalid Base64 in PEM body"
      end
    end
  end
end
