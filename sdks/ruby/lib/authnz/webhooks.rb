# frozen_string_literal: true

require "base64"
require "openssl"

module AuthNZ
  # Standard Webhooks HMAC-SHA256 signing & constant-time verification.
  module Webhooks
    module_function

    def decode_secret(secret)
      secret.start_with?("whsec_") ? Base64.strict_decode64(secret.delete_prefix("whsec_")) : secret
    end

    def sign(secret, msg_id, timestamp_secs, payload)
      key = decode_secret(secret)
      digest = OpenSSL::HMAC.digest("SHA256", key, "#{msg_id}.#{timestamp_secs}.#{payload}")
      "v1,#{Base64.strict_encode64(digest)}"
    end

    def verify(secret, msg_id, timestamp_secs, payload, signature_header, tolerance_secs: 300, now_secs: nil)
      now = now_secs || Time.now.to_i
      return false if tolerance_secs.positive? && (now - timestamp_secs).abs > tolerance_secs

      expected = sign(secret, msg_id, timestamp_secs, payload).delete_prefix("v1,")
      signature_header.to_s.split.any? do |part|
        next false unless part.start_with?("v1,")

        cand = part.delete_prefix("v1,")
        cand.bytesize == expected.bytesize && OpenSSL.fixed_length_secure_compare(cand, expected)
      end
    end
  end
end
