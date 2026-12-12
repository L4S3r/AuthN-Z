# frozen_string_literal: true

require "base64"
require "openssl"

module AuthNZ
  # Standard Webhooks HMAC-SHA256 signing & constant-time verification with optional replay cache.
  module Webhooks
    # Bounded in-memory webhook-id deduplication cache.
    class ReplayCache
      def initialize(max_entries: 10_000)
        @max_entries = [max_entries.to_i, 16].max
        @seen = {}
        @mutex = Mutex.new
      end

      def check_and_record(msg_id, ttl_secs: 300, now_secs: nil)
        return true if msg_id.nil? || msg_id.empty?

        now = now_secs || Time.now.to_i
        ttl = ttl_secs.to_i.positive? ? ttl_secs.to_i : 300
        @mutex.synchronize do
          if @seen.size >= @max_entries
            @seen.delete_if { |_, exp| exp <= now }
            @seen.clear if @seen.size >= @max_entries
          end
          existing = @seen[msg_id]
          return false if existing && existing > now

          @seen[msg_id] = now + ttl
          true
        end
      end
    end

    module_function

    def decode_secret(secret)
      secret.start_with?("whsec_") ? Base64.strict_decode64(secret.delete_prefix("whsec_")) : secret
    end

    def sign(secret, msg_id, timestamp_secs, payload)
      key = decode_secret(secret)
      digest = OpenSSL::HMAC.digest("SHA256", key, "#{msg_id}.#{timestamp_secs}.#{payload}")
      "v1,#{Base64.strict_encode64(digest)}"
    end

    def verify(secret, msg_id, timestamp_secs, payload, signature_header, tolerance_secs: 300, now_secs: nil, replay_cache: nil)
      effective_tolerance = tolerance_secs.to_i.positive? ? tolerance_secs.to_i : 300
      now = now_secs || Time.now.to_i
      return false if (now - timestamp_secs).abs > effective_tolerance

      expected = sign(secret, msg_id, timestamp_secs, payload).delete_prefix("v1,")
      matched = signature_header.to_s.split.any? do |part|
        next false unless part.start_with?("v1,")

        cand = part.delete_prefix("v1,")
        cand.bytesize == expected.bytesize && OpenSSL.fixed_length_secure_compare(cand, expected)
      end
      return false unless matched

      return true if replay_cache.nil?

      replay_cache.check_and_record(msg_id, ttl_secs: effective_tolerance, now_secs: now)
    end
  end
end
