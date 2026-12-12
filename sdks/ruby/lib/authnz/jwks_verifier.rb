# frozen_string_literal: true

require "base64"
require "json"
require "net/http"
require "openssl"
require "uri"

module AuthNZ
  # Zero-dependency EdDSA (Ed25519) JWKS verifier using Ruby stdlib OpenSSL 3.
  # Includes single-flight mutex refresh coalescing, unknown-kid cooldown + negative caching,
  # HTTPS enforcement (loopback allowed by default), and optional iss/aud pinning.
  class JwksVerifier
    class VerificationError < StandardError; end

    # RFC 8410 ASN.1 SubjectPublicKeyInfo DER prefix for a 32-byte Ed25519 public key.
    ED25519_SPKI_PREFIX = ["302a300506032b6570032100"].pack("H*").freeze
    LOOPBACK_HOSTS = %w[localhost 127.0.0.1 ::1].freeze
    MAX_NEGATIVE_CACHE_ENTRIES = 1000

    def self.validate_base_url(base_url, allow_insecure_http: false)
      cleaned = base_url.to_s.strip.chomp("/")
      uri = URI.parse(cleaned)
      scheme = uri.scheme.to_s.downcase
      if scheme == "https"
        raise ArgumentError, "Invalid Auth N&Z base_url '#{base_url}'." if uri.host.nil? || uri.host.empty?

        return cleaned
      end
      if scheme == "http"
        host = uri.host.to_s.downcase.delete_prefix("[").delete_suffix("]")
        return cleaned if allow_insecure_http || LOOPBACK_HOSTS.include?(host)

        raise ArgumentError,
              "Insecure HTTP base_url '#{base_url}' is rejected for non-loopback hosts. " \
              "Use https:// or pass allow_insecure_http: true."
      end
      raise ArgumentError, "Unsupported Auth N&Z base_url scheme '#{uri.scheme}' (expected https)."
    end

    def initialize(base_url, cache_ttl: 300, issuer: nil, audience: nil, min_refresh_interval: 30, allow_insecure_http: false)
      validated = self.class.validate_base_url(base_url, allow_insecure_http: allow_insecure_http)
      @jwks_uri = URI.parse("#{validated}/.well-known/jwks.json")
      @cache_ttl = [cache_ttl.to_f, 1.0].max
      @min_refresh_interval = [min_refresh_interval.to_f, 0.0].max
      @expected_issuer = issuer && !issuer.to_s.strip.empty? ? issuer.to_s.strip.chomp("/") : nil
      @expected_audience = audience && !audience.to_s.strip.empty? ? audience.to_s.strip : nil
      @mutex = Mutex.new
      @keys = {}
      @unknown_kids = {}
      @expires_at = Time.at(0)
      @last_refresh_at = Time.at(0)
    end

    def verify_access_token(token)
      parts = token.to_s.split(".")
      raise VerificationError, "Malformed JWT." unless parts.length == 3

      header_b64, payload_b64, sig_b64 = parts
      header = JSON.parse(Base64.urlsafe_decode64(pad_b64(header_b64)))
      raise VerificationError, "Unsupported JWT alg '#{header['alg']}' (expected EdDSA)." unless header["alg"] == "EdDSA"

      pub_key = resolve_key(header["kid"])
      sig = Base64.urlsafe_decode64(pad_b64(sig_b64))
      signing_input = "#{header_b64}.#{payload_b64}"
      raise VerificationError, "Invalid JWT Ed25519 signature." unless pub_key.verify(nil, sig, signing_input)

      payload = JSON.parse(Base64.urlsafe_decode64(pad_b64(payload_b64)))
      sub = payload["sub"].to_s
      jti = payload["jti"].to_s
      iat = payload["iat"].is_a?(Numeric) ? payload["iat"].to_i : 0
      exp = payload["exp"].is_a?(Numeric) ? payload["exp"].to_i : 0
      raise VerificationError, "JWT missing required claims (sub, jti, iat, exp)." if sub.empty? || jti.empty? || iat <= 0 || exp <= 0
      raise VerificationError, "Token expired." if Time.now.to_i >= exp
      raise VerificationError, "Invalid token type '#{payload['type']}'." unless payload["type"] == "access"

      iss = payload["iss"]&.to_s
      raw_aud = payload["aud"]
      aud_list = case raw_aud
                 when String then raw_aud.empty? ? [] : [raw_aud]
                 when Array then raw_aud.map(&:to_s)
                 else []
                 end

      if @expected_issuer
        actual_iss = iss.to_s.strip.chomp("/")
        raise VerificationError, "JWT issuer mismatch: expected '#{@expected_issuer}', got '#{actual_iss}'." unless actual_iss == @expected_issuer
      end
      if @expected_audience && !aud_list.include?(@expected_audience)
        raise VerificationError, "JWT audience mismatch: expected '#{@expected_audience}'."
      end

      Claims.new(
        sub: sub,
        iat: iat,
        exp: exp,
        jti: jti,
        type: payload["type"].to_s,
        family_id: payload["family_id"],
        roles: Array(payload["roles"]).map(&:to_s),
        workspace_id: payload["workspace_id"],
        workspace_role: payload["workspace_role"],
        iss: iss,
        aud: aud_list
      )
    end

    private

    def resolve_key(kid)
      @mutex.synchronize do
        now = Time.now
        expired = @last_refresh_at == Time.at(0) || now >= @expires_at

        if expired
          refresh_locked
        elsif kid && !@keys.key?(kid)
          neg_exp = @unknown_kids[kid]
          raise VerificationError, "Signing key kid='#{kid}' not found in JWKS." if neg_exp && now < neg_exp

          refresh_locked if (now - @last_refresh_at) >= @min_refresh_interval
        end

        key = kid ? @keys[kid] : @keys.values.first
        unless key
          record_unknown_kid_locked(kid) if kid
          raise VerificationError, "Signing key kid='#{kid}' not found in JWKS."
        end

        key
      end
    end

    def record_unknown_kid_locked(kid)
      now = Time.now
      if @unknown_kids.size >= MAX_NEGATIVE_CACHE_ENTRIES
        @unknown_kids.delete_if { |_, exp| exp <= now }
        @unknown_kids.clear if @unknown_kids.size >= MAX_NEGATIVE_CACHE_ENTRIES
      end
      @unknown_kids[kid] = now + [@min_refresh_interval, 1.0].max
    end

    def refresh_locked
      res = Net::HTTP.start(@jwks_uri.host, @jwks_uri.port, use_ssl: @jwks_uri.scheme == "https", open_timeout: 5, read_timeout: 5) do |http|
        http.get(@jwks_uri.request_uri, { "Accept" => "application/json" })
      end
      raise VerificationError, "JWKS fetch failed with HTTP #{res.code}" unless res.is_a?(Net::HTTPSuccess)

      doc = JSON.parse(res.body)
      next_keys = {}
      Array(doc["keys"]).each do |k|
        next unless k["kty"] == "OKP" && k["crv"] == "Ed25519" && (k["alg"].nil? || k["alg"] == "EdDSA") && k["kid"] && k["x"]

        raw_pub = Base64.urlsafe_decode64(pad_b64(k["x"]))
        next unless raw_pub.bytesize == 32

        next_keys[k["kid"]] = OpenSSL::PKey.read(ED25519_SPKI_PREFIX + raw_pub)
      end
      now = Time.now
      @keys = next_keys
      @unknown_kids.clear
      @last_refresh_at = now
      @expires_at = now + @cache_ttl
    end

    def pad_b64(str)
      rem = str.length % 4
      rem.zero? ? str : str + ("=" * (4 - rem))
    end
  end
end
