# frozen_string_literal: true

require "base64"
require "json"
require "net/http"
require "openssl"
require "uri"

module AuthNZ
  # Zero-dependency EdDSA (Ed25519) JWKS verifier using Ruby stdlib OpenSSL 3.
  class JwksVerifier
    class VerificationError < StandardError; end

    # RFC 8410 ASN.1 SubjectPublicKeyInfo DER prefix for a 32-byte Ed25519 public key.
    ED25519_SPKI_PREFIX = ["302a300506032b6570032100"].pack("H*").freeze

    def initialize(base_url, cache_ttl: 300)
      @jwks_uri = URI.parse("#{base_url.chomp('/')}/.well-known/jwks.json")
      @cache_ttl = cache_ttl
      @mutex = Mutex.new
      @keys = {}
      @expires_at = Time.at(0)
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
      exp = payload["exp"].to_i
      raise VerificationError, "Token expired." if Time.now.to_i >= exp
      raise VerificationError, "Invalid token type '#{payload['type']}'." unless payload["type"] == "access"

      Claims.new(
        sub: payload["sub"].to_s,
        iat: payload["iat"].to_i,
        exp: exp,
        jti: payload["jti"].to_s,
        type: payload["type"].to_s,
        family_id: payload["family_id"],
        roles: Array(payload["roles"]).map(&:to_s),
        workspace_id: payload["workspace_id"]
      )
    end

    private

    def resolve_key(kid)
      @mutex.synchronize do
        refresh_locked if Time.now >= @expires_at || (kid && !@keys.key?(kid))
        key = kid ? @keys[kid] : @keys.values.first
        raise VerificationError, "Signing key kid='#{kid}' not found in JWKS." unless key

        key
      end
    end

    def refresh_locked
      res = Net::HTTP.start(@jwks_uri.host, @jwks_uri.port, use_ssl: @jwks_uri.scheme == "https", open_timeout: 5, read_timeout: 5) do |http|
        http.get(@jwks_uri.request_uri, { "Accept" => "application/json" })
      end
      raise VerificationError, "JWKS fetch failed with HTTP #{res.code}" unless res.is_a?(Net::HTTPSuccess)

      doc = JSON.parse(res.body)
      next_keys = {}
      Array(doc["keys"]).each do |k|
        next unless k["kty"] == "OKP" && k["crv"] == "Ed25519" && k["kid"] && k["x"]

        raw_pub = Base64.urlsafe_decode64(pad_b64(k["x"]))
        next unless raw_pub.bytesize == 32

        next_keys[k["kid"]] = OpenSSL::PKey.read(ED25519_SPKI_PREFIX + raw_pub)
      end
      @keys = next_keys
      @expires_at = Time.now + @cache_ttl
    end

    def pad_b64(str)
      rem = str.length % 4
      rem.zero? ? str : str + ("=" * (4 - rem))
    end
  end
end
