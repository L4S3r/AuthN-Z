# frozen_string_literal: true

require "minitest/autorun"
require "securerandom"
require_relative "../lib/authnz"

class AuthNZTest < Minitest::Test
  def test_standard_webhooks
    secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
    msg_id = "msg_ruby_sdk_test"
    ts = 1_700_000_000
    body = '{"type":"user.created","data":{"id":"u-1"}}'

    sig = AuthNZ::Webhooks.sign(secret, msg_id, ts, body)
    assert sig.start_with?("v1,")
    assert AuthNZ::Webhooks.verify(secret, msg_id, ts, body, sig, tolerance_secs: 300, now_secs: ts + 10)
    refute AuthNZ::Webhooks.verify(secret, msg_id, ts, body, sig, tolerance_secs: 300, now_secs: ts + 500)
    refute AuthNZ::Webhooks.verify(secret, msg_id, ts, '{"tampered":true}', sig, tolerance_secs: 300, now_secs: ts)
    refute AuthNZ::Webhooks.verify(secret, msg_id, ts, body, sig, tolerance_secs: 0, now_secs: ts + 999)

    replay = AuthNZ::Webhooks::ReplayCache.new
    assert AuthNZ::Webhooks.verify(secret, msg_id, ts, body, sig, tolerance_secs: 300, now_secs: ts + 5, replay_cache: replay)
    refute AuthNZ::Webhooks.verify(secret, msg_id, ts, body, sig, tolerance_secs: 300, now_secs: ts + 6, replay_cache: replay)

    assert_raises(ArgumentError) { AuthNZ::JwksVerifier.new("http://auth.remote.example") }
    AuthNZ::JwksVerifier.new("http://localhost:8000")
    AuthNZ::JwksVerifier.new("http://auth.remote.example", allow_insecure_http: true)
  end

  def test_role_hierarchy
    claims = AuthNZ::Claims.new(sub: "u-1", roles: ["developer"], workspace_id: "ws-1", workspace_role: "admin")
    assert claims.has_role?("viewer")
    refute claims.has_role?("admin")
    refute claims.has_role?("admn")
    refute AuthNZ::Claims.new(sub: "u-s", roles: ["superadmin"]).has_role?("admn")
    refute AuthNZ::Claims.new(sub: "u-g", roles: ["guest"]).has_role?("viewer")
    assert claims.has_workspace_role?("ws-1", "admin")
    assert claims.has_workspace_role?("ws-1", "editor")
    refute claims.has_workspace_role?("ws-2", "viewer")
    refute claims.has_workspace_role?("ws-1", "admn")
    assert AuthNZ::Claims.new(sub: "u-s", roles: ["superadmin"]).has_workspace_role?("ws-2", "admin")
  end

  def test_live_rust_server_if_configured
    base_url = ENV["AUTHNZ_BASE_URL"]
    skip "Set AUTHNZ_BASE_URL to run live Rust server integration test" if base_url.nil? || base_url.empty?

    suffix = SecureRandom.hex(4)
    email = "ruby_#{suffix}@example.com"
    pw = "RubySdkPassword!2026"

    post_json = lambda do |path, payload|
      uri = URI.parse("#{base_url.chomp('/')}#{path}")
      req = Net::HTTP::Post.new(uri.request_uri, { "Content-Type" => "application/json" })
      req.body = JSON.generate(payload)
      res = Net::HTTP.start(uri.host, uri.port) { |h| h.request(req) }
      JSON.parse(res.body)
    end

    post_json.call("/auth/register", { username: "rb_#{suffix}", email: email, password: pw })
    login = post_json.call("/auth/login", { identifier: email, password: pw })

    verifier = AuthNZ::JwksVerifier.new(base_url)
    claims = verifier.verify_access_token(login["access_token"])
    assert_equal login["user_id"], claims.sub
    assert claims.has_role?("viewer")

    client = AuthNZ::Client.new(base_url)
    assert_equal true, client.introspect(login["access_token"])["active"]
    assert_equal false, client.check_permission(login["access_token"], action: "delete", resource_type: "workspaces", resource_id: "ws-1")
  end
end
