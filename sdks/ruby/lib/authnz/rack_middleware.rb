# frozen_string_literal: true

require "json"

module AuthNZ
  # Rack / Rails middleware validating Auth N&Z EdDSA tokens with RFC 7807 Problem Details errors.
  class RackMiddleware
    ENV_CLAIMS_KEY = "authnz.claims"

    def initialize(app, verifier:, client: nil, required_role: nil, required_workspace_role: nil, workspace_id: nil, introspect: false)
      raise ArgumentError, "introspect: true requires a configured AuthNZ::Client." if introspect && client.nil?
      if required_role && !Claims.known_role?(required_role)
        raise ArgumentError, "Unknown required_role '#{required_role}'."
      end
      if required_workspace_role && !Claims.known_workspace_role?(required_workspace_role)
        raise ArgumentError, "Unknown required_workspace_role '#{required_workspace_role}'."
      end

      @app = app
      @verifier = verifier
      @client = client
      @required_role = required_role
      @required_workspace_role = required_workspace_role
      @workspace_id = workspace_id
    end

    def call(env)
      token = extract_token(env)
      return problem(401, "UNAUTHORIZED", "Unauthorized", "Missing access token.") if token.nil? || token.empty?

      begin
        claims = @verifier.verify_access_token(token)
      rescue StandardError
        return problem(401, "INVALID_TOKEN", "Unauthorized", "Invalid or expired token.")
      end

      if @client
        intro = @client.introspect(token)
        return problem(401, "TOKEN_REVOKED", "Unauthorized", "Token has been revoked.") unless intro["active"]
      end

      if @required_role && !claims.has_role?(@required_role)
        return problem(403, "FORBIDDEN", "Forbidden", "Missing required role '#{@required_role}'.")
      end

      if @required_workspace_role
        target_ws = @workspace_id.respond_to?(:call) ? @workspace_id.call(env) : @workspace_id
        unless target_ws && claims.has_workspace_role?(target_ws, @required_workspace_role)
          return problem(403, "FORBIDDEN", "Forbidden", "Missing required workspace role '#{@required_workspace_role}'.")
        end
      end

      env[ENV_CLAIMS_KEY] = claims
      @app.call(env)
    end

    private

    def extract_token(env)
      auth = env["HTTP_AUTHORIZATION"].to_s
      return auth[7..].strip if auth.downcase.start_with?("bearer ")

      cookie_hdr = env["HTTP_COOKIE"].to_s
      cookie_hdr.split(";").each do |pair|
        k, v = pair.strip.split("=", 2)
        return v if k == "access_token" && v && !v.empty?
      end
      nil
    end

    def problem(status, code, title, detail)
      body = JSON.generate(
        type: "https://errors.authnz.dev/#{code.downcase.tr('_', '-')}",
        title: title,
        status: status,
        detail: detail,
        code: code
      )
      [status, { "content-type" => "application/json" }, [body]]
    end
  end
end
