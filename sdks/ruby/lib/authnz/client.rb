# frozen_string_literal: true

require "json"
require "net/http"
require "uri"

module AuthNZ
  # Zero-dependency Ruby HTTP client for RFC 7662 introspection and /authz/check.
  class Client
    def initialize(base_url, client_id: nil, client_secret: nil, allow_insecure_http: false)
      @base_url = JwksVerifier.validate_base_url(base_url, allow_insecure_http: allow_insecure_http)
      @client_id = client_id
      @client_secret = client_secret
    end

    def introspect(token)
      uri = URI.parse("#{@base_url}/oauth/introspect")
      req = Net::HTTP::Post.new(uri.request_uri)
      req["Accept"] = "application/json"
      req.set_form_data("token" => token)
      req.basic_auth(@client_id, @client_secret) if @client_id && @client_secret

      res = perform(uri, req)
      raise "Introspect failed with HTTP #{res.code}" unless res.is_a?(Net::HTTPSuccess)

      JSON.parse(res.body)
    end

    def check_permission(access_token, action:, resource_type:, resource_id: "*", resource_attributes: {})
      uri = URI.parse("#{@base_url}/authz/check")
      req = Net::HTTP::Post.new(uri.request_uri)
      req["Content-Type"] = "application/json"
      req["Authorization"] = "Bearer #{access_token}"
      req.body = JSON.generate(
        action: action,
        resource_type: resource_type,
        resource_id: resource_id,
        resource_attributes: resource_attributes
      )

      res = perform(uri, req)
      raise "Authz check failed with HTTP #{res.code}" unless res.is_a?(Net::HTTPSuccess)

      JSON.parse(res.body)["allowed"] == true
    end

    private

    def perform(uri, req)
      Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == "https", open_timeout: 5, read_timeout: 5) do |http|
        http.request(req)
      end
    end
  end
end
