# frozen_string_literal: true

Gem::Specification.new do |spec|
  spec.name = "l4s3r-authnz"
  spec.version = "2.0.0"
  spec.authors = ["L4S3r"]
  spec.summary = "Zero-dependency Ruby 3.1+ / Rack / Rails SDK for Auth N&Z v2.0."
  spec.description = "EdDSA (Ed25519) JWKS verifier, RFC 7662 introspection & /authz/check client, Standard Webhooks verifier, and Rack/Rails middleware for Auth N&Z."
  spec.homepage = "https://github.com/L4S3r/AuthN-Z"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.1.0"
  spec.files = Dir["lib/**/*.rb", "README.md"]
  spec.require_paths = ["lib"]
end
