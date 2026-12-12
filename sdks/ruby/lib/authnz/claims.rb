# frozen_string_literal: true

module AuthNZ
  # Verified Auth N&Z JWT claims with fail-closed hierarchical global and workspace RBAC checks.
  Claims = Struct.new(:sub, :iat, :exp, :jti, :type, :family_id, :roles, :workspace_id, :workspace_role, :iss, :aud, keyword_init: true) do
    ROLE_LEVELS = {
      "superadmin" => 5,
      "admin" => 4,
      "developer" => 3,
      "editor" => 2,
      "viewer" => 1
    }.freeze

    WORKSPACE_ROLE_LEVELS = {
      "admin" => 3,
      "editor" => 2,
      "viewer" => 1
    }.freeze

    def self.known_role?(role)
      ROLE_LEVELS.key?(role.to_s.strip.downcase)
    end

    def self.known_workspace_role?(role)
      WORKSPACE_ROLE_LEVELS.key?(role.to_s.strip.downcase)
    end

    def has_role?(required_role)
      req = ROLE_LEVELS[required_role.to_s.strip.downcase]
      return false unless req

      Array(roles).any? do |r|
        lvl = ROLE_LEVELS[r.to_s.strip.downcase]
        lvl && lvl >= req
      end
    end

    def has_workspace_role?(target_workspace_id, required_role)
      req = WORKSPACE_ROLE_LEVELS[required_role.to_s.strip.downcase]
      ws_str = target_workspace_id.to_s.strip
      return false if req.nil? || ws_str.empty?
      return true if has_role?("superadmin")
      return false unless workspace_id.to_s == ws_str

      cur = WORKSPACE_ROLE_LEVELS[workspace_role.to_s.strip.downcase]
      !cur.nil? && cur >= req
    end
  end
end
