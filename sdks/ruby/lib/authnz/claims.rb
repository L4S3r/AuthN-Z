# frozen_string_literal: true

module AuthNZ
  # Verified Auth N&Z JWT claims with hierarchical RBAC role checks.
  Claims = Struct.new(:sub, :iat, :exp, :jti, :type, :family_id, :roles, :workspace_id, keyword_init: true) do
    ROLE_LEVELS = {
      "superadmin" => 5,
      "admin" => 4,
      "developer" => 3,
      "editor" => 2,
      "viewer" => 1
    }.freeze

    def has_role?(required_role)
      req = ROLE_LEVELS.fetch(required_role.to_s.downcase, 0)
      Array(roles).any? { |r| ROLE_LEVELS.fetch(r.to_s.downcase, 0) >= req }
    end
  end
end
