package dev.authnz.servlet;

import dev.authnz.AuthNZClaims;
import dev.authnz.AuthNZClient;
import dev.authnz.JwksVerifier;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;

/**
 * Jakarta Servlet / Spring Boot 3 Filter verifying Auth N&Z EdDSA tokens
 * (and optional RFC 7662 revocation + minimum role) with RFC 7807 JSON errors.
 */
public final class AuthNZServletFilter implements Filter {
    public static final String CLAIMS_ATTRIBUTE = "authnz.claims";

    private final JwksVerifier verifier;
    private final AuthNZClient client;
    private final String requiredRole;

    public AuthNZServletFilter(JwksVerifier verifier, AuthNZClient client, String requiredRole) {
        this.verifier = verifier;
        this.client = client;
        this.requiredRole = requiredRole;
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
        throws IOException, ServletException {
        HttpServletRequest req = (HttpServletRequest) request;
        HttpServletResponse res = (HttpServletResponse) response;

        String token = extractToken(req);
        if (token == null || token.isEmpty()) {
            writeProblem(res, 401, "UNAUTHORIZED", "Unauthorized", "Missing access token.");
            return;
        }

        AuthNZClaims claims;
        try {
            claims = verifier.verifyAccessToken(token);
        } catch (Exception ex) {
            writeProblem(res, 401, "INVALID_TOKEN", "Unauthorized", ex.getMessage());
            return;
        }

        if (client != null) {
            try {
                if (!Boolean.TRUE.equals(client.introspect(token).get("active"))) {
                    writeProblem(res, 401, "TOKEN_REVOKED", "Unauthorized", "Token has been revoked.");
                    return;
                }
            } catch (Exception ex) {
                writeProblem(res, 503, "INTROSPECT_FAILED", "Service Unavailable", ex.getMessage());
                return;
            }
        }

        if (requiredRole != null && !requiredRole.isEmpty() && !claims.hasRole(requiredRole)) {
            writeProblem(res, 403, "FORBIDDEN", "Forbidden", "Missing required role: " + requiredRole);
            return;
        }

        req.setAttribute(CLAIMS_ATTRIBUTE, claims);
        chain.doFilter(request, response);
    }

    private static String extractToken(HttpServletRequest req) {
        String auth = req.getHeader("Authorization");
        if (auth != null && auth.regionMatches(true, 0, "Bearer ", 0, 7)) {
            return auth.substring(7).trim();
        }
        if (req.getCookies() != null) {
            for (Cookie c : req.getCookies()) {
                if ("access_token".equals(c.getName()) && c.getValue() != null && !c.getValue().isEmpty()) {
                    return c.getValue();
                }
            }
        }
        return null;
    }

    private static void writeProblem(HttpServletResponse res, int status, String code, String title, String detail)
        throws IOException {
        res.setStatus(status);
        res.setContentType("application/json");
        String safeDetail = detail == null ? title : detail.replace("\"", "'");
        res.getWriter().write(
            "{\"type\":\"https://errors.authnz.dev/" + code.toLowerCase().replace('_', '-')
                + "\",\"title\":\"" + title
                + "\",\"status\":" + status
                + ",\"detail\":\"" + safeDetail
                + "\",\"code\":\"" + code + "\"}"
        );
    }
}
