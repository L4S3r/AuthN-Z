//! Asynchronous transactional SMTP email dispatcher backed by `lettre` (pure Rustls TLS).
//! Supports password reset and workspace invitation emails with graceful structured-log fallback
//! when `SMTP_HOST`, `SMTP_USER`, or `SMTP_PASSWORD` are not configured.

use lettre::{
    message::{header::ContentType, Mailbox, MultiPart, SinglePart},
    transport::smtp::authentication::Credentials,
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
};

use crate::config::AppConfig;

#[derive(Clone)]
pub struct EmailDispatcher {
    smtp_host: Option<String>,
    smtp_port: u16,
    smtp_user: Option<String>,
    smtp_password: Option<String>,
    smtp_from: String,
    frontend_url: String,
}

impl EmailDispatcher {
    pub fn from_config(config: &AppConfig) -> Self {
        Self {
            smtp_host: config.smtp_host.clone(),
            smtp_port: config.smtp_port,
            smtp_user: config.smtp_user.clone(),
            smtp_password: config.smtp_password.clone(),
            smtp_from: config.smtp_from.clone(),
            frontend_url: config.frontend_url.trim_end_matches('/').to_string(),
        }
    }

    pub fn is_smtp_configured(&self) -> bool {
        self.smtp_host.is_some() && self.smtp_user.is_some() && self.smtp_password.is_some()
    }

    /// Dispatch a password reset email asynchronously (non-blocking background task).
    pub fn spawn_password_reset(
        &self,
        recipient_email: String,
        username: String,
        raw_token: String,
    ) {
        let mailer = self.clone();
        tokio::spawn(async move {
            let reset_url = format!("{}/reset-password?token={raw_token}", mailer.frontend_url);
            let safe_user = escape_html(&username);
            let safe_url = escape_html(&reset_url);
            let subject = "Reset your Auth N&Z password";
            let text_body = format!(
                "Hello {username},\n\nWe received a request to reset your password.\n\
                 Use the link below within 15 minutes:\n\n{reset_url}\n\n\
                 If you did not request this, you can safely ignore this email."
            );
            let html_body = format!(
                "<p>Hello <strong>{safe_user}</strong>,</p>\
                 <p>We received a request to reset your password. Click below within 15 minutes:</p>\
                 <p><a href=\"{safe_url}\">Reset Password</a></p>\
                 <p>If you did not request this, you can safely ignore this email.</p>"
            );
            mailer
                .send(&recipient_email, subject, text_body, html_body)
                .await;
        });
    }

    /// Dispatch a workspace member invitation email asynchronously.
    pub fn spawn_workspace_invite(
        &self,
        recipient_email: String,
        workspace_name: String,
        invited_by: String,
        role: String,
        invite_url: String,
    ) {
        let mailer = self.clone();
        tokio::spawn(async move {
            let safe_ws = escape_html(&workspace_name);
            let safe_inviter = escape_html(&invited_by);
            let safe_role = escape_html(&role);
            let safe_url = escape_html(&invite_url);
            let subject = format!("You're invited to join {workspace_name}");
            let text_body = format!(
                "{invited_by} invited you to join workspace '{workspace_name}' as {role}.\n\n\
                 Accept your invitation:\n{invite_url}\n"
            );
            let html_body = format!(
                "<p><strong>{safe_inviter}</strong> invited you to join workspace \
                 <strong>{safe_ws}</strong> with role <code>{safe_role}</code>.</p>\
                 <p><a href=\"{safe_url}\">Accept Invitation</a></p>"
            );
            mailer
                .send(&recipient_email, &subject, text_body, html_body)
                .await;
        });
    }

    async fn send(&self, to: &str, subject: &str, text_body: String, html_body: String) {
        let (Some(host), Some(user), Some(pass)) = (
            self.smtp_host.as_deref(),
            self.smtp_user.as_deref(),
            self.smtp_password.as_deref(),
        ) else {
            tracing::info!(
                recipient = to,
                subject = subject,
                "SMTP not configured; logged transactional email fallback."
            );
            return;
        };

        let Ok(from_mb) = self.smtp_from.parse::<Mailbox>() else {
            tracing::warn!(from = %self.smtp_from, "Invalid SMTP_FROM mailbox address.");
            return;
        };
        let Ok(to_mb) = to.trim().parse::<Mailbox>() else {
            tracing::warn!(to = to, "Invalid recipient mailbox address.");
            return;
        };

        let email = match Message::builder()
            .from(from_mb)
            .to(to_mb)
            .subject(subject)
            .multipart(
                MultiPart::alternative()
                    .singlepart(
                        SinglePart::builder()
                            .header(ContentType::TEXT_PLAIN)
                            .body(text_body),
                    )
                    .singlepart(
                        SinglePart::builder()
                            .header(ContentType::TEXT_HTML)
                            .body(html_body),
                    ),
            ) {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(error = %e, "Failed to assemble MIME email.");
                return;
            }
        };

        let creds = Credentials::new(user.to_string(), pass.to_string());
        let builder = if self.smtp_port == 465 {
            AsyncSmtpTransport::<Tokio1Executor>::relay(host)
        } else {
            AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)
        };

        let transport = match builder {
            Ok(b) => b
                .port(self.smtp_port)
                .credentials(creds)
                .timeout(Some(std::time::Duration::from_secs(12)))
                .build(),
            Err(e) => {
                tracing::warn!(error = %e, host = host, "Failed to configure SMTP relay.");
                return;
            }
        };

        if let Err(e) = transport.send(email).await {
            tracing::warn!(error = %e, recipient = to, subject = subject, "SMTP email delivery failed.");
        } else {
            tracing::info!(
                recipient = to,
                subject = subject,
                "Dispatched email via SMTP."
            );
        }
    }
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}
