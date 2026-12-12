//! Asynchronous transactional SMTP email dispatcher backed by `lettre` (pure Rustls TLS).
//! Supports password reset, email verification, passwordless magic link / 6-digit OTP, and
//! workspace invitation emails with graceful structured-log fallback when SMTP is not configured.

use std::io::Write;
use std::sync::{Arc, Mutex};

use lettre::{
    message::{header::ContentType, Mailbox, MultiPart, SinglePart},
    transport::smtp::authentication::Credentials,
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
};
use serde::{Deserialize, Serialize};

use crate::config::AppConfig;

/// Testing-only captured email envelope (populated strictly when `ENVIRONMENT=testing`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturedEmail {
    pub to: String,
    pub subject: String,
    pub purpose: String,
    pub token: Option<String>,
    pub otp: Option<String>,
    pub url: Option<String>,
    pub text_body: String,
}

#[derive(Clone)]
pub struct EmailDispatcher {
    smtp_host: Option<String>,
    smtp_port: u16,
    smtp_user: Option<String>,
    smtp_password: Option<String>,
    smtp_from: String,
    frontend_url: String,
    test_capture: Option<Arc<Mutex<Vec<CapturedEmail>>>>,
    test_outbox_path: Option<String>,
}

impl EmailDispatcher {
    pub fn from_config(config: &AppConfig) -> Self {
        let is_testing = config.environment.eq_ignore_ascii_case("testing");
        Self {
            smtp_host: config.smtp_host.clone(),
            smtp_port: config.smtp_port,
            smtp_user: config.smtp_user.clone(),
            smtp_password: config.smtp_password.clone(),
            smtp_from: config.smtp_from.clone(),
            frontend_url: config.frontend_url.trim_end_matches('/').to_string(),
            test_capture: if is_testing {
                Some(Arc::new(Mutex::new(Vec::new())))
            } else {
                None
            },
            test_outbox_path: if is_testing {
                config.test_email_outbox_path.clone()
            } else {
                None
            },
        }
    }

    pub fn is_smtp_configured(&self) -> bool {
        self.smtp_host.is_some() && self.smtp_user.is_some() && self.smtp_password.is_some()
    }

    /// Return captured emails in `ENVIRONMENT=testing` (always empty outside testing).
    pub fn captured_emails(&self) -> Vec<CapturedEmail> {
        self.test_capture
            .as_ref()
            .and_then(|c| c.lock().ok().map(|g| g.clone()))
            .unwrap_or_default()
    }

    fn record_test_capture(&self, captured: CapturedEmail) {
        if let Some(ref sink) = self.test_capture {
            if let Ok(mut guard) = sink.lock() {
                guard.push(captured.clone());
            }
        }
        if let Some(ref path) = self.test_outbox_path {
            if let Ok(line) = serde_json::to_string(&captured) {
                if let Ok(mut file) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                {
                    let _ = writeln!(file, "{line}");
                }
            }
        }
    }

    /// Dispatch a password reset email asynchronously (non-blocking background task).
    pub fn spawn_password_reset(
        &self,
        recipient_email: String,
        username: String,
        raw_token: String,
    ) {
        let reset_url = format!("{}/reset-password?token={raw_token}", self.frontend_url);
        let safe_user = escape_html(&username);
        let safe_url = escape_html(&reset_url);
        let subject = "Reset your Auth N&Z password".to_string();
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

        self.record_test_capture(CapturedEmail {
            to: recipient_email.clone(),
            subject: subject.clone(),
            purpose: "password_reset".to_string(),
            token: Some(raw_token),
            otp: None,
            url: Some(reset_url),
            text_body: text_body.clone(),
        });

        let mailer = self.clone();
        tokio::spawn(async move {
            mailer
                .send(&recipient_email, &subject, text_body, html_body)
                .await;
        });
    }

    /// Dispatch an account email-verification link asynchronously.
    pub fn spawn_email_verification(
        &self,
        recipient_email: String,
        username: String,
        raw_token: String,
        ttl_minutes: i64,
    ) {
        let verify_url = format!("{}/verify-email?token={raw_token}", self.frontend_url);
        let safe_user = escape_html(&username);
        let safe_url = escape_html(&verify_url);
        let subject = "Verify your Auth N&Z email address".to_string();
        let hours = (ttl_minutes / 60).max(1);
        let text_body = format!(
            "Hello {username},\n\nPlease verify your email address within {hours} hour(s):\n\n\
             {verify_url}\n\nIf you did not create this account, you can safely ignore this email."
        );
        let html_body = format!(
            "<p>Hello <strong>{safe_user}</strong>,</p>\
             <p>Please verify your email address within {hours} hour(s):</p>\
             <p><a href=\"{safe_url}\">Verify Email Address</a></p>\
             <p>If you did not create this account, you can safely ignore this email.</p>"
        );

        self.record_test_capture(CapturedEmail {
            to: recipient_email.clone(),
            subject: subject.clone(),
            purpose: "email_verify".to_string(),
            token: Some(raw_token),
            otp: None,
            url: Some(verify_url),
            text_body: text_body.clone(),
        });

        let mailer = self.clone();
        tokio::spawn(async move {
            mailer
                .send(&recipient_email, &subject, text_body, html_body)
                .await;
        });
    }

    /// Dispatch a passwordless Magic Link and/or 6-digit Email OTP login email asynchronously.
    pub fn spawn_magic_link_or_otp(
        &self,
        recipient_email: String,
        username: String,
        raw_link_token: Option<String>,
        raw_otp: Option<String>,
        ttl_minutes: i64,
    ) {
        let magic_url = raw_link_token
            .as_deref()
            .map(|tok| format!("{}/auth/magic-link?token={tok}", self.frontend_url));
        let safe_user = escape_html(&username);
        let subject = match (&magic_url, &raw_otp) {
            (Some(_), Some(code)) => format!("Your Auth N&Z sign-in link & code ({code})"),
            (None, Some(code)) => format!("Your Auth N&Z sign-in code: {code}"),
            _ => "Your Auth N&Z sign-in link".to_string(),
        };

        let mut text_parts = vec![format!(
            "Hello {username},\n\nUse the details below to sign in within {ttl_minutes} minute(s):"
        )];
        let mut html_parts = vec![format!(
            "<p>Hello <strong>{safe_user}</strong>,</p>\
             <p>Use the details below to sign in within {ttl_minutes} minute(s):</p>"
        )];

        if let Some(ref url) = magic_url {
            let safe_url = escape_html(url);
            text_parts.push(format!("Sign-in link:\n{url}"));
            html_parts.push(format!("<p><a href=\"{safe_url}\">Sign In Now</a></p>"));
        }
        if let Some(ref code) = raw_otp {
            let safe_code = escape_html(code);
            text_parts.push(format!("One-time code: {code}"));
            html_parts.push(format!(
                "<p>One-time verification code: <strong style=\"font-size:1.25em;letter-spacing:2px;\">{safe_code}</strong></p>"
            ));
        }
        text_parts.push("If you did not request this, you can safely ignore this email.".into());
        html_parts
            .push("<p>If you did not request this, you can safely ignore this email.</p>".into());

        let text_body = text_parts.join("\n\n");
        let html_body = html_parts.join("");

        let purpose = match (&raw_link_token, &raw_otp) {
            (Some(_), Some(_)) => "magic_link_and_otp",
            (Some(_), None) => "magic_link",
            (None, Some(_)) => "email_otp",
            (None, None) => "magic_link",
        };

        self.record_test_capture(CapturedEmail {
            to: recipient_email.clone(),
            subject: subject.clone(),
            purpose: purpose.to_string(),
            token: raw_link_token,
            otp: raw_otp,
            url: magic_url,
            text_body: text_body.clone(),
        });

        let mailer = self.clone();
        tokio::spawn(async move {
            mailer
                .send(&recipient_email, &subject, text_body, html_body)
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
        invite_token: String,
    ) {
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

        self.record_test_capture(CapturedEmail {
            to: recipient_email.clone(),
            subject: subject.clone(),
            purpose: "workspace_invite".to_string(),
            token: Some(invite_token),
            otp: None,
            url: Some(invite_url),
            text_body: text_body.clone(),
        });

        let mailer = self.clone();
        tokio::spawn(async move {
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
