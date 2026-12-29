use anyhow::{bail, Result};
use std::collections::HashMap;
use tracing::warn;
use zbus::{proxy, Connection, Variant};

#[proxy(
    interface = "org.freedesktop.PolicyKit1.Authority",
    default_service = "org.freedesktop.PolicyKit1",
    default_path = "/org/freedesktop/PolicyKit1/Authority"
)]
trait PolkitAuthority {
    fn check_authorization(
        &self,
        subject: (&str, HashMap<&str, Variant<'_>>),
        action_id: &str,
        details: HashMap<&str, &str>,
        flags: u32,
        cancellation_id: &str,
    ) -> zbus::Result<(bool, bool, HashMap<String, String>)>;
}

fn log_authorization_error<E: std::fmt::Display>(action_id: &str, bus_name: &str, error: E) -> E {
    warn!(
        "Polkit denied action '{}' for caller '{}': {}",
        action_id, bus_name, error
    );
    error
}

/// Fail-closed Polkit authorization check for D-Bus callers.
pub async fn check_bus_caller_authorized(
    conn: &Connection,
    sender: Option<&str>,
    action_id: &str,
    allow_user_interaction: bool,
) -> Result<()> {
    let Some(bus_name) = sender else {
        return Err(log_authorization_error(
            action_id,
            "<missing>",
            anyhow::anyhow!(
                "D-Bus message missing sender bus name; denying authorization (fail-closed)"
            ),
        ));
    };

    let proxy = PolkitAuthorityProxy::new(conn)
        .await
        .map_err(|error| log_authorization_error(action_id, bus_name, error))?;
    let mut subject_details = HashMap::new();
    subject_details.insert("name", Variant::from(bus_name));

    let flags = if allow_user_interaction { 1 } else { 0 };
    let (is_authorized, is_challenge, _details) = proxy
        .check_authorization(
            ("system-bus-name", subject_details),
            action_id,
            HashMap::new(),
            flags,
            "",
        )
        .await
        .map_err(|error| log_authorization_error(action_id, bus_name, error))?;

    if is_authorized {
        Ok(())
    } else {
        warn!(
            "Polkit denied action '{}' for caller '{}' (challenge={})",
            action_id, bus_name, is_challenge
        );
        bail!("Not authorized by Polkit for action '{}'", action_id);
    }
}

#[proxy(
    interface = "org.freedesktop.DBus",
    default_service = "org.freedesktop.DBus",
    default_path = "/org/freedesktop/DBus"
)]
trait DBusCallerInfo {
    fn get_connection_unix_user(&self, name: &str) -> zbus::Result<u32>;
}

/// Resolves the Unix UID and username of a D-Bus caller for structured audit logging.
pub async fn resolve_bus_caller_actor(
    conn: &Connection,
    sender: Option<&str>,
    source: &str,
) -> crate::audit_log::AuditActor {
    let Some(bus_name) = sender else {
        return crate::audit_log::AuditActor {
            uid: u32::MAX,
            user: "unknown".to_string(),
            source: source.to_string(),
        };
    };
    if let Ok(proxy) = DBusCallerInfoProxy::new(conn).await {
        if let Ok(uid) = proxy.get_connection_unix_user(bus_name).await {
            return crate::audit_log::AuditActor::from_uid_async(uid, source).await;
        }
    }
    crate::audit_log::AuditActor {
        uid: u32::MAX,
        user: "unknown".to_string(),
        source: source.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone, Default)]
    struct SharedWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for SharedWriter {
        type Writer = SharedWriter;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    #[test]
    fn authorization_api_errors_are_logged_with_context() {
        let writer = SharedWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_env_filter(tracing_subscriber::EnvFilter::new(
                "error,secure_profiled::polkit=warn",
            ))
            .with_writer(writer.clone())
            .finish();
        let error = tracing::subscriber::with_default(subscriber, || {
            log_authorization_error(
                "io.github.namar66.SecureProfile1.apply",
                ":1.42",
                anyhow::anyhow!("authentication agent unavailable"),
            )
        });

        assert_eq!(error.to_string(), "authentication agent unavailable");
        let logs = String::from_utf8(writer.0.lock().unwrap().clone()).unwrap();
        assert!(
            logs.contains(
                "Polkit denied action 'io.github.namar66.SecureProfile1.apply' for caller ':1.42': authentication agent unavailable"
            ),
            "unexpected logs: {logs}"
        );
    }
}
