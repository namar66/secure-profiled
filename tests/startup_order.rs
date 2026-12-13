//! Regression guard for the D-Bus cold-start race (N-9 / DBUS-01): the well-known name must
//! be requested only after the connection has been published in `conn_cell`.

fn squash(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

#[test]
fn well_known_name_is_requested_after_connection_is_published() {
    let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/main.rs"))
        .expect("read src/main.rs");
    let s = squash(&src);

    let set_pos = s
        .find("conn_cell.set(conn.clone())")
        .expect("conn_cell must be populated after build()");
    let name_pos = s
        .find("conn.request_name(\"io.github.namar66.SecureProfile1\")")
        .expect("well-known name must be requested explicitly via request_name()");
    assert!(
        set_pos < name_pos,
        "request_name() must come after conn_cell.set()"
    );
    assert!(
        !s.contains(".name(\"io.github.namar66.SecureProfile1\")"),
        "do not request the bus name inside the builder: queued activation calls would race conn_cell"
    );
}
