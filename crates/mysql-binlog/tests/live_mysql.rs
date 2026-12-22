//! Tests against a real MySQL server.
//!
//! They are `#[ignore]`d so `cargo test` (and CI) skip them. Run them
//! against a disposable server with:
//!
//! ```sh
//! CHANGETRAIL_TEST_MYSQL_PASSWORD=password cargo test -p mysql-binlog --test live_mysql -- --ignored
//! ```
//!
//! Optional: `CHANGETRAIL_TEST_MYSQL_HOST` (default 127.0.0.1),
//! `CHANGETRAIL_TEST_MYSQL_PORT` (3306), `CHANGETRAIL_TEST_MYSQL_USER` (root).
//! The server's `max_allowed_packet` must be at least 32 MiB (MySQL 8.0
//! defaults to 64 MiB).

use mysql_binlog::{Connection, ConnectionOptions};

/// 0xFFFFFF: the largest payload one MySQL packet frame can carry.
const MAX_FRAME: usize = 0xFF_FFFF;

async fn connect() -> Connection {
    let host = std::env::var("CHANGETRAIL_TEST_MYSQL_HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let port = std::env::var("CHANGETRAIL_TEST_MYSQL_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3306);
    let user = std::env::var("CHANGETRAIL_TEST_MYSQL_USER").unwrap_or_else(|_| "root".into());
    let password = std::env::var("CHANGETRAIL_TEST_MYSQL_PASSWORD")
        .expect("set CHANGETRAIL_TEST_MYSQL_PASSWORD to run the live MySQL tests");
    Connection::connect(ConnectionOptions {
        host: &host,
        port,
        user: &user,
        password: &password,
    })
    .await
    .expect("connect to the test MySQL server")
}

/// A row whose first column is an empty string begins with the byte 0x00
/// (length-encoded length 0), the same byte as an OK packet header.
#[tokio::test]
#[ignore = "needs a live MySQL server"]
async fn empty_first_column_does_not_end_the_result_set() {
    let mut conn = connect().await;
    let res = conn
        .query("SELECT '' AS a, 1 AS b UNION ALL SELECT 'x', 2")
        .await
        .unwrap();
    assert_eq!(
        res.rows,
        vec![
            vec![Some(String::new()), Some("1".into())],
            vec![Some("x".into()), Some("2".into())],
        ]
    );
    // The connection must still be in sync for the next command.
    let next = conn.query("SELECT 42").await.unwrap();
    assert_eq!(next.rows, vec![vec![Some("42".into())]]);
}

/// A value of 16 MiB or more is length-prefixed with 0xFE (8-byte length),
/// the same byte as an EOF packet header, and the row packet itself is
/// larger than one frame, so it arrives split across several frames.
#[tokio::test]
#[ignore = "needs a live MySQL server"]
async fn value_larger_than_one_frame_round_trips() {
    let mut conn = connect().await;
    let len = MAX_FRAME + 1024 * 1024; // ~17 MiB
    let res = conn
        .query(&format!("SELECT REPEAT('x', {len}) AS big, 7 AS after"))
        .await
        .unwrap();
    assert_eq!(res.rows.len(), 1);
    let big = res.rows[0][0].as_deref().unwrap();
    assert_eq!(big.len(), len);
    assert!(big.bytes().all(|b| b == b'x'));
    assert_eq!(res.rows[0][1].as_deref(), Some("7"));

    let next = conn.query("SELECT 42").await.unwrap();
    assert_eq!(next.rows, vec![vec![Some("42".into())]]);
}

/// A row payload of exactly 0xFFFFFF bytes must be followed by an empty
/// frame; both sides have to agree on that edge case.
#[tokio::test]
#[ignore = "needs a live MySQL server"]
async fn row_of_exactly_one_full_frame_round_trips() {
    let mut conn = connect().await;
    // Row payload = length prefix + value bytes. A length below 2^24 uses
    // the 4-byte prefix 0xFD + u24, so MAX_FRAME - 4 value bytes make the
    // payload exactly MAX_FRAME.
    let len = MAX_FRAME - 4;
    let res = conn
        .query(&format!("SELECT REPEAT('y', {len})"))
        .await
        .unwrap();
    assert_eq!(res.rows[0][0].as_deref().map(str::len), Some(len));
    let next = conn.query("SELECT 42").await.unwrap();
    assert_eq!(next.rows, vec![vec![Some("42".into())]]);
}
