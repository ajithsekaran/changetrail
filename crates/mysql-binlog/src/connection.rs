use crate::auth;
use crate::errors::{MySqlError, Result};
use crate::network;
use crate::protocol::capabilities::DEFAULT_CAPABILITIES;
use crate::protocol::constants::*;
use crate::protocol::err::ErrPacket;
use crate::protocol::packets::HandshakeV10;
use crate::protocol::packets::{
    is_eof_packet, read_lenenc_int, read_lenenc_str, ColumnDef, QueryResult,
};
use tokio::net::TcpStream;
use tracing::info;

#[derive(Clone, Copy)]
pub struct ConnectionOptions<'a> {
    pub host: &'a str,
    pub port: u16,
    pub user: &'a str,
    pub password: &'a str,
}

pub struct Connection {
    pub stream: TcpStream,
    pub connection_id: u32,
    pub server_version: String,
}

impl Connection {
    pub async fn connect(opts: ConnectionOptions<'_>) -> Result<Self> {
        let addr = format!("{}:{}", opts.host, opts.port);
        info!("connecting to MySQL at {}", addr);

        let mut stream = TcpStream::connect(&addr).await?;
        info!("TCP connection established");

        // Step 1: Read Initial Handshake packet.
        //
        // The server may refuse us before any MySQL exchange, sending an
        // ERR_Packet *instead of* the greeting when it can decide from the
        // TCP connection alone: 1040 Too many connections, 1129 Host is
        // blocked, 1130 Host is not allowed to connect. Check for that first,
        // or the 0xFF byte is misread as "protocol version 255".
        let (_seq, payload) = network::read_packet(&mut stream).await?;
        if ErrPacket::is_err(&payload) {
            return Err(ErrPacket::into_error(&payload));
        }
        let handshake = HandshakeV10::parse(&payload)?;
        info!(
            "Handshake received: server_version={}, connection_id={}",
            handshake.server_version, handshake.connection_id
        );

        // Step 2: Compute initial auth response
        let auth_response = match handshake.auth_plugin_name.as_str() {
            "caching_sha2_password" => {
                auth::caching_sha2_password(opts.password, &handshake.auth_plugin_data)
            }
            "mysql_native_password" => {
                auth::mysql_native_password(opts.password, &handshake.auth_plugin_data)
            }
            _ => {
                return Err(MySqlError::ProtocolViolation(format!(
                    "Unsupported auth plugin: {}",
                    handshake.auth_plugin_name
                )))
            }
        };

        let our_caps = DEFAULT_CAPABILITIES;

        //MySQL HandshakeResponse41 Wire Byte Map
        //Offset         Length        Field Name              Description / Example Value
        //───────────────────────────────────────────────────────────────────────────────────────────────
        //0              4 bytes       capability_flags        u32 LE bitmask (e.g. 0x00088201)
        //4              4 bytes       max_packet_size         u32 LE max size client accepts (0x01000000 = 16MB)
        //8              1 byte        character_set           u8 charset ID (0xFF = 255 = utf8mb4)
        //9              23 bytes      reserved / filler       all 0x00 bytes (padding for future protocol use)
        //32             N+1 bytes     username                null-terminated string (e.g. "cdc_user\0")
        //32 + N + 1     1 byte        auth_response_len       u8 length of hash (20 for mysql_native_password)
        //33 + N + 1     M bytes       auth_response           raw hash bytes (20 bytes H1 XOR H3)
        //33 + N + 1 + M P+1 bytes     auth_plugin_name        null-terminated string (e.g. "mysql_native_password\0")

        // Step 3: Assemble HandshakeResponse payload
        let mut response_payload = Vec::new();
        // capability flag - 4 bytes little endian
        response_payload.extend_from_slice(&our_caps.to_le_bytes());

        // max packet size - 4 bytes little endian
        response_payload.extend_from_slice(&0x01000000u32.to_le_bytes());

        // character set - 1 byte
        response_payload.push(0xff);

        // filler - 23 bytes
        response_payload.extend_from_slice(&[0u8; 23]);

        // username - null terminated
        response_payload.extend_from_slice(opts.user.as_bytes());

        // null terminator
        response_payload.push(0x00);

        // auth data length - 1 byte
        response_payload.push(auth_response.len() as u8);

        // auth data - variable length
        response_payload.extend_from_slice(&auth_response);

        // auth plugin name - variable length null terminated
        //response_payload.extend_from_slice(b"mysql_native_password");
        response_payload.extend_from_slice(handshake.auth_plugin_name.as_bytes());

        // null terminator
        response_payload.push(0x00);

        // Step 4: Write HandshakeResponse (seq = 1)
        network::write_packet(&mut stream, 1, &response_payload).await?;
        info!("HandshakeResponse sent!");

        // Step 5: Read server response
        let (_seq, res_bytes) = network::read_packet(&mut stream).await?;
        if res_bytes.is_empty() {
            return Err(MySqlError::ProtocolViolation(
                "Empty response from server".into(),
            ));
        }

        //Note on possible status change in auth
        //res_bytes[0] == 0x00 ➔ OK Packet (Instant Success)
        //res_bytes[0] == 0xFE ➔ AuthSwitchRequest (Switch Plugin Request)
        //res_bytes[0] == 0xFF ➔ ERR Packet (Error / Access Denied)
        //res_bytes[0] == 0x01 ➔ AuthMoreData Packet (caching_sha2_password status!)

        let auth_ok = match res_bytes[0] {
            OK_PACKET => true,
            EOF_PACKET => {
                info!("AuthSwitchRequest (0xFE) received from server");
                let null_pos = res_bytes[1..].iter().position(|&b| b == 0).unwrap_or(0);
                let mut new_nonce = &res_bytes[1 + null_pos + 1..];

                if new_nonce.ends_with(&[0x00]) {
                    new_nonce = &new_nonce[..new_nonce.len() - 1];
                }

                let switch_auth_response = auth::mysql_native_password(opts.password, new_nonce);
                network::write_packet(&mut stream, 3, &switch_auth_response).await?;
                info!("AuthSwitchResponse sent!");

                let (_seq, final_res) = network::read_packet(&mut stream).await?;
                if final_res.is_empty() {
                    false
                } else if final_res[0] == OK_PACKET {
                    true
                } else if final_res[0] == ERR_PACKET {
                    return Err(ErrPacket::into_error(&final_res));
                } else {
                    false
                }
            }
            ERR_PACKET => {
                return Err(ErrPacket::into_error(&res_bytes));
            }
            AUTH_MORE_DATA => {
                info!("AuthMoreData (0x01) received from server");
                let auth_status = *res_bytes.get(1).ok_or_else(|| {
                    MySqlError::ProtocolViolation(
                        "AuthMoreData packet without a status byte".into(),
                    )
                })?;
                match auth_status {
                    AUTH_FAST_SUCCESS => {
                        info!("Fast auth successful");
                        let (_seq, ok_res) = network::read_packet(&mut stream).await?;
                        !ok_res.is_empty() && ok_res[0] == OK_PACKET
                    }
                    AUTH_PERFORM_FULL => {
                        info!("Perform full authentication (RSA Public Key Exchange)");

                        // Request RSA Public key (send 1-byte payload 0x02, seq = 3)
                        network::write_packet(&mut stream, 3, &[0x02]).await?;
                        info!("RSA Public Key Request sent!");

                        //Read the RSA Public key PEM packet from server (seq = 4)
                        let (_seq, final_res) = network::read_packet(&mut stream).await?;
                        if final_res.is_empty() {
                            return Err(MySqlError::ProtocolViolation(
                                "Empty RSA key from server".into(),
                            ));
                        }
                        let pem_str = String::from_utf8_lossy(&final_res[1..]).to_string(); // Skip status header byte

                        // Encrypt password XOR nonce using RSA Public Key
                        let ras_payload = auth::encrypt_with_rsa_pubkey(
                            opts.password,
                            &handshake.auth_plugin_data,
                            &pem_str,
                        )?;

                        // send encrypted RSA cipertext packet (seq = 5)
                        network::write_packet(&mut stream, 5, &ras_payload).await?;
                        info!("Encrypted RSA payload sent!");

                        // Read final authentication result from server (seq = 6)

                        let (_seq, final_res) = network::read_packet(&mut stream).await?;
                        if final_res.is_empty() {
                            false
                        } else if final_res[0] == OK_PACKET {
                            true
                        } else if final_res[0] == ERR_PACKET {
                            return Err(ErrPacket::into_error(&final_res));
                        } else {
                            false
                        }
                    }
                    _ => false,
                }
            }
            _ => false,
        };

        if !auth_ok {
            return Err(MySqlError::AuthFailed("Authentication failed".into()));
        }

        info!("🎉 Authentication successful!");

        Ok(Connection {
            stream,
            connection_id: handshake.connection_id,
            server_version: handshake.server_version,
        })

        //Protocol 41 ERR Packet Header structure
        //Index Range   Length    Field               Description
        //────────────────────────────────────────────────────────────────────────
        //0             1 byte    header              0xFF (ERR status marker)
        //1 .. 2        2 bytes   error_code          u16 Little-Endian error number
        //3             1 byte    sql_state_marker    ASCII '#' marker
        //4 .. 8        5 bytes   sql_state           ASCII 5-char code (e.g. "28000")
        //9 .. End      Rest      error_message       Human readable string ("Access denied...")

        //MySQL HandshakeResponse41 Wire Byte Map
        //Offset Range     Length       Field                    Hex / String Data
        //───────────────────────────────────────────────────────────────────────────────────────────────
        //0  .. 3          4 bytes      capability_flags         01 82 08 00 (Little-Endian 0x00088201)
        //4  .. 7          4 bytes      max_packet_size          00 00 00 01 (Little-Endian 16MB)
        //8                1 byte       character_set            FF (255 = utf8mb4)
        //9  .. 31         23 bytes     reserved                 00 00 00 00 ... 00 (23 zeros)
        //32 .. 40         9 bytes      username                 63 64 63 5F 75 73 65 72 00 ("cdc_user\0")
        //41               1 byte       auth_response_len        14 (20 in decimal)
        //42 .. 61         20 bytes     auth_response            [20 bytes of H1 XOR H3 hash]
        //62 .. 83         22 bytes     auth_plugin_name         6D 79 73 71 ... 64 00 ("mysql_native_password\0")

        //AuthSwitchRequest Packet Layout (0xFE)
        //Sent by server when switching authentication plugin (e.g., from caching_sha2_password to mysql_native_password).
        //Offset Range             Length      Field Name            Description / Value
        //─────────────────────────────────────────────────────────────────────────────────────────────
        //0                        1 byte      header                0xFE (AuthSwitch status byte)
        //1 .. (1 + null_pos - 1)  N bytes     plugin_name           ASCII string (e.g. "mysql_native_password")
        //1 + null_pos             1 byte      null_terminator       0x00 ('\0')
        //1 + null_pos + 1 .. End  Rest        new_nonce             New nonce data bytes for the plugin

        //AuthMoreData Packet Layout (0x01)

        //Offset Range             Length      Field Name            Description / Value
        //─────────────────────────────────────────────────────────────────────────────────────────────
        //0                        1 byte      header                0x01 (AuthMoreData status byte)
        //1                        1 byte      auth_status           0x03 = FAST_AUTH_SUCCESS
        //                                                           0x04 = PERFORM_FULL_AUTHENTICATION
    }

    /// Executes a SQL query using COM_QUERY (0x03).
    /// Executes a SQL query and parses the full resultset.
    pub async fn query(&mut self, query: &str) -> Result<QueryResult> {
        // 1. Send COM_QUERY (0x03)
        let mut payload = Vec::with_capacity(1 + query.len());
        payload.push(COM_QUERY);
        payload.extend_from_slice(query.as_bytes());
        network::write_packet(&mut self.stream, 0, &payload).await?;
        info!("COM_QUERY sent: {}", query);
        // 2. Read first response packet
        let (_seq, res_bytes) = network::read_packet(&mut self.stream).await?;
        if res_bytes.is_empty() {
            return Err(MySqlError::ProtocolViolation("Empty query response".into()));
        }
        match res_bytes[0] {
            ERR_PACKET => Err(ErrPacket::into_error(&res_bytes)),
            OK_PACKET => {
                // OK packet (0 rows returned)
                Ok(QueryResult {
                    columns: Vec::new(),
                    rows: Vec::new(),
                })
            }
            _ => {
                // Resultset stream! First byte is column count
                let mut pos = 0usize;
                let col_count = read_lenenc_int(&res_bytes, &mut pos)?
                    .ok_or_else(|| MySqlError::ProtocolViolation("Invalid column count".into()))?
                    as usize;
                // Read Column Definitions
                let mut columns = Vec::with_capacity(col_count);
                for _ in 0..col_count {
                    let (_seq, col_payload) = network::read_packet(&mut self.stream).await?;
                    let col_def = ColumnDef::parse(&col_payload)?;
                    columns.push(col_def);
                }
                // Without CLIENT_DEPRECATE_EOF (we don't request it), the
                // column definitions are terminated by an EOF packet.
                let (_seq, eof) = network::read_packet(&mut self.stream).await?;
                if ErrPacket::is_err(&eof) {
                    return Err(ErrPacket::into_error(&eof));
                }
                if !is_eof_packet(&eof) {
                    return Err(MySqlError::ProtocolViolation(format!(
                        "expected EOF after {col_count} column definitions, got a {}-byte \
                         packet starting with 0x{:02X}",
                        eof.len(),
                        eof.first().copied().unwrap_or_default()
                    )));
                }

                // Rows until EOF or ERR. The first byte alone cannot decide:
                // a row whose first cell is '' starts with 0x00 (length 0),
                // and a cell of >= 16 MiB starts with 0xFE (8-byte length).
                let mut rows = Vec::new();
                loop {
                    let (_seq, row_payload) = network::read_packet(&mut self.stream).await?;
                    if is_eof_packet(&row_payload) {
                        break;
                    }
                    if ErrPacket::is_err(&row_payload) {
                        return Err(ErrPacket::into_error(&row_payload));
                    }
                    let mut row_pos = 0usize;
                    let mut row_cells = Vec::with_capacity(col_count);
                    for _ in 0..col_count {
                        let cell = read_lenenc_str(&row_payload, &mut row_pos)?;
                        row_cells.push(cell);
                    }
                    if row_pos != row_payload.len() {
                        return Err(MySqlError::ProtocolViolation(format!(
                            "row packet has {} trailing bytes after {col_count} columns",
                            row_payload.len() - row_pos
                        )));
                    }
                    rows.push(row_cells);
                }
                Ok(QueryResult { columns, rows })
            }
        }
    }

    pub async fn register_slave(&mut self, server_id: u32) -> Result<()> {
        let report_host = "rust-cdc";
        let host_bytes = report_host.as_bytes();
        let mut payload = Vec::new();
        payload.push(COM_REGISTER_SLAVE); // COM_REGISTER_SLAVE (1 byte)
        payload.extend_from_slice(&server_id.to_le_bytes()); // server_id (4 bytes u32 LE)
        payload.push(host_bytes.len() as u8); // report_host length (1 byte)
        payload.extend_from_slice(host_bytes); // report_host string
        payload.push(0); // report_user length (0)
        payload.push(0); // report_password length (0)
        payload.extend_from_slice(&0u16.to_le_bytes()); // report_port (0)
        payload.extend_from_slice(&0u32.to_le_bytes()); // fake_rpl_option (0)
        payload.extend_from_slice(&0u32.to_le_bytes()); // master_id (0)

        // 1. Send COM_REGISTER_SLAVE packet (seq = 0)
        network::write_packet(&mut self.stream, 0, &payload).await?;
        info!("COM_REGISTER_SLAVE sent with server_id: {}", server_id);

        // 2. Read OK packet (seq = 1)
        let (_seq, res_bytes) = network::read_packet(&mut self.stream).await?;
        if res_bytes.is_empty() {
            return Err(MySqlError::ProtocolViolation(
                "Empty response from COM_REGISTER_SLAVE".into(),
            ));
        }
        if res_bytes[0] == OK_PACKET {
            info!(
                "🎉 Successfully registered as replication slave (server_id={})!",
                server_id
            );
            Ok(())
        } else if res_bytes[0] == ERR_PACKET {
            Err(ErrPacket::into_error(&res_bytes))
        } else {
            Err(MySqlError::ProtocolViolation(
                "Unexpected response from COM_REGISTER_SLAVE".into(),
            ))
        }
    }

    /// Requests live binary log streaming starting from filename and position (COM_BINLOG_DUMP 0x12).
    pub async fn request_binlog_dump(
        &mut self,
        server_id: u32,
        filename: &str,
        pos: u32,
    ) -> Result<()> {
        let mut payload = Vec::new();
        payload.push(COM_BINLOG_DUMP); // COM_BINLOG_DUMP (1 byte)
        payload.extend_from_slice(&pos.to_le_bytes()); // binlog_position (4 bytes u32 LE)
        payload.extend_from_slice(&0u16.to_le_bytes()); // flags (2 bytes u16 LE)
        payload.extend_from_slice(&server_id.to_le_bytes()); // server_id (4 bytes u32 LE)
        payload.extend_from_slice(filename.as_bytes()); // binlog_filename (raw bytes, no null terminator)
                                                        // Send COM_BINLOG_DUMP packet (seq = 0)
        network::write_packet(&mut self.stream, 0, &payload).await?;
        info!(
            "COM_BINLOG_DUMP sent: filename={}, pos={}, server_id={}",
            filename, pos, server_id
        );
        Ok(())
    }

    /// Queries the MySQL server for current binary log coordinates (SHOW MASTER STATUS / SHOW BINARY LOG STATUS).
    pub async fn get_master_status(&mut self) -> Result<(String, u32)> {
        // MySQL 8.0 uses SHOW MASTER STATUS; MySQL 8.4+ aliases it to SHOW BINARY LOG STATUS
        let res = match self.query("SHOW MASTER STATUS;").await {
            Ok(r) if !r.rows.is_empty() => r,
            _ => self.query("SHOW BINARY LOG STATUS;").await?,
        };

        if res.rows.is_empty() {
            return Err(MySqlError::CommandError(
                "Binary logging appears disabled on MySQL (SHOW MASTER STATUS returned 0 rows)"
                    .into(),
            ));
        }

        let row = &res.rows[0];
        let file = row.first().and_then(|c| c.clone()).ok_or_else(|| {
            MySqlError::CommandError("Missing File column in SHOW MASTER STATUS".into())
        })?;

        let pos_str = row.get(1).and_then(|c| c.clone()).ok_or_else(|| {
            MySqlError::CommandError("Missing Position column in SHOW MASTER STATUS".into())
        })?;

        let pos = pos_str.parse::<u32>().map_err(|e| {
            MySqlError::CommandError(format!(
                "Invalid numeric position '{}' in SHOW MASTER STATUS: {}",
                pos_str, e
            ))
        })?;

        Ok((file, pos))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    /// A fake server that accepts one connection and answers with `first_packet`
    /// (framed as sequence 0) instead of a greeting.
    async fn fake_server(first_packet: Vec<u8>) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            network::write_packet(&mut socket, 0, &first_packet)
                .await
                .unwrap();
            socket.shutdown().await.ok();
        });
        port
    }

    async fn connect_to(port: u16) -> Result<Connection> {
        Connection::connect(ConnectionOptions {
            host: "127.0.0.1",
            port,
            user: "u",
            password: "p",
        })
        .await
    }

    #[tokio::test]
    async fn err_packet_instead_of_greeting_is_a_server_error() {
        // Pre-greeting errors carry no '#'/SQLSTATE (no capabilities agreed yet).
        let mut packet = vec![0xFF];
        packet.extend_from_slice(&1040u16.to_le_bytes());
        packet.extend_from_slice(b"Too many connections");

        let err = connect_to(fake_server(packet).await).await.err().unwrap();
        match err {
            MySqlError::Server(e) => {
                assert_eq!(e.code, 1040);
                assert_eq!(e.message, "Too many connections");
            }
            other => panic!("expected MySqlError::Server, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn non_v10_greeting_is_still_unsupported_protocol() {
        let err = connect_to(fake_server(vec![9, b'x', 0]).await)
            .await
            .err()
            .unwrap();
        assert!(matches!(err, MySqlError::UnsupportedProtocol(9)), "{err:?}");
    }
}
