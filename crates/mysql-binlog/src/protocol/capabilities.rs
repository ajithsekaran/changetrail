// Tells the server: "The client supports password hashes longer than the old 8-byte limit.
pub const CLIENT_LONG_PASSWORD: u32 = 0x0000_0001;

// It tells the server: "I speak modern Protocol 41, not the legacy 3.20/4.0 protocol.
pub const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;

// Tells the server: "I support modern 20-byte cryptographic nonces.
pub const CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;

// Tells the server: "Do not assume we only speak mysql_native_password. We support dynamic auth plugin negotiation.
pub const CLIENT_PLUGIN_AUTH: u32 = 0x0008_0000;

pub const DEFAULT_CAPABILITIES: u32 =
    CLIENT_LONG_PASSWORD | CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH;
