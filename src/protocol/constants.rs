#![allow(dead_code)]

// Commands (COM_*):
pub const COM_QUIT: u8 = 0x01;
pub const COM_INIT_DB: u8 = 0x02;
pub const COM_QUERY: u8 = 0x03;
pub const COM_BINLOG_DUMP: u8 = 0x12;
pub const COM_REGISTER_SLAVE: u8 = 0x15;

// Packet Response Markers:
pub const OK_PACKET: u8 = 0x00;
pub const AUTH_MORE_DATA: u8 = 0x01;
pub const EOF_PACKET: u8 = 0xFE;
pub const ERR_PACKET: u8 = 0xFF;

// Auth More Data Status:
pub const AUTH_FAST_SUCCESS: u8 = 0x03;
pub const AUTH_PERFORM_FULL: u8 = 0x04;

//Binlog Event Types:
pub const QUERY_EVENT: u8 = 0x02;
pub const ROTATE_EVENT: u8 = 0x04;
pub const FORMAT_DESCRIPTION_EVENT: u8 = 0x0F;
pub const XID_EVENT: u8 = 0x10;
pub const TABLE_MAP_EVENT: u8 = 0x13;
pub const WRITE_ROWS_EVENT_V2: u8 = 0x1E;
pub const UPDATE_ROWS_EVENT_V2: u8 = 0x1F;
pub const DELETE_ROWS_EVENT_V2: u8 = 0x20;
pub const HEARTBEAT_LOG_EVENT: u8 = 0x1B; // 27 decimal
pub const PREVIOUS_GTIDS_LOG_EVENT: u8 = 0x23; // 35 decimal

// MySQL Column Types (MYSQL_TYPE_*):
pub const MYSQL_TYPE_DECIMAL: u8 = 0x00;
pub const MYSQL_TYPE_TINY: u8 = 0x01;
pub const MYSQL_TYPE_SHORT: u8 = 0x02;
pub const MYSQL_TYPE_LONG: u8 = 0x03;
pub const MYSQL_TYPE_FLOAT: u8 = 0x04;
pub const MYSQL_TYPE_DOUBLE: u8 = 0x05;
pub const MYSQL_TYPE_NULL: u8 = 0x06;
pub const MYSQL_TYPE_TIMESTAMP: u8 = 0x07;
pub const MYSQL_TYPE_LONGLONG: u8 = 0x08;
pub const MYSQL_TYPE_INT24: u8 = 0x09;
pub const MYSQL_TYPE_DATE: u8 = 0x0A;
pub const MYSQL_TYPE_TIME: u8 = 0x0B;
pub const MYSQL_TYPE_DATETIME: u8 = 0x0C;
pub const MYSQL_TYPE_YEAR: u8 = 0x0D;
pub const MYSQL_TYPE_NEWDATE: u8 = 0x0E;
pub const MYSQL_TYPE_VARCHAR: u8 = 0x0F;
pub const MYSQL_TYPE_BIT: u8 = 0x10;
pub const MYSQL_TYPE_TIMESTAMP2: u8 = 0x11;
pub const MYSQL_TYPE_DATETIME2: u8 = 0x12;
pub const MYSQL_TYPE_TIME2: u8 = 0x13;
pub const MYSQL_TYPE_JSON: u8 = 0xF5;
pub const MYSQL_TYPE_NEWDECIMAL: u8 = 0xF6;
pub const MYSQL_TYPE_ENUM: u8 = 0xF7;
pub const MYSQL_TYPE_SET: u8 = 0xF8;
pub const MYSQL_TYPE_TINY_BLOB: u8 = 0xF9;
pub const MYSQL_TYPE_MEDIUM_BLOB: u8 = 0xFA;
pub const MYSQL_TYPE_LONG_BLOB: u8 = 0xFB;
pub const MYSQL_TYPE_BLOB: u8 = 0xFC;
pub const MYSQL_TYPE_VAR_STRING: u8 = 0xFD;
pub const MYSQL_TYPE_STRING: u8 = 0xFE;
pub const MYSQL_TYPE_GEOMETRY: u8 = 0xFF;
