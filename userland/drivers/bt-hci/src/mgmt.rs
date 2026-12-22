// w24-t begin (the whole file)
//! The Bluetooth management protocol (Linux's `HCI_CHANNEL_CONTROL`, BlueZ's
//! `doc/mgmt-api.txt`): the numbers and the packet encoding. Every packet is `code u16, index
//! u16, length u16` (little-endian) then the parameters. Written for Hydra.

use alloc::vec::Vec;

/// The protocol version this host speaks (BlueZ 5.85's bluetoothd checks for 1.x and uses
/// some commands only from 1.4, 1.8, 1.22, 1.23 on).
pub const VERSION: u8 = 1;
pub const REVISION: u16 = 23;

/// No controller (commands for the protocol itself).
pub const INDEX_NONE: u16 = 0xFFFF;

// Commands
pub const OP_READ_VERSION: u16 = 0x0001;
pub const OP_READ_COMMANDS: u16 = 0x0002;
pub const OP_READ_INDEX_LIST: u16 = 0x0003;
pub const OP_READ_INFO: u16 = 0x0004;
pub const OP_SET_POWERED: u16 = 0x0005;
pub const OP_SET_DISCOVERABLE: u16 = 0x0006;
pub const OP_SET_CONNECTABLE: u16 = 0x0007;
pub const OP_SET_FAST_CONNECTABLE: u16 = 0x0008;
pub const OP_SET_BONDABLE: u16 = 0x0009;
pub const OP_SET_LINK_SECURITY: u16 = 0x000A;
pub const OP_SET_SSP: u16 = 0x000B;
pub const OP_SET_HS: u16 = 0x000C;
pub const OP_SET_LE: u16 = 0x000D;
pub const OP_SET_DEV_CLASS: u16 = 0x000E;
pub const OP_SET_LOCAL_NAME: u16 = 0x000F;
pub const OP_ADD_UUID: u16 = 0x0010;
pub const OP_REMOVE_UUID: u16 = 0x0011;
pub const OP_LOAD_LINK_KEYS: u16 = 0x0012;
pub const OP_LOAD_LONG_TERM_KEYS: u16 = 0x0013;
pub const OP_DISCONNECT: u16 = 0x0014;
pub const OP_GET_CONNECTIONS: u16 = 0x0015;
pub const OP_PIN_CODE_REPLY: u16 = 0x0016;
pub const OP_PIN_CODE_NEG_REPLY: u16 = 0x0017;
pub const OP_SET_IO_CAPABILITY: u16 = 0x0018;
pub const OP_PAIR_DEVICE: u16 = 0x0019;
pub const OP_CANCEL_PAIR_DEVICE: u16 = 0x001A;
pub const OP_UNPAIR_DEVICE: u16 = 0x001B;
pub const OP_USER_CONFIRM_REPLY: u16 = 0x001C;
pub const OP_USER_CONFIRM_NEG_REPLY: u16 = 0x001D;
pub const OP_USER_PASSKEY_REPLY: u16 = 0x001E;
pub const OP_USER_PASSKEY_NEG_REPLY: u16 = 0x001F;
pub const OP_READ_LOCAL_OOB_DATA: u16 = 0x0020;
pub const OP_ADD_REMOTE_OOB_DATA: u16 = 0x0021;
pub const OP_REMOVE_REMOTE_OOB_DATA: u16 = 0x0022;
pub const OP_START_DISCOVERY: u16 = 0x0023;
pub const OP_STOP_DISCOVERY: u16 = 0x0024;
pub const OP_CONFIRM_NAME: u16 = 0x0025;
pub const OP_BLOCK_DEVICE: u16 = 0x0026;
pub const OP_UNBLOCK_DEVICE: u16 = 0x0027;
pub const OP_SET_DEVICE_ID: u16 = 0x0028;
pub const OP_SET_ADVERTISING: u16 = 0x0029;
pub const OP_SET_BREDR: u16 = 0x002A;
pub const OP_SET_STATIC_ADDRESS: u16 = 0x002B;
pub const OP_SET_SCAN_PARAMS: u16 = 0x002C;
pub const OP_SET_SECURE_CONN: u16 = 0x002D;
pub const OP_SET_DEBUG_KEYS: u16 = 0x002E;
pub const OP_SET_PRIVACY: u16 = 0x002F;
pub const OP_LOAD_IRKS: u16 = 0x0030;
pub const OP_GET_CONN_INFO: u16 = 0x0031;
pub const OP_ADD_DEVICE: u16 = 0x0033;
pub const OP_REMOVE_DEVICE: u16 = 0x0034;
pub const OP_LOAD_CONN_PARAM: u16 = 0x0035;
pub const OP_READ_UNCONF_INDEX_LIST: u16 = 0x0036;
pub const OP_START_SERVICE_DISCOVERY: u16 = 0x003A;
pub const OP_READ_EXT_INDEX_LIST: u16 = 0x003C;
pub const OP_READ_ADV_FEATURES: u16 = 0x003D;
pub const OP_READ_EXT_INFO: u16 = 0x0042;
pub const OP_SET_APPEARANCE: u16 = 0x0043;
pub const OP_SET_BLOCKED_KEYS: u16 = 0x0046;
pub const OP_SET_WIDEBAND_SPEECH: u16 = 0x0047;
pub const OP_READ_CONTROLLER_CAP: u16 = 0x0048;
pub const OP_READ_EXP_FEATURES_INFO: u16 = 0x0049;
pub const OP_SET_EXP_FEATURE: u16 = 0x004A;
pub const OP_READ_DEF_SYSTEM_CONFIG: u16 = 0x004B;
pub const OP_SET_DEF_SYSTEM_CONFIG: u16 = 0x004C;
pub const OP_GET_DEVICE_FLAGS: u16 = 0x004F;
pub const OP_SET_DEVICE_FLAGS: u16 = 0x0050;

// Events
pub const EV_CMD_COMPLETE: u16 = 0x0001;
pub const EV_CMD_STATUS: u16 = 0x0002;
pub const EV_INDEX_ADDED: u16 = 0x0004;
pub const EV_INDEX_REMOVED: u16 = 0x0005;
pub const EV_NEW_SETTINGS: u16 = 0x0006;
pub const EV_CLASS_OF_DEV_CHANGED: u16 = 0x0007;
pub const EV_LOCAL_NAME_CHANGED: u16 = 0x0008;
pub const EV_NEW_LINK_KEY: u16 = 0x0009;
pub const EV_DEVICE_CONNECTED: u16 = 0x000B;
pub const EV_DEVICE_DISCONNECTED: u16 = 0x000C;
pub const EV_CONNECT_FAILED: u16 = 0x000D;
pub const EV_PIN_CODE_REQUEST: u16 = 0x000E;
pub const EV_USER_CONFIRM_REQUEST: u16 = 0x000F;
pub const EV_USER_PASSKEY_REQUEST: u16 = 0x0010;
pub const EV_AUTH_FAILED: u16 = 0x0011;
pub const EV_DEVICE_FOUND: u16 = 0x0012;
pub const EV_DISCOVERING: u16 = 0x0013;
pub const EV_DEVICE_UNPAIRED: u16 = 0x0016;
pub const EV_PASSKEY_NOTIFY: u16 = 0x0017;
pub const EV_EXT_INDEX_ADDED: u16 = 0x0020;
pub const EV_EXT_INDEX_REMOVED: u16 = 0x0021;
pub const EV_UNCONF_INDEX_ADDED: u16 = 0x001D;
pub const EV_UNCONF_INDEX_REMOVED: u16 = 0x001E;
pub const EV_NEW_CONFIG_OPTIONS: u16 = 0x001F;
pub const EV_EXT_INFO_CHANGED: u16 = 0x0025;
pub const EV_EXP_FEATURE_CHANGED: u16 = 0x0027;
// w25-t: LE keys
pub const EV_NEW_LONG_TERM_KEY: u16 = 0x000A;
pub const EV_NEW_IRK: u16 = 0x0018;

/// 24-T review 1 (M2): the events a control socket without CAP_NET_ADMIN gets (Linux's
/// `mgmt_untrusted_events`): which adapters exist and their settings, names and class.
/// Never link keys, pairing questions, connections or discovery results.
pub fn untrusted_event(code: u16) -> bool {
    matches!(
        code,
        EV_INDEX_ADDED | EV_INDEX_REMOVED | EV_NEW_SETTINGS | EV_CLASS_OF_DEV_CHANGED | EV_LOCAL_NAME_CHANGED | EV_UNCONF_INDEX_ADDED | EV_UNCONF_INDEX_REMOVED | EV_NEW_CONFIG_OPTIONS | EV_EXT_INDEX_ADDED | EV_EXT_INDEX_REMOVED | EV_EXT_INFO_CHANGED | EV_EXP_FEATURE_CHANGED
    )
}

// Statuses
pub const SUCCESS: u8 = 0x00;
pub const UNKNOWN_COMMAND: u8 = 0x01;
pub const NOT_CONNECTED: u8 = 0x02;
pub const FAILED: u8 = 0x03;
pub const CONNECT_FAILED: u8 = 0x04;
pub const AUTH_FAILED: u8 = 0x05;
pub const NOT_PAIRED: u8 = 0x06;
pub const NO_RESOURCES: u8 = 0x07;
pub const TIMEOUT: u8 = 0x08;
pub const ALREADY_CONNECTED: u8 = 0x09;
pub const BUSY: u8 = 0x0A;
pub const REJECTED: u8 = 0x0B;
pub const NOT_SUPPORTED: u8 = 0x0C;
pub const INVALID_PARAMS: u8 = 0x0D;
pub const DISCONNECTED: u8 = 0x0E;
pub const NOT_POWERED: u8 = 0x0F;
pub const CANCELLED: u8 = 0x10;
pub const INVALID_INDEX: u8 = 0x11;
pub const RFKILLED: u8 = 0x12;
pub const ALREADY_PAIRED: u8 = 0x13;
pub const PERMISSION_DENIED: u8 = 0x14;

// Settings
pub const S_POWERED: u32 = 1 << 0;
pub const S_CONNECTABLE: u32 = 1 << 1;
pub const S_FAST_CONNECTABLE: u32 = 1 << 2;
pub const S_DISCOVERABLE: u32 = 1 << 3;
pub const S_BONDABLE: u32 = 1 << 4;
pub const S_LINK_SECURITY: u32 = 1 << 5;
pub const S_SSP: u32 = 1 << 6;
pub const S_BREDR: u32 = 1 << 7;
pub const S_LE: u32 = 1 << 9;
pub const S_SECURE_CONN: u32 = 1 << 11;
/// What this host supports.
pub const SUPPORTED: u32 = S_POWERED | S_CONNECTABLE | S_FAST_CONNECTABLE | S_DISCOVERABLE | S_BONDABLE | S_LINK_SECURITY | S_SSP | S_BREDR | S_LE | S_SECURE_CONN;

/// Address types.
pub const ADDR_BREDR: u8 = 0;
pub const ADDR_LE_PUBLIC: u8 = 1;
pub const ADDR_LE_RANDOM: u8 = 2;

/// `MGMT_EV_DEVICE_FOUND` flags.
pub const FOUND_CONFIRM_NAME: u32 = 1 << 0;
pub const FOUND_LEGACY_PAIRING: u32 = 1 << 1;
pub const FOUND_NOT_CONNECTABLE: u32 = 1 << 2;
pub const FOUND_NAME_REQUEST_FAILED: u32 = 1 << 4;
pub const FOUND_SCAN_RSP: u32 = 1 << 5;

/// Discovery type bits.
pub const DISC_BREDR: u8 = 1;
pub const DISC_LE: u8 = 6;

/// Commands answered here, in the order `READ_COMMANDS` lists them (only these: bluetoothd
/// picks features by what this list holds).
pub const COMMANDS: &[u16] = &[
    OP_READ_VERSION,
    OP_READ_COMMANDS,
    OP_READ_INDEX_LIST,
    OP_READ_INFO,
    OP_SET_POWERED,
    OP_SET_DISCOVERABLE,
    OP_SET_CONNECTABLE,
    OP_SET_FAST_CONNECTABLE,
    OP_SET_BONDABLE,
    OP_SET_LINK_SECURITY,
    OP_SET_SSP,
    OP_SET_LE,
    OP_SET_DEV_CLASS,
    OP_SET_LOCAL_NAME,
    OP_ADD_UUID,
    OP_REMOVE_UUID,
    OP_LOAD_LINK_KEYS,
    OP_LOAD_LONG_TERM_KEYS,
    OP_DISCONNECT,
    OP_GET_CONNECTIONS,
    OP_PIN_CODE_REPLY,
    OP_PIN_CODE_NEG_REPLY,
    OP_SET_IO_CAPABILITY,
    OP_PAIR_DEVICE,
    OP_CANCEL_PAIR_DEVICE,
    OP_UNPAIR_DEVICE,
    OP_USER_CONFIRM_REPLY,
    OP_USER_CONFIRM_NEG_REPLY,
    OP_USER_PASSKEY_REPLY,
    OP_USER_PASSKEY_NEG_REPLY,
    OP_START_DISCOVERY,
    OP_STOP_DISCOVERY,
    OP_CONFIRM_NAME,
    OP_BLOCK_DEVICE,
    OP_UNBLOCK_DEVICE,
    OP_SET_DEVICE_ID,
    OP_SET_BREDR,
    OP_SET_SECURE_CONN,
    OP_LOAD_IRKS,
    OP_GET_CONN_INFO,
    OP_ADD_DEVICE,
    OP_REMOVE_DEVICE,
    OP_LOAD_CONN_PARAM,
    OP_READ_UNCONF_INDEX_LIST,
    OP_START_SERVICE_DISCOVERY,
    OP_READ_EXT_INDEX_LIST,
    OP_READ_EXT_INFO,
    OP_SET_APPEARANCE,
];
/// Events sent, for `READ_COMMANDS`.
pub const EVENTS: &[u16] = &[
    EV_CMD_COMPLETE,
    EV_CMD_STATUS,
    EV_INDEX_ADDED,
    EV_INDEX_REMOVED,
    EV_NEW_SETTINGS,
    EV_CLASS_OF_DEV_CHANGED,
    EV_LOCAL_NAME_CHANGED,
    EV_NEW_LINK_KEY,
    EV_DEVICE_CONNECTED,
    EV_DEVICE_DISCONNECTED,
    EV_CONNECT_FAILED,
    EV_PIN_CODE_REQUEST,
    EV_USER_CONFIRM_REQUEST,
    EV_USER_PASSKEY_REQUEST,
    EV_AUTH_FAILED,
    EV_DEVICE_FOUND,
    EV_DISCOVERING,
    EV_DEVICE_UNPAIRED,
    EV_PASSKEY_NOTIFY,
    EV_NEW_LONG_TERM_KEY,
    EV_NEW_IRK,
    EV_EXT_INDEX_ADDED,
    EV_EXT_INDEX_REMOVED,
];

/// Commands an untrusted socket (no `CAP_NET_ADMIN`) may send: they only read.
pub fn read_only(op: u16) -> bool {
    matches!(op, OP_READ_VERSION | OP_READ_COMMANDS | OP_READ_INDEX_LIST | OP_READ_INFO | OP_READ_UNCONF_INDEX_LIST | OP_READ_EXT_INDEX_LIST | OP_READ_EXT_INFO)
}

/// A management packet.
pub fn packet(code: u16, index: u16, params: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(6 + params.len());
    v.extend_from_slice(&code.to_le_bytes());
    v.extend_from_slice(&index.to_le_bytes());
    v.extend_from_slice(&(params.len() as u16).to_le_bytes());
    v.extend_from_slice(params);
    v
}

/// A packet's parts: `(code, index, parameters)`, if its length field matches.
pub fn parse(p: &[u8]) -> Option<(u16, u16, &[u8])> {
    if p.len() < 6 {
        return None;
    }
    let len = u16::from_le_bytes([p[4], p[5]]) as usize;
    if p.len() != 6 + len {
        return None;
    }
    Some((u16::from_le_bytes([p[0], p[1]]), u16::from_le_bytes([p[2], p[3]]), &p[6..]))
}

/// `MGMT_EV_CMD_COMPLETE` for command `op`.
pub fn complete(index: u16, op: u16, status: u8, data: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(3 + data.len());
    p.extend_from_slice(&op.to_le_bytes());
    p.push(status);
    p.extend_from_slice(data);
    packet(EV_CMD_COMPLETE, index, &p)
}

/// `MGMT_EV_CMD_STATUS` for command `op`.
pub fn status(index: u16, op: u16, status: u8) -> Vec<u8> {
    let mut p = [0u8; 3];
    p[..2].copy_from_slice(&op.to_le_bytes());
    p[2] = status;
    packet(EV_CMD_STATUS, index, &p)
}

/// An address with its type, as the protocol carries it (`struct mgmt_addr_info`).
pub fn addr_info(a: &[u8; 6], ty: u8) -> [u8; 7] {
    let mut b = [0u8; 7];
    b[..6].copy_from_slice(a);
    b[6] = ty;
    b
}

/// The address at the start of `p` (`struct mgmt_addr_info`).
pub fn parse_addr(p: &[u8]) -> Option<([u8; 6], u8)> {
    if p.len() < 7 {
        return None;
    }
    let mut a = [0u8; 6];
    a.copy_from_slice(&p[..6]);
    Some((a, p[6]))
}
// w24-t end
