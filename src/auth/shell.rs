use super::sessions::ClientKind;

pub const TICKET_TTL: i64 = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellTicket {
    pub client: ClientKind,
    pub session_id: String,
    pub uid: u32,
    pub username: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellGrant {
    pub client: ClientKind,
    pub session_id: String,
    pub uid: u32,
    pub username: String,
    pub shell: String,
}
