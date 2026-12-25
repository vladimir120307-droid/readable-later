//! What can be said about a connection.

/// How well the mail is wrapped, from bad to good.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub enum Class {
    /// Not encrypted. Everybody on the way can read it today.
    Open,
    /// Encrypted, but the key was agreed on in a way that a quantum computer can undo. A recording is enough.
    Later,
    /// The key exchange also withstands quantum computers, as far as is known today.
    Sealed,
    Unknown,
}

impl Class {
    pub fn word(self) -> &'static str {
        ["open", "later", "sealed", "unknown"][self as usize]
    }
}

/// Who keeps a connection from being sealed.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Fault {
    Nobody,
    Client,
    Server,
}

impl Fault {
    pub fn word(self) -> &'static str {
        ["", "client", "server"][self as usize]
    }
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Verdict {
    pub class: Class,
    /// For example "TLS 1.3, X25519".
    pub how: String,
    pub why: String,
    pub fault: Fault,
    /// The name of the server, if the connection says it.
    pub name: Option<String>,
}

impl Verdict {
    pub fn new(class: Class, how: impl Into<String>, why: impl Into<String>, fault: Fault) -> Verdict {
        Verdict { class, how: how.into(), why: why.into(), fault, name: None }
    }
}
