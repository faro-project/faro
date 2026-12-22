//! The conversation with the screen-cast portal on the session bus
//! (`org.freedesktop.portal.ScreenCast`, docs/LINUX.md §6.2).
//!
//! ```text
//! agent                                   xdg-desktop-portal
//!   │ CreateSession ─────────────────────────▶│
//!   │◀───────────── Response: session_handle ─│
//!   │ SelectSources(monitors, several,        │
//!   │   persist until revoked, restore_token)▶│
//!   │◀──────────────────────────── Response ──│
//!   │ Start ─────────────────────────────────▶│  the desktop's dialog,
//!   │◀──── Response: streams, restore_token ──│  unless the token restores
//!   │ OpenPipeWireRemote ────────────────────▶│
//!   │◀───────────────────── a PipeWire socket │
//! ```
//!
//! Every call but the last answers twice: at once with a request object,
//! and later with that object's `Response` signal. The agent names the
//! request itself (a `handle_token`), so it subscribes to the signal
//! before it calls and can't miss an answer that comes at once.
//!
//! **Whose answers count.** Signals are taken only from the bus
//! connection that owns the portal's name when the conversation starts. A
//! `Response` any other program on the session bus sends to the agent's
//! request path is not seen. (A member can still replace the portal
//! itself, which runs as them: §5.4. That is the service's check to make,
//! task T18.)
//!
//! Nothing here keeps or logs the restore token.

use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use futures_util::StreamExt;
use zbus::names::{BusName, InterfaceName, OwnedUniqueName};
use zbus::zvariant::{Dict, ObjectPath, OwnedValue, Value};
use zbus::{MatchRule, MessageStream};

use super::proto::{self, Response, Stream};
use super::rules::Answer;

/// How long a request that needs no person may take to answer.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Why the screen isn't shared.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PortalError {
    /// The session bus can't be reached.
    #[error("no session bus: {0}")]
    NoBus(String),
    /// Nothing owns the portal's name, or it has no screen cast.
    #[error("no screen-cast portal: {0}")]
    NoPortal(String),
    /// The person declined the desktop's dialog, or closed it.
    #[error("sharing the screen was declined")]
    Declined,
    /// The portal failed, or stopped answering.
    #[error("the screen-cast portal failed: {0}")]
    Failed(String),
}

impl PortalError {
    /// The error as the rules see it.
    pub fn answer(&self) -> Answer {
        match self {
            PortalError::NoBus(_) | PortalError::NoPortal(_) => Answer::Unavailable,
            PortalError::Declined => Answer::Declined,
            PortalError::Failed(_) => Answer::Failed,
        }
    }
}

fn failed(what: &str, e: impl std::fmt::Display) -> PortalError {
    PortalError::Failed(format!("{what}: {e}"))
}

/// A D-Bus error from a call to the portal: a name nobody owns or an
/// interface that isn't there means no portal; anything else is a failure.
fn call_error(what: &str, e: zbus::Error) -> PortalError {
    if let zbus::Error::MethodError(name, _, _) = &e {
        let name = name.as_str();
        if [
            ".ServiceUnknown",
            ".NameHasNoOwner",
            ".UnknownInterface",
            ".UnknownMethod",
            ".UnknownObject",
            ".UnknownProperty",
        ]
        .iter()
        .any(|end| name.ends_with(end))
        {
            return PortalError::NoPortal(format!("{what}: {name}"));
        }
    }
    failed(what, e)
}

/// An open share: the screen is being cast until this is dropped or the
/// desktop ends it.
pub struct Share {
    /// The monitors shared, as the portal listed them.
    pub streams: Vec<Stream>,
    /// The restore token for next time, if the desktop will remember.
    pub token: Option<String>,
    /// The PipeWire connection the streams are read from. Taken by the
    /// reader.
    pub remote: Option<OwnedFd>,
    session: String,
    closed: MessageStream,
    owner_changed: MessageStream,
}

impl std::fmt::Debug for Share {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Share")
            .field("streams", &self.streams)
            .field("token", &self.token.is_some())
            .finish_non_exhaustive()
    }
}

/// A connection to the session bus, for sharing the screen.
pub struct Portal {
    conn: zbus::Connection,
    unique: String,
    pid: u32,
    next: AtomicU32,
}

type Results = HashMap<String, OwnedValue>;

/// The value under `key` in an `a{sv}`, without the variant around it.
fn dict_get<'a>(dict: &'a Dict<'_, '_>, key: &str) -> Option<&'a Value<'a>> {
    dict.iter().find_map(|(k, v)| match k {
        Value::Str(k) if k.as_str() == key => Some(unwrap_variant(v)),
        _ => None,
    })
}

fn unwrap_variant<'a>(v: &'a Value<'a>) -> &'a Value<'a> {
    match v {
        Value::Value(inner) => unwrap_variant(inner),
        other => other,
    }
}

fn pair(v: &Value<'_>) -> Option<(i32, i32)> {
    let Value::Structure(s) = v else { return None };
    match s.fields() {
        [Value::I32(a), Value::I32(b)] => Some((*a, *b)),
        _ => None,
    }
}

/// The `streams` of a `Start` answer (`a(ua{sv})`). Entries that aren't
/// what the documentation says are left out.
pub fn streams_from(value: &Value<'_>) -> Vec<Stream> {
    let Value::Array(items) = unwrap_variant(value) else {
        return Vec::new();
    };
    items
        .inner()
        .iter()
        .filter_map(|item| {
            let Value::Structure(s) = item else {
                return None;
            };
            let [Value::U32(node), Value::Dict(props)] = s.fields() else {
                return None;
            };
            Some(Stream {
                node: *node,
                position: dict_get(props, "position").and_then(pair),
                size: dict_get(props, "size").and_then(pair),
                source_type: match dict_get(props, "source_type") {
                    Some(Value::U32(t)) => Some(*t),
                    _ => None,
                },
            })
        })
        .collect()
}

fn string_in(results: &Results, key: &str) -> Option<String> {
    match unwrap_variant(results.get(key)?) {
        Value::Str(s) => Some(s.as_str().to_owned()),
        Value::ObjectPath(p) => Some(p.as_str().to_owned()),
        _ => None,
    }
}

impl Portal {
    /// Connect to the session bus (`address`: a bus address to use in its
    /// place, for tests).
    pub async fn connect(address: Option<&str>) -> Result<Portal, PortalError> {
        let builder = match address {
            None => zbus::connection::Builder::session(),
            Some(a) => zbus::connection::Builder::address(a),
        }
        .map_err(|e| PortalError::NoBus(e.to_string()))?;
        let conn = builder
            .build()
            .await
            .map_err(|e| PortalError::NoBus(e.to_string()))?;
        let unique = conn
            .unique_name()
            .map(|n| n.as_str().to_owned())
            .ok_or_else(|| PortalError::NoBus("the bus gave the agent no name".into()))?;
        Ok(Portal {
            conn,
            unique,
            pid: std::process::id(),
            next: AtomicU32::new(1),
        })
    }

    /// The session bus connection, for the backend's other questions to
    /// the desktop.
    pub fn connection(&self) -> &zbus::Connection {
        &self.conn
    }

    fn token(&self) -> String {
        proto::handle_token(self.pid, self.next.fetch_add(1, Ordering::Relaxed))
    }

    /// The bus connection that owns the portal's name now.
    async fn owner(&self) -> Result<OwnedUniqueName, PortalError> {
        let bus = zbus::fdo::DBusProxy::new(&self.conn)
            .await
            .map_err(|e| PortalError::NoBus(e.to_string()))?;
        let name = BusName::try_from(proto::BUS_NAME).map_err(|e| failed("bus name", e))?;
        bus.get_name_owner(name)
            .await
            .map_err(|e| PortalError::NoPortal(format!("nothing owns {}: {e}", proto::BUS_NAME)))
    }

    async fn property(&self, name: &str) -> Result<OwnedValue, PortalError> {
        let props = zbus::fdo::PropertiesProxy::builder(&self.conn)
            .destination(proto::BUS_NAME)
            .and_then(|b| b.path(proto::OBJECT_PATH))
            .map_err(|e| failed("properties", e))?
            .build()
            .await
            .map_err(|e| failed("properties", e))?;
        let iface =
            InterfaceName::try_from(proto::SCREEN_CAST).map_err(|e| failed("interface", e))?;
        props
            .get(iface, name)
            .await
            .map_err(|e| call_error(name, e.into()))
    }

    async fn number(&self, name: &str) -> Result<u32, PortalError> {
        let value = self.property(name).await?;
        match unwrap_variant(&value) {
            Value::U32(n) => Ok(*n),
            _ => Err(failed(name, "not a number")),
        }
    }

    /// A stream of `member` signals of `interface` at `path`, from
    /// `owner` only. Subscribed with the bus before this returns.
    async fn signals(
        &self,
        owner: &OwnedUniqueName,
        interface: &'static str,
        member: &'static str,
        path: &str,
    ) -> Result<MessageStream, PortalError> {
        let rule = MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender(owner.as_str())
            .and_then(|b| b.interface(interface))
            .and_then(|b| b.member(member))
            .and_then(|b| b.path(path))
            .map_err(|e| failed("match rule", e))?
            .build();
        MessageStream::for_match_rule(rule, &self.conn, Some(8))
            .await
            .map_err(|e| failed("subscribing", e))
    }

    /// Call `method` on the screen cast, which makes a request named
    /// `token`, and wait for the request's answer. `unanswered` runs once
    /// if `nudge_after` passes first (the wait then goes on); `timeout`
    /// ends the wait.
    #[allow(clippy::too_many_arguments)]
    async fn request<B>(
        &self,
        owner: &OwnedUniqueName,
        method: &'static str,
        token: &str,
        body: &B,
        timeout: Option<Duration>,
        nudge_after: Option<Duration>,
        unanswered: &mut (dyn FnMut() + Send),
        gone: &mut MessageStream,
    ) -> Result<Results, PortalError>
    where
        B: zbus::export::serde::Serialize + zbus::zvariant::DynamicType + Sync,
    {
        let path = proto::request_path(&self.unique, token)
            .ok_or_else(|| failed(method, "the agent's bus name is not a unique name"))?;
        let mut responses = self
            .signals(owner, proto::REQUEST, "Response", &path)
            .await?;
        let reply = self
            .conn
            .call_method(
                Some(proto::BUS_NAME),
                proto::OBJECT_PATH,
                Some(proto::SCREEN_CAST),
                method,
                body,
            )
            .await
            .map_err(|e| call_error(method, e))?;
        let handle: zbus::zvariant::OwnedObjectPath =
            reply.body().deserialize().map_err(|e| failed(method, e))?;
        if handle.as_str() != path {
            // Only portals from before 2018 choose the path themselves.
            return Err(failed(
                method,
                "the portal didn't use the request name it was given",
            ));
        }
        let wait = async {
            let nudge = async {
                match nudge_after {
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending().await,
                }
            };
            tokio::pin!(nudge);
            let mut nudged = false;
            loop {
                tokio::select! {
                    msg = responses.next() => {
                        let msg = msg
                            .ok_or_else(|| failed(method, "the bus connection closed"))?
                            .map_err(|e| failed(method, e))?;
                        let (code, results): (u32, Results) = msg
                            .body()
                            .deserialize()
                            .map_err(|e| failed(method, e))?;
                        return match Response::from_code(code) {
                            Response::Success => Ok(results),
                            Response::Cancelled => Err(PortalError::Declined),
                            Response::Other(n) => {
                                Err(failed(method, format_args!("the request ended with {n}")))
                            }
                        };
                    }
                    _ = gone.next() => {
                        return Err(failed(method, "the portal left the bus before answering"));
                    }
                    () = &mut nudge, if !nudged => {
                        nudged = true;
                        unanswered();
                    }
                }
            }
        };
        match timeout {
            None => wait.await,
            Some(t) => match tokio::time::timeout(t, wait).await {
                Ok(r) => r,
                Err(_) => {
                    // Withdraw the request, so a late dialog doesn't stay.
                    let _ = self
                        .conn
                        .call_method(
                            Some(proto::BUS_NAME),
                            path.as_str(),
                            Some(proto::REQUEST),
                            "Close",
                            &(),
                        )
                        .await;
                    Err(failed(method, "no answer in time"))
                }
            },
        }
    }

    /// Share every monitor. With `restore_token` the desktop restores the
    /// earlier grant without asking, if it still can; otherwise, or
    /// without one, it shows its dialog and this waits for the person, for
    /// as long as it takes. `unanswered` runs once when `Start` has had no
    /// answer for `nudge_after` (the dialog is showing).
    pub async fn share(
        &self,
        restore_token: Option<&str>,
        nudge_after: Duration,
        mut unanswered: impl FnMut() + Send,
    ) -> Result<Share, PortalError> {
        let owner = self.owner().await?;
        let version = self.number("version").await?;
        let sources = self.number("AvailableSourceTypes").await?;
        if sources & proto::SOURCE_MONITOR == 0 {
            return Err(PortalError::NoPortal(
                "the desktop doesn't share whole monitors".into(),
            ));
        }
        let cursors = self.number("AvailableCursorModes").await.unwrap_or(0);
        let mut owner_changed = self.owner_changes().await?;
        let mut nothing = || ();

        // The session.
        let session_token = self.token();
        let token = self.token();
        let mut options: HashMap<&str, Value<'_>> = HashMap::new();
        options.insert("handle_token", Value::from(token.as_str()));
        options.insert("session_handle_token", Value::from(session_token.as_str()));
        let results = self
            .request(
                &owner,
                "CreateSession",
                &token,
                &(options,),
                Some(REQUEST_TIMEOUT),
                None,
                &mut nothing,
                &mut owner_changed,
            )
            .await?;
        let session = string_in(&results, "session_handle")
            .ok_or_else(|| failed("CreateSession", "no session handle in the answer"))?;
        let session_path = ObjectPath::try_from(session.as_str())
            .map_err(|e| failed("CreateSession", e))?
            .into_owned();
        let closed = self
            .signals(&owner, proto::SESSION, "Closed", &session)
            .await?;

        let started = self
            .start(
                &owner,
                &session_path,
                version,
                cursors,
                restore_token,
                nudge_after,
                &mut unanswered,
                &mut owner_changed,
            )
            .await;
        let (streams, token, remote) = match started {
            Ok(s) => s,
            Err(e) => {
                self.close_session(&session).await;
                return Err(e);
            }
        };
        Ok(Share {
            streams,
            token,
            remote: Some(remote),
            session,
            closed,
            owner_changed,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn start(
        &self,
        owner: &OwnedUniqueName,
        session: &ObjectPath<'_>,
        version: u32,
        cursors: u32,
        restore_token: Option<&str>,
        nudge_after: Duration,
        unanswered: &mut (dyn FnMut() + Send),
        owner_changed: &mut MessageStream,
    ) -> Result<(Vec<Stream>, Option<String>, OwnedFd), PortalError> {
        let mut nothing = || ();
        let token = self.token();
        let mut options: HashMap<&str, Value<'_>> = HashMap::new();
        options.insert("handle_token", Value::from(token.as_str()));
        options.insert("types", Value::from(proto::SOURCE_MONITOR));
        options.insert("multiple", Value::from(true));
        if cursors & proto::CURSOR_HIDDEN != 0 {
            options.insert("cursor_mode", Value::from(proto::CURSOR_HIDDEN));
        }
        if version >= proto::VERSION_WITH_RESTORE {
            options.insert("persist_mode", Value::from(proto::PERSIST_UNTIL_REVOKED));
            if let Some(t) = restore_token {
                options.insert("restore_token", Value::from(t));
            }
        }
        self.request(
            owner,
            "SelectSources",
            &token,
            &(session, options),
            Some(REQUEST_TIMEOUT),
            None,
            &mut nothing,
            owner_changed,
        )
        .await?;

        let token = self.token();
        let mut options: HashMap<&str, Value<'_>> = HashMap::new();
        options.insert("handle_token", Value::from(token.as_str()));
        // No parent window: the agent has none.
        let results = self
            .request(
                owner,
                "Start",
                &token,
                &(session, "", options),
                None,
                Some(nudge_after),
                unanswered,
                owner_changed,
            )
            .await?;
        let streams = results
            .get("streams")
            .map(|v| streams_from(v))
            .unwrap_or_default();
        if streams.is_empty() {
            return Err(failed("Start", "the answer lists no streams"));
        }
        let new_token = string_in(&results, "restore_token").filter(|t| !t.is_empty());

        let options: HashMap<&str, Value<'_>> = HashMap::new();
        let reply = self
            .conn
            .call_method(
                Some(proto::BUS_NAME),
                proto::OBJECT_PATH,
                Some(proto::SCREEN_CAST),
                "OpenPipeWireRemote",
                &(session, options),
            )
            .await
            .map_err(|e| call_error("OpenPipeWireRemote", e))?;
        let fd: zbus::zvariant::OwnedFd = reply
            .body()
            .deserialize()
            .map_err(|e| failed("OpenPipeWireRemote", e))?;
        Ok((streams, new_token, fd.into()))
    }

    /// A stream that yields when the portal's name changes hands.
    async fn owner_changes(&self) -> Result<MessageStream, PortalError> {
        let rule = MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender("org.freedesktop.DBus")
            .and_then(|b| b.interface("org.freedesktop.DBus"))
            .and_then(|b| b.member("NameOwnerChanged"))
            .and_then(|b| b.arg(0, proto::BUS_NAME))
            .map_err(|e| failed("match rule", e))?
            .build();
        MessageStream::for_match_rule(rule, &self.conn, Some(4))
            .await
            .map_err(|e| failed("subscribing", e))
    }

    async fn close_session(&self, session: &str) {
        let _ = self
            .conn
            .call_method(
                Some(proto::BUS_NAME),
                session,
                Some(proto::SESSION),
                "Close",
                &(),
            )
            .await;
    }

    /// Returns when the desktop ended `share` (the person pressed Stop in
    /// its indicator) or the portal left the bus.
    pub async fn ended(&self, share: &mut Share) -> &'static str {
        tokio::select! {
            _ = share.closed.next() => "the desktop ended the share",
            _ = share.owner_changed.next() => "the portal left the bus",
        }
    }

    /// End `share`.
    pub async fn close(&self, share: Share) {
        self.close_session(&share.session).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zbus::zvariant::{Array, Signature, StructureBuilder};

    fn stream_value(node: u32, props: &[(&str, Value<'static>)]) -> Value<'static> {
        let mut dict = Dict::new(&Signature::Str, &Signature::Variant);
        for (k, v) in props {
            dict.append(
                Value::from(k.to_string()),
                Value::Value(Box::new(v.try_clone().unwrap())),
            )
            .unwrap();
        }
        Value::Structure(
            StructureBuilder::new()
                .add_field(node)
                .append_field(Value::Dict(dict))
                .build()
                .unwrap(),
        )
    }

    fn position(x: i32, y: i32) -> Value<'static> {
        Value::Structure(
            StructureBuilder::new()
                .add_field(x)
                .add_field(y)
                .build()
                .unwrap(),
        )
    }

    #[test]
    fn a_start_answer_s_streams_are_read() {
        let first = stream_value(
            42,
            &[
                ("position", position(0, 0)),
                ("size", position(1920, 1080)),
                ("source_type", Value::U32(1)),
                ("id", Value::from("0".to_string())),
            ],
        );
        let second = stream_value(43, &[("position", position(-1280, 56))]);
        let sig = first.value_signature().clone();
        let mut array = Array::new(&sig);
        array.append(first).unwrap();
        array.append(second).unwrap();
        // As it arrives: inside a variant.
        let value = Value::Value(Box::new(Value::Array(array)));
        assert_eq!(
            streams_from(&value),
            vec![
                Stream {
                    node: 42,
                    position: Some((0, 0)),
                    size: Some((1920, 1080)),
                    source_type: Some(1),
                },
                Stream {
                    node: 43,
                    position: Some((-1280, 56)),
                    size: None,
                    source_type: None,
                },
            ]
        );
        assert!(streams_from(&Value::U32(7)).is_empty());
        assert!(streams_from(&Value::from("streams".to_string())).is_empty());
    }

    #[test]
    fn errors_map_to_what_the_rules_know() {
        assert_eq!(PortalError::Declined.answer(), Answer::Declined);
        assert_eq!(
            PortalError::NoPortal(String::new()).answer(),
            Answer::Unavailable
        );
        assert_eq!(
            PortalError::NoBus(String::new()).answer(),
            Answer::Unavailable
        );
        assert_eq!(PortalError::Failed(String::new()).answer(), Answer::Failed);
    }
}
