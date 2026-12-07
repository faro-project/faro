//! Relay configuration: a TOML file plus `FARO_RELAY_*` environment
//! overrides, checked once at startup.
//!
//! Precedence (highest first): environment variables, the TOML file,
//! built-in defaults. Secrets can be given inline or as file paths; a file
//! is read by [`Config::load_secrets`], not here, so `check-config` and
//! `serve` read them the same way.

use crate::apns::{ApnsSettings, DEFAULT_TOPIC, PRODUCTION_URL, SANDBOX_URL};
use crate::fcm::FcmUrls;
use crate::handle::{HandleKey, HandleKeys};
use serde::{Deserialize, Deserializer};
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use zeroize::Zeroizing;

pub const ENV_PREFIX: &str = "FARO_RELAY_";

/// Variables with the prefix read elsewhere (the command line, logging).
const ENV_HANDLED_ELSEWHERE: &[&str] = &["FARO_RELAY_CONFIG", "FARO_RELAY_LOG"];

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid config file {path}: {source}")]
    Toml {
        path: PathBuf,
        #[source]
        source: Box<toml::de::Error>,
    },
    #[error("invalid value for {key}: {reason}")]
    Env { key: String, reason: String },
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

/// A secret string, kept in memory that is wiped when dropped.
pub(crate) fn secret_opt<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<Zeroizing<String>>, D::Error> {
    Ok(Option::<String>::deserialize(d)?.map(Zeroizing::new))
}

fn invalid(s: impl Into<String>) -> ConfigError {
    ConfigError::Invalid(s.into())
}

/// One handle key: inline (`key`) or in a file (`key_path`), base64url of
/// 32 bytes either way.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandleKeyConfig {
    pub id: u8,
    #[serde(default, deserialize_with = "secret_opt")]
    pub key: Option<Zeroizing<String>>,
    #[serde(default)]
    pub key_path: Option<PathBuf>,
}

impl fmt::Debug for HandleKeyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandleKeyConfig")
            .field("id", &self.id)
            .field("key", &self.key.as_ref().map(|_| "<redacted>"))
            .field("key_path", &self.key_path)
            .finish()
    }
}

/// Apple. All of `team_id`, `key_id` and `key_path` are needed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApnsConfig {
    pub team_id: Option<String>,
    pub key_id: Option<String>,
    /// The `.p8` file.
    pub key_path: Option<PathBuf>,
    /// The app's bundle id. Default `org.faro-project.ally`.
    pub topic: Option<String>,
    /// For tests: instead of `https://api.push.apple.com`.
    pub production_url: Option<String>,
    /// For tests: instead of `https://api.sandbox.push.apple.com`.
    pub sandbox_url: Option<String>,
}

impl ApnsConfig {
    fn is_empty(&self) -> bool {
        *self == ApnsConfig::default()
    }
}

/// Google.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FcmConfig {
    /// The service account JSON file.
    pub service_account_path: Option<PathBuf>,
    /// For tests: instead of the account's `token_uri`.
    pub token_url: Option<String>,
    /// For tests: instead of `https://fcm.googleapis.com/v1/projects/{id}/messages:send`.
    pub send_url: Option<String>,
}

impl FcmConfig {
    fn is_empty(&self) -> bool {
        *self == FcmConfig::default()
    }
}

/// Rate limits (docs/ALLY-APP-PLAN.md §4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsConfig {
    /// `POST /v1/handles` per network address.
    pub handles_per_hour_per_address: u32,
    /// `POST /v1/push` per network address, counted before anything is
    /// checked. Above one instance's own limit.
    pub push_per_minute_per_address: u32,
    /// Signed sends per phone: every handle for one push address shares
    /// it. (The setting keeps its first name.)
    pub push_per_minute_per_handle: u32,
    /// Signed sends per instance key.
    pub push_per_minute_per_instance: u32,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        LimitsConfig {
            handles_per_hour_per_address: 30,
            push_per_minute_per_address: 1200,
            push_per_minute_per_handle: 6,
            push_per_minute_per_instance: 600,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    /// Behind a reverse proxy that sets `X-Forwarded-For`.
    pub behind_proxy: bool,
    /// The first one seals; any opens.
    pub handle_keys: Vec<HandleKeyConfig>,
    pub apns: Option<ApnsConfig>,
    pub fcm: Option<FcmConfig>,
    pub limits: LimitsConfig,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            listen: SocketAddr::from(([0, 0, 0, 0], 8080)),
            behind_proxy: false,
            handle_keys: Vec::new(),
            apns: None,
            fcm: None,
            limits: LimitsConfig::default(),
        }
    }
}

fn env_err(key: &str, reason: impl Into<String>) -> ConfigError {
    ConfigError::Env {
        key: key.to_owned(),
        reason: reason.into(),
    }
}

fn parse_bool(key: &str, v: &str) -> Result<bool, ConfigError> {
    match v.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" | "" => Ok(false),
        _ => Err(env_err(key, "expected true or false")),
    }
}

fn parse_num<T: FromStr>(key: &str, v: &str) -> Result<T, ConfigError> {
    v.trim()
        .parse()
        .map_err(|_| env_err(key, "expected a whole number"))
}

fn non_empty(v: &str) -> Option<String> {
    let t = v.trim();
    (!t.is_empty()).then(|| t.to_owned())
}

/// `FARO_RELAY_HANDLE_KEYS`: comma-separated `ID:KEY` or `ID:/path/to/file`.
/// base64url never contains `/`, so a value starting with one is a path.
fn parse_handle_keys(key: &str, v: &str) -> Result<Vec<HandleKeyConfig>, ConfigError> {
    let mut out = Vec::new();
    for entry in v.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (id, rest) = entry
            .split_once(':')
            .ok_or_else(|| env_err(key, "expected ID:KEY or ID:/path, comma-separated"))?;
        let id: u8 = id
            .trim()
            .parse()
            .map_err(|_| env_err(key, "a key id is a number from 0 to 255"))?;
        let rest = rest.trim();
        if rest.starts_with('/') {
            out.push(HandleKeyConfig {
                id,
                key: None,
                key_path: Some(PathBuf::from(rest)),
            });
        } else {
            out.push(HandleKeyConfig {
                id,
                key: Some(Zeroizing::new(rest.to_owned())),
                key_path: None,
            });
        }
    }
    Ok(out)
}

/// `https`, or `http` to this machine only (for tests).
fn check_url(name: &str, url: &str) -> Result<(), ConfigError> {
    let u = reqwest::Url::parse(url).map_err(|_| invalid(format!("{name} is not a URL")))?;
    let host = u.host_str().unwrap_or("");
    let loopback = matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1");
    match u.scheme() {
        "https" => Ok(()),
        "http" if loopback => Ok(()),
        _ => Err(invalid(format!(
            "{name} must be https:// (http:// only to localhost, for tests)"
        ))),
    }
}

/// The secrets a configuration points to, read and checked.
pub struct Secrets {
    pub handle_keys: HandleKeys,
    /// Settings and the `.p8` file's text.
    pub apns: Option<(ApnsSettings, Zeroizing<String>)>,
    /// The service account JSON text and URL overrides.
    pub fcm: Option<(Zeroizing<String>, FcmUrls)>,
}

impl fmt::Debug for Secrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Secrets")
            .field("handle_keys", &self.handle_keys)
            .field("apns", &self.apns.as_ref().map(|(s, _)| s))
            .field("fcm", &self.fcm.as_ref().map(|(_, u)| u))
            .finish()
    }
}

fn read_secret(path: &Path) -> Result<Zeroizing<String>, ConfigError> {
    std::fs::read_to_string(path)
        .map(Zeroizing::new)
        .map_err(|source| ConfigError::Io {
            path: path.to_owned(),
            source,
        })
}

impl Config {
    pub fn from_toml_str(s: &str, path: &Path) -> Result<Self, ConfigError> {
        toml::from_str(s).map_err(|source| ConfigError::Toml {
            path: path.to_owned(),
            source: Box::new(source),
        })
    }

    /// Read the file (if any), apply the environment, check. Returns the
    /// config and any unrecognised `FARO_RELAY_*` names.
    pub fn load<I>(path: Option<&Path>, env: I) -> Result<(Self, Vec<String>), ConfigError>
    where
        I: IntoIterator<Item = (String, String)>,
    {
        let mut cfg = match path {
            Some(p) => {
                let text = std::fs::read_to_string(p).map_err(|source| ConfigError::Io {
                    path: p.to_owned(),
                    source,
                })?;
                Self::from_toml_str(&text, p)?
            }
            None => Config::default(),
        };
        let unknown = cfg.apply_env(env)?;
        cfg.validate()?;
        Ok((cfg, unknown))
    }

    /// Apply `FARO_RELAY_*` overrides. Returns unrecognised names.
    pub fn apply_env<I>(&mut self, env: I) -> Result<Vec<String>, ConfigError>
    where
        I: IntoIterator<Item = (String, String)>,
    {
        let mut unknown = Vec::new();
        for (key, val) in env {
            let Some(name) = key.strip_prefix(ENV_PREFIX) else {
                continue;
            };
            let k = key.as_str();
            match name {
                "LISTEN" => {
                    self.listen = val
                        .trim()
                        .parse()
                        .map_err(|_| env_err(k, "expected host:port, e.g. 0.0.0.0:8080"))?
                }
                "BEHIND_PROXY" => self.behind_proxy = parse_bool(k, &val)?,
                "HANDLE_KEYS" => self.handle_keys = parse_handle_keys(k, &val)?,
                "APNS_TEAM_ID" => self.apns_mut().team_id = non_empty(&val),
                "APNS_KEY_ID" => self.apns_mut().key_id = non_empty(&val),
                "APNS_KEY_PATH" => self.apns_mut().key_path = non_empty(&val).map(PathBuf::from),
                "APNS_TOPIC" => self.apns_mut().topic = non_empty(&val),
                "APNS_PRODUCTION_URL" => self.apns_mut().production_url = non_empty(&val),
                "APNS_SANDBOX_URL" => self.apns_mut().sandbox_url = non_empty(&val),
                "FCM_SERVICE_ACCOUNT_PATH" => {
                    self.fcm_mut().service_account_path = non_empty(&val).map(PathBuf::from)
                }
                "FCM_TOKEN_URL" => self.fcm_mut().token_url = non_empty(&val),
                "FCM_SEND_URL" => self.fcm_mut().send_url = non_empty(&val),
                "HANDLES_PER_HOUR_PER_ADDRESS" => {
                    self.limits.handles_per_hour_per_address = parse_num(k, &val)?
                }
                "PUSH_PER_MINUTE_PER_ADDRESS" => {
                    self.limits.push_per_minute_per_address = parse_num(k, &val)?
                }
                "PUSH_PER_MINUTE_PER_HANDLE" => {
                    self.limits.push_per_minute_per_handle = parse_num(k, &val)?
                }
                "PUSH_PER_MINUTE_PER_INSTANCE" => {
                    self.limits.push_per_minute_per_instance = parse_num(k, &val)?
                }
                _ if ENV_HANDLED_ELSEWHERE.contains(&k) => {}
                _ => unknown.push(key.clone()),
            }
        }
        // An all-empty section (every variable set to "") is no section.
        if self.apns.as_ref().is_some_and(ApnsConfig::is_empty) {
            self.apns = None;
        }
        if self.fcm.as_ref().is_some_and(FcmConfig::is_empty) {
            self.fcm = None;
        }
        Ok(unknown)
    }

    fn apns_mut(&mut self) -> &mut ApnsConfig {
        self.apns.get_or_insert_with(ApnsConfig::default)
    }

    fn fcm_mut(&mut self) -> &mut FcmConfig {
        self.fcm.get_or_insert_with(FcmConfig::default)
    }

    /// Check everything that can be checked without reading a file.
    pub fn validate(&mut self) -> Result<(), ConfigError> {
        if self.handle_keys.is_empty() {
            return Err(invalid(
                "no handle key: set [[handle_keys]] or FARO_RELAY_HANDLE_KEYS \
                 (make one with `faro-push-relay gen-key`)",
            ));
        }
        for (i, k) in self.handle_keys.iter().enumerate() {
            if k.key.is_some() == k.key_path.is_some() {
                return Err(invalid(format!(
                    "handle key {} needs exactly one of key and key_path",
                    k.id
                )));
            }
            if self.handle_keys[..i].iter().any(|o| o.id == k.id) {
                return Err(invalid(format!("two handle keys have the id {}", k.id)));
            }
        }
        if let Some(a) = &self.apns {
            if a.team_id.is_none() || a.key_id.is_none() || a.key_path.is_none() {
                return Err(invalid(
                    "[apns] needs team_id, key_id and key_path \
                     (FARO_RELAY_APNS_TEAM_ID, _KEY_ID, _KEY_PATH), or none of them",
                ));
            }
            for (name, v) in [("apns.team_id", &a.team_id), ("apns.key_id", &a.key_id)] {
                if v.as_deref()
                    .is_some_and(|v| !v.bytes().all(|b| b.is_ascii_alphanumeric()))
                {
                    return Err(invalid(format!("{name} is letters and digits only")));
                }
            }
            if let Some(t) = &a.topic {
                if t.is_empty()
                    || !t
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
                {
                    return Err(invalid(
                        "apns.topic is a bundle id, e.g. org.faro-project.ally",
                    ));
                }
            }
            if let Some(u) = &a.production_url {
                check_url("apns.production_url", u)?;
            }
            if let Some(u) = &a.sandbox_url {
                check_url("apns.sandbox_url", u)?;
            }
        }
        if let Some(f) = &self.fcm {
            if f.service_account_path.is_none() {
                return Err(invalid(
                    "[fcm] needs service_account_path (FARO_RELAY_FCM_SERVICE_ACCOUNT_PATH)",
                ));
            }
            if let Some(u) = &f.token_url {
                check_url("fcm.token_url", u)?;
            }
            if let Some(u) = &f.send_url {
                check_url("fcm.send_url", u)?;
            }
        }
        let l = &self.limits;
        if [
            l.handles_per_hour_per_address,
            l.push_per_minute_per_address,
            l.push_per_minute_per_handle,
            l.push_per_minute_per_instance,
        ]
        .contains(&0)
        {
            return Err(invalid("a rate limit of 0 would refuse everything"));
        }
        Ok(())
    }

    /// Read every key file and check every key. Network-free.
    pub fn load_secrets(&self) -> Result<Secrets, ConfigError> {
        let mut keys = Vec::with_capacity(self.handle_keys.len());
        for k in &self.handle_keys {
            let text = match (&k.key, &k.key_path) {
                (Some(t), _) => t.clone(),
                (None, Some(p)) => read_secret(p)?,
                (None, None) => return Err(invalid(format!("handle key {} has no key", k.id))),
            };
            let key = HandleKey::from_b64(k.id, &text).ok_or_else(|| {
                invalid(format!(
                    "handle key {} is not 32 bytes of base64url (use `faro-push-relay gen-key`)",
                    k.id
                ))
            })?;
            keys.push(key);
        }
        let handle_keys = HandleKeys::new(keys).map_err(|e| invalid(e.to_string()))?;

        let apns = match &self.apns {
            Some(a) => {
                let (Some(team_id), Some(key_id), Some(path)) =
                    (&a.team_id, &a.key_id, &a.key_path)
                else {
                    return Err(invalid("[apns] is incomplete"));
                };
                let pem = read_secret(path)?;
                let settings = ApnsSettings {
                    team_id: team_id.clone(),
                    key_id: key_id.clone(),
                    topic: a.topic.clone().unwrap_or_else(|| DEFAULT_TOPIC.to_owned()),
                    production_url: a
                        .production_url
                        .clone()
                        .unwrap_or_else(|| PRODUCTION_URL.to_owned()),
                    sandbox_url: a
                        .sandbox_url
                        .clone()
                        .unwrap_or_else(|| SANDBOX_URL.to_owned()),
                };
                Some((settings, pem))
            }
            None => None,
        };
        let fcm = match &self.fcm {
            Some(f) => {
                let path = f
                    .service_account_path
                    .as_ref()
                    .ok_or_else(|| invalid("[fcm] is incomplete"))?;
                let json = read_secret(path)?;
                let urls = FcmUrls {
                    token_url: f.token_url.clone(),
                    send_url: f.send_url.clone(),
                };
                Some((json, urls))
            }
            None => None,
        };
        Ok(Secrets {
            handle_keys,
            apns,
            fcm,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn env(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn needs_a_handle_key() {
        let err = Config::load(None, env(&[])).unwrap_err();
        assert!(err.to_string().contains("no handle key"), "{err}");
    }

    #[test]
    fn env_overrides_toml() {
        let toml =
            format!("listen = \"127.0.0.1:9000\"\n[[handle_keys]]\nid = 1\nkey = \"{KEY}\"\n");
        let mut c = Config::from_toml_str(&toml, Path::new("relay.toml")).unwrap();
        let unknown = c
            .apply_env(env(&[
                ("FARO_RELAY_LISTEN", "0.0.0.0:7000"),
                ("FARO_RELAY_BEHIND_PROXY", "true"),
                (
                    "FARO_RELAY_HANDLE_KEYS",
                    &format!("2:{KEY}, 1:/run/secrets/k1"),
                ),
                ("FARO_RELAY_PUSH_PER_MINUTE_PER_HANDLE", "3"),
                ("FARO_RELAY_LOG", "debug"),
                ("FARO_RELAY_TYPO", "x"),
                ("OTHER", "x"),
            ]))
            .unwrap();
        assert_eq!(unknown, vec!["FARO_RELAY_TYPO".to_owned()]);
        assert_eq!(c.listen, "0.0.0.0:7000".parse().unwrap());
        assert!(c.behind_proxy);
        assert_eq!(c.handle_keys.len(), 2);
        assert_eq!(c.handle_keys[0].id, 2);
        assert_eq!(
            c.handle_keys[1].key_path.as_deref(),
            Some(Path::new("/run/secrets/k1"))
        );
        assert_eq!(c.limits.push_per_minute_per_handle, 3);
        c.validate().unwrap();
    }

    #[test]
    fn platforms_are_all_or_nothing() {
        let base = format!("FARO_RELAY_HANDLE_KEYS=1:{KEY}");
        let (k, v) = base.split_once('=').unwrap();
        let err = Config::load(
            None,
            env(&[(k, v), ("FARO_RELAY_APNS_TEAM_ID", "ABCDE12345")]),
        )
        .unwrap_err();
        assert!(err.to_string().contains("team_id, key_id and key_path"));
        let (c, _) = Config::load(
            None,
            env(&[
                (k, v),
                ("FARO_RELAY_APNS_TEAM_ID", "ABCDE12345"),
                ("FARO_RELAY_APNS_KEY_ID", "KEY1234567"),
                ("FARO_RELAY_APNS_KEY_PATH", "/k.p8"),
                ("FARO_RELAY_FCM_SERVICE_ACCOUNT_PATH", ""),
            ]),
        )
        .unwrap();
        assert!(c.apns.is_some());
        assert!(c.fcm.is_none());
    }

    #[test]
    fn urls_must_be_https_unless_local() {
        assert!(check_url("x", "https://api.push.apple.com").is_ok());
        assert!(check_url("x", "http://127.0.0.1:5000").is_ok());
        assert!(check_url("x", "http://localhost:5000/token").is_ok());
        assert!(check_url("x", "http://[::1]:5000").is_ok());
        assert!(check_url("x", "http://api.push.apple.com").is_err());
        assert!(check_url("x", "ftp://127.0.0.1").is_err());
        assert!(check_url("x", "not a url").is_err());
    }

    #[test]
    fn rejects_bad_values() {
        let one = |extra: &str| {
            let t = format!("[[handle_keys]]\nid = 1\nkey = \"{KEY}\"\n{extra}");
            Config::from_toml_str(&t, Path::new("r.toml")).and_then(|mut c| c.validate())
        };
        assert!(one("").is_ok());
        assert!(one("typo = 1").is_err());
        assert!(one("[[handle_keys]]\nid = 1\nkey = \"x\"").is_err());
        assert!(one("[[handle_keys]]\nid = 2").is_err());
        assert!(one("[limits]\npush_per_minute_per_handle = 0").is_err());
        assert!(
            one("[apns]\nteam_id = \"A\"\nkey_id = \"B\"\nkey_path = \"/p\"\ntopic = \"a b\"")
                .is_err()
        );
        assert!(one("[apns]\nteam_id = \"A\"\nkey_id = \"B\"\nkey_path = \"/p\"\nproduction_url = \"http://example.com\"").is_err());
        assert!(one("[fcm]\ntoken_url = \"https://example.com\"").is_err());
        let e = Config::load(None, env(&[("FARO_RELAY_HANDLE_KEYS", "x")])).unwrap_err();
        assert!(e.to_string().contains("FARO_RELAY_HANDLE_KEYS"));
    }

    #[test]
    fn key_text_is_checked_when_secrets_load() {
        let mut c = Config::default();
        c.apply_env(env(&[("FARO_RELAY_HANDLE_KEYS", "1:short")]))
            .unwrap();
        c.validate().unwrap();
        assert!(c.load_secrets().is_err());
        c.apply_env(env(&[("FARO_RELAY_HANDLE_KEYS", &format!("1:{KEY}"))]))
            .unwrap();
        let s = c.load_secrets().unwrap();
        assert_eq!(s.handle_keys.sealing_id(), Some(1));
    }

    #[test]
    fn debug_hides_inline_keys() {
        let mut c = Config::default();
        c.apply_env(env(&[("FARO_RELAY_HANDLE_KEYS", &format!("1:{KEY}"))]))
            .unwrap();
        assert!(!format!("{c:?}").contains(KEY));
    }

    #[test]
    fn example_config_parses() {
        let text = include_str!("../relay.example.toml");
        let mut c = Config::from_toml_str(text, Path::new("relay.example.toml")).unwrap();
        c.validate().unwrap();
    }
}
