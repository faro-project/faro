//! Reaching out from the device (GROUPS.md §8.3, PROTOCOL.md §11.5).
//!
//! A member who is struggling can tell their allies with one tap in the
//! native app: `POST /v1/devices/self/reach-out`, signed by the device the
//! member endorsed. The device holds no member keys, so the reach out
//! carries no message and the allies see it as the web app's content-free
//! kind ("Sent through the server. Can't be verified."). Choosing other
//! people, or writing a message, is done in the web app, which every app
//! opens at `{instance}/?reach-out`.
//!
//! **Never retried.** Each tap sends once. A reach out is an urgent alert
//! limited to 3 an hour, so a retry after an answer that was lost on the
//! way back would alert everyone twice and use up the limit. When it fails
//! the person is told, and can tap again.
//!
//! One answer is not a lost one: `401 clock_skew`. The instance gives it
//! for the request's timestamp before it does anything else, so nothing
//! was sent to anyone, and the client sends the same call once more,
//! stamped with the instance's time (`InstanceClient::exchange`).
//!
//! Every platform shows the same [`ReachOutOutcome`]; the words are each
//! app's own.

use crate::client::{ClientError, InstanceClient};
use faro_proto::api::{DeviceReachOut, DeviceReachOutResponse, DEVICE_REACH_OUT_PATH};
use reqwest::{Method, StatusCode};
use url::Url;

/// The query that opens the web app's Reach out dialog on its home page.
pub const WEB_REACH_OUT_QUERY: &str = "reach-out";

/// Response cap for `POST /v1/devices/self/reach-out`.
pub const RESPONSE_LIMIT: usize = 4 * 1024;

/// What happened when the member reached out from the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReachOutOutcome {
    /// Sent: this many allies were told.
    Sent { recipients: u32 },
    /// The member has no allies yet, so there is nobody to tell.
    NoAllies,
    /// Already 3 reach outs in the last hour (from here or the web app).
    TooMany,
    /// The member hasn't approved this device yet.
    NotApproved,
    /// The instance won't send for this account: an admin disabled it, it
    /// is being deleted, or this device was removed.
    NotAllowed,
    /// The instance couldn't be reached, or failed. Nothing was sent, as
    /// far as the device knows.
    Unreachable,
}

impl ReachOutOutcome {
    /// What the instance's answer means for the member.
    pub fn from_result(r: &Result<DeviceReachOutResponse, ClientError>) -> Self {
        let e = match r {
            Ok(resp) => {
                return ReachOutOutcome::Sent {
                    recipients: resp.recipients,
                }
            }
            Err(e) => e,
        };
        if e.is_pending_endorsement() {
            return ReachOutOutcome::NotApproved;
        }
        if e.retired().is_some() {
            return ReachOutOutcome::NotAllowed;
        }
        match e {
            ClientError::Api { status, code, .. } => match (*status, code.as_str()) {
                (StatusCode::CONFLICT, "no_recipients") => ReachOutOutcome::NoAllies,
                (StatusCode::TOO_MANY_REQUESTS, _) => ReachOutOutcome::TooMany,
                (StatusCode::FORBIDDEN, _) | (StatusCode::CONFLICT, "account_deleting") => {
                    ReachOutOutcome::NotAllowed
                }
                _ => ReachOutOutcome::Unreachable,
            },
            _ => ReachOutOutcome::Unreachable,
        }
    }

    pub fn is_sent(&self) -> bool {
        matches!(self, ReachOutOutcome::Sent { .. })
    }
}

impl InstanceClient {
    /// `POST /v1/devices/self/reach-out`: tell the member's allies they're
    /// struggling. Sent once, never retried (module docs).
    pub async fn reach_out(&self) -> Result<DeviceReachOutResponse, ClientError> {
        let body = serde_json::to_vec(&DeviceReachOut {}).map_err(ClientError::Encode)?;
        self.call(
            Method::POST,
            DEVICE_REACH_OUT_PATH,
            Some(body),
            true,
            RESPONSE_LIMIT,
        )
        .await
    }
}

/// The web app's Reach out dialog on `instance` (its home page with
/// `?reach-out`), where the member can choose who and write a message.
pub fn web_reach_out_url(instance: &Url) -> Url {
    let mut u = instance.clone();
    let path = if u.path().ends_with('/') {
        u.path().to_owned()
    } else {
        format!("{}/", u.path())
    };
    u.set_path(&path);
    u.set_query(Some(WEB_REACH_OUT_QUERY));
    u.set_fragment(None);
    u
}

#[cfg(test)]
mod tests {
    use super::*;

    fn api(status: u16, code: &str) -> Result<DeviceReachOutResponse, ClientError> {
        Err(ClientError::Api {
            status: StatusCode::from_u16(status).unwrap(),
            code: code.to_owned(),
            message: String::new(),
            retry_after: None,
        })
    }

    #[test]
    fn the_instances_answers_mean_what_the_member_is_told() {
        let ok = Ok(DeviceReachOutResponse {
            reach_out_id: "r".into(),
            recipients: 2,
        });
        assert_eq!(
            ReachOutOutcome::from_result(&ok),
            ReachOutOutcome::Sent { recipients: 2 }
        );
        use ReachOutOutcome::*;
        for (status, code, want) in [
            (409, "no_recipients", NoAllies),
            (429, "rate_limited", TooMany),
            (403, "device_pending_endorsement", NotApproved),
            (403, "device_removed", NotAllowed),
            (403, "account_deleted", NotAllowed),
            (403, "account_disabled", NotAllowed),
            (409, "account_deleting", NotAllowed),
            (401, "unauthorized", Unreachable),
            (500, "internal", Unreachable),
            (503, "unavailable", Unreachable),
        ] {
            assert_eq!(
                ReachOutOutcome::from_result(&api(status, code)),
                want,
                "{status} {code}"
            );
        }
        assert_eq!(
            ReachOutOutcome::from_result(&Err(ClientError::NoCredentials)),
            Unreachable
        );
    }

    #[test]
    fn the_web_link_opens_the_dialog_on_the_home_page() {
        for (base, want) in [
            ("https://faro.example", "https://faro.example/?reach-out"),
            ("https://faro.example/", "https://faro.example/?reach-out"),
            (
                "https://h.example/faro",
                "https://h.example/faro/?reach-out",
            ),
            (
                "https://h.example/faro/?x=1#y",
                "https://h.example/faro/?reach-out",
            ),
        ] {
            let u = web_reach_out_url(&Url::parse(base).unwrap());
            assert_eq!(u.as_str(), want, "{base}");
        }
    }
}
