//! From the errors of faro-service and faro-client to [`FaroAndroidError`].

use crate::types::FaroAndroidError;
use faro_client::Failure;
use faro_core::OutboxError;
use faro_service::client::ClientError;
use faro_service::enroll::EnrollError;
use faro_service::state::StateError;
use faro_service::ServiceError;

pub(crate) fn client_err(e: ClientError) -> FaroAndroidError {
    let m = e.to_string();
    // The classification faro-mobile (iOS) maps from too.
    match e.failure() {
        Failure::Retired => FaroAndroidError::State(m),
        Failure::NotApproved => {
            FaroAndroidError::State("the member hasn't approved this phone yet".into())
        }
        Failure::IdentityChanged => FaroAndroidError::Integrity(m),
        Failure::Certificate => FaroAndroidError::Certificate(m),
        Failure::Network => FaroAndroidError::Network(m),
        Failure::Instance => FaroAndroidError::Instance(m),
    }
}

pub(crate) fn state_err(e: StateError) -> FaroAndroidError {
    let m = e.to_string();
    match e {
        StateError::NotEnrolled => FaroAndroidError::State("this phone is not enrolled".into()),
        StateError::AlreadyEnrolled { instance, .. } => {
            FaroAndroidError::State(format!("this phone is already enrolled with {instance}"))
        }
        StateError::Busy { .. } => FaroAndroidError::State(
            "Faro is busy with this phone's data; try again in a moment".into(),
        ),
        StateError::KeyUnavailable { .. } => FaroAndroidError::State(
            "this phone's keys can't be opened any more; enroll it again".into(),
        ),
        StateError::Io { .. }
        | StateError::Unsafe { .. }
        | StateError::Wrap { .. }
        | StateError::Leftover { .. }
        | StateError::Corrupt { .. } => FaroAndroidError::Storage(m),
    }
}

fn outbox_err(e: OutboxError) -> FaroAndroidError {
    match e {
        OutboxError::Manifest(e) => FaroAndroidError::Integrity(e.to_string()),
        e => FaroAndroidError::Storage(e.to_string()),
    }
}

pub(crate) fn enroll_err(e: EnrollError) -> FaroAndroidError {
    let m = e.to_string();
    match e {
        EnrollError::Client(e) => client_err(e),
        EnrollError::State(e) => state_err(e),
        EnrollError::Outbox(e) => outbox_err(e),
        EnrollError::DeviceName(_) => FaroAndroidError::Invalid(m),
        EnrollError::CodeRefused | EnrollError::InvalidInstance(_) => FaroAndroidError::Instance(m),
        EnrollError::DeviceRemoved => FaroAndroidError::State(m),
        EnrollError::Declined
        | EnrollError::InvalidResponse(_)
        | EnrollError::Endorsement(_)
        | EnrollError::MemberKeyMismatch { .. } => FaroAndroidError::Integrity(m),
    }
}

pub(crate) fn service_err(e: ServiceError) -> FaroAndroidError {
    let m = e.to_string();
    match e {
        ServiceError::State(e) => state_err(e),
        ServiceError::Outbox(e) => outbox_err(e),
        ServiceError::Client(e) => client_err(e),
        ServiceError::Enroll(e) => enroll_err(e),
        ServiceError::DeviceRemoved => FaroAndroidError::State(m),
        _ => FaroAndroidError::Storage(m),
    }
}
