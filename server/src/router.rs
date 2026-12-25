//! The route table (§4.5) and the security middleware every response passes
//! through (§9 "secure defaults for operators").
//!
//! Layers, outermost first:
//!
//! 1. **Tracing** with a span of `method` + *matched route template* only.
//!    Raw URIs are never logged, so nothing a client puts in a path or query
//!    string (or a future handler mistakenly accepts there) reaches the logs;
//!    request bodies and headers (tokens, signatures, codes, ciphertext) are
//!    never logged at all.
//! 2. **Request body limit** ([`MAX_REQUEST_BYTES`]): a global backstop. Each
//!    extractor applies its own, tighter limit (64 KiB for browser JSON, per
//!    type for device uploads) *before* any parsing or signature work. A
//!    body that sends nothing for [`BODY_IDLE_TIMEOUT`] is cut off, so a
//!    slow client can't hold a request open (#240).
//! 3. **Security headers**, set only if a handler did not set its own (so the
//!    web app can send a page CSP): `nosniff`,
//!    `Referrer-Policy: no-referrer`, a deny-all CSP with
//!    `frame-ancestors 'none'`, `X-Frame-Options: DENY`,
//!    `Cache-Control: no-store`, and HSTS unless `--dev`.
//!
//! Inside those, [`crate::csrf::require_same_origin`] refuses cookie-bearing
//! non-GET requests that are not same-origin (`Sec-Fetch-Site` / `Origin`).
//!
//! Endpoints that take secrets from the URL or body before any session
//! exists, or send email (setup, magic link request/verify, device
//! enrollment, invite lookup/accept) are additionally wrapped in the per-IP
//! rate limiter ([`crate::ratelimit::limit_unauthenticated`]).
//!
//! Requests no API route matches fall through to the embedded web app
//! ([`crate::web`]), which sends its own, page-specific CSP. API paths it
//! does not know keep the JSON 404.
//!

use crate::api::{
    account, admin, allies, auth, block_lists, branding, devices, endorsements, events, feed,
    feed_notes, group_listing, group_posts, group_roster, group_sharing, groups, heartbeat,
    invites, key_transfers, keys, live, manifests, prefs, privacy, proposals, push, reach_outs,
    reports, sessions, setup, summary, well_known,
};
use crate::error::AppError;
use crate::ratelimit;
use crate::state::AppState;
use crate::updates::api as updates;
use axum::extract::{MatchedPath, Request};
use axum::handler::Handler;
use axum::http::{header, HeaderName, HeaderValue};
use axum::routing::{delete, get, post, put};
use axum::Router;
use faro_proto::api::{UPDATES_PATH, WELL_KNOWN_PATH};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::RequestBodyTimeoutLayer;
use tower_http::trace::TraceLayer;

/// Global request-body ceiling (largest per-endpoint limit plus headroom).
pub const MAX_REQUEST_BYTES: usize = 9 * 1024 * 1024;

/// A request body that sends nothing for this long fails (the timer
/// restarts with every chunk, so a large upload on a slow link is fine).
pub const BODY_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// API responses never embed or frame anything.
pub const API_CSP: &str =
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

/// One year, without `includeSubDomains`: a church or college often runs
/// other, possibly plain-HTTP, services on sibling subdomains, and forcing
/// HTTPS on them would be an unpleasant surprise from installing Faro.
pub const HSTS: &str = "max-age=31536000";

/// All routes, without the outer layers.
pub fn api_routes(state: &AppState) -> Router<AppState> {
    let limited =
        axum::middleware::from_fn_with_state(state.clone(), ratelimit::limit_unauthenticated);
    Router::new()
        // Discovery.
        .route(WELL_KNOWN_PATH, get(well_known::get))
        // First-run setup.
        .route(
            "/v1/setup",
            get(setup::status).post(setup::create_admin.layer(limited.clone())),
        )
        // Browser auth.
        .route(
            "/v1/auth/magic-link",
            post(auth::request_link.layer(limited.clone())),
        )
        .route(
            "/v1/auth/magic-link/verify",
            post(auth::verify_link.layer(limited.clone())),
        )
        // Faro Ally: the same emailed link, for an app (ALLY-APP-PLAN.md §3.2).
        .route(
            "/v1/auth/app/start",
            post(auth::app_start.layer(limited.clone())),
        )
        .route(
            "/v1/auth/app/finish",
            post(auth::app_finish.layer(limited.clone())),
        )
        .route("/v1/auth/logout", post(auth::logout))
        .route(
            "/v1/me/push-registration",
            get(push::get).put(push::put).delete(push::delete),
        )
        .route("/v1/me/sessions", get(sessions::list))
        .route("/v1/me/sessions/{id}", delete(sessions::end))
        .route(
            "/v1/me",
            get(auth::me)
                .patch(auth::update_me)
                .delete(account::delete_me),
        )
        .route("/v1/me/deletion/cancel", post(account::cancel_deletion))
        // Account keys, endorsements, key transfers and the key directory
        // (PROTOCOL §15).
        .route("/v1/me/keys", get(keys::get_my_keys).put(keys::put_my_keys))
        .route("/v1/me/keys/wrapped", put(keys::put_my_wrapped_keys))
        .route("/v1/me/keys/replace", post(keys::replace_my_keys))
        .route("/v1/members/{id}/keys", get(keys::member_keys_directory))
        .route("/v1/me/endorsements", get(endorsements::list_mine))
        .route(
            "/v1/me/endorsements/{user_id}",
            put(endorsements::put).delete(endorsements::delete),
        )
        .route(
            "/v1/me/key-transfers/{id}",
            get(key_transfers::get).put(key_transfers::put),
        )
        // The member-signed recipient list devices encrypt to (PROTOCOL §5.1).
        .route("/v1/me/recipient-manifest", put(manifests::put_my_manifest))
        .route(
            "/v1/members/{id}/recipient-manifest",
            get(manifests::get_member_manifest),
        )
        // Enrollment.
        .route("/v1/me/enroll-codes", post(devices::create_enroll_code))
        .route("/v1/me/devices", get(devices::list_my_devices))
        .route("/v1/me/devices/{id}", delete(devices::remove_device))
        .route("/v1/me/devices/{id}/name", put(devices::put_device_name))
        .route(
            "/v1/devices/enroll",
            post(devices::enroll.layer(limited.clone())),
        )
        .route("/v1/devices/self", get(devices::device_self))
        // Website blocking (docs/BLOCKING.md §6).
        .route(
            faro_proto::api::DEVICE_INBOX_KEY_PATH,
            put(block_lists::put_inbox_key),
        )
        .route(
            faro_proto::api::DEVICE_BLOCK_LIST_PATH,
            get(block_lists::get_device_list),
        )
        .route(
            "/v1/me/block-list",
            get(block_lists::get_my_list).put(block_lists::put_my_list),
        )
        .route("/v1/devices/{id}/endorse", post(devices::endorse))
        .route(
            faro_proto::api::DEVICE_REACH_OUT_PATH,
            post(reach_outs::from_device),
        )
        // Device uploads.
        .route("/v1/events:batch", post(events::post_batch))
        .route("/v1/heartbeat", post(heartbeat::post))
        .route("/v1/reports", post(reports::post))
        // Allies: invitations, links, feed and ciphertext.
        .route("/v1/me/invites", post(invites::create_ally_invite))
        .route(
            "/v1/invites/{token}",
            get(invites::get_invite.layer(limited.clone())),
        )
        .route(
            "/v1/invites/{token}/accept",
            post(invites::accept.layer(limited.clone())),
        )
        .route(
            "/v1/invites/{token}/join",
            post(invites::join.layer(limited.clone())),
        )
        // Live hints (WebSockets; crate::live).
        .route("/v1/live", get(live::person))
        .route("/v1/devices/self/live", get(live::device))
        .route("/v1/me/allies", get(allies::list_my_allies))
        .route("/v1/me/allies/{ally_id}", delete(allies::remove))
        .route("/v1/me/allies/{ally_id}/approve", post(allies::approve))
        .route("/v1/ally/members", get(allies::list_my_members))
        .route("/v1/ally/members/{member_id}", delete(allies::leave))
        .route(
            "/v1/ally/members/{member_id}/link-proof",
            put(allies::put_link_proof),
        )
        .route("/v1/ally/feed", get(feed::get_feed))
        .route("/v1/ally/summary", get(summary::get))
        .route("/v1/ally/chain", get(feed::get_chain))
        .route("/v1/blobs/{id}", get(feed::get_blob))
        // Groups (docs/GROUPS.md).
        .route("/v1/groups", get(groups::list_mine).post(groups::create))
        .route(
            "/v1/groups/{id}",
            get(groups::get)
                .patch(groups::patch)
                .delete(groups::archive),
        )
        .route("/v1/groups/{id}/participants", get(groups::roster))
        .route("/v1/groups/{id}/history", get(groups::history))
        .route("/v1/groups/{id}/me/allies", get(groups::my_allies_here))
        .route("/v1/groups/{id}/user-search", get(groups::user_search))
        // Opt-in sharing and pairing suggestions (GROUPS.md §8.2, §8.5).
        .route(
            "/v1/groups/{id}/me/sharing",
            put(group_sharing::set_sharing),
        )
        .route(
            "/v1/groups/{id}/participants/{user_id}/allies",
            get(group_sharing::shared_allies),
        )
        .route(
            "/v1/groups/{id}/suggestions",
            get(group_sharing::posted).post(group_sharing::suggest),
        )
        .route(
            "/v1/groups/{id}/suggestions/{suggestion_id}",
            delete(group_sharing::withdraw),
        )
        .route(
            "/v1/groups/{id}/me/suggestions",
            get(group_sharing::my_cards),
        )
        .route(
            "/v1/groups/{id}/me/suggestions/{suggestion_id}/dismiss",
            post(group_sharing::dismiss),
        )
        .route(
            "/v1/groups/{id}/invites",
            get(groups::list_invites).post(groups::create_invites),
        )
        .route("/v1/groups/{id}/me", delete(groups::leave))
        .route(
            "/v1/groups/{id}/participants/{user_id}",
            delete(groups::remove),
        )
        .route(
            "/v1/groups/{id}/participants/{user_id}/role",
            put(groups::set_role),
        )
        .route(
            "/v1/groups/{id}/facilitator-offer/accept",
            post(groups::accept_facilitator_offer),
        )
        .route(
            "/v1/groups/{id}/facilitator-offer/decline",
            post(groups::decline_facilitator_offer),
        )
        // Alliance proposals (GROUPS.md §7). None of these activates a
        // link: only `POST /v1/me/allies/{ally_id}/approve` does.
        .route("/v1/groups/{id}/proposals", post(proposals::create))
        .route("/v1/me/proposals", get(proposals::list_mine))
        .route("/v1/proposals/{id}", delete(proposals::withdraw))
        .route("/v1/proposals/{id}/accept", post(proposals::accept))
        .route("/v1/proposals/{id}/decline", post(proposals::decline))
        .route("/v1/me/proposal-blocks", get(proposals::list_blocks))
        .route(
            "/v1/me/proposal-blocks/{user_id}",
            put(proposals::put_block).delete(proposals::delete_block),
        )
        // Reach out and signed, encrypted messages (GROUPS.md §8.3, §10.2).
        .route(
            "/v1/groups/{id}/posts",
            get(group_posts::feed).post(group_posts::create),
        )
        .route("/v1/me/message-recipients", get(reach_outs::recipients))
        .route(
            "/v1/me/reach-outs",
            get(reach_outs::list_mine).post(reach_outs::create),
        )
        .route("/v1/reach-outs/{id}/answer", post(reach_outs::answer))
        .route("/v1/reach-outs/{id}/dismiss", post(reach_outs::dismiss))
        .route("/v1/group-messages/{id}", get(reach_outs::get_message))
        .route("/v1/me/reach-out-settings", get(reach_outs::settings))
        .route("/v1/me/feed-notes", put(feed_notes::put))
        .route(
            "/v1/me/quiet-hours-bypass/{user_id}",
            put(reach_outs::put_bypass).delete(reach_outs::delete_bypass),
        )
        .route(
            "/v1/me/reach-out-prefs/{user_id}",
            put(reach_outs::put_prefs),
        )
        .route("/v1/group-directory", get(group_listing::directory))
        .route(
            "/v1/groups/{id}/join-requests",
            get(group_listing::list_requests).post(group_listing::create_request),
        )
        .route(
            "/v1/groups/{id}/join-requests/me",
            delete(group_listing::withdraw_request),
        )
        .route("/v1/me/join-requests", get(group_listing::my_requests))
        .route(
            "/v1/join-requests/{id}/accept",
            post(group_listing::accept_request),
        )
        .route(
            "/v1/join-requests/{id}/decline",
            post(group_listing::decline_request),
        )
        .route(
            "/v1/groups/{id}/me/meeting-reminders",
            put(group_listing::set_reminders),
        )
        .route("/v1/me/group-invites", get(groups::my_invites))
        .route(
            "/v1/group-invites/{token}",
            get(groups::get_invite.layer(limited.clone())),
        )
        .route(
            "/v1/group-invites/{token}/accept",
            post(groups::accept_invite.layer(limited.clone())),
        )
        .route(
            "/v1/group-invites/{token}/decline",
            post(groups::decline_invite.layer(limited)),
        )
        // Group roster log and epoch keys (GROUPS.md §10.3, Phase C).
        .route(
            "/v1/groups/{id}/roster",
            get(group_roster::get_roster).post(group_roster::post_entry),
        )
        .route(
            "/v1/groups/{id}/roster/snapshot",
            get(group_roster::get_snapshot).post(group_roster::post_snapshot),
        )
        .route(
            "/v1/groups/{id}/roster/pending",
            get(group_roster::get_pending),
        )
        .route(
            "/v1/groups/{id}/epoch-key",
            get(group_roster::get_epoch_key),
        )
        // Preferences.
        .route(
            "/v1/me/notification-settings",
            get(prefs::get_settings).put(prefs::put_settings),
        )
        .route(
            "/v1/me/notification-prefs",
            get(prefs::get_prefs).put(prefs::put_prefs),
        )
        .route(
            "/v1/me/retention",
            get(prefs::get_retention).put(prefs::put_retention),
        )
        .route("/v1/privacy-notice", get(privacy::get))
        // Instance branding: public, shown before sign-in.
        .route("/v1/branding", get(branding::get_public))
        .route("/v1/branding/logo/{file}", get(branding::get_logo))
        // The update mirror: public, project-signed releases (§3.8).
        .route(UPDATES_PATH, get(updates::info))
        .route(
            &format!("{UPDATES_PATH}/timestamp.json"),
            get(updates::timestamp),
        )
        .route(
            &format!("{UPDATES_PATH}/targets.json"),
            get(updates::targets),
        )
        .route(
            &format!("{UPDATES_PATH}/roots/{{file}}"),
            get(updates::root),
        )
        .route(
            &format!("{UPDATES_PATH}/targets/{{*name}}"),
            get(updates::artifact),
        )
        // Admin console: configuration and aggregate metadata only.
        .route("/admin/api/overview", get(admin::overview))
        .route("/admin/api/users", get(admin::list_users))
        .route("/admin/api/users/{id}/disable", post(admin::disable_user))
        .route("/admin/api/users/{id}/enable", post(admin::enable_user))
        .route("/admin/api/users/{id}", delete(admin::delete_user))
        .route(
            "/admin/api/users/{id}/deletion/cancel",
            post(admin::cancel_user_deletion),
        )
        .route("/admin/api/users/{id}/admin", put(admin::set_admin_role))
        .route("/admin/api/log", get(admin::log))
        .route("/admin/api/groups", get(admin::list_groups))
        .route("/admin/api/groups/{id}", delete(admin::archive_group))
        .route(
            "/admin/api/groups/{id}/listed",
            put(admin::set_group_listed),
        )
        .route(
            "/admin/api/settings",
            get(admin::get_settings).patch(admin::patch_settings),
        )
        .route(
            "/admin/api/branding",
            get(branding::admin_get).patch(branding::admin_patch),
        )
        .route(
            "/admin/api/branding/logo",
            put(branding::admin_put_logo).delete(branding::admin_delete_logo),
        )
        .route("/admin/api/smtp-test", post(admin::smtp_test))
        .route("/admin/api/invites", post(admin::invite_member))
        .fallback(crate::web::fallback)
        .method_not_allowed_fallback(|| async { AppError::MethodNotAllowed })
}

fn set_default(name: HeaderName, value: HeaderValue) -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::if_not_present(name, value)
}

/// The complete application: routes plus the security stack.
pub fn build(state: AppState) -> Router {
    let hsts = !state.config().dev;
    let mut app = api_routes(&state)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::csrf::require_same_origin,
        ))
        .layer(set_default(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(set_default(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(set_default(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(API_CSP),
        ))
        .layer(set_default(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(set_default(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ));
    if hsts {
        app = app.layer(set_default(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static(HSTS),
        ));
    }
    app.layer(RequestBodyLimitLayer::new(MAX_REQUEST_BYTES))
        .layer(RequestBodyTimeoutLayer::new(BODY_IDLE_TIMEOUT))
        .layer(TraceLayer::new_for_http().make_span_with(|req: &Request| {
            let route = req
                .extensions()
                .get::<MatchedPath>()
                .map(MatchedPath::as_str)
                .unwrap_or("<unmatched>");
            tracing::info_span!("http", method = %req.method(), route)
        }))
        .with_state(state)
}
