//! The member's block list on a computer or Android phone (BLOCKING.md §6.3,
//! §7; PROTOCOL.md §12.3): the checkpoint, and applying a list through
//! [`loosening`](crate::loosening) on the waited clock.
//!
//! It does no I/O. The caller (the service, #316) fetches the sealed list,
//! reads the clocks into an [`Observation`], and keeps the [`BlockState`]
//! (a serde type) in **one file, written at once**: the delay clock, the
//! pending state, the choices in force and the signed list the checkpoint
//! names, so none of them can be saved ahead of the others. The service
//! saves it after every step and at least every minute.
//!
//! # What a device accepts
//!
//! [`BlockState::accept_sealed`] takes a list the instance served only once,
//! in order:
//!
//! 1. it opens with this device's inbox key under its own id
//!    ([`device_recipient`]), for this instance and member
//!    (`faro_crypto::open_block_list_with_screen`, which also validates it
//!    before the signature and checks that the labels in the clear are the
//!    signed ones);
//! 2. its signature verifies under the member key pinned at enrollment;
//! 3. against the checkpoint ([`compare_to_checkpoint`]): a lower version is
//!    [`BlockListRefusal::Rollback`], the same version with another hash
//!    [`BlockListRefusal::Equivocation`], and the next version built on
//!    another list [`BlockListRefusal::Fork`]. The very same list again
//!    changes nothing. A device with no checkpoint takes what it is served
//!    (the lag warning shows when that is old, §6.4).
//!
//! On a refusal the device keeps enforcing what it has.
//!
//! # The member's block screen
//!
//! A list can come with the words and art the member chose for their own
//! block screen (BLOCKING.md §9.1, PROTOCOL.md §12.6), which
//! `faro_crypto::open_block_list_with_screen` returns only when it is
//! valid, signed by the pinned member key and made for that very list. It
//! is kept with the list, in the same saved state, and belongs to it:
//! taking a newer list replaces it with that list's screen, or with none,
//! and a refused list changes nothing. It is never compared, applied or
//! announced: a list that changes only the screen has the same contents,
//! so it tightens nothing, loosens nothing, and leaves every waiting unblock
//! and its wait as they were. [`BlockState::screen`] is what a block
//! screen shows.
//!
//! # Applying
//!
//! A list is the whole state the member wants ([`Basis::Intended`]):
//! tightenings apply at once, loosenings wait for the delay in force before
//! the list, and a waiting loosening the list no longer asks for (the site is
//! back) is cancelled. The delay is `BlockList::delay_secs` rounded up to
//! whole hours ([`delay_hours`]), so it is never shorter than the member
//! chose.
//!
//! A device with no list has nothing blocked, nothing waiting and no delay.
//! It has nothing to loosen from, so its first list is taken up at once and
//! every change in it, an allowed site included, is announced as applied
//! ([`PendingState::adopt_at`]): no unblock was asked for, so nothing is
//! urgent or dated as asked for. This changes only the words: a first list
//! applied at once before too, its delay being 0.
//!
//! Every step runs on a [`Now`] from [`DelayClock::observe`], observed right
//! before it, and every `Now` goes to exactly one step
//! ([`tick`](BlockState::tick) or [`accept_sealed`](BlockState::accept_sealed)).

use crate::loosening::{
    Basis, Choices, DelayClock, Direction, EventRequest, Now, Observation, PendingChange,
    PendingState, Rule, Schema, SubmitResult, MAX_DELAY_HOURS,
};
use faro_crypto::{open_block_list_with_screen, verify_signed, CryptoError, EncryptionKeypair};
use faro_proto::block::{device_recipient, setting, BlockList, BlockListRef, SealedBlockList};
use faro_proto::keys::Signed;
use faro_proto::screen::BlockScreen;
use faro_proto::{DeviceId, Hash32, InstanceId, SignPublicKey, UserId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// How the `block.*` settings are compared (BLOCKING.md §5, §7): adding a
/// site or turning a category on blocks more; adding an allowed site and
/// shortening the delay block less.
pub fn schema() -> Schema {
    Schema::new(
        setting::DELAY_HOURS,
        vec![
            Rule::names(setting::SITE, Direction::Tighten),
            Rule::flags(
                setting::CATEGORY_PREFIX,
                Direction::Tighten,
                setting::BLOCKED,
                setting::ALLOWED_VALUE,
            ),
            Rule::names(setting::ALLOWED, Direction::Loosen),
        ],
    )
}

/// The shortest delay a list gets, in hours
/// ([`faro_proto::block::MIN_BLOCK_DELAY_SECS`]).
pub const MIN_DELAY_HOURS: u32 = faro_proto::block::MIN_BLOCK_DELAY_SECS / 3600;

/// The delay in whole hours: `delay_secs` rounded **up**, so it is never
/// shorter than the member chose, and held to [`MIN_DELAY_HOURS`] to
/// [`MAX_DELAY_HOURS`]. A list saved with a shorter wait (0 was allowed
/// once) waits the minimum. A device with no list has no delay, so its
/// first list still applies at once.
pub fn delay_hours(delay_secs: u32) -> u32 {
    delay_secs
        .div_ceil(3600)
        .clamp(MIN_DELAY_HOURS, MAX_DELAY_HOURS)
}

/// The choices a list asks for.
pub fn choices_of(list: &BlockList) -> Choices {
    Choices::new(delay_hours(list.delay_secs))
        .with_set(setting::SITE, list.sites.iter().cloned())
        .with_set(setting::CATEGORY_PREFIX, list.categories.iter().cloned())
        .with_set(setting::ALLOWED, list.allowed.iter().cloned())
}

/// What the device pinned at enrollment, and its own id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pins {
    pub instance_id: InstanceId,
    pub member_id: UserId,
    /// The member key pinned at enrollment.
    pub member_sign_pubkey: SignPublicKey,
    pub device_id: DeviceId,
}

/// Why a served list was not accepted. The device keeps enforcing what it
/// has.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BlockListRefusal {
    /// The list holds no envelope this device's inbox key opens: it was
    /// sealed before the member's browser had this key, or to another key.
    /// The device publishes its key again.
    #[error("the block list is not sealed to this device's inbox key")]
    NotSealedToThisDevice,
    /// Not signed by the pinned member key.
    #[error("the block list is not signed by the pinned member key")]
    BadSignature,
    /// Malformed, for another instance or member, or labelled as another
    /// version than the one inside.
    #[error("the block list is invalid: {0}")]
    Invalid(String),
    /// Older than the checkpoint: the instance is serving a superseded list.
    #[error("block list rollback: have version {}, got version {}", have.version, got.version)]
    Rollback {
        have: BlockListRef,
        got: BlockListRef,
    },
    /// The checkpoint's version, but another list.
    #[error("block list equivocation at version {version}: have {have}, got {got}")]
    Equivocation {
        version: u64,
        have: Hash32,
        got: Hash32,
    },
    /// The version after the checkpoint, built on another list.
    #[error(
        "block list fork at version {version}: it follows {got_prev}, but this device has {have}"
    )]
    Fork {
        version: u64,
        have: Hash32,
        got_prev: Hash32,
    },
}

impl From<CryptoError> for BlockListRefusal {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::NoEnvelope | CryptoError::Decrypt => {
                BlockListRefusal::NotSealedToThisDevice
            }
            CryptoError::BadSignature => BlockListRefusal::BadSignature,
            e => BlockListRefusal::Invalid(e.to_string()),
        }
    }
}

/// What a list means for the checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListDecision {
    /// Exactly the checkpoint's list: nothing to do.
    Unchanged,
    /// Newer (or the first): it becomes the checkpoint.
    Advanced(BlockListRef),
}

/// Compare a verified list with the checkpoint (PROTOCOL.md §12.3 "Device
/// rules").
pub fn compare_to_checkpoint(
    checkpoint: Option<BlockListRef>,
    list: &BlockList,
) -> Result<ListDecision, BlockListRefusal> {
    let got = list.reference();
    let Some(have) = checkpoint else {
        return Ok(ListDecision::Advanced(got));
    };
    match got.version.cmp(&have.version) {
        std::cmp::Ordering::Less => Err(BlockListRefusal::Rollback { have, got }),
        std::cmp::Ordering::Equal if got.hash != have.hash => Err(BlockListRefusal::Equivocation {
            version: got.version,
            have: have.hash,
            got: got.hash,
        }),
        std::cmp::Ordering::Equal => Ok(ListDecision::Unchanged),
        std::cmp::Ordering::Greater
            if have.version.checked_add(1) == Some(got.version) && list.prev_hash != have.hash =>
        {
            Err(BlockListRefusal::Fork {
                version: got.version,
                have: have.hash,
                got_prev: list.prev_hash,
            })
        }
        std::cmp::Ordering::Greater => Ok(ListDecision::Advanced(got)),
    }
}

/// Open a served list as this device and verify it (steps 1 and 2 of the
/// module docs). The checkpoint is not consulted.
pub fn open(
    sealed: &SealedBlockList,
    pins: &Pins,
    inbox: &EncryptionKeypair,
) -> Result<Signed<BlockList>, BlockListRefusal> {
    open_with_screen(sealed, pins, inbox).map(|(list, _)| list)
}

/// [`open`], and the member's block screen if one came with the list and
/// is theirs and for this list (`faro_crypto::open_block_list_with_screen`).
/// A screen never makes a list refused.
pub fn open_with_screen(
    sealed: &SealedBlockList,
    pins: &Pins,
    inbox: &EncryptionKeypair,
) -> Result<(Signed<BlockList>, Option<Signed<BlockScreen>>), BlockListRefusal> {
    Ok(open_block_list_with_screen(
        sealed,
        &pins.instance_id,
        &pins.member_id,
        &pins.member_sign_pubkey,
        &device_recipient(&pins.device_id),
        inbox,
    )?)
}

/// Whether `screen` may be shown with `list`: valid, signed by the pinned
/// member key, for this instance and member, and made for exactly this
/// list. What `open_block_list_with_screen` checks, again, for a screen
/// read back from the saved state.
fn screen_is_for(screen: &Signed<BlockScreen>, list: &Signed<BlockList>, pins: &Pins) -> bool {
    let (s, l) = (&screen.body, &list.body);
    s.validate().is_ok()
        && verify_signed(&pins.member_sign_pubkey, screen).is_ok()
        && s.instance_id == l.instance_id
        && s.member_id == l.member_id
        && s.list() == l.reference()
}

/// A saved screen that doesn't parse is no screen: it must never make the
/// whole state unreadable, which would start the state over and drop every
/// waiting unblock's wait.
fn lenient_screen<'de, D>(d: D) -> Result<Option<Signed<BlockScreen>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(v.and_then(|v| serde_json::from_value(v).ok()))
}

/// What [`BlockState::accept_sealed`] did with a list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Accepted {
    /// The checkpoint's list again.
    Unchanged,
    /// A newer list, now the checkpoint, and what applying it did.
    Advanced {
        list: BlockListRef,
        result: SubmitResult,
    },
}

/// The format of a saved [`BlockState`]. A reader that sees a higher number
/// refuses it rather than guessing (deserializing fails).
///
/// Members a reader doesn't know are ignored, so an optional member added
/// later (`screen`) keeps this number: an older build reads the file and
/// drops the member when it next saves, and a newer one reads an older
/// file without it.
pub const BLOCK_STATE_VERSION: u32 = 1;

/// Everything the device keeps about its block list, saved as one document
/// (module docs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawBlockState")]
pub struct BlockState {
    version: u32,
    /// The clock the delay runs on. Only the service observes it.
    clock: DelayClock,
    /// Waiting loosenings and the `settings_change` events to send.
    pending: PendingState,
    /// What is enforced now.
    choices: Choices,
    /// The list the checkpoint names, as signed by the member. `None` until
    /// the first list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    list: Option<Signed<BlockList>>,
    /// The member's block screen that came with [`Self::list`], as they
    /// signed it (module docs). `None` when the list came without one, or
    /// with one that wasn't theirs or wasn't for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    screen: Option<Signed<BlockScreen>>,
}

#[derive(Deserialize)]
struct RawBlockState {
    version: u32,
    clock: DelayClock,
    pending: PendingState,
    choices: Choices,
    #[serde(default)]
    list: Option<Signed<BlockList>>,
    #[serde(default, deserialize_with = "lenient_screen")]
    screen: Option<Signed<BlockScreen>>,
}

/// A saved state this version can't read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("block list state version {0} is newer than {BLOCK_STATE_VERSION}")]
pub struct NewerBlockStateVersion(pub u32);

impl TryFrom<RawBlockState> for BlockState {
    type Error = NewerBlockStateVersion;
    fn try_from(r: RawBlockState) -> Result<Self, Self::Error> {
        if r.version > BLOCK_STATE_VERSION {
            return Err(NewerBlockStateVersion(r.version));
        }
        Ok(BlockState {
            version: r.version,
            clock: r.clock,
            pending: r.pending,
            choices: r.choices,
            list: r.list,
            screen: r.screen,
        })
    }
}

impl Default for BlockState {
    fn default() -> Self {
        BlockState {
            version: BLOCK_STATE_VERSION,
            clock: DelayClock::new(),
            pending: PendingState::new(),
            choices: Choices::new(0),
            list: None,
            screen: None,
        }
    }
}

/// One waiting unblock, for the status: never what it unblocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Waiting {
    pub requested_at_ms: i64,
    /// How much longer it waits on the delay clock.
    pub remaining_ms: u64,
    /// How many changes it holds.
    pub changes: usize,
}

impl BlockState {
    /// Nothing blocked, no delay, no list.
    pub fn new() -> BlockState {
        BlockState::default()
    }

    /// The list this device enforces, as `(version, hash)`.
    pub fn checkpoint(&self) -> Option<BlockListRef> {
        self.list.as_ref().map(|l| l.body.reference())
    }

    /// The version a heartbeat reports (`block_list_applied`): the
    /// checkpoint's, once the device holds a list.
    pub fn applied_version(&self) -> Option<u64> {
        self.list.as_ref().map(|l| l.body.version)
    }

    /// The signed list the checkpoint names.
    pub fn list(&self) -> Option<&Signed<BlockList>> {
        self.list.as_ref()
    }

    /// What the member chose to see on their own block screen, for the
    /// list in force: `None` with no list, a list that came without a
    /// screen, or a screen with nothing to show (no passage and no art set
    /// this build knows, [`BlockScreen::is_empty`]). Only ever a screen
    /// that verified under the pinned member key for this very list. Show
    /// it on the member's own block screen and nowhere else, and never log
    /// the passage.
    pub fn screen(&self) -> Option<&BlockScreen> {
        self.screen
            .as_ref()
            .map(|s| &s.body)
            .filter(|s| !s.is_empty())
    }

    /// What is enforced now: the effective filter comes from this.
    pub fn choices(&self) -> &Choices {
        &self.choices
    }

    /// Waiting loosenings and unsent events.
    pub fn pending(&self) -> &PendingState {
        &self.pending
    }

    /// The delay is paused until the device reaches its instance
    /// ([`DelayClock::is_uncertain`]).
    pub fn is_uncertain(&self) -> bool {
        self.clock.is_uncertain()
    }

    /// The unblocks waiting, soonest first.
    pub fn waiting(&self, wall_ms: i64) -> Vec<Waiting> {
        let mut w: Vec<Waiting> = self
            .pending
            .items
            .iter()
            .map(|i: &PendingChange| Waiting {
                requested_at_ms: i.requested_at_ms,
                remaining_ms: i.remaining_ms(wall_ms),
                changes: i.changes.len(),
            })
            .collect();
        w.sort_by_key(|w| (w.remaining_ms, w.requested_at_ms));
        w
    }

    /// Check a loaded state against the pins: the stored list must be valid,
    /// signed by the pinned member key and for this instance and member. It
    /// was only stored after passing that, so a failure means the file was
    /// edited or belongs to another enrollment.
    ///
    /// The stored block screen is checked too, as it was when it arrived
    /// (valid, signed by the pinned member key, for the stored list), and
    /// dropped if it fails: a screen is never a reason to distrust the
    /// list, and the file is never trusted for one.
    pub fn verify(&mut self, pins: &Pins) -> Result<(), BlockListRefusal> {
        let Some(list) = &self.list else {
            self.screen = None;
            return Ok(());
        };
        list.body
            .validate()
            .map_err(|e| BlockListRefusal::Invalid(e.to_string()))?;
        verify_signed(&pins.member_sign_pubkey, list)?;
        if list.body.instance_id != pins.instance_id || list.body.member_id != pins.member_id {
            return Err(BlockListRefusal::Invalid(
                "the stored block list names another instance or member".into(),
            ));
        }
        if self
            .screen
            .as_ref()
            .is_some_and(|s| !screen_is_for(s, list, pins))
        {
            tracing::warn!("the stored block screen doesn't verify; showing the plain one");
            self.screen = None;
        }
        Ok(())
    }

    /// The periodic step (at least once a minute), and the step for an
    /// observation with nothing else to do: credit the time waited and apply
    /// what is due. Returns whether the choices changed.
    pub fn tick(&mut self, obs: &Observation, new_id: &mut impl FnMut() -> String) -> bool {
        let now = self.clock.observe(obs);
        self.pending.apply_due_at(&mut self.choices, now, new_id)
    }

    /// A list the instance served, observed with the response's time
    /// (`obs.instance`). The observation is credited first, then the list is
    /// judged (module docs) and, if it is newer, applied. On a refusal what
    /// is due is still applied, so the observation isn't lost.
    pub fn accept_sealed(
        &mut self,
        obs: &Observation,
        sealed: &SealedBlockList,
        pins: &Pins,
        inbox: &EncryptionKeypair,
        new_id: &mut impl FnMut() -> String,
    ) -> Result<Accepted, BlockListRefusal> {
        let now = self.clock.observe(obs);
        let judged = open_with_screen(sealed, pins, inbox).and_then(|(list, screen)| {
            let d = compare_to_checkpoint(self.checkpoint(), &list.body)?;
            Ok((list, screen, d))
        });
        match judged {
            Ok((list, screen, ListDecision::Advanced(r))) => {
                // The screen is not part of what is compared and applied:
                // only the list's contents are.
                let result = self.apply(&list.body, now, new_id);
                self.list = Some(list);
                self.screen = screen;
                Ok(Accepted::Advanced { list: r, result })
            }
            Ok((_, screen, ListDecision::Unchanged)) => {
                // The very same list. A state saved by a build that didn't
                // keep screens lacks the one it came with: take it now.
                if self.screen.is_none() {
                    self.screen = screen;
                }
                self.pending.apply_due_at(&mut self.choices, now, new_id);
                Ok(Accepted::Unchanged)
            }
            Err(e) => {
                self.pending.apply_due_at(&mut self.choices, now, new_id);
                Err(e)
            }
        }
    }

    fn apply(
        &mut self,
        list: &BlockList,
        now: Now,
        new_id: &mut impl FnMut() -> String,
    ) -> SubmitResult {
        if self.enforces_nothing() {
            return self.pending.adopt_at(
                &schema(),
                &choices_of(list),
                &mut self.choices,
                now,
                new_id,
            );
        }
        self.pending.submit_at(
            &schema(),
            Basis::Intended,
            &choices_of(list),
            &mut self.choices,
            now,
            new_id,
        )
    }

    /// A device with no list, nothing blocked and nothing waiting: its
    /// first list can't block less than it does, so it is taken up at once
    /// and announced as applied, never as an unblock asked for (module
    /// docs).
    fn enforces_nothing(&self) -> bool {
        self.list.is_none()
            && self.pending.items.is_empty()
            && self.choices.set(setting::SITE).is_empty()
            && self.choices.set(setting::CATEGORY_PREFIX).is_empty()
    }

    /// Whether events wait to be sent.
    pub fn has_events(&self) -> bool {
        !self.pending.events.is_empty()
    }

    /// Takes the events to send, oldest first ([`PendingState::claim_events`]).
    pub fn claim_events(&mut self, wall_ms: i64) -> Vec<EventRequest> {
        self.pending.claim_events(wall_ms)
    }

    /// Drops events that are in the outbox.
    pub fn complete(&mut self, ids: &BTreeSet<String>) {
        self.pending.complete(ids);
    }

    /// Lets go of claims after a failed send.
    pub fn release(&mut self, ids: &BTreeSet<String>) {
        self.pending.release(ids);
    }

    /// Lets go of every claim: at start, when this process is the only
    /// sender and nothing is in flight.
    pub fn release_all(&mut self) {
        let ids: BTreeSet<String> = self.pending.events.iter().map(|e| e.id.clone()).collect();
        self.pending.release(&ids);
    }
}

#[cfg(test)]
mod tests;
