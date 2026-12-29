//! What PipeWire says on a connection, heard without the crate's own
//! listeners.
//!
//! The functions that PipeWire's C code calls must not panic: Rust ends the
//! whole program there. The `pipewire` crate (0.10) has three places where a
//! value from the daemon makes it panic before any code of ours runs:
//!
//! * a `done` event whose number isn't marked as asynchronous, in a debug
//!   build. PipeWire 0.3.48 (Ubuntu 22.04) sends such events unasked: for
//!   each new object, a client that isn't listening for objects is told
//!   `done` with that object's number and a plain 0. The daemon of 1.0.5
//!   names no object in them, and its library drops such ones;
//! * an error's text, and the type of a new object, that aren't UTF-8, in
//!   every build.
//!
//! Its `sync` panics too, over a success without that mark. So the
//! connection's and the registry's events and `sync` are done by hand here,
//! and every closure that PipeWire calls runs in a [`Guard`].

use pipewire as pw;
use pw::spa::{self, spa_interface_call_method, utils::dict::DictRef};
use std::ffi::{c_char, c_int, c_void, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::rc::Rc;

/// The bits of a result that are the sequence number
/// (`SPA_ASYNC_SEQ_MASK`). The one above marks it as asynchronous.
const SEQ: i32 = (1 << 30) - 1;

/// Runs what PipeWire calls, so that a panic in it goes no further.
#[derive(Clone)]
pub struct Guard(Rc<dyn Fn()>);

impl Guard {
    /// `failed` is called after a panic, and must end the reader: what the
    /// closure was at is half done.
    pub fn new(failed: impl Fn() + 'static) -> Guard {
        Guard(Rc::new(failed))
    }

    pub fn run(&self, what: impl FnOnce()) {
        if catch_unwind(AssertUnwindSafe(what)).is_err() {
            (self.0)();
        }
    }
}

/// A listener that PipeWire knows. Dropping it takes it away.
#[must_use = "it hears nothing once it is dropped"]
pub struct Listener<E, T, On> {
    hook: *mut spa::sys::spa_hook,
    events: *mut E,
    to: *mut T,
    /// What is listened to, which has to outlive the hook.
    _on: On,
}

impl<E, T, On> Listener<E, T, On> {
    /// `add` hands the hook, the events and their target to PipeWire.
    fn new(
        on: On,
        events: E,
        to: T,
        add: impl FnOnce(&On, *mut spa::sys::spa_hook, *const E, *mut c_void),
    ) -> Self {
        // SAFETY: a hook is pointers and a function that may be null.
        let hook = Box::new(unsafe { std::mem::zeroed::<spa::sys::spa_hook>() });
        let (hook, events, to) = (
            Box::into_raw(hook),
            Box::into_raw(Box::new(events)),
            Box::into_raw(Box::new(to)),
        );
        add(&on, hook, events, to.cast());
        Listener {
            hook,
            events,
            to,
            _on: on,
        }
    }
}

impl<E, T, On> Drop for Listener<E, T, On> {
    fn drop(&mut self) {
        // SAFETY: all three came from `Box::into_raw` in `new`. PipeWire
        // uses them until the hook is removed, on this thread; what it is
        // hooked to is still there (`_on`).
        unsafe {
            spa::utils::hook::remove(*self.hook);
            drop(Box::from_raw(self.hook));
            drop(Box::from_raw(self.events));
            drop(Box::from_raw(self.to));
        }
    }
}

type OnError = dyn Fn(u32, i32, &str);

/// Who hears a connection's events.
pub struct ToCore {
    guard: Guard,
    done: Box<dyn Fn(u32, i32)>,
    error: Box<OnError>,
}

pub type CoreListener = Listener<pw::sys::pw_core_events, ToCore, pw::core::CoreRc>;

/// Hear when the daemon has done what was asked before (the object's number
/// and [`sync`]'s), and its errors (the object's number, the code, the text).
pub fn listen_to_core(
    core: &pw::core::CoreRc,
    guard: &Guard,
    done: impl Fn(u32, i32) + 'static,
    error: impl Fn(u32, i32, &str) + 'static,
) -> CoreListener {
    // SAFETY: every field is a number or a function that may be null.
    let mut events: pw::sys::pw_core_events = unsafe { std::mem::zeroed() };
    events.version = pw::sys::PW_VERSION_CORE_EVENTS;
    events.done = Some(core_done);
    events.error = Some(core_error);
    let to = ToCore {
        guard: guard.clone(),
        done: Box::new(done),
        error: Box::new(error),
    };
    Listener::new(core.clone(), events, to, |core, hook, events, to| {
        // SAFETY: the core is alive, and the rest stays where it is until
        // `Listener` has removed the hook.
        unsafe {
            spa_interface_call_method!(
                core.as_raw_ptr(),
                pw::sys::pw_core_methods,
                add_listener,
                hook.cast(),
                events,
                to
            );
        }
    })
}

unsafe extern "C" fn core_done(to: *mut c_void, id: u32, seq: c_int) {
    // SAFETY: what `listen_to_core` registered, still there.
    let to = unsafe { &*to.cast::<ToCore>() };
    to.guard.run(|| (to.done)(id, seq & SEQ));
}

unsafe extern "C" fn core_error(
    to: *mut c_void,
    id: u32,
    _seq: c_int,
    res: c_int,
    message: *const c_char,
) {
    // SAFETY: as in `core_done`; the text is PipeWire's for this call.
    let (to, message) = unsafe { (&*to.cast::<ToCore>(), text(message)) };
    to.guard
        .run(|| (to.error)(id, res, &message.to_string_lossy()));
}

/// Ask the daemon to say `done` for the connection itself once it has
/// handled everything before. The number that event will have.
pub fn sync(core: &pw::core::Core) -> Result<i32, String> {
    // SAFETY: the core is alive.
    let res = unsafe {
        spa_interface_call_method!(
            core.as_raw_ptr(),
            pw::sys::pw_core_methods,
            sync,
            pw::core::PW_ID_CORE,
            0
        )
    };
    match res {
        0.. => Ok(res & SEQ),
        _ => Err(format!(
            "PipeWire could not be asked: {}",
            std::io::Error::from_raw_os_error(res.saturating_neg())
        )),
    }
}

/// An object there is.
pub struct Global<'a> {
    pub id: u32,
    /// Its type, empty when that isn't text.
    kind: &'a str,
    props: Option<&'a DictRef>,
}

impl Global<'_> {
    pub fn is(&self, kind: &pw::types::ObjectType) -> bool {
        self.kind == kind.to_str()
    }

    /// One of its properties, if it is a number.
    pub fn number(&self, key: &str) -> Option<u32> {
        self.props?.get(key)?.parse().ok()
    }
}

/// Who hears of the objects.
pub struct ToRegistry {
    guard: Guard,
    came: Box<dyn Fn(&Global)>,
    went: Box<dyn Fn(u32)>,
}

pub type RegistryListener =
    Listener<pw::sys::pw_registry_events, ToRegistry, pw::registry::RegistryRc>;

/// Hear of every object that comes, those there are already included, and
/// of every one that goes.
pub fn listen_to_registry(
    registry: pw::registry::RegistryRc,
    guard: &Guard,
    came: impl Fn(&Global) + 'static,
    went: impl Fn(u32) + 'static,
) -> RegistryListener {
    // SAFETY: every field is a number or a function that may be null.
    let mut events: pw::sys::pw_registry_events = unsafe { std::mem::zeroed() };
    events.version = pw::sys::PW_VERSION_REGISTRY_EVENTS;
    events.global = Some(registry_global);
    events.global_remove = Some(registry_global_remove);
    let to = ToRegistry {
        guard: guard.clone(),
        came: Box::new(came),
        went: Box::new(went),
    };
    Listener::new(registry, events, to, |registry, hook, events, to| {
        // SAFETY: as in `listen_to_core`.
        unsafe {
            spa_interface_call_method!(
                registry.as_raw_ptr(),
                pw::sys::pw_registry_methods,
                add_listener,
                hook.cast(),
                events,
                to
            );
        }
    })
}

unsafe extern "C" fn registry_global(
    to: *mut c_void,
    id: u32,
    _permissions: u32,
    kind: *const c_char,
    _version: u32,
    props: *const spa::sys::spa_dict,
) {
    // SAFETY: what `listen_to_registry` registered, still there; the rest is
    // PipeWire's for this call, and a `DictRef` is a `spa_dict`.
    let (to, kind, props) = unsafe {
        (
            &*to.cast::<ToRegistry>(),
            text(kind),
            props.cast::<DictRef>().as_ref(),
        )
    };
    let kind = kind.to_str().unwrap_or_default();
    to.guard.run(|| (to.came)(&Global { id, kind, props }));
}

unsafe extern "C" fn registry_global_remove(to: *mut c_void, id: u32) {
    // SAFETY: as in `registry_global`.
    let to = unsafe { &*to.cast::<ToRegistry>() };
    to.guard.run(|| (to.went)(id));
}

/// A text of PipeWire's, empty for none.
///
/// # Safety
/// It ends with a zero, and stays for `'a`.
unsafe fn text<'a>(from: *const c_char) -> &'a CStr {
    if from.is_null() {
        return c"";
    }
    // SAFETY: the caller's word.
    unsafe { CStr::from_ptr(from) }
}
