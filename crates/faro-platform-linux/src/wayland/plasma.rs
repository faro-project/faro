//! KWin's own interfaces as code, made from `plasma.xml` when this is built.
#![allow(
    dead_code,
    non_camel_case_types,
    unused_unsafe,
    unused_variables,
    non_upper_case_globals,
    non_snake_case,
    unused_imports,
    missing_docs,
    clippy::all
)]

use wayland_client;
use wayland_client::protocol::*;

pub mod __interfaces {
    use wayland_client::protocol::__interfaces::*;
    wayland_scanner::generate_interfaces!("src/wayland/plasma.xml");
}
use self::__interfaces::*;
wayland_scanner::generate_client_code!("src/wayland/plasma.xml");
