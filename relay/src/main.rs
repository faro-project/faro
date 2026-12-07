//! `faro-push-relay` binary. All logic lives in the library
//! ([`faro_push_relay::cli`]) so tests exercise the code the binary runs.

fn main() -> std::process::ExitCode {
    faro_push_relay::cli::main()
}
