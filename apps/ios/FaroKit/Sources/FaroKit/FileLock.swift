import Darwin
import Foundation

/// Run `body` holding an exclusive `flock` on `url`, which is created
/// (mode 0600) if it isn't there, and hand it the open descriptor. The app,
/// the tunnel and the extensions each change shared files in the app group
/// under one of these. The folder must exist: each caller makes it as its
/// files need (some are kept out of backups). `failure` is thrown when the
/// file can't be opened or locked, so each store keeps its own error.
func withFileLock<T>(_ url: URL, failure: @autoclosure () -> Error, _ body: (Int32) throws -> T) throws -> T {
    let fd = open(url.path, O_RDWR | O_CREAT, 0o600)
    guard fd >= 0 else { throw failure() }
    defer { close(fd) }
    guard flock(fd, LOCK_EX) == 0 else { throw failure() }
    defer { flock(fd, LOCK_UN) }
    return try body(fd)
}
