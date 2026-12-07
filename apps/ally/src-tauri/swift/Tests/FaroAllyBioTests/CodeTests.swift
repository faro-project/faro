import LocalAuthentication
import XCTest

@testable import FaroAllyBio

// What each of the system's answers means for the sealed copy. Getting one
// wrong either deletes a copy that still works or keeps asking for one that
// never will.
final class CodeTests: XCTestCase {
  func la(_ code: LAError.Code) -> NSError {
    NSError(domain: LAError.errorDomain, code: code.rawValue)
  }

  func testAskingAndNotBeingMatchedKeepsTheCopy() {
    for dismissed in [
      LAError.Code.userCancel, .appCancel, .systemCancel, .userFallback, .authenticationFailed,
    ] {
      XCTAssertEqual(code(forAsking: la(dismissed)), .cancelled)
    }
    for notNow in [LAError.Code.biometryNotAvailable, .biometryLockout, .passcodeNotSet] {
      XCTAssertEqual(code(forAsking: la(notNow)), .unavailable)
    }
    XCTAssertEqual(code(forAsking: nil), .failed)
    XCTAssertEqual(code(forAsking: NSError(domain: "other", code: 1)), .failed)
  }

  func testNoFingerprintEnrolledAnyMoreEndsTheCopy() {
    XCTAssertEqual(code(forAsking: la(.biometryNotEnrolled)), .invalidated)
  }

  func testAKeyThatWontOpenAfterAMatchEndsTheCopy() {
    XCTAssertEqual(code(forOpening: la(.userCancel)), .cancelled)
    XCTAssertEqual(code(forOpening: la(.biometryLockout)), .unavailable)
    XCTAssertEqual(
      code(forOpening: NSError(domain: NSOSStatusErrorDomain, code: Int(errSecUserCanceled))),
      .cancelled)
    XCTAssertEqual(
      code(forOpening: NSError(domain: NSOSStatusErrorDomain, code: Int(errSecAuthFailed))),
      .invalidated)
    XCTAssertEqual(code(forOpening: EnvelopeError.malformed), .invalidated)
  }
}
