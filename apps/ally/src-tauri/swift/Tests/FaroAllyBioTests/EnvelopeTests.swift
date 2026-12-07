import CryptoKit
import XCTest

@testable import FaroAllyBio

// The envelope, with a software key where the app uses an enclave key, so
// the tests ask nobody for a fingerprint. The enclave key's own behaviour
// (that it needs one) is Apple's and isn't tested here.
final class EnvelopeTests: XCTestCase {
  let secret = Data((0..<64).map { UInt8($0) })
  let context = Data("faro-ally bio v1\ninst_1\nusr_1\nmember".utf8)

  func opened(_ sealed: Data, with key: P256.KeyAgreement.PrivateKey, context: Data) throws
    -> Data
  {
    try open(try Envelope(decoding: sealed), recipient: key.publicKey, context: context) {
      try key.sharedSecretFromKeyAgreement(with: $0)
    }
  }

  func testRoundTrip() throws {
    let key = P256.KeyAgreement.PrivateKey()
    let blob = Data("an enclave's key blob".utf8)
    let sealed = try seal(secret, to: key.publicKey, keyBlob: blob, context: context)
    XCTAssertEqual(try Envelope(decoding: sealed).keyBlob, blob)
    XCTAssertEqual(try opened(sealed, with: key, context: context), secret)
    // The secret isn't in the envelope, and two envelopes differ.
    XCTAssertNil(sealed.range(of: secret.prefix(16)))
    XCTAssertNotEqual(
      sealed, try seal(secret, to: key.publicKey, keyBlob: blob, context: context))
  }

  func testOnlyItsKeyAndItsContextOpenIt() throws {
    let key = P256.KeyAgreement.PrivateKey()
    let sealed = try seal(secret, to: key.publicKey, keyBlob: Data([1]), context: context)
    XCTAssertThrowsError(
      try opened(sealed, with: P256.KeyAgreement.PrivateKey(), context: context))
    XCTAssertThrowsError(
      try opened(sealed, with: key, context: Data("faro-ally bio v1\ninst_1\nusr_2\nmember".utf8)))
    XCTAssertThrowsError(try opened(sealed, with: key, context: Data()))
  }

  func testAChangedEnvelopeIsRefused() throws {
    let key = P256.KeyAgreement.PrivateKey()
    let sealed = try seal(secret, to: key.publicKey, keyBlob: Data([1, 2, 3]), context: context)
    for index in [sealed.count - 1, sealed.count - 20, sealed.count - 70] {
      var changed = sealed
      changed[index] ^= 1
      XCTAssertThrowsError(try opened(changed, with: key, context: context), "byte \(index)")
    }
  }

  func testWhatIsNotAnEnvelope() {
    let key = P256.KeyAgreement.PrivateKey()
    let sealed = try! seal(secret, to: key.publicKey, keyBlob: Data([1, 2, 3]), context: context)
    let magic = Data("FAB1".utf8)
    let wrongMagic: Data = Data("FAB2".utf8) + sealed.dropFirst(4)
    let hugeLength: Data = magic + Data([0xff, 0xff]) + sealed.dropFirst(6)
    let noKey: Data = magic + Data([0, 0]) + sealed.dropFirst(6)
    let cases: [Data] = [Data(), magic, wrongMagic, Data(sealed.prefix(40)), hugeLength, noKey]
    for bad in cases {
      XCTAssertThrowsError(try Envelope(decoding: bad))
    }
  }

  func testTheEnclaveSealsWithoutAsking() throws {
    // Sealing uses the public half, so this shows no prompt. Opening would.
    guard SecureEnclave.isAvailable, faroBioStatus() & 0xff == 2 else {
      throw XCTSkip("no Secure Enclave with enrolled biometrics here")
    }
    var out = [UInt8](repeating: 0, count: 2048)
    var written = 0
    let code = [UInt8](secret).withUnsafeBufferPointer { s in
      [UInt8](context).withUnsafeBufferPointer { c in
        faroBioSeal(s.baseAddress!, s.count, c.baseAddress!, c.count, &out, out.count, &written)
      }
    }
    XCTAssertEqual(code, 0)
    let envelope = try Envelope(decoding: Data(out[0..<written]))
    XCTAssertGreaterThan(envelope.keyBlob.count, 100)
    XCTAssertNil(Data(out[0..<written]).range(of: secret.prefix(16)))
    // Too small a buffer is said, not overrun.
    var small = [UInt8](repeating: 0, count: 16)
    let tooSmall = [UInt8](secret).withUnsafeBufferPointer { s in
      [UInt8](context).withUnsafeBufferPointer { c in
        faroBioSeal(s.baseAddress!, s.count, c.baseAddress!, c.count, &small, small.count, &written)
      }
    }
    XCTAssertEqual(tooSmall, 4)
  }
}
