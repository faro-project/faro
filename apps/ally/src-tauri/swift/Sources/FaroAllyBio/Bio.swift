import CryptoKit
import Foundation
import LocalAuthentication
import Security

// What Rust calls (apps/ally/src-tauri/src/biometric.rs). Plain C functions:
// bytes in, bytes out into a buffer the caller owns, and a code.
//
// The key that opens an envelope is made in the Secure Enclave and never
// leaves it. Its access control is "this device only, while unlocked, and
// only with the fingerprints or face enrolled now": the enclave checks that
// itself, for every use, so no code in the app can skip it. There is no
// password fallback, and enrolling another finger or face makes the key
// useless for good.

/// The codes `faro_bio_seal` and `faro_bio_open` answer with.
enum Code: Int32 {
  case ok = 0
  /// No enclave or no biometrics on this device, or they can't be used now
  /// (locked out after failed tries, a Mac's lid closed).
  case unavailable = 1
  /// The person, the app or the system dismissed the question.
  case cancelled = 2
  /// The envelope can't be opened any more: other fingerprints or another
  /// face are enrolled now, it was made for something else, or it is not an
  /// envelope.
  case invalidated = 3
  /// The caller's buffer is too small.
  case tooSmall = 4
  case failed = 5
}

private func accessControl() -> SecAccessControl? {
  SecAccessControlCreateWithFlags(
    nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet],
    nil)
}

private func write(
  _ data: Data, _ out: UnsafeMutablePointer<UInt8>, _ capacity: Int,
  _ written: UnsafeMutablePointer<Int>
) -> Code {
  guard data.count <= capacity else { return .tooSmall }
  data.copyBytes(to: out, count: data.count)
  written.pointee = data.count
  return .ok
}

/// Why the question itself (`LAContext.evaluatePolicy`) wasn't answered
/// with a match. None of these says the envelope is dead, except that no
/// fingerprint or face is enrolled any more: the key was for the ones that
/// were.
func code(forAsking error: Error?) -> Code {
  guard let e = error as NSError?, e.domain == LAError.errorDomain,
    let la = LAError.Code(rawValue: e.code)
  else { return .failed }
  switch la {
  case .userCancel, .appCancel, .systemCancel, .userFallback, .authenticationFailed:
    return .cancelled
  case .biometryNotEnrolled:
    return .invalidated
  case .biometryNotAvailable, .biometryLockout, .passcodeNotSet, .notInteractive:
    return .unavailable
  default:
    return .failed
  }
}

/// Why the enclave's key didn't open the envelope after the person was
/// matched. A dismissed question is still only that; anything else means
/// this envelope won't open: its key was for fingerprints or a face that
/// have changed since, or it was made for something else.
func code(forOpening error: Error) -> Code {
  let e = error as NSError
  if e.domain == LAError.errorDomain, let la = LAError.Code(rawValue: e.code) {
    switch la {
    case .userCancel, .appCancel, .systemCancel, .userFallback, .authenticationFailed:
      return .cancelled
    case .biometryNotAvailable, .biometryLockout, .notInteractive:
      return .unavailable
    default:
      return .invalidated
    }
  }
  if e.code == Int(errSecUserCanceled) { return .cancelled }
  return .invalidated
}

/// Ask for the fingerprint or face and wait for the answer.
private func ask(_ context: LAContext, _ reason: String) -> Code {
  let done = DispatchSemaphore(value: 0)
  var answer = Code.failed
  context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) {
    matched, error in
    answer = matched ? .ok : code(forAsking: error)
    done.signal()
  }
  done.wait()
  return answer
}

/// What the device offers, in two bytes. Low byte: 0 nothing, 1 biometrics
/// exist but none is enrolled, 2 ready. Next byte: 1 Touch ID, 2 Face ID,
/// 3 Optic ID. Asks the person nothing.
@_cdecl("faro_bio_status")
public func faroBioStatus() -> Int32 {
  guard SecureEnclave.isAvailable else { return 0 }
  let context = LAContext()
  var error: NSError?
  let ready = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
  var method: Int32 = 0
  switch context.biometryType.rawValue {
  case LABiometryType.touchID.rawValue: method = 1
  case LABiometryType.faceID.rawValue: method = 2
  // `LABiometryType.opticID`, which older systems' headers don't name.
  case 4: method = 3
  default: break
  }
  if method == 0 { return 0 }
  if ready { return 2 | method << 8 }
  if let error = error, error.code == LAError.Code.biometryNotEnrolled.rawValue {
    return 1 | method << 8
  }
  // Locked out for now: still the device's way in, once it works again.
  if let error = error, error.code == LAError.Code.biometryLockout.rawValue {
    return 2 | method << 8
  }
  return 0
}

/// Make an enclave key and encrypt `secret` to it, for `context`. Writes the
/// envelope to `out`. Asks the person nothing: sealing uses the key's public
/// half.
@_cdecl("faro_bio_seal")
public func faroBioSeal(
  _ secret: UnsafePointer<UInt8>, _ secretLength: Int,
  _ context: UnsafePointer<UInt8>, _ contextLength: Int,
  _ out: UnsafeMutablePointer<UInt8>, _ capacity: Int, _ written: UnsafeMutablePointer<Int>
) -> Int32 {
  guard SecureEnclave.isAvailable, let access = accessControl() else {
    return Code.unavailable.rawValue
  }
  do {
    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
    let envelope = try seal(
      Data(bytes: secret, count: secretLength), to: key.publicKey,
      keyBlob: key.dataRepresentation, context: Data(bytes: context, count: contextLength))
    return write(envelope, out, capacity, written).rawValue
  } catch {
    return Code.failed.rawValue
  }
}

/// Open an envelope made for `context`. Asks for the fingerprint or face,
/// showing `reason` (a C string), and waits for it: never call it on the
/// main thread.
///
/// The question is asked first, on its own, because its answers are plain
/// (matched, cancelled, locked out). The match is then handed to the
/// enclave with the key. That is for telling the outcomes apart, not for
/// security: the enclave checks the match itself before it uses the key,
/// and would ask again if it weren't satisfied.
@_cdecl("faro_bio_open")
public func faroBioOpen(
  _ sealed: UnsafePointer<UInt8>, _ sealedLength: Int,
  _ context: UnsafePointer<UInt8>, _ contextLength: Int,
  _ reason: UnsafePointer<CChar>,
  _ out: UnsafeMutablePointer<UInt8>, _ capacity: Int, _ written: UnsafeMutablePointer<Int>
) -> Int32 {
  guard SecureEnclave.isAvailable else { return Code.unavailable.rawValue }
  guard let envelope = try? Envelope(decoding: Data(bytes: sealed, count: sealedLength)) else {
    return Code.invalidated.rawValue
  }
  let why = String(cString: reason)
  let asking = LAContext()
  asking.localizedReason = why
  // The key takes no password, so don't offer one.
  asking.localizedFallbackTitle = ""
  defer { asking.invalidate() }
  let asked = ask(asking, why)
  guard asked == .ok else { return asked.rawValue }
  do {
    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
      dataRepresentation: envelope.keyBlob, authenticationContext: asking)
    var secret = try open(
      envelope, recipient: key.publicKey, context: Data(bytes: context, count: contextLength)
    ) { ephemeral in
      try key.sharedSecretFromKeyAgreement(with: ephemeral)
    }
    defer { secret.resetBytes(in: 0..<secret.count) }
    return write(secret, out, capacity, written).rawValue
  } catch {
    return code(forOpening: error).rawValue
  }
}
