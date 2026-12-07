import CryptoKit
import Foundation

// A secret encrypted so that only one P-256 key can open it, and only for
// one purpose (`context`).
//
//   "FAB1" | u16 key blob length | key blob | 65-byte ephemeral public key
//          | ChaCha20-Poly1305 box (12-byte nonce, ciphertext, 16-byte tag)
//
// The key blob is the recipient key as the Secure Enclave hands it out: an
// opaque value only this device's enclave can use, and only after the
// person's fingerprint or face. Sealing needs the recipient's public half
// alone, so it never asks for either.
//
// Sealing is ECIES: a fresh P-256 key, ECDH with the recipient, HKDF-SHA256
// over both public keys and the context, then ChaCha20-Poly1305 with the
// context as its associated data.

enum EnvelopeError: Error {
  case malformed
}

struct Envelope {
  static let magic = Data("FAB1".utf8)
  static let ephemeralLength = 65
  static let boxOverhead = 12 + 16

  var keyBlob: Data
  var ephemeral: Data
  var box: Data

  func encoded() -> Data {
    var out = Envelope.magic
    out.append(UInt8(keyBlob.count >> 8))
    out.append(UInt8(keyBlob.count & 0xff))
    out.append(keyBlob)
    out.append(ephemeral)
    out.append(box)
    return out
  }

  init(keyBlob: Data, ephemeral: Data, box: Data) {
    self.keyBlob = keyBlob
    self.ephemeral = ephemeral
    self.box = box
  }

  init(decoding data: Data) throws {
    let bytes = [UInt8](data)
    let head = Envelope.magic.count + 2
    guard bytes.count >= head, Data(bytes[0..<Envelope.magic.count]) == Envelope.magic else {
      throw EnvelopeError.malformed
    }
    let keyLength = Int(bytes[head - 2]) << 8 | Int(bytes[head - 1])
    let rest = bytes.count - head - keyLength
    guard keyLength > 0, rest >= Envelope.ephemeralLength + Envelope.boxOverhead else {
      throw EnvelopeError.malformed
    }
    let ephemeralStart = head + keyLength
    let boxStart = ephemeralStart + Envelope.ephemeralLength
    keyBlob = Data(bytes[head..<ephemeralStart])
    ephemeral = Data(bytes[ephemeralStart..<boxStart])
    box = Data(bytes[boxStart...])
  }
}

private func boxKey(
  _ shared: SharedSecret, ephemeral: Data, recipient: Data, context: Data
) -> SymmetricKey {
  shared.hkdfDerivedSymmetricKey(
    using: SHA256.self,
    salt: Data("faro-ally biometric unlock v1".utf8),
    sharedInfo: ephemeral + recipient + context,
    outputByteCount: 32)
}

/// Encrypt `secret` to `recipient`, whose enclave form is `keyBlob`.
func seal(
  _ secret: Data, to recipient: P256.KeyAgreement.PublicKey, keyBlob: Data, context: Data
) throws -> Data {
  let ephemeral = P256.KeyAgreement.PrivateKey()
  let ephemeralPublic = ephemeral.publicKey.x963Representation
  let shared = try ephemeral.sharedSecretFromKeyAgreement(with: recipient)
  let key = boxKey(
    shared, ephemeral: ephemeralPublic, recipient: recipient.x963Representation, context: context)
  let box = try ChaChaPoly.seal(secret, using: key, authenticating: context)
  return Envelope(keyBlob: keyBlob, ephemeral: ephemeralPublic, box: box.combined).encoded()
}

/// Decrypt an envelope. `agree` is the recipient's half of the key
/// agreement: with an enclave key, the step that asks for the fingerprint.
func open(
  _ envelope: Envelope, recipient: P256.KeyAgreement.PublicKey, context: Data,
  agree: (P256.KeyAgreement.PublicKey) throws -> SharedSecret
) throws -> Data {
  let ephemeral = try P256.KeyAgreement.PublicKey(x963Representation: envelope.ephemeral)
  let shared = try agree(ephemeral)
  let key = boxKey(
    shared, ephemeral: envelope.ephemeral, recipient: recipient.x963Representation,
    context: context)
  return try ChaChaPoly.open(try ChaChaPoly.SealedBox(combined: envelope.box), using: key,
    authenticating: context)
}
