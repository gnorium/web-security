import Crypto
import Foundation

/// Authenticated encryption of short strings (secrets kept in a database
/// column or a cookie) with AES-256-GCM, and keyed hashing with HMAC-SHA256.
///
/// Every sealed value is bound to a `context`, authenticated with it but not
/// stored in it: the column and row it belongs to (`"users.totp_secret:<id>"`),
/// or the cookie that carries it. A value copied to another row or cookie
/// fails to open, as does one sealed under another key or altered by a byte.
///
/// Keys come from one master secret, split by purpose with HKDF
/// (`derivedKey(from:purpose:)`), so the encryption keys and the hashing key
/// are never the same bytes.
public struct DataEncryptor: Sendable {
  /// Maximum UTF-8 byte count accepted for a plaintext string passed to `encrypt`.
  public static let maxPlaintextBytes = 64 * 1024
  /// Maximum UTF-8 byte count accepted for the authentication `context`.
  public static let maxContextBytes = 4 * 1024
  /// Minimum AES-GCM combined byte size (12-byte nonce + 16-byte tag).
  private static let minimumCombinedBytes = 28
  /// Minimum unpadded base64url byte count for a valid sealed box (`ceil(28 * 4 / 3)`).
  public static let minimumEncryptedInputBytes = (minimumCombinedBytes * 4 + 2) / 3
  /// Maximum unpadded base64url byte count accepted by `decrypt` before decoding.
  public static let maxEncryptedInputBytes =
    ((maxPlaintextBytes + minimumCombinedBytes) * 4 + 2) / 3

  public init() {}

  /// Seals `value` under `key`, bound to `context`.
  /// - Returns: The sealed box's combined form (nonce, ciphertext, tag),
  ///   base64url without padding, so it can sit in a cookie as it is.
  public func encrypt(_ value: String, using key: SymmetricKey, context: String) throws -> String {
    guard value.utf8.count <= Self.maxPlaintextBytes,
      context.utf8.count <= Self.maxContextBytes
    else {
      throw EncryptionError.invalidInput
    }
    let sealedBox = try AES.GCM.seal(
      Data(value.utf8), using: key, authenticating: Data(context.utf8))
    guard let combined = sealedBox.combined else {
      throw EncryptionError.encryptionFailed
    }
    return Self.base64URL(combined)
  }

  /// Opens a value `encrypt` sealed under `key` for the same `context`.
  /// Throws for any other key, context, oversized input, or a value altered in any way.
  public func decrypt(
    _ encryptedValue: String, using key: SymmetricKey, context: String
  ) throws -> String {
    guard context.utf8.count <= Self.maxContextBytes,
      let data = Self.data(base64URL: encryptedValue)
    else {
      throw EncryptionError.invalidInput
    }
    let sealedBox = try AES.GCM.SealedBox(combined: data)
    let decryptedData = try AES.GCM.open(
      sealedBox, using: key, authenticating: Data(context.utf8))
    guard let value = String(data: decryptedData, encoding: .utf8) else {
      throw EncryptionError.decryptionFailed
    }
    return value
  }

  /// HMAC-SHA256 of `value` under `key`, as lowercase hex (64 characters).
  /// Without the key, the hash of a guessable value (an IP address) can't be
  /// recomputed, which an unsalted hash of it can be in seconds.
  public func keyedHash(_ value: String, using key: SymmetricKey) -> String {
    HMAC<SHA256>.authenticationCode(for: Data(value.utf8), using: key)
      .map { String(format: "%02x", $0) }.joined()
  }

  /// A 256-bit key for one `purpose`, derived from `master` with HKDF-SHA256.
  public static func derivedKey(from master: SymmetricKey, purpose: String) -> SymmetricKey {
    HKDF<SHA256>.deriveKey(inputKeyMaterial: master, info: Data(purpose.utf8), outputByteCount: 32)
  }

  private static func base64URL(_ data: Data) -> String {
    data.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  /// Decodes strictly unpadded canonical Base64URL directly from UTF-8 bytes
  /// with pre-allocation length bounds (no intermediate transformed copies).
  private static func data(base64URL string: String) -> Data? {
    let utf8 = string.utf8
    let count = utf8.count
    guard count >= minimumEncryptedInputBytes,
      count <= maxEncryptedInputBytes,
      count % 4 != 1
    else {
      return nil
    }

    var output = Data()
    output.reserveCapacity((count * 3) / 4)
    var buffer: UInt32 = 0
    var bits = 0

    for byte in utf8 {
      let value: UInt32
      if byte >= 0x41 && byte <= 0x5A {  // A-Z
        value = UInt32(byte - 0x41)
      } else if byte >= 0x61 && byte <= 0x7A {  // a-z
        value = UInt32(byte - 0x61 + 26)
      } else if byte >= 0x30 && byte <= 0x39 {  // 0-9
        value = UInt32(byte - 0x30 + 52)
      } else if byte == 0x2D {  // -
        value = 62
      } else if byte == 0x5F {  // _
        value = 63
      } else {
        return nil
      }
      buffer = (buffer << 6) | value
      bits += 6
      if bits >= 8 {
        bits -= 8
        output.append(UInt8((buffer >> bits) & 0xFF))
        buffer &= (UInt32(1) << bits) - 1
      }
    }

    guard buffer == 0 else { return nil }
    return output
  }
}

public enum EncryptionError: Error, Sendable, Equatable {
  case invalidInput
  case encryptionFailed
  case decryptionFailed
}
