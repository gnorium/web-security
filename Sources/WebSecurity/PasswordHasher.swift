import Argon2
import Crypto
import CryptoExtras
import Foundation

/// Pure Swift Argon2id-based password hasher.
/// Follows the PHC string format standard for future-proof compatibility.
public struct PasswordHasher: Sendable {
  public struct Parameters: Sendable, Equatable {
    public let memoryUsage: Int  // KiB (m)
    public let iterations: Int  // t
    public let parallelism: Int  // p

    public static let recommended = Parameters(memoryUsage: 65536, iterations: 3, parallelism: 4)
    public static let interactive = Parameters(memoryUsage: 32768, iterations: 2, parallelism: 1)

    public init(memoryUsage: Int, iterations: Int, parallelism: Int) {
      self.memoryUsage = memoryUsage
      self.iterations = iterations
      self.parallelism = parallelism
    }
  }

  /// Maximum accepted UTF-8 byte count for passwords passed to `hash` or `verify`.
  public static let maxPasswordBytes = 4096
  /// Maximum accepted UTF-8 byte count for a stored PHC hash string prior to
  /// splitting or decoding (max valid PHC with 1024-byte salt and 1024-byte
  /// digest is 2,773 bytes).
  public static let maxStoredHashBytes = 4096
  /// Maximum UTF-8 byte count for the `m=...,t=...,p=...` parameter segment.
  private static let maxParamsSegmentBytes = 64

  public static let minSaltBytes = 8
  public static let maxSaltBytes = 1024
  public static let minHashBytes = 4
  public static let maxHashBytes = 1024

  public static let maxParallelism = 64
  public static let maxIterations = 100
  public static let maxMemoryKiB = 1_048_576

  private static let minSaltBase64Bytes = (minSaltBytes * 4 + 2) / 3  // 11
  private static let maxSaltBase64Bytes = (maxSaltBytes * 4 + 2) / 3  // 1366
  private static let minHashBase64Bytes = (minHashBytes * 4 + 2) / 3  // 6
  private static let maxHashBase64Bytes = (maxHashBytes * 4 + 2) / 3  // 1366

  private let parameters: Parameters

  public init(parameters: Parameters = .recommended) {
    self.parameters = parameters
  }

  /// Hash a password using Argon2id.
  /// Returns a PHC-formatted string: `$argon2id$v=19$m=65536,t=3,p=4$salt$hash`
  public func hash(_ password: String) throws -> String {
    try hash(password, salt: [UInt8].random(count: 16))
  }

  /// Hash with a caller-supplied salt; used by the interop tests to reproduce reference PHC strings.
  func hash(_ password: String, salt: [UInt8]) throws -> String {
    guard password.utf8.count <= Self.maxPasswordBytes,
      salt.count >= Self.minSaltBytes, salt.count <= Self.maxSaltBytes
    else {
      throw NSError(
        domain: "PasswordHasher", code: 2,
        userInfo: [NSLocalizedDescriptionKey: "Invalid password or salt length"])
    }
    let mem = parameters.memoryUsage.multipliedReportingOverflow(by: 1024)
    guard !mem.overflow,
      parameters.parallelism >= 1, parameters.parallelism <= Self.maxParallelism,
      parameters.iterations >= 1, parameters.iterations <= Self.maxIterations,
      parameters.memoryUsage >= 8 * parameters.parallelism,
      parameters.memoryUsage <= Self.maxMemoryKiB
    else {
      throw NSError(
        domain: "PasswordHasher", code: 1,
        userInfo: [NSLocalizedDescriptionKey: "Invalid Argon2id parameters"])
    }

    let saltData = Data(salt)
    let key = try KDF.Argon2id.deriveKey(
      from: Data(password.utf8),
      salt: saltData,
      outputByteCount: 32,
      iterations: parameters.iterations,
      memoryByteCount: mem.partialValue,
      parallelism: parameters.parallelism
    )

    let hash = key.withUnsafeBytes { Data($0) }

    let saltBase64 = saltData.base64EncodedString().replacingOccurrences(of: "=", with: "")
    let hashBase64 = hash.base64EncodedString().replacingOccurrences(of: "=", with: "")

    return
      "$argon2id$v=19$m=\(parameters.memoryUsage),t=\(parameters.iterations),p=\(parameters.parallelism)$\(saltBase64)$\(hashBase64)"
  }

  /// Verify a password against a stored PHC-formatted hash.
  public func verify(_ password: String, against storedHash: String) -> Bool {
    // Enforce UTF-8 byte limits before splitting, copying, or decoding.
    guard password.utf8.count <= Self.maxPasswordBytes,
      storedHash.utf8.count > 0,
      storedHash.utf8.count <= Self.maxStoredHashBytes
    else {
      return false
    }

    let parts = storedHash.split(separator: "$", omittingEmptySubsequences: false)
    // Format: $argon2id$v=19$m=...,t=...,p=...$salt$hash (leading '$' yields parts[0] == "")
    // Only version 0x13 (19) is implemented by the core.
    guard parts.count == 6, parts[0].isEmpty, parts[1] == "argon2id", parts[2] == "v=19" else {
      return false
    }

    let paramsPart = parts[3]
    guard paramsPart.utf8.count > 0, paramsPart.utf8.count <= Self.maxParamsSegmentBytes else {
      return false
    }
    let paramsSubParts = paramsPart.split(separator: ",", omittingEmptySubsequences: false)
    guard paramsSubParts.count == 3 else { return false }
    var m: Int?
    var t: Int?
    var p: Int?

    for subPart in paramsSubParts {
      let kv = subPart.split(separator: "=", omittingEmptySubsequences: false)
      guard kv.count == 2, let parsed = Self.parseUnsignedDecimal(kv[1]) else { return false }
      if kv[0] == "m", m == nil {
        m = parsed
      } else if kv[0] == "t", t == nil {
        t = parsed
      } else if kv[0] == "p", p == nil {
        p = parsed
      } else {
        return false
      }
    }

    guard let memoryUsage = m, let iterations = t, let parallelism = p,
      parallelism >= 1, parallelism <= Self.maxParallelism,
      iterations >= 1, iterations <= Self.maxIterations,
      memoryUsage >= 8 * parallelism, memoryUsage <= Self.maxMemoryKiB
    else {
      return false
    }
    let memBytes = memoryUsage.multipliedReportingOverflow(by: 1024)
    guard !memBytes.overflow else { return false }

    guard
      let saltData = Self.decodeUnpaddedBase64(
        parts[4], minEncodedBytes: Self.minSaltBase64Bytes, maxEncodedBytes: Self.maxSaltBase64Bytes
      ),
      let expectedHashData = Self.decodeUnpaddedBase64(
        parts[5], minEncodedBytes: Self.minHashBase64Bytes, maxEncodedBytes: Self.maxHashBase64Bytes
      ),
      saltData.count >= Self.minSaltBytes, saltData.count <= Self.maxSaltBytes,
      expectedHashData.count >= Self.minHashBytes, expectedHashData.count <= Self.maxHashBytes
    else {
      return false
    }

    do {
      let key = try KDF.Argon2id.deriveKey(
        from: Data(password.utf8),
        salt: saltData,
        outputByteCount: expectedHashData.count,
        iterations: iterations,
        memoryByteCount: memBytes.partialValue,
        parallelism: parallelism
      )
      return ConstantTimeComparison.equal(key, expectedHashData)
    } catch {
      return false
    }
  }

  private static func parseUnsignedDecimal(_ field: Substring) -> Int? {
    let utf8 = field.utf8
    guard !utf8.isEmpty, utf8.count <= 18 else { return nil }
    guard utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }) else { return nil }
    return Int(field)
  }

  /// Decodes strictly unpadded canonical standard Base64 directly from UTF-8 bytes
  /// with pre-allocation length checks and zero trailing-bit enforcement (RFC 4648 §3.5).
  private static func decodeUnpaddedBase64(
    _ encoded: Substring,
    minEncodedBytes: Int,
    maxEncodedBytes: Int
  ) -> Data? {
    let utf8 = encoded.utf8
    let count = utf8.count
    guard count >= minEncodedBytes, count <= maxEncodedBytes, count % 4 != 1 else {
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
      } else if byte == 0x2B {  // +
        value = 62
      } else if byte == 0x2F {  // /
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
