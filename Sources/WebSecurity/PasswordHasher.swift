import Argon2
import Crypto
import CryptoExtras
import Foundation

/// Pure Swift Argon2id-based password hasher.
/// Follows the PHC string format standard for future-proof compatibility.
public struct PasswordHasher: Sendable {
  public struct Parameters: Sendable {
    public let memoryUsage: Int  // KiB (m)
    public let iterations: Int  // t
    public let parallelism: Int  // p

    public static let recommended = Parameters(memoryUsage: 65536, iterations: 3, parallelism: 4)
    public static let interactive = Parameters(memoryUsage: 32768, iterations: 2, parallelism: 1)
  }

  private let parameters: Parameters

  public init(parameters: Parameters = .recommended) {
    self.parameters = parameters
  }

  /// Hash a password using Argon2id.
  /// Returns a PHC-formatted string: $argon2id$v=19$m=65536,t=3,p=4$salt$hash
  public func hash(_ password: String) throws -> String {
    try hash(password, salt: [UInt8].random(count: 16))
  }

  /// Hash with a caller-supplied salt; used by the interop tests to reproduce reference PHC strings.
  func hash(_ password: String, salt: [UInt8]) throws -> String {
    let saltData = Data(salt)
    let mem = parameters.memoryUsage.multipliedReportingOverflow(by: 1024)
    guard !mem.overflow, parameters.memoryUsage >= 8 else {
      throw NSError(domain: "PasswordHasher", code: 1, userInfo: [NSLocalizedDescriptionKey: "Invalid Argon2id parameters"])
    }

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
    let parts = storedHash.split(separator: "$", omittingEmptySubsequences: false)
    // Format: $argon2id$v=19$m=...,t=...,p=...$salt$hash (leading '$' yields parts[0] == "")
    // Only version 0x13 (19) is implemented by the core.
    guard parts.count == 6, parts[0].isEmpty, parts[1] == "argon2id", parts[2] == "v=19" else {
      return false
    }

    let paramsPart = parts[3]
    let paramsSubParts = paramsPart.split(separator: ",", omittingEmptySubsequences: false)
    guard paramsSubParts.count == 3 else { return false }
    var m: Int?
    var t: Int?
    var p: Int?

    for subPart in paramsSubParts {
      let kv = subPart.split(separator: "=", omittingEmptySubsequences: false)
      guard kv.count == 2 else { return false }
      if kv[0] == "m", m == nil {
        m = Int(kv[1])
      } else if kv[0] == "t", t == nil {
        t = Int(kv[1])
      } else if kv[0] == "p", p == nil {
        p = Int(kv[1])
      } else {
        return false
      }
    }

    guard let memoryUsage = m, let iterations = t, let parallelism = p,
      parallelism >= 1, parallelism <= 64,
      iterations >= 1, iterations <= 100,
      memoryUsage >= 8 * parallelism, memoryUsage <= 1_048_576
    else {
      return false
    }
    let memBytes = memoryUsage.multipliedReportingOverflow(by: 1024)
    guard !memBytes.overflow else { return false }

    func decodeBase64(_ base64: String) -> Data? {
      // PHC strings carry strictly unpadded standard Base64 without whitespace.
      guard !base64.isEmpty, base64.count % 4 != 1 else { return nil }
      for byte in base64.utf8 {
        let valid =
          (byte >= 65 && byte <= 90)      // A-Z
          || (byte >= 97 && byte <= 122)  // a-z
          || (byte >= 48 && byte <= 57)   // 0-9
          || byte == 43 || byte == 47     // + /
        if !valid { return nil }
      }
      var s = base64
      while s.count % 4 != 0 { s += "=" }
      return Data(base64Encoded: s)
    }

    guard let saltData = decodeBase64(String(parts[4])),
      let expectedHashData = decodeBase64(String(parts[5])),
      saltData.count >= 8, saltData.count <= 1024,
      expectedHashData.count >= 4, expectedHashData.count <= 1024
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

      let actualHash = key.withUnsafeBytes { Data($0) }
      return safeCompare(actualHash, expectedHashData)
    } catch {
      return false
    }
  }

  private func safeCompare(_ a: Data, _ b: Data) -> Bool {
    guard a.count == b.count else { return false }
    var result: UInt8 = 0
    for (byteA, byteB) in zip(a, b) {
      result |= byteA ^ byteB
    }
    return result == 0
  }
}
