import Crypto
import Foundation

/// TOTP (Time-based One-Time Password) authenticator for MFA.
/// Compatible with Apple Password Manager, Google Authenticator, Authy, etc.
public struct TOTPAuthenticator: Sendable {
  private let digits: Int
  private let timeStep: TimeInterval
  private let algorithm: String

  public init(digits: Int = 6, timeStep: TimeInterval = 30, algorithm: String = "SHA1") {
    self.digits = digits
    self.timeStep = timeStep
    self.algorithm = algorithm
  }

  /// Generate a random base32-encoded secret for TOTP.
  public func generateSecret() -> String {
    let bytes = [UInt8].random(count: 20)
    return base32Encode(bytes)
  }

  private static let otpAuthComponentAllowed = CharacterSet(
    charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
  )

  private func timeCounter(at date: Date) -> Int64? {
    guard timeStep > 0, timeStep.isFinite else { return nil }
    let raw = floor(date.timeIntervalSince1970 / timeStep)
    guard raw.isFinite, raw >= 0, raw < Double(Int64.max) else { return nil }
    return Int64(raw)
  }

  /// Generate a TOTP code for the current time.
  public func generateCode(secret: String, at date: Date = Date()) throws -> String {
    guard let counter = timeCounter(at: date) else { throw TOTPError.invalidConfiguration }
    return try generateCode(secret: secret, counter: counter)
  }

  /// Verify a TOTP code with time window tolerance, returning the matched 30s
  /// counter step on success so callers can enforce RFC 6238 §5.2 monotonic
  /// single-use replay rejection across step boundaries.
  public func verifyCodeStep(
    _ code: String, secret: String, window: Int = 1, at date: Date = Date()
  ) -> Int64? {
    guard window >= 0, let currentCounter = timeCounter(at: date) else { return nil }
    let candidateBytes = Array(code.utf8)
    var matchedCounter: Int64? = nil
    for offset in -window...window {
      let (counter, overflowed) = currentCounter.addingReportingOverflow(Int64(offset))
      guard !overflowed, counter >= 0,
        let generatedCode = try? generateCode(secret: secret, counter: counter)
      else { continue }
      let expectedBytes = Array(generatedCode.utf8)
      if expectedBytes.count == candidateBytes.count {
        var diff: UInt8 = 0
        for i in expectedBytes.indices { diff |= expectedBytes[i] ^ candidateBytes[i] }
        if diff == 0 && matchedCounter == nil { matchedCounter = counter }
      }
    }
    return matchedCounter
  }

  /// Verify a TOTP code with time window tolerance.
  public func verifyCode(_ code: String, secret: String, window: Int = 1) -> Bool {
    verifyCodeStep(code, secret: secret, window: window) != nil
  }

  /// Generate otpauth:// URL for QR code setup.
  public func generateOTPAuthURL(
    secret: String,
    accountName: String,
    issuer: String
  ) -> String {
    func encodeComponent(_ raw: String) -> String {
      raw.addingPercentEncoding(withAllowedCharacters: Self.otpAuthComponentAllowed) ?? ""
    }
    let encodedIssuer = encodeComponent(issuer)
    let encodedAccount = encodeComponent(accountName)
    let encodedSecret = encodeComponent(secret)
    let encodedAlgorithm = encodeComponent(algorithm.uppercased())
    let period: Int
    if timeStep.isFinite && timeStep >= 1 && timeStep <= Double(Int.max) {
      period = Int(timeStep)
    } else {
      period = 30
    }
    return
      "otpauth://totp/\(encodedIssuer):\(encodedAccount)?secret=\(encodedSecret)&issuer=\(encodedIssuer)&algorithm=\(encodedAlgorithm)&digits=\(digits)&period=\(period)"
  }

  // MARK: - Internal Implementation

  private func generateCode(secret: String, counter: Int64) throws -> String {
    guard digits >= 1, digits <= 9, counter >= 0 else {
      throw TOTPError.invalidConfiguration
    }
    guard let secretData = base32Decode(secret) else {
      throw TOTPError.invalidSecret
    }
    var counterValue = UInt64(counter).bigEndian
    let counterBytes = withUnsafeBytes(of: &counterValue) { Array($0) }
    let key = SymmetricKey(data: secretData)
    let hmacBytes: [UInt8]
    switch algorithm.uppercased() {
    case "SHA1":
      hmacBytes = Array(HMAC<Insecure.SHA1>.authenticationCode(for: counterBytes, using: key))
    case "SHA256":
      hmacBytes = Array(HMAC<SHA256>.authenticationCode(for: counterBytes, using: key))
    case "SHA512":
      hmacBytes = Array(HMAC<SHA512>.authenticationCode(for: counterBytes, using: key))
    default:
      throw TOTPError.unsupportedAlgorithm
    }
    let offset = Int(hmacBytes[hmacBytes.count - 1] & 0x0f)
    let truncatedHash =
      ((UInt32(hmacBytes[offset]) & 0x7f) << 24 | (UInt32(hmacBytes[offset + 1]) & 0xff) << 16
        | (UInt32(hmacBytes[offset + 2]) & 0xff) << 8 | (UInt32(hmacBytes[offset + 3]) & 0xff))
    var modulus: UInt32 = 1
    for _ in 0..<digits { modulus *= 10 }
    let code = truncatedHash % modulus
    return String(format: "%0\(digits)d", code)
  }

  private func base32Encode(_ data: [UInt8]) -> String {
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    var result = ""
    var bits = 0
    var value = 0
    for byte in data {
      value = (value << 8) | Int(byte)
      bits += 8
      while bits >= 5 {
        let index = (value >> (bits - 5)) & 0x1F
        result.append(alphabet[alphabet.index(alphabet.startIndex, offsetBy: index)])
        bits -= 5
      }
    }
    if bits > 0 {
      let index = (value << (5 - bits)) & 0x1F
      result.append(alphabet[alphabet.index(alphabet.startIndex, offsetBy: index)])
    }
    return result
  }

  private func base32Decode(_ string: String) -> Data? {
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    var normalized = string.uppercased().replacingOccurrences(of: " ", with: "")
    while normalized.hasSuffix("=") { normalized.removeLast() }
    guard !normalized.isEmpty else { return nil }
    var bits = 0
    var value = 0
    var data = Data()
    for char in normalized {
      guard let index = alphabet.firstIndex(of: char) else { return nil }
      value = (value << 5) | alphabet.distance(from: alphabet.startIndex, to: index)
      bits += 5
      if bits >= 8 {
        data.append(UInt8((value >> (bits - 8)) & 0xFF))
        bits -= 8
      }
    }
    guard !data.isEmpty else { return nil }
    return data
  }

  // MARK: - Recovery Codes

  /// Generate recovery codes for account recovery. They are stored only as
  /// keyed hashes, by the server (never a plain hash: 40 bits are few enough
  /// to try them all).
  /// - Parameter count: Number of recovery codes to generate (default 8).
  /// - Returns: Array of recovery codes (e.g., "XXXX-XXXX").
  public func generateRecoveryCodes(count: Int = 8) -> [String] {
    guard count > 0 else { return [] }
    let chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  // Exclude ambiguous chars (0, O, 1, I)
    var codes: [String] = []
    for _ in 0..<count {
      var code = ""
      let bytes = [UInt8].random(count: 8)
      for byte in bytes {
        let index = Int(byte) % chars.count
        code.append(chars[chars.index(chars.startIndex, offsetBy: index)])
      }
      let formatted = String(code.prefix(4)) + "-" + String(code.suffix(4))
      codes.append(formatted)
    }
    return codes
  }
}

public enum TOTPError: Error {
  case invalidSecret
  case invalidCode
  case invalidConfiguration
  case unsupportedAlgorithm
}
