import Crypto
import Foundation

/// TOTP (Time-based One-Time Password) authenticator for MFA (RFC 6238).
/// Compatible with Apple Password Manager, Google Authenticator, Authy, etc.
public struct TOTPAuthenticator: Sendable {
  /// Hash algorithms supported for RFC 6238 TOTP generation and verification.
  public enum Algorithm: String, Sendable, Equatable, CaseIterable {
    case sha1 = "SHA1"
    case sha256 = "SHA256"
    case sha512 = "SHA512"

    public init?(algorithmName: String) {
      let utf8 = algorithmName.utf8
      guard utf8.count >= 4, utf8.count <= 6, utf8.allSatisfy({ $0 < 128 }) else {
        return nil
      }
      switch algorithmName.uppercased() {
      case "SHA1": self = .sha1
      case "SHA256": self = .sha256
      case "SHA512": self = .sha512
      default: return nil
      }
    }
  }

  /// Validated TOTP parameters shared identically between enrollment
  /// (`provisioningURI` / `generateOTPAuthURL`) and code generation / verification.
  public struct Configuration: Sendable, Equatable {
    /// Supported TOTP digit counts (standard 6–8 digits).
    public static let validDigitRange = 6...8
    /// Default RFC 6238 time step in seconds.
    public static let defaultPeriod = 30
    /// Upper bound on time step period in seconds (24 hours).
    public static let maximumPeriod = 86_400

    public static let `default` = Configuration(
      validatedDigits: 6,
      validatedPeriod: defaultPeriod,
      validatedAlgorithm: .sha1
    )

    public let digits: Int
    public let period: Int
    public let algorithm: Algorithm

    private init(validatedDigits: Int, validatedPeriod: Int, validatedAlgorithm: Algorithm) {
      self.digits = validatedDigits
      self.period = validatedPeriod
      self.algorithm = validatedAlgorithm
    }

    public init(
      digits: Int = 6,
      period: Int = Configuration.defaultPeriod,
      algorithm: Algorithm = .sha1
    ) throws {
      guard Self.validDigitRange.contains(digits) else {
        throw TOTPError.invalidConfiguration
      }
      guard period >= 1, period <= Self.maximumPeriod else {
        throw TOTPError.invalidConfiguration
      }
      self.digits = digits
      self.period = period
      self.algorithm = algorithm
    }

    public init(
      digits: Int = 6,
      timeStep: TimeInterval = TimeInterval(Configuration.defaultPeriod),
      algorithm: String = "SHA1"
    ) throws {
      guard let parsedAlgorithm = Algorithm(algorithmName: algorithm) else {
        throw TOTPError.unsupportedAlgorithm
      }
      guard Self.validDigitRange.contains(digits) else {
        throw TOTPError.invalidConfiguration
      }
      guard timeStep.isFinite, let exactPeriod = Int(exactly: timeStep),
        exactPeriod >= 1, exactPeriod <= Self.maximumPeriod
      else {
        throw TOTPError.invalidConfiguration
      }
      self.digits = digits
      self.period = exactPeriod
      self.algorithm = parsedAlgorithm
    }
  }

  /// Minimum decoded byte count for a TOTP shared secret (80 bits, RFC 4226 §4 floor).
  public static let minimumSecretBytes = 10
  /// Maximum accepted UTF-8 byte count for a Base32-encoded TOTP secret input
  /// before normalization or decoding.
  public static let maxSecretInputBytes = 1024
  /// Maximum accepted UTF-8 byte count for a candidate TOTP code string.
  public static let maxCodeInputBytes = 32
  /// Maximum UTF-8 byte count for `otpauth://` account name and issuer labels.
  public static let maxLabelBytes = 512
  /// Maximum verification step window (`-window...window` = `2 * window + 1` steps).
  public static let maxVerificationWindow = 10
  /// Maximum number of recovery codes generated in a single call.
  public static let maxRecoveryCodeCount = 64

  private let configurationResult: Result<Configuration, TOTPError>

  /// The validated configuration if this authenticator was initialized with valid parameters.
  public var validatedConfiguration: Configuration? {
    try? configurationResult.get()
  }

  /// Creates an authenticator from an already-validated configuration.
  public init(configuration: Configuration) {
    self.configurationResult = .success(configuration)
  }

  /// Creates an authenticator from validated integer parameters.
  public init(
    digits: Int,
    period: Int,
    algorithm: Algorithm = .sha1
  ) throws {
    self.configurationResult = .success(
      try Configuration(digits: digits, period: period, algorithm: algorithm)
    )
  }

  /// Creates an authenticator from parameter values, validating them once and
  /// rejecting any invalid configuration consistently across enrollment, code
  /// generation, and verification.
  public init(digits: Int = 6, timeStep: TimeInterval = 30, algorithm: String = "SHA1") {
    do {
      self.configurationResult = .success(
        try Configuration(digits: digits, timeStep: timeStep, algorithm: algorithm)
      )
    } catch let error as TOTPError {
      self.configurationResult = .failure(error)
    } catch {
      self.configurationResult = .failure(.invalidConfiguration)
    }
  }

  /// Generate a random base32-encoded secret for TOTP.
  public func generateSecret() -> String {
    let bytes = [UInt8].random(count: 20)
    return Self.base32Encode(bytes)
  }

  private static func timeCounter(at date: Date, period: Int) -> Int64? {
    let seconds = date.timeIntervalSince1970
    guard seconds.isFinite, seconds >= 0 else { return nil }
    guard let wholeSeconds = Int64(exactly: floor(seconds)) else { return nil }
    return wholeSeconds / Int64(period)
  }

  /// Generate a TOTP code for the given time using the validated configuration.
  public func generateCode(secret: String, at date: Date = Date()) throws -> String {
    let config = try configurationResult.get()
    guard let counter = Self.timeCounter(at: date, period: config.period) else {
      throw TOTPError.invalidConfiguration
    }
    guard let secretData = Self.decodeSecret(secret) else {
      throw TOTPError.invalidSecret
    }
    return Self.generateCode(
      key: SymmetricKey(data: secretData), counter: counter, configuration: config)
  }

  /// Verify a TOTP code with time window tolerance, returning the highest matched
  /// counter step on success so callers can enforce RFC 6238 §5.2 monotonic
  /// single-use replay rejection across step boundaries without false rejections
  /// when adjacent steps produce the same code.
  ///
  /// Continues across the full configured window (`-window...window`) rather
  /// than returning early on match, using `ConstantTimeComparison.equal` for
  /// fixed-width code comparisons.
  public func verifyCodeStep(
    _ code: String, secret: String, window: Int = 1, at date: Date = Date()
  ) -> Int64? {
    guard window >= 0, window <= Self.maxVerificationWindow else { return nil }
    guard code.utf8.count > 0, code.utf8.count <= Self.maxCodeInputBytes else { return nil }
    guard secret.utf8.count > 0, secret.utf8.count <= Self.maxSecretInputBytes else { return nil }
    guard let config = try? configurationResult.get(),
      let currentCounter = Self.timeCounter(at: date, period: config.period),
      let secretData = Self.decodeSecret(secret)
    else {
      return nil
    }
    let key = SymmetricKey(data: secretData)
    let candidateBytes = Array(code.utf8)
    var matchedCounter: Int64? = nil
    for offset in -window...window {
      let (counter, overflowed) = currentCounter.addingReportingOverflow(Int64(offset))
      guard !overflowed, counter >= 0 else { continue }
      let generatedCode = Self.generateCode(key: key, counter: counter, configuration: config)
      let expectedBytes = Array(generatedCode.utf8)
      if ConstantTimeComparison.equal(expectedBytes, candidateBytes) {
        matchedCounter = counter
      }
    }
    return matchedCounter
  }

  /// Verify a TOTP code with time window tolerance.
  public func verifyCode(
    _ code: String, secret: String, window: Int = 1, at date: Date = Date()
  ) -> Bool {
    verifyCodeStep(code, secret: secret, window: window, at: date) != nil
  }

  /// Generates a validated `otpauth://totp/...` provisioning URI using the exact
  /// same configuration (`digits`, integral `period`, `algorithm`) as code
  /// generation and verification.
  ///
  /// Both `issuer` and `accountName` are validated against the Google
  /// Authenticator Key URI label grammar before percent-encoding: each must be
  /// non-empty, not purely whitespace, within `maxLabelBytes` UTF-8 bytes, free
  /// of control characters, and free of both literal (`:`) and pre-encoded
  /// (`%3A`/`%3a`) colons so label boundaries remain unambiguous for all
  /// conforming consumers.
  public func provisioningURI(
    secret: String,
    accountName: String,
    issuer: String
  ) throws -> String {
    let config = try configurationResult.get()
    guard Self.isValidProvisioningLabelComponent(issuer),
      Self.isValidProvisioningLabelComponent(accountName)
    else {
      throw TOTPError.invalidLabel
    }
    guard let secretData = Self.decodeSecret(secret) else {
      throw TOTPError.invalidSecret
    }
    let canonicalSecret = Self.base32Encode(Array(secretData))
    let encodedIssuer = Self.percentEncodeComponent(issuer)
    let encodedAccount = Self.percentEncodeComponent(accountName)
    let encodedSecret = Self.percentEncodeComponent(canonicalSecret)
    let encodedAlgorithm = Self.percentEncodeComponent(config.algorithm.rawValue)
    return
      "otpauth://totp/\(encodedIssuer):\(encodedAccount)?secret=\(encodedSecret)&issuer=\(encodedIssuer)&algorithm=\(encodedAlgorithm)&digits=\(config.digits)&period=\(config.period)"
  }

  /// Generate `otpauth://` URL for QR code setup.
  ///
  /// Returns an empty string when the authenticator configuration, labels, or
  /// secret are invalid so enrollment can never advertise parameters that
  /// disagree with verification. Prefer `provisioningURI(secret:accountName:issuer:)`
  /// for explicit error reporting.
  public func generateOTPAuthURL(
    secret: String,
    accountName: String,
    issuer: String
  ) -> String {
    (try? provisioningURI(secret: secret, accountName: accountName, issuer: issuer)) ?? ""
  }

  // MARK: - Internal Implementation

  private static let base32Alphabet: [UInt8] = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8)
  private static let recoveryAlphabet: [UInt8] = Array("ABCDEFGHJKLMNPQRSTUVWXYZ23456789".utf8)
  private static let hexAlphabet: [UInt8] = Array("0123456789ABCDEF".utf8)

  private static func isValidProvisioningLabelComponent(_ raw: String) -> Bool {
    let utf8 = raw.utf8
    guard !utf8.isEmpty, utf8.count <= Self.maxLabelBytes else {
      return false
    }
    guard !raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
      return false
    }
    for scalar in raw.unicodeScalars {
      let value = scalar.value
      if value < 0x20 || value == 0x7F
        || (value >= 0x80 && value <= 0x9F)
        || value == 0x2028 || value == 0x2029
      {
        return false
      }
    }
    let bytes = Array(utf8)
    for index in bytes.indices {
      let byte = bytes[index]
      if byte == 0x3A {  // ':'
        return false
      }
      if byte == 0x25, index + 2 < bytes.count,
        bytes[index + 1] == 0x33,  // '3'
        bytes[index + 2] == 0x41 || bytes[index + 2] == 0x61  // 'A' or 'a'
      {
        return false
      }
    }
    return true
  }

  private static func percentEncodeComponent(_ raw: String) -> String {
    var out: [UInt8] = []
    out.reserveCapacity(raw.utf8.count)
    for byte in raw.utf8 {
      let isUnreserved =
        (byte >= 0x41 && byte <= 0x5A)     // A-Z
        || (byte >= 0x61 && byte <= 0x7A)  // a-z
        || (byte >= 0x30 && byte <= 0x39)  // 0-9
        || byte == 0x2D                    // -
        || byte == 0x2E                    // .
        || byte == 0x5F                    // _
        || byte == 0x7E                    // ~
      if isUnreserved {
        out.append(byte)
      } else {
        out.append(0x25)  // %
        out.append(hexAlphabet[Int(byte >> 4)])
        out.append(hexAlphabet[Int(byte & 0x0F)])
      }
    }
    return String(decoding: out, as: UTF8.self)
  }

  private static func generateCode(
    key: SymmetricKey, counter: Int64, configuration: Configuration
  ) -> String {
    var counterValue = UInt64(counter).bigEndian
    let counterBytes = withUnsafeBytes(of: &counterValue) { Array($0) }
    let hmacBytes: [UInt8]
    switch configuration.algorithm {
    case .sha1:
      hmacBytes = Array(HMAC<Insecure.SHA1>.authenticationCode(for: counterBytes, using: key))
    case .sha256:
      hmacBytes = Array(HMAC<SHA256>.authenticationCode(for: counterBytes, using: key))
    case .sha512:
      hmacBytes = Array(HMAC<SHA512>.authenticationCode(for: counterBytes, using: key))
    }
    let offset = Int(hmacBytes[hmacBytes.count - 1] & 0x0f)
    let truncatedHash =
      ((UInt32(hmacBytes[offset]) & 0x7f) << 24 | (UInt32(hmacBytes[offset + 1]) & 0xff) << 16
        | (UInt32(hmacBytes[offset + 2]) & 0xff) << 8 | (UInt32(hmacBytes[offset + 3]) & 0xff))
    var modulus: UInt32 = 1
    for _ in 0..<configuration.digits { modulus *= 10 }
    var remaining = truncatedHash % modulus
    var out = [UInt8](repeating: 0x30, count: configuration.digits)
    for idx in stride(from: configuration.digits - 1, through: 0, by: -1) {
      out[idx] = 0x30 + UInt8(remaining % 10)
      remaining /= 10
    }
    return String(decoding: out, as: UTF8.self)
  }

  internal static func base32Encode(_ data: [UInt8]) -> String {
    var out: [UInt8] = []
    out.reserveCapacity((data.count * 8 + 4) / 5)
    var bits = 0
    var value = 0
    for byte in data {
      value = (value << 8) | Int(byte)
      bits += 8
      while bits >= 5 {
        let index = (value >> (bits - 5)) & 0x1F
        out.append(base32Alphabet[index])
        bits -= 5
      }
    }
    if bits > 0 {
      let index = (value << (5 - bits)) & 0x1F
      out.append(base32Alphabet[index])
    }
    return String(decoding: out, as: UTF8.self)
  }

  /// Decodes a TOTP shared secret from canonical RFC 4648 Base32 and enforces
  /// the minimum cryptographic key length (`minimumSecretBytes`).
  private static func decodeSecret(_ secret: String) -> Data? {
    guard let data = base32Decode(secret), data.count >= minimumSecretBytes else {
      return nil
    }
    return data
  }

  /// Decodes canonical RFC 4648 Base32, allowing case-insensitive ASCII and
  /// standard human-grouping separators (ASCII whitespace and hyphens before
  /// padding). Enforces:
  /// - UTF-8 byte-size bound (`maxSecretInputBytes`) prior to allocation
  /// - Valid unpadded length mod 8 in `{0, 2, 4, 5, 7}` (rejects `{1, 3, 6}`)
  /// - Valid RFC 4648 `=` padding placement and exact quantum count (or unpadded)
  /// - Zero canonical trailing bits (RFC 4648 §3.5)
  internal static func base32Decode(_ string: String) -> Data? {
    let utf8 = string.utf8
    guard utf8.count > 0, utf8.count <= maxSecretInputBytes else { return nil }

    var output = Data()
    output.reserveCapacity((utf8.count * 5) / 8)
    var bits = 0
    var buffer: UInt32 = 0
    var dataCharCount = 0
    var paddingCount = 0

    for byte in utf8 {
      switch byte {
      case 0x20, 0x09, 0x0A, 0x0D:  // ASCII whitespace
        continue
      case 0x2D:  // '-' grouping separator (only before padding)
        guard paddingCount == 0 else { return nil }
        continue
      case 0x3D:  // '='
        paddingCount += 1
        continue
      default:
        guard paddingCount == 0 else { return nil }
        let value: UInt32
        if byte >= 0x41 && byte <= 0x5A {  // A-Z
          value = UInt32(byte - 0x41)
        } else if byte >= 0x61 && byte <= 0x7A {  // a-z
          value = UInt32(byte - 0x61)
        } else if byte >= 0x32 && byte <= 0x37 {  // 2-7
          value = UInt32(byte - 0x32 + 26)
        } else {
          return nil
        }
        dataCharCount += 1
        buffer = (buffer << 5) | value
        bits += 5
        if bits >= 8 {
          bits -= 8
          output.append(UInt8((buffer >> bits) & 0xFF))
          buffer &= (UInt32(1) << bits) - 1
        }
      }
    }

    guard dataCharCount > 0 else { return nil }
    let remainder = dataCharCount % 8
    guard remainder != 1, remainder != 3, remainder != 6 else { return nil }
    if paddingCount > 0 {
      guard remainder != 0, paddingCount == 8 - remainder else { return nil }
    }
    guard buffer == 0 else { return nil }
    guard !output.isEmpty else { return nil }
    return output
  }

  // MARK: - Recovery Codes

  /// Generate recovery codes for account recovery. They are stored only as
  /// keyed hashes, by the server (never a plain hash: 40 bits are few enough
  /// to try them all).
  /// - Parameter count: Number of recovery codes to generate (`1...maxRecoveryCodeCount`, default 8).
  /// - Returns: Array of recovery codes (e.g., `"XXXX-XXXX"`), or `[]` if `count` is outside `1...maxRecoveryCodeCount`.
  public func generateRecoveryCodes(count: Int = 8) -> [String] {
    guard count > 0, count <= Self.maxRecoveryCodeCount else { return [] }
    var codes: [String] = []
    codes.reserveCapacity(count)
    for _ in 0..<count {
      let bytes = [UInt8].random(count: 8)
      var formatted = [UInt8](repeating: 0x2D, count: 9)  // '-' at index 4
      for i in 0..<4 {
        formatted[i] = Self.recoveryAlphabet[Int(bytes[i] & 0x1F)]
        formatted[i + 5] = Self.recoveryAlphabet[Int(bytes[i + 4] & 0x1F)]
      }
      codes.append(String(decoding: formatted, as: UTF8.self))
    }
    return codes
  }
}

public enum TOTPError: Error, Sendable, Equatable {
  case invalidSecret
  case invalidCode
  case invalidConfiguration
  case unsupportedAlgorithm
  case invalidLabel
}
