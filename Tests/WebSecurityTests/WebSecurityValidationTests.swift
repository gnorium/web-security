import Crypto
import Foundation
import JWTKit
import XCTest

@testable import WebSecurity

final class WebSecurityValidationTests: XCTestCase {

  // MARK: - TOTP Configuration Parity, Bounds, and Canonical RFC 4648 Base32

  func testTOTPValidatedConfigurationAndEnrollmentVerificationParity() throws {
    let secret = "JBSWY3DPEHPK3PXP"
    let fixedDate = Date(timeIntervalSince1970: 1_700_000_040)

    let configs: [(digits: Int, period: Int, algorithm: TOTPAuthenticator.Algorithm)] = [
      (6, 30, .sha1),
      (7, 30, .sha256),
      (8, 60, .sha512),
    ]

    for spec in configs {
      let config = try TOTPAuthenticator.Configuration(
        digits: spec.digits, period: spec.period, algorithm: spec.algorithm)
      let auth = TOTPAuthenticator(configuration: config)
      XCTAssertEqual(auth.validatedConfiguration, config)

      let uri = try auth.provisioningURI(
        secret: secret, accountName: "alice@example.test", issuer: "Gnorium")
      XCTAssertEqual(
        auth.generateOTPAuthURL(
          secret: secret, accountName: "alice@example.test", issuer: "Gnorium"),
        uri)

      let components = try XCTUnwrap(URLComponents(string: uri))
      let query = Dictionary(
        uniqueKeysWithValues: (components.queryItems ?? []).map { ($0.name, $0.value ?? "") })
      XCTAssertEqual(query["secret"], secret)
      XCTAssertEqual(query["algorithm"], spec.algorithm.rawValue)
      XCTAssertEqual(query["digits"], String(spec.digits))
      XCTAssertEqual(query["period"], String(spec.period))

      let code = try auth.generateCode(secret: secret, at: fixedDate)
      XCTAssertEqual(code.count, spec.digits)
      let expectedStep = Int64(1_700_000_040 / spec.period)
      XCTAssertEqual(
        auth.verifyCodeStep(code, secret: secret, window: 1, at: fixedDate), expectedStep)
      XCTAssertTrue(auth.verifyCode(code, secret: secret, window: 1, at: fixedDate))
    }

    // RFC 6238 Appendix B test vectors at Unix time 59 (counter = 1), 8 digits.
    let t59 = Date(timeIntervalSince1970: 59)
    let sha1Key = TOTPAuthenticator.base32Encode(Array("12345678901234567890".utf8))
    let sha256Key = TOTPAuthenticator.base32Encode(Array("12345678901234567890123456789012".utf8))
    let sha512Key = TOTPAuthenticator.base32Encode(
      Array("1234567890123456789012345678901234567890123456789012345678901234".utf8))

    XCTAssertEqual(
      try TOTPAuthenticator(digits: 8, period: 30, algorithm: .sha1).generateCode(
        secret: sha1Key, at: t59),
      "94287082")
    XCTAssertEqual(
      try TOTPAuthenticator(digits: 8, period: 30, algorithm: .sha256).generateCode(
        secret: sha256Key, at: t59),
      "46119246")
    XCTAssertEqual(
      try TOTPAuthenticator(digits: 8, period: 30, algorithm: .sha512).generateCode(
        secret: sha512Key, at: t59),
      "90693936")
  }

  func testTOTPRejectsFractionalZeroNegativeOverflowPeriodsAndInvalidConfigConsistently() {
    let secret = "JBSWY3DPEHPK3PXP"
    let now = Date(timeIntervalSince1970: 60)

    let badPeriods: [TimeInterval] = [
      30.5,
      0,
      -30,
      .nan,
      .infinity,
      -.infinity,
      Double(Int.max),
      TimeInterval(TOTPAuthenticator.Configuration.maximumPeriod + 1),
    ]

    for badPeriod in badPeriods {
      XCTAssertThrowsError(
        try TOTPAuthenticator.Configuration(digits: 6, timeStep: badPeriod, algorithm: "SHA1")
      ) { error in
        XCTAssertEqual(error as? TOTPError, .invalidConfiguration)
      }

      let auth = TOTPAuthenticator(digits: 6, timeStep: badPeriod, algorithm: "SHA1")
      XCTAssertNil(auth.validatedConfiguration)
      XCTAssertThrowsError(
        try auth.provisioningURI(secret: secret, accountName: "u", issuer: "Gnorium")
      ) { error in
        XCTAssertEqual(error as? TOTPError, .invalidConfiguration)
      }
      XCTAssertEqual(
        auth.generateOTPAuthURL(secret: secret, accountName: "u", issuer: "Gnorium"), "")
      XCTAssertThrowsError(try auth.generateCode(secret: secret, at: now)) { error in
        XCTAssertEqual(error as? TOTPError, .invalidConfiguration)
      }
      XCTAssertNil(auth.verifyCodeStep("123456", secret: secret, window: 1, at: now))
      XCTAssertFalse(auth.verifyCode("123456", secret: secret, window: 1, at: now))
    }

    for badDigits in [0, 5, 9, 10] {
      let auth = TOTPAuthenticator(digits: badDigits, timeStep: 30, algorithm: "SHA1")
      XCTAssertNil(auth.validatedConfiguration)
      XCTAssertThrowsError(
        try auth.provisioningURI(secret: secret, accountName: "u", issuer: "Gnorium")
      ) { error in
        XCTAssertEqual(error as? TOTPError, .invalidConfiguration)
      }
      XCTAssertEqual(
        auth.generateOTPAuthURL(secret: secret, accountName: "u", issuer: "Gnorium"), "")
      XCTAssertThrowsError(try auth.generateCode(secret: secret, at: now))
    }

    for badAlg in ["MD5", "SHA384", "", "SHA1 "] {
      let auth = TOTPAuthenticator(digits: 6, timeStep: 30, algorithm: badAlg)
      XCTAssertNil(auth.validatedConfiguration)
      XCTAssertThrowsError(
        try auth.provisioningURI(secret: secret, accountName: "u", issuer: "Gnorium")
      ) { error in
        XCTAssertEqual(error as? TOTPError, .unsupportedAlgorithm)
      }
      XCTAssertEqual(
        auth.generateOTPAuthURL(secret: secret, accountName: "u", issuer: "Gnorium"), "")
      XCTAssertThrowsError(try auth.generateCode(secret: secret, at: now)) { error in
        XCTAssertEqual(error as? TOTPError, .unsupportedAlgorithm)
      }
    }
  }

  func testTOTPBase32CanonicalRFC4648ValidationAndNormalization() throws {
    // RFC 4648 section 10 test vectors (both padded and unpadded forms).
    let validVectors: [(String, String)] = [
      ("MY======", "f"),
      ("MY", "f"),
      ("MZXQ====", "fo"),
      ("MZXQ", "fo"),
      ("MZXW6===", "foo"),
      ("MZXW6", "foo"),
      ("MZXW6YQ=", "foob"),
      ("MZXW6YQ", "foob"),
      ("MZXW6YTB", "fooba"),
      ("MZXW6YTBOI======", "foobar"),
      ("MZXW6YTBOI", "foobar"),
    ]
    for (encoded, expected) in validVectors {
      XCTAssertEqual(
        TOTPAuthenticator.base32Decode(encoded), Data(expected.utf8), "Expected decode for \(encoded)")
    }

    // Human-readable lowercase, space, and hyphen formatting normalizes cleanly.
    let auth = TOTPAuthenticator()
    let fixedDate = Date(timeIntervalSince1970: 1_700_000_000)
    let canonical = "JBSWY3DPEHPK3PXP"
    let formatted = "jbsw y3dp-ehpk 3pxp"
    XCTAssertEqual(
      TOTPAuthenticator.base32Decode(formatted), TOTPAuthenticator.base32Decode(canonical))
    XCTAssertEqual(
      try auth.generateCode(secret: formatted, at: fixedDate),
      try auth.generateCode(secret: canonical, at: fixedDate))
    let uri = try auth.provisioningURI(
      secret: formatted, accountName: "alice", issuer: "Gnorium")
    XCTAssertTrue(uri.contains("secret=\(canonical)"), uri)

    // Invalid unpadded lengths mod 8 in {1, 3, 6}.
    let invalidLengths = [
      "M",
      "MZX",
      "MZXW6Y",
      "JBSWY3DPM",
      "JBSWY3DPMZX",
      "JBSWY3DPMZXW6Y",
    ]
    for invalid in invalidLengths {
      XCTAssertNil(
        TOTPAuthenticator.base32Decode(invalid), "Length mod 8 in {1,3,6} must fail: \(invalid)")
      XCTAssertThrowsError(try auth.generateCode(secret: invalid, at: fixedDate)) { error in
        XCTAssertEqual(error as? TOTPError, .invalidSecret)
      }
    }

    // Misplaced or non-RFC-4648 `=` padding.
    let invalidPadding = [
      "=",
      "====",
      "=JBSWY3DP",
      "JB=SWY3DP",
      "MY===A==",
      "MY=",
      "MY=====",
      "MY=======",
      "MZXQ===",
      "MZXW6YTB=",
      "JBSWY3DPEHPK3PXP====",
      "MY=-====",
    ]
    for invalid in invalidPadding {
      XCTAssertNil(
        TOTPAuthenticator.base32Decode(invalid), "Malformed padding must fail: \(invalid)")
    }

    // Non-zero canonical trailing bits (RFC 4648 §3.5).
    let nonCanonicalTrailingBits = [
      "MZ",        // rem 2: bottom 2 bits = 01
      "MZ======",
      "MZXR",      // rem 4: bottom 4 bits = 0001
      "MZXR====",
      "MZXW7",     // rem 5: bottom 1 bit = 1
      "MZXW7===",
      "MZXW6YR",   // rem 7: bottom 3 bits = 001
      "MZXW6YR=",
    ]
    for invalid in nonCanonicalTrailingBits {
      XCTAssertNil(
        TOTPAuthenticator.base32Decode(invalid),
        "Non-zero canonical trailing bits must fail: \(invalid)")
    }
  }

  // MARK: - Pre-Allocation UTF-8 Byte Bounds and Window / Count Caps

  func testTOTPInputSizeWindowAndRecoveryCodeBounds() throws {
    let auth = TOTPAuthenticator()
    let secret = auth.generateSecret()
    let now = Date(timeIntervalSince1970: 1_700_000_000)
    let validCode = try auth.generateCode(secret: secret, at: now)

    let oversizedSecret = String(repeating: "A", count: TOTPAuthenticator.maxSecretInputBytes + 8)
    XCTAssertNil(TOTPAuthenticator.base32Decode(oversizedSecret))
    XCTAssertThrowsError(try auth.generateCode(secret: oversizedSecret, at: now)) { error in
      XCTAssertEqual(error as? TOTPError, .invalidSecret)
    }
    XCTAssertNil(auth.verifyCodeStep(validCode, secret: oversizedSecret, window: 1, at: now))

    let oversizedCode = String(repeating: "0", count: TOTPAuthenticator.maxCodeInputBytes + 1)
    XCTAssertNil(auth.verifyCodeStep(oversizedCode, secret: secret, window: 1, at: now))

    let oversizedLabel = String(repeating: "a", count: TOTPAuthenticator.maxLabelBytes + 1)
    XCTAssertThrowsError(
      try auth.provisioningURI(secret: secret, accountName: oversizedLabel, issuer: "Gnorium")
    ) { error in
      XCTAssertEqual(error as? TOTPError, .invalidLabel)
    }
    XCTAssertThrowsError(
      try auth.provisioningURI(secret: secret, accountName: "alice", issuer: "")
    ) { error in
      XCTAssertEqual(error as? TOTPError, .invalidLabel)
    }

    // Window bounds: negative or exceeding maxVerificationWindow must be rejected immediately.
    XCTAssertNil(auth.verifyCodeStep(validCode, secret: secret, window: -1, at: now))
    XCTAssertNil(
      auth.verifyCodeStep(
        validCode, secret: secret, window: TOTPAuthenticator.maxVerificationWindow + 1, at: now))
    XCTAssertNil(auth.verifyCodeStep(validCode, secret: secret, window: Int.max, at: now))
    XCTAssertNotNil(
      auth.verifyCodeStep(
        validCode, secret: secret, window: TOTPAuthenticator.maxVerificationWindow, at: now))

    // Recovery code count bounds.
    XCTAssertEqual(auth.generateRecoveryCodes(count: 0), [])
    XCTAssertEqual(auth.generateRecoveryCodes(count: -5), [])
    XCTAssertEqual(auth.generateRecoveryCodes(count: Int.min), [])
    XCTAssertEqual(
      auth.generateRecoveryCodes(count: TOTPAuthenticator.maxRecoveryCodeCount + 1), [])
    XCTAssertEqual(auth.generateRecoveryCodes(count: Int.max), [])
    let validCodes = auth.generateRecoveryCodes(count: 8)
    XCTAssertEqual(validCodes.count, 8)
    for code in validCodes {
      XCTAssertEqual(code.count, 9)
      XCTAssertEqual(code[code.index(code.startIndex, offsetBy: 4)], "-")
    }
  }

  func testTOTPVerifyCodeStepSelectsHighestMatchingCounterOnAdjacentCollision() throws {
    let auth = TOTPAuthenticator(digits: 6, timeStep: 30, algorithm: "SHA1")
    let secret = "JBSWY3DPEHPK3PXP"

    // Adjacent counters 3_710_568 and 3_710_569 collide on code "874294" for this secret.
    let earlierCounter: Int64 = 3_710_568
    let laterCounter: Int64 = 3_710_569
    let earlierDate = Date(timeIntervalSince1970: Double(earlierCounter * 30))
    let laterDate = Date(timeIntervalSince1970: Double(laterCounter * 30))

    let earlierCode = try auth.generateCode(secret: secret, at: earlierDate)
    let laterCode = try auth.generateCode(secret: secret, at: laterDate)
    XCTAssertEqual(earlierCode, "874294")
    XCTAssertEqual(laterCode, "874294")

    // When both colliding steps fall inside `-window...window`, verifyCodeStep retains the highest counter.
    XCTAssertEqual(
      auth.verifyCodeStep(laterCode, secret: secret, window: 1, at: laterDate),
      laterCounter
    )
    XCTAssertEqual(
      auth.verifyCodeStep(earlierCode, secret: secret, window: 1, at: earlierDate),
      laterCounter
    )

    // Non-colliding preceding step resolves to its exact counter.
    let priorCounter: Int64 = 3_710_567
    let priorDate = Date(timeIntervalSince1970: Double(priorCounter * 30))
    let priorCode = try auth.generateCode(secret: secret, at: priorDate)
    XCTAssertNotEqual(priorCode, earlierCode)
    XCTAssertEqual(
      auth.verifyCodeStep(priorCode, secret: secret, window: 1, at: earlierDate),
      priorCounter
    )
  }

  func testTOTPRejectsSecretsShorterThanMinimumBytes() throws {
    XCTAssertEqual(TOTPAuthenticator.minimumSecretBytes, 10)
    let auth = TOTPAuthenticator()
    let fixedDate = Date(timeIntervalSince1970: 1_700_000_000)

    let nineByteSecret = TOTPAuthenticator.base32Encode(
      [UInt8](repeating: 0x42, count: TOTPAuthenticator.minimumSecretBytes - 1))
    let shortSecrets = [
      "AA==",
      "AA======",
      "AA",
      "MY======",
      "MZXW6YTBOI",
      "JBSWY3DPEHPA====",
      nineByteSecret,
    ]
    for shortSecret in shortSecrets {
      XCTAssertThrowsError(
        try auth.generateCode(secret: shortSecret, at: fixedDate),
        "generateCode must reject short secret \(shortSecret)"
      ) { error in
        XCTAssertEqual(error as? TOTPError, .invalidSecret)
      }
      XCTAssertNil(
        auth.verifyCodeStep("123456", secret: shortSecret, window: 1, at: fixedDate),
        "verifyCodeStep must reject short secret \(shortSecret)"
      )
      XCTAssertFalse(
        auth.verifyCode("123456", secret: shortSecret, window: 1, at: fixedDate),
        "verifyCode must reject short secret \(shortSecret)"
      )
      XCTAssertThrowsError(
        try auth.provisioningURI(
          secret: shortSecret, accountName: "alice@example.test", issuer: "Gnorium"),
        "provisioningURI must reject short secret \(shortSecret)"
      ) { error in
        XCTAssertEqual(error as? TOTPError, .invalidSecret)
      }
      XCTAssertEqual(
        auth.generateOTPAuthURL(
          secret: shortSecret, accountName: "alice@example.test", issuer: "Gnorium"),
        ""
      )
    }

    // Exact 10-byte boundary, 12-byte canonical padded, 16-byte, and generated 20-byte secrets succeed.
    let exactMinSecret = TOTPAuthenticator.base32Encode(
      [UInt8](repeating: 0x42, count: TOTPAuthenticator.minimumSecretBytes))
    let sixteenByteSecret = TOTPAuthenticator.base32Encode([UInt8](repeating: 0x24, count: 16))
    let validSecrets = [
      "JBSWY3DPEHPK3PXP",
      exactMinSecret,
      "JBSWY3DPEHPK3PXPJBSQ====",
      sixteenByteSecret,
      auth.generateSecret(),
    ]
    for validSecret in validSecrets {
      let code = try auth.generateCode(secret: validSecret, at: fixedDate)
      XCTAssertEqual(code.count, 6)
      XCTAssertEqual(
        auth.verifyCodeStep(code, secret: validSecret, window: 0, at: fixedDate),
        Int64(1_700_000_000 / 30)
      )
      XCTAssertTrue(auth.verifyCode(code, secret: validSecret, window: 1, at: fixedDate))
      let uri = try auth.provisioningURI(
        secret: validSecret, accountName: "alice@example.test", issuer: "Gnorium")
      XCTAssertTrue(uri.hasPrefix("otpauth://totp/"))
    }
  }

  func testPasswordHasherPreAllocationBoundsAndCanonicalBase64() {
    let hasher = PasswordHasher(parameters: .interactive)

    // Oversized stored PHC hash rejected before splitting.
    let hugeStored =
      "$argon2id$v=19$m=8,t=1,p=1$"
      + String(repeating: "A", count: PasswordHasher.maxStoredHashBytes)
      + "$AAAAAAAAAAAAAAAAAAAAAA"
    XCTAssertFalse(hasher.verify("password", against: hugeStored))

    // Oversized delimiter spam rejected before splitting.
    let dollarSpam = String(repeating: "$", count: PasswordHasher.maxStoredHashBytes + 1)
    XCTAssertFalse(hasher.verify("password", against: dollarSpam))

    // Oversized password rejected on both hash and verify.
    let hugePassword = String(repeating: "p", count: PasswordHasher.maxPasswordBytes + 1)
    XCTAssertThrowsError(try hasher.hash(hugePassword))
    let validPHC =
      "$argon2id$v=19$m=8,t=1,p=1$+/+/PgB/gP4$MefeY3UrZWVxYIz6QbU8z5ojkWbdueVbDFspDJJ41Ho"
    XCTAssertFalse(hasher.verify(hugePassword, against: validPHC))

    // Oversized salt segment (1367 chars -> 1025 bytes > 1024) rejected before decoding.
    let oversizedSaltPHC =
      "$argon2id$v=19$m=8,t=1,p=1$" + String(repeating: "A", count: 1367)
      + "$MefeY3UrZWVxYIz6QbU8z5ojkWbdueVbDFspDJJ41Ho"
    XCTAssertFalse(hasher.verify("pa$$w0rd", against: oversizedSaltPHC))

    // Signed parameter value rejected.
    let signedParamPHC =
      "$argon2id$v=19$m=+8,t=1,p=1$+/+/PgB/gP4$MefeY3UrZWVxYIz6QbU8z5ojkWbdueVbDFspDJJ41Ho"
    XCTAssertFalse(hasher.verify("pa$$w0rd", against: signedParamPHC))

    // Non-canonical trailing bits in base64 salt ('4' = 56 = 111000 -> '5' = 57 = 111001).
    let nonCanonicalSaltPHC =
      "$argon2id$v=19$m=8,t=1,p=1$+/+/PgB/gP5$MefeY3UrZWVxYIz6QbU8z5ojkWbdueVbDFspDJJ41Ho"
    XCTAssertFalse(hasher.verify("pa$$w0rd", against: nonCanonicalSaltPHC))
  }

  func testDataEncryptorPreAllocationBoundsAndStrictBase64URL() throws {
    let encryptor = DataEncryptor()
    let key = SymmetricKey(size: .bits256)

    // Empty plaintext still round-trips at exact minimumEncryptedInputBytes (38).
    let emptySealed = try encryptor.encrypt("", using: key, context: "ctx")
    XCTAssertEqual(emptySealed.utf8.count, DataEncryptor.minimumEncryptedInputBytes)
    XCTAssertEqual(try encryptor.decrypt(emptySealed, using: key, context: "ctx"), "")

    // Oversized plaintext and context rejected on encrypt.
    let oversizedPlaintext = String(repeating: "x", count: DataEncryptor.maxPlaintextBytes + 1)
    XCTAssertThrowsError(try encryptor.encrypt(oversizedPlaintext, using: key, context: "ctx")) {
      error in
      XCTAssertEqual(error as? EncryptionError, .invalidInput)
    }
    let oversizedContext = String(repeating: "c", count: DataEncryptor.maxContextBytes + 1)
    XCTAssertThrowsError(try encryptor.encrypt("ok", using: key, context: oversizedContext)) {
      error in
      XCTAssertEqual(error as? EncryptionError, .invalidInput)
    }

    // Oversized encrypted string and oversized context rejected on decrypt before decoding.
    let oversizedCipher = String(repeating: "A", count: DataEncryptor.maxEncryptedInputBytes + 1)
    XCTAssertThrowsError(try encryptor.decrypt(oversizedCipher, using: key, context: "ctx")) {
      error in
      XCTAssertEqual(error as? EncryptionError, .invalidInput)
    }
    XCTAssertThrowsError(try encryptor.decrypt(emptySealed, using: key, context: oversizedContext))
    { error in
      XCTAssertEqual(error as? EncryptionError, .invalidInput)
    }

    // Non-base64url characters (`+`, `/`, `=`) and invalid length mod 4 == 1 rejected.
    let badInputs = [
      String(repeating: "A", count: DataEncryptor.minimumEncryptedInputBytes - 1),
      String(repeating: "A", count: 41),  // 41 % 4 == 1
      emptySealed + "==",
      String(repeating: "+", count: 40),
      String(repeating: "/", count: 40),
    ]
    for bad in badInputs {
      XCTAssertThrowsError(try encryptor.decrypt(bad, using: key, context: "ctx")) { error in
        XCTAssertEqual(error as? EncryptionError, .invalidInput)
      }
    }
  }

  // MARK: - OIDC Configuration Validation and Form-Safe Query Encoding

  func testOIDCProviderConfigurationValidationAndFormSafeQueryEncoding() throws {
    // Invalid clientID or redirectUri rejected both by validated factory and by authorizationURL.
    let badConfigs: [(String, String)] = [
      ("", "https://gnorium.com/auth/google/callback"),
      ("   ", "https://gnorium.com/auth/google/callback"),
      ("cid\n", "https://gnorium.com/auth/google/callback"),
      ("cid", ""),
      ("cid", "/auth/google/callback"),
      ("cid", "http://gnorium.com/auth/google/callback"),
      ("cid", "javascript:alert(1)"),
      ("cid", "https://gnorium.com/auth/google/callback#frag"),
      ("cid", "https://"),
      ("cid", "http://attacker@localhost/cb"),
      ("cid", "http://user:pass@localhost:8080/cb"),
      ("cid", "https://user:pass@gnorium.com/cb"),
      ("cid", "https://@gnorium.com/cb"),
      ("cid", "https://:secret@gnorium.com/cb"),
      ("cid", "https://evil.com\\@gnorium.com/cb"),
      ("cid", "https://gnorium.com/auth\\callback"),
      ("cid", "http://localhost\\evil.com/cb"),
    ]
    for (clientID, redirectURI) in badConfigs {
      XCTAssertThrowsError(
        try OIDCProvider.validated(provider: .google, clientID: clientID, redirectUri: redirectURI)
      ) { error in
        XCTAssertEqual(error as? OIDCProviderError, .invalidConfiguration)
      }
      let unvalidated = OIDCProvider(
        provider: .google, clientID: clientID, redirectUri: redirectURI)
      XCTAssertNil(unvalidated.validatedConfiguration)
      XCTAssertThrowsError(
        try unvalidated.authorizationURL(state: "st1", nonce: "no1", codeChallenge: "ch1")
      ) { error in
        XCTAssertEqual(error as? OIDCProviderError, .invalidConfiguration)
      }
    }

    // Loopback HTTP redirect URIs are accepted (RFC 8252 §7.3).
    let localProvider = try OIDCProvider.validated(
      provider: .google, clientID: "dev-cid", redirectUri: "http://localhost:8080/callback")
    XCTAssertNotNil(localProvider.validatedConfiguration)

    // `+` and reserved delimiters in state and nonce must be percent-encoded (`%2B`, not `+`)
    // so form-style query parsers never turn `+` into a space.
    let provider = try OIDCProvider.validated(
      provider: .google,
      clientID: "cid+1",
      redirectUri: "https://gnorium.com/auth/google/callback"
    )
    let rawState = "abc+def=ghi&jkl/mno pqr%20"
    let rawNonce = "n+1/2=3&4"
    let digest = Data(SHA256.hash(data: Data("verifier-example".utf8)))
    let s256Challenge = digest.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
    XCTAssertTrue(OIDCProvider.isValidS256CodeChallenge(s256Challenge))
    XCTAssertFalse(OIDCProvider.isValidS256CodeChallenge("short"))
    XCTAssertFalse(OIDCProvider.isValidS256CodeChallenge("bad+challenge"))

    let url = try provider.authorizationURL(
      state: rawState, nonce: rawNonce, codeChallenge: s256Challenge)
    let rawQuery = try XCTUnwrap(url.split(separator: "?", maxSplits: 1).last).description
    XCTAssertFalse(
      rawQuery.contains("+"),
      "Query string must never emit literal '+' (form decoders turn it into space): \(rawQuery)")
    XCTAssertTrue(rawQuery.contains("state=abc%2Bdef%3Dghi%26jkl%2Fmno%20pqr%2520"), rawQuery)
    XCTAssertTrue(rawQuery.contains("nonce=n%2B1%2F2%3D3%264"), rawQuery)
    XCTAssertTrue(rawQuery.contains("client_id=cid%2B1"), rawQuery)

    // Simulate WHATWG application/x-www-form-urlencoded parsing (`+` -> space, then percent-decode).
    var formParsed: [String: String] = [:]
    for pair in rawQuery.split(separator: "&") {
      let kv = pair.split(separator: "=", maxSplits: 1)
      XCTAssertEqual(kv.count, 2)
      let key = kv[0].replacingOccurrences(of: "+", with: " ").removingPercentEncoding ?? ""
      let value = kv[1].replacingOccurrences(of: "+", with: " ").removingPercentEncoding ?? ""
      formParsed[key] = value
    }
    XCTAssertEqual(formParsed["state"], rawState)
    XCTAssertEqual(formParsed["nonce"], rawNonce)
    XCTAssertEqual(formParsed["client_id"], "cid+1")
    XCTAssertEqual(formParsed["code_challenge"], s256Challenge)
    XCTAssertEqual(formParsed["code_challenge_method"], "S256")

    // Invalid codeChallenge characters rejected.
    for badChallenge in ["", "has space", "a+b", "a/b", "abc=", "ch\n1"] {
      XCTAssertThrowsError(
        try provider.authorizationURL(state: "s", nonce: "n", codeChallenge: badChallenge)
      ) { error in
        XCTAssertEqual(error as? OIDCProviderError, .invalidParameter)
      }
    }

    // Apple provider appends response_mode=form_post.
    let apple = try OIDCProvider.validated(
      provider: .apple, clientID: "com.gnorium.web",
      redirectUri: "https://gnorium.com/auth/apple/callback")
    let appleURL = try apple.authorizationURL(
      state: "a+b", nonce: "c+d", codeChallenge: s256Challenge)
    XCTAssertTrue(appleURL.contains("response_mode=form_post"), appleURL)
    XCTAssertTrue(appleURL.contains("state=a%2Bb"), appleURL)
  }

  // MARK: - JWT Subject, Timestamp Consistency, and Policy Separation

  private struct CustomSessionPayload: JWTPayload, Codable, Sendable {
    let sub: SubjectClaim
    let iat: IssuedAtClaim
    let exp: ExpirationClaim
    let jti: IDClaim
    let ver: Int

    func verify(using signer: some JWTAlgorithm) async throws {
      try exp.verifyNotExpired()
    }
  }

  private struct MultiAudienceAuthenticationPayload: JWTPayload, Codable, Sendable {
    let sub: SubjectClaim
    let iss: IssuerClaim
    let aud: AudienceClaim
    let jti: IDClaim
    let iat: IssuedAtClaim
    let nbf: NotBeforeClaim
    let exp: ExpirationClaim
    let mfaVerified: Bool

    func verify(using signer: some JWTAlgorithm) async throws {}
  }

  func testJWTNotBeforeInclusiveAndBoundedSkewTolerance() async throws {
    XCTAssertEqual(AuthenticationPayload.maximumNotBeforeSkew, 5)
    let fixedNow = Date(timeIntervalSince1970: 1_700_000_000)

    // Exact nbf == now passes (inclusive RFC 7519 §4.1.5 boundary).
    let exactNowPayload = AuthenticationPayload(
      subject: "user-1",
      issuer: "gnorium",
      audience: "web",
      mfaVerified: false,
      expiration: fixedNow.addingTimeInterval(300),
      notBefore: fixedNow,
      issuedAt: fixedNow
    )
    XCTAssertNoThrow(try exactNowPayload.verifyTimestamps(currentDate: fixedNow))

    // Future skew within maximumNotBeforeSkew (3s and exact 5s boundary) passes.
    for allowedOffset in [3.0, AuthenticationPayload.maximumNotBeforeSkew] {
      let allowedPayload = AuthenticationPayload(
        subject: "user-1",
        issuer: "gnorium",
        audience: "web",
        mfaVerified: false,
        expiration: fixedNow.addingTimeInterval(300),
        notBefore: fixedNow.addingTimeInterval(allowedOffset),
        issuedAt: fixedNow
      )
      XCTAssertNoThrow(
        try allowedPayload.verifyTimestamps(currentDate: fixedNow),
        "nbf offset +\(allowedOffset)s should pass"
      )
    }

    // Future skew exceeding maximumNotBeforeSkew (5.001s and 10s) fails with invalidTimestamps.
    for rejectedOffset in [AuthenticationPayload.maximumNotBeforeSkew + 0.001, 10.0] {
      let rejectedPayload = AuthenticationPayload(
        subject: "user-1",
        issuer: "gnorium",
        audience: "web",
        mfaVerified: false,
        expiration: fixedNow.addingTimeInterval(300),
        notBefore: fixedNow.addingTimeInterval(rejectedOffset),
        issuedAt: fixedNow
      )
      XCTAssertThrowsError(
        try rejectedPayload.verifyTimestamps(currentDate: fixedNow),
        "nbf offset +\(rejectedOffset)s must fail"
      ) { error in
        XCTAssertEqual(error as? JWTAuthenticatorError, .invalidTimestamps)
      }
    }

    // End-to-end sign + verifyAuthenticationToken with live wall clock.
    let secret = String(repeating: "n", count: JWTAuthenticator.minimumSecretBytes)
    let auth = try await JWTAuthenticator(secret: secret)
    let now = Date()

    let immediateToken = try await auth.sign(
      AuthenticationPayload(
        subject: "user-now",
        issuer: "gnorium",
        audience: "web",
        mfaVerified: true,
        expiration: now.addingTimeInterval(300),
        notBefore: now,
        issuedAt: now
      ))
    let verifiedImmediate = try await auth.verifyAuthenticationToken(
      immediateToken, expectedIssuer: "gnorium", expectedAudience: "web")
    XCTAssertEqual(verifiedImmediate.sub.value, "user-now")

    let skewedToken = try await auth.sign(
      AuthenticationPayload(
        subject: "user-skew",
        issuer: "gnorium",
        audience: "web",
        mfaVerified: true,
        expiration: now.addingTimeInterval(300),
        notBefore: now.addingTimeInterval(3),
        issuedAt: now
      ))
    let verifiedSkewed = try await auth.verifyAuthenticationToken(
      skewedToken, expectedIssuer: "gnorium", expectedAudience: "web")
    XCTAssertEqual(verifiedSkewed.sub.value, "user-skew")

    let tooFarFutureToken = try await auth.sign(
      AuthenticationPayload(
        subject: "user-future",
        issuer: "gnorium",
        audience: "web",
        mfaVerified: true,
        expiration: now.addingTimeInterval(300),
        notBefore: now.addingTimeInterval(10),
        issuedAt: now
      ))
    do {
      _ = try await auth.verifyAuthenticationToken(
        tooFarFutureToken, expectedIssuer: "gnorium", expectedAudience: "web")
      XCTFail("nbf == now + 10s must be rejected")
    } catch let err as JWTAuthenticatorError {
      XCTAssertEqual(err, .invalidTimestamps)
    }
  }

  func testJWTExactAudiencePolicyAndGenericAuthenticationPayloadGuard() async throws {
    let secret = String(repeating: "a", count: JWTAuthenticator.minimumSecretBytes)
    let auth = try await JWTAuthenticator(secret: secret)
    let now = Date()

    func signWithAudiences(_ audiences: [String]) async throws -> String {
      try await auth.sign(
        MultiAudienceAuthenticationPayload(
          sub: SubjectClaim(value: "user-1"),
          iss: IssuerClaim(value: "gnorium"),
          aud: AudienceClaim(value: audiences),
          jti: IDClaim(value: UUID().uuidString),
          iat: IssuedAtClaim(value: now),
          nbf: NotBeforeClaim(value: now),
          exp: ExpirationClaim(value: now.addingTimeInterval(300)),
          mfaVerified: true
        ))
    }

    // Single exact audience passes by default.
    let singleAudToken = try await signWithAudiences(["web"])
    let verifiedSingle = try await auth.verifyAuthenticationToken(
      singleAudToken, expectedIssuer: "gnorium", expectedAudience: "web")
    XCTAssertEqual(verifiedSingle.aud.value, ["web"])

    // Extra untrusted audience or duplicate audience is rejected by default.
    for rejectedAudiences in [["web", "other"], ["other", "web"], ["web", "web"]] {
      let token = try await signWithAudiences(rejectedAudiences)
      do {
        _ = try await auth.verifyAuthenticationToken(
          token, expectedIssuer: "gnorium", expectedAudience: "web")
        XCTFail("Expected invalidAudience for \(rejectedAudiences)")
      } catch let err as JWTAuthenticatorError {
        XCTAssertEqual(err, .invalidAudience)
      }
      do {
        _ = try await auth.verify(token, expectedIssuer: "gnorium", expectedAudience: "web")
        XCTFail("Expected invalidAudience via verify alias for \(rejectedAudiences)")
      } catch let err as JWTAuthenticatorError {
        XCTAssertEqual(err, .invalidAudience)
      }
    }

    // Explicit trustedAdditionalAudiences allows listed sibling audiences while still rejecting extras.
    let multiTrustedToken = try await signWithAudiences(["web", "mobile"])
    let verifiedMulti = try await auth.verifyAuthenticationToken(
      multiTrustedToken,
      expectedIssuer: "gnorium",
      expectedAudience: "web",
      trustedAdditionalAudiences: ["mobile"]
    )
    XCTAssertEqual(verifiedMulti.aud.value, ["web", "mobile"])
    let verifiedMultiAlias = try await auth.verify(
      multiTrustedToken,
      expectedIssuer: "gnorium",
      expectedAudience: "web",
      trustedAdditionalAudiences: ["mobile"]
    )
    XCTAssertEqual(verifiedMultiAlias.aud.value, ["web", "mobile"])

    let extraUntrustedToken = try await signWithAudiences(["web", "mobile", "admin"])
    do {
      _ = try await auth.verifyAuthenticationToken(
        extraUntrustedToken,
        expectedIssuer: "gnorium",
        expectedAudience: "web",
        trustedAdditionalAudiences: ["mobile"]
      )
      XCTFail("Untrusted extra audience must be rejected even with trustedAdditionalAudiences")
    } catch let err as JWTAuthenticatorError {
      XCTAssertEqual(err, .invalidAudience)
    }

    // Missing expectedAudience is rejected even when aud is in trustedAdditionalAudiences.
    let onlyAdditionalToken = try await signWithAudiences(["mobile"])
    do {
      _ = try await auth.verifyAuthenticationToken(
        onlyAdditionalToken,
        expectedIssuer: "gnorium",
        expectedAudience: "web",
        trustedAdditionalAudiences: ["mobile"]
      )
      XCTFail("expectedAudience must still be present when trustedAdditionalAudiences is non-empty")
    } catch let err as JWTAuthenticatorError {
      XCTAssertEqual(err, .invalidAudience)
    }

    // Blank entry in trustedAdditionalAudiences is rejected.
    for badAdditional in [Set([""]), Set(["   "])] {
      do {
        _ = try await auth.verifyAuthenticationToken(
          singleAudToken,
          expectedIssuer: "gnorium",
          expectedAudience: "web",
          trustedAdditionalAudiences: badAdditional
        )
        XCTFail("Blank trustedAdditionalAudiences entry must be rejected")
      } catch let err as JWTAuthenticatorError {
        XCTAssertEqual(err, .invalidAudience)
      }
    }

    // Runtime guard blocks generic callers from bypassing audience policy with AuthenticationPayload.self.
    func verifyGenericCustom<P: JWTPayload>(_ token: String, as type: P.Type) async throws -> P {
      try await auth.verifyCustomPayload(token, as: type)
    }
    func verifyGenericAlias<P: JWTPayload>(_ token: String, as type: P.Type) async throws -> P {
      try await auth.verify(token, as: type)
    }
    do {
      _ = try await verifyGenericCustom(singleAudToken, as: AuthenticationPayload.self)
      XCTFail("verifyCustomPayload(_:as:) must reject AuthenticationPayload.self at runtime")
    } catch let err as JWTAuthenticatorError {
      XCTAssertEqual(err, .invalidAudience)
    }
    do {
      _ = try await verifyGenericAlias(singleAudToken, as: AuthenticationPayload.self)
      XCTFail("verify(_:as:) must reject AuthenticationPayload.self at runtime")
    } catch let err as JWTAuthenticatorError {
      XCTAssertEqual(err, .invalidAudience)
    }
  }

  func testJWTAuthenticatorSubjectTimestampAndPolicyValidation() async throws {
    let secret = String(repeating: "s", count: 32)
    let auth = try await JWTAuthenticator(secret: secret)
    let now = Date()

    // Signing rejects empty or whitespace-only claims and non-positive expiration.
    do {
      _ = try await auth.sign(subject: "", issuer: "gnorium", audience: "web")
      XCTFail("Empty subject must fail on sign")
    } catch let err as JWTAuthenticatorError {
      XCTAssertEqual(err, .invalidSubject)
    }
    do {
      _ = try await auth.sign(subject: "   ", issuer: "gnorium", audience: "web")
      XCTFail("Whitespace subject must fail on sign")
    } catch let err as JWTAuthenticatorError {
      XCTAssertEqual(err, .invalidSubject)
    }
    let badIntervals: [TimeInterval] = [0.0, -60.0, .nan, .infinity, .greatestFiniteMagnitude, 1e-10]
    for badInterval in badIntervals {
      do {
        _ = try await auth.sign(
          subject: "user-1", issuer: "gnorium", audience: "web", expirationInterval: badInterval)
        XCTFail("Invalid expirationInterval \(badInterval) must fail on sign")
      } catch let err as JWTAuthenticatorError {
        XCTAssertEqual(err, .invalidTimestamps, "Wrong error for expirationInterval \(badInterval)")
      }
    }

    // Verification rejects empty/whitespace subject even when signed directly via generic sign(_:).
    for badSubject in ["", "   "] {
      let badPayload = AuthenticationPayload(
        subject: badSubject,
        issuer: "gnorium",
        audience: "web",
        mfaVerified: true,
        expiration: now.addingTimeInterval(300),
        notBefore: now,
        issuedAt: now
      )
      let token = try await auth.sign(badPayload)
      do {
        _ = try await auth.verifyAuthenticationToken(
          token, expectedIssuer: "gnorium", expectedAudience: "web")
        XCTFail("Expected invalidSubject for \(badSubject.debugDescription)")
      } catch let err as JWTAuthenticatorError {
        XCTAssertEqual(err, .invalidSubject)
      }
    }

    // Verification rejects empty audience entry.
    let emptyAudToken = try await auth.sign(
      AuthenticationPayload(
        subject: "user-1",
        issuer: "gnorium",
        audience: "",
        mfaVerified: false,
        expiration: now.addingTimeInterval(300),
        notBefore: now,
        issuedAt: now
      ))
    do {
      _ = try await auth.verifyAuthenticationToken(
        emptyAudToken, expectedIssuer: "gnorium", expectedAudience: "web")
      XCTFail("Empty audience claim must be rejected")
    } catch let err as JWTAuthenticatorError {
      XCTAssertEqual(err, .invalidAudience)
    }

    // Timestamp consistency checks: exp <= nbf, exp <= iat, nbf < iat, iat in far future.
    let inconsistentPayloads: [(String, AuthenticationPayload)] = [
      (
        "exp == nbf",
        AuthenticationPayload(
          subject: "u", issuer: "gnorium", audience: "web", mfaVerified: false,
          expiration: now.addingTimeInterval(60),
          notBefore: now.addingTimeInterval(60),
          issuedAt: now)
      ),
      (
        "exp < nbf",
        AuthenticationPayload(
          subject: "u", issuer: "gnorium", audience: "web", mfaVerified: false,
          expiration: now.addingTimeInterval(30),
          notBefore: now.addingTimeInterval(60),
          issuedAt: now)
      ),
      (
        "exp <= iat",
        AuthenticationPayload(
          subject: "u", issuer: "gnorium", audience: "web", mfaVerified: false,
          expiration: now.addingTimeInterval(-10),
          notBefore: now.addingTimeInterval(-10),
          issuedAt: now.addingTimeInterval(-10))
      ),
      (
        "nbf < iat",
        AuthenticationPayload(
          subject: "u", issuer: "gnorium", audience: "web", mfaVerified: false,
          expiration: now.addingTimeInterval(300),
          notBefore: now.addingTimeInterval(-60),
          issuedAt: now)
      ),
      (
        "iat far in future",
        AuthenticationPayload(
          subject: "u", issuer: "gnorium", audience: "web", mfaVerified: false,
          expiration: now.addingTimeInterval(600),
          notBefore: now.addingTimeInterval(300),
          issuedAt: now.addingTimeInterval(300))
      ),
    ]
    for (label, payload) in inconsistentPayloads {
      let token = try await auth.sign(payload)
      do {
        _ = try await auth.verifyAuthenticationToken(
          token, expectedIssuer: "gnorium", expectedAudience: "web")
        XCTFail("Expected invalidTimestamps for \(label)")
      } catch let err as JWTAuthenticatorError {
        XCTAssertEqual(err, .invalidTimestamps, "Wrong error for \(label)")
      }
    }

    // Expired token rejected.
    let expiredToken = try await auth.sign(
      AuthenticationPayload(
        subject: "u", issuer: "gnorium", audience: "web", mfaVerified: false,
        expiration: now.addingTimeInterval(-30),
        notBefore: now.addingTimeInterval(-120),
        issuedAt: now.addingTimeInterval(-120)))
    do {
      _ = try await auth.verifyAuthenticationToken(
        expiredToken, expectedIssuer: "gnorium", expectedAudience: "web")
      XCTFail("Expired token must be rejected")
    } catch {
      // Expected expiration verification failure.
    }

    // Not-yet-valid token rejected.
    let futureNbfToken = try await auth.sign(
      AuthenticationPayload(
        subject: "u", issuer: "gnorium", audience: "web", mfaVerified: false,
        expiration: now.addingTimeInterval(600),
        notBefore: now.addingTimeInterval(120),
        issuedAt: now))
    do {
      _ = try await auth.verifyAuthenticationToken(
        futureNbfToken, expectedIssuer: "gnorium", expectedAudience: "web")
      XCTFail("Not-yet-valid token must be rejected")
    } catch {
      // Expected nbf verification failure.
    }

    // Exact identifier matching for issuer and audience (no implicit trimming or case folding).
    let validToken = try await auth.sign(subject: "user-1", issuer: "gnorium", audience: "web")
    let verified = try await auth.verifyAuthenticationToken(
      validToken, expectedIssuer: "gnorium", expectedAudience: "web")
    XCTAssertEqual(verified.sub.value, "user-1")

    do {
      _ = try await auth.verifyAuthenticationToken(
        validToken, expectedIssuer: "gnorium ", expectedAudience: "web")
      XCTFail("Issuer comparison must be exact")
    } catch let err as JWTAuthenticatorError {
      XCTAssertEqual(err, .invalidIssuer)
    }
    do {
      _ = try await auth.verifyAuthenticationToken(
        validToken, expectedIssuer: "gnorium", expectedAudience: "Web")
      XCTFail("Audience comparison must be exact")
    } catch let err as JWTAuthenticatorError {
      XCTAssertEqual(err, .invalidAudience)
    }

    // Token-type separation: custom session payload verifies via verifyCustomPayload/verify(_:as:)
    // but is rejected as an AuthenticationPayload.
    let customToken = try await auth.sign(
      CustomSessionPayload(
        sub: SubjectClaim(value: "user-1"),
        iat: IssuedAtClaim(value: now),
        exp: ExpirationClaim(value: now.addingTimeInterval(300)),
        jti: IDClaim(value: "session-token-1"),
        ver: 1
      ))
    let decodedCustom = try await auth.verifyCustomPayload(customToken, as: CustomSessionPayload.self)
    XCTAssertEqual(decodedCustom.sub.value, "user-1")
    XCTAssertEqual(decodedCustom.ver, 1)
    let decodedCompat = try await auth.verify(customToken, as: CustomSessionPayload.self)
    XCTAssertEqual(decodedCompat.jti.value, "session-token-1")

    do {
      _ = try await auth.verifyAuthenticationToken(
        customToken, expectedIssuer: "gnorium", expectedAudience: "web")
      XCTFail("Custom payload must not verify as AuthenticationPayload")
    } catch {
      // Expected decoding failure for missing standard auth claims.
    }

    // Oversized token rejected before decoding.
    let oversizedToken = String(repeating: "a", count: JWTAuthenticator.maxTokenBytes + 1)
    do {
      _ = try await auth.verifyAuthenticationToken(
        oversizedToken, expectedIssuer: "gnorium", expectedAudience: "web")
      XCTFail("Oversized token must throw tokenTooLarge")
    } catch let err as JWTAuthenticatorError {
      XCTAssertEqual(err, .tokenTooLarge)
    }
  }

  // MARK: - Centralized Constant-Time Comparison

  func testConstantTimeComparisonSemantics() {
    XCTAssertTrue(ConstantTimeComparison.equal([UInt8](), [UInt8]()))
    XCTAssertTrue(ConstantTimeComparison.equal(Data("123456".utf8), Array("123456".utf8)))
    XCTAssertFalse(ConstantTimeComparison.equal(Array("023456".utf8), Array("123456".utf8)))
    XCTAssertFalse(ConstantTimeComparison.equal(Array("123056".utf8), Array("123456".utf8)))
    XCTAssertFalse(ConstantTimeComparison.equal(Array("123457".utf8), Array("123456".utf8)))
    XCTAssertFalse(ConstantTimeComparison.equal(Array("12345".utf8), Array("123456".utf8)))
  }
}
