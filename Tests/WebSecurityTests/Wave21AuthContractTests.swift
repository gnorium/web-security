import Crypto
import Foundation
import JWTKit
import XCTest

@testable import WebSecurity

final class Wave21AuthContractTests: XCTestCase {

  // MARK: - #33: OIDC S256 Code Challenge Validation Parity

  func testOIDCAuthorizationURLAcceptsValidCanonicalS256Challenges() throws {
    let google = try OIDCProvider.validated(
      provider: .google,
      clientID: "gnorium-google-cid",
      redirectUri: "https://gnorium.com/auth/google/callback"
    )
    let apple = try OIDCProvider.validated(
      provider: .apple,
      clientID: "com.gnorium.web",
      redirectUri: "https://gnorium.com/auth/apple/callback"
    )

    let validChallenges = [
      // RFC 7636 Appendix B verifier and additional SHA-256 digests.
      Self.makeS256Challenge(fromVerifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
      Self.makeS256Challenge(fromVerifier: "wave21-pkce-verifier-alpha-0123456789abcdef"),
      Self.makeS256Challenge(fromVerifier: "wave21-pkce-verifier-beta-fedcba9876543210"),
      // Explicit boundary 43-char Base64URL challenges whose trailing 2 bits are 00.
      String(repeating: "A", count: 42) + "A",  // 0  (0b000000)
      String(repeating: "z", count: 42) + "E",  // 4  (0b000100)
      String(repeating: "-", count: 42) + "c",  // 28 (0b011100)
      String(repeating: "_", count: 42) + "0",  // 52 (0b110100)
      String(repeating: "9", count: 42) + "8",  // 60 (0b111100)
    ]

    for challenge in validChallenges {
      XCTAssertEqual(challenge.utf8.count, 43)
      XCTAssertTrue(
        OIDCProvider.isValidS256CodeChallenge(challenge),
        "Expected valid S256 challenge: \(challenge)")

      for provider in [google, apple] {
        let url = try provider.authorizationURL(
          state: "state-token-1",
          nonce: "nonce-token-1",
          codeChallenge: challenge
        )
        let components = try XCTUnwrap(URLComponents(string: url))
        let query = Dictionary(
          uniqueKeysWithValues: (components.queryItems ?? []).map { ($0.name, $0.value ?? "") })
        XCTAssertEqual(query["code_challenge"], challenge)
        XCTAssertEqual(query["code_challenge_method"], "S256")
      }
    }
  }

  func testOIDCAuthorizationURLRejectsInvalidS256Challenges() throws {
    let google = try OIDCProvider.validated(
      provider: .google,
      clientID: "gnorium-google-cid",
      redirectUri: "https://gnorium.com/auth/google/callback"
    )
    let apple = try OIDCProvider.validated(
      provider: .apple,
      clientID: "com.gnorium.web",
      redirectUri: "https://gnorium.com/auth/apple/callback"
    )

    let validChallenge = Self.makeS256Challenge(
      fromVerifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
    let validPrefix42 = String(validChallenge.dropLast())
    // Sanity check: same 42-char prefix with canonical trailing 'A' (0b000000) succeeds.
    XCTAssertNoThrow(
      try google.authorizationURL(
        state: "state-1", nonce: "nonce-1", codeChallenge: validPrefix42 + "A"))

    let invalidChallenges: [(label: String, value: String)] = [
      ("empty", ""),
      ("single char A", "A"),
      ("short token", "ch1"),
      ("42 chars (too short)", String(repeating: "A", count: 42)),
      ("44 chars (too long)", String(repeating: "A", count: 44)),
      ("maxCodeChallengeBytes (128 chars)", String(repeating: "A", count: OIDCProvider.maxCodeChallengeBytes)),
      ("padded 43+1 with '='", validChallenge + "="),
      ("padded 42+1 with '='", String(repeating: "A", count: 42) + "="),
      ("padded 42+2 with '=='", String(repeating: "A", count: 42) + "=="),
      ("non-zero trailing 2 bits (01: B)", String(repeating: "A", count: 42) + "B"),
      ("non-zero trailing 2 bits (10: C)", String(repeating: "A", count: 42) + "C"),
      ("non-zero trailing 2 bits (11: D)", String(repeating: "A", count: 42) + "D"),
      ("non-zero trailing 2 bits (01: 9)", String(repeating: "A", count: 42) + "9"),
      ("non-zero trailing 2 bits (10: -)", String(repeating: "A", count: 42) + "-"),
      ("non-zero trailing 2 bits (11: _)", String(repeating: "A", count: 42) + "_"),
      ("real digest mutated trailing bits (01: B)", validPrefix42 + "B"),
      ("real digest mutated trailing bits (10: C)", validPrefix42 + "C"),
      ("real digest mutated trailing bits (11: D)", validPrefix42 + "D"),
      ("non-base64url '+' at 43 chars", String(repeating: "A", count: 42) + "+"),
      ("non-base64url '/' at 43 chars", String(repeating: "A", count: 42) + "/"),
      ("whitespace at 43 chars", String(repeating: "A", count: 42) + " "),
    ]

    for (label, badChallenge) in invalidChallenges {
      XCTAssertFalse(
        OIDCProvider.isValidS256CodeChallenge(badChallenge),
        "isValidS256CodeChallenge must reject \(label)")

      for provider in [google, apple] {
        XCTAssertThrowsError(
          try provider.authorizationURL(
            state: "state-1", nonce: "nonce-1", codeChallenge: badChallenge),
          "authorizationURL must reject \(label)"
        ) { error in
          XCTAssertEqual(
            error as? OIDCProviderError, .invalidParameter,
            "Wrong error for \(label)")
        }
      }
    }

    // Invalid configuration still fails with .invalidConfiguration before parameter checks.
    let unconfigured = OIDCProvider(
      provider: .google, clientID: "", redirectUri: "https://gnorium.com/auth/google/callback")
    XCTAssertThrowsError(
      try unconfigured.authorizationURL(state: "state-1", nonce: "nonce-1", codeChallenge: "A")
    ) { error in
      XCTAssertEqual(error as? OIDCProviderError, .invalidConfiguration)
    }
  }

  // MARK: - #34: JWT Signing Size Bound Across Both Overloads

  private struct BoundedCustomPayload: JWTPayload, Codable, Sendable {
    let sub: SubjectClaim
    let exp: ExpirationClaim
    let note: String

    func verify(using signer: some JWTAlgorithm) async throws {
      try exp.verifyNotExpired()
    }
  }

  private enum SizingError: Error {
    case malformedJWT
  }

  func testJWTGenericSignEnforcesMaxTokenBytesAndRoundTripsAtBoundary() async throws {
    let secret = String(repeating: "k", count: JWTAuthenticator.minimumSecretBytes)
    let auth = try await JWTAuthenticator(secret: secret)
    let fixedNowSeconds = Int64(Date().timeIntervalSince1970)
    let fixedIssuedAt = Date(timeIntervalSince1970: Double(fixedNowSeconds - 10))
    let fixedExpiration = Date(timeIntervalSince1970: Double(fixedNowSeconds + 3600))

    // 1. Custom JWTPayload at exact achievable boundary <= maxTokenBytes and +1 byte over.
    let customBaseline = try await auth.sign(
      BoundedCustomPayload(
        sub: SubjectClaim(value: "user-custom"),
        exp: ExpirationClaim(value: fixedExpiration),
        note: ""
      ))
    let customSizing = try Self.measureTokenSizing(from: customBaseline)
    let exactNoteLength = customSizing.targetPayloadJSONBytes - customSizing.baselinePayloadJSONBytes
    XCTAssertGreaterThan(exactNoteLength, 0)

    let exactNote = String(repeating: "a", count: exactNoteLength)
    let boundaryCustomToken = try await auth.sign(
      BoundedCustomPayload(
        sub: SubjectClaim(value: "user-custom"),
        exp: ExpirationClaim(value: fixedExpiration),
        note: exactNote
      ))
    XCTAssertEqual(boundaryCustomToken.utf8.count, customSizing.achievableMaxTokenBytes)
    XCTAssertLessThanOrEqual(boundaryCustomToken.utf8.count, JWTAuthenticator.maxTokenBytes)

    let verifiedCustom = try await auth.verifyCustomPayload(
      boundaryCustomToken, as: BoundedCustomPayload.self)
    XCTAssertEqual(verifiedCustom.sub.value, "user-custom")
    XCTAssertEqual(verifiedCustom.note, exactNote)

    let verifiedCustomAlias = try await auth.verify(
      boundaryCustomToken, as: BoundedCustomPayload.self)
    XCTAssertEqual(verifiedCustomAlias.note, exactNote)

    // Adding a single ASCII byte crosses maxTokenBytes and must throw .tokenTooLarge.
    await Self.assertThrowsTokenTooLarge(
      {
        try await auth.sign(
          BoundedCustomPayload(
            sub: SubjectClaim(value: "user-custom"),
            exp: ExpirationClaim(value: fixedExpiration),
            note: String(repeating: "a", count: exactNoteLength + 1)
          ))
      },
      "Custom payload 1 byte past maxTokenBytes must throw tokenTooLarge"
    )

    // Clearly oversized custom payload also throws .tokenTooLarge.
    await Self.assertThrowsTokenTooLarge(
      {
        try await auth.sign(
          BoundedCustomPayload(
            sub: SubjectClaim(value: "user-custom"),
            exp: ExpirationClaim(value: fixedExpiration),
            note: String(repeating: "z", count: JWTAuthenticator.maxTokenBytes)
          ))
      },
      "Oversized custom payload must throw tokenTooLarge"
    )

    // 2. AuthenticationPayload via generic sign(_:) at exact boundary and +1 byte over.
    let authBaseline = try await auth.sign(
      AuthenticationPayload(
        subject: "u",
        issuer: "gnorium",
        audience: "web",
        mfaVerified: true,
        expiration: fixedExpiration,
        notBefore: fixedIssuedAt,
        issuedAt: fixedIssuedAt,
        tokenID: "tok-boundary"
      ))
    let authSizing = try Self.measureTokenSizing(from: authBaseline)
    let exactSubjectLength =
      1 + (authSizing.targetPayloadJSONBytes - authSizing.baselinePayloadJSONBytes)
    XCTAssertGreaterThan(exactSubjectLength, 1)

    let exactSubject = String(repeating: "u", count: exactSubjectLength)
    let boundaryAuthToken = try await auth.sign(
      AuthenticationPayload(
        subject: exactSubject,
        issuer: "gnorium",
        audience: "web",
        mfaVerified: true,
        expiration: fixedExpiration,
        notBefore: fixedIssuedAt,
        issuedAt: fixedIssuedAt,
        tokenID: "tok-boundary"
      ))
    XCTAssertEqual(boundaryAuthToken.utf8.count, authSizing.achievableMaxTokenBytes)
    XCTAssertLessThanOrEqual(boundaryAuthToken.utf8.count, JWTAuthenticator.maxTokenBytes)

    let verifiedAuth = try await auth.verifyAuthenticationToken(
      boundaryAuthToken, expectedIssuer: "gnorium", expectedAudience: "web")
    XCTAssertEqual(verifiedAuth.sub.value, exactSubject)
    XCTAssertEqual(verifiedAuth.jti.value, "tok-boundary")
    XCTAssertTrue(verifiedAuth.mfaVerified)

    await Self.assertThrowsTokenTooLarge(
      {
        try await auth.sign(
          AuthenticationPayload(
            subject: String(repeating: "u", count: exactSubjectLength + 1),
            issuer: "gnorium",
            audience: "web",
            mfaVerified: true,
            expiration: fixedExpiration,
            notBefore: fixedIssuedAt,
            issuedAt: fixedIssuedAt,
            tokenID: "tok-boundary"
          ))
      },
      "AuthenticationPayload via generic sign(_:) 1 byte past maxTokenBytes must throw tokenTooLarge"
    )
  }

  func testJWTStandardAuthSignEnforcesMaxTokenBytesAndRoundTripsUnderBound() async throws {
    let secret = String(repeating: "s", count: JWTAuthenticator.minimumSecretBytes)
    let auth = try await JWTAuthenticator(secret: secret)

    // Baseline measurement for the standard sign(subject:issuer:audience:...) overload.
    let baseline = try await auth.sign(
      subject: "u",
      issuer: "gnorium",
      audience: "web",
      mfaVerified: true,
      expirationInterval: 3600,
      tokenID: "tok-1"
    )
    XCTAssertLessThanOrEqual(baseline.utf8.count, JWTAuthenticator.maxTokenBytes)
    let verifiedBaseline = try await auth.verify(
      baseline, expectedIssuer: "gnorium", expectedAudience: "web")
    XCTAssertEqual(verifiedBaseline.sub.value, "u")

    let sizing = try Self.measureTokenSizing(from: baseline)
    let deltaToCap = sizing.targetPayloadJSONBytes - sizing.baselinePayloadJSONBytes
    // Leave a 64-byte JSON margin on either side to account for floating-point Date() formatting.
    let safeUnderSubjectLength = 1 + deltaToCap - 64
    let guaranteedOverSubjectLength = 1 + deltaToCap + 64
    XCTAssertGreaterThan(safeUnderSubjectLength, 1)

    let largeSubject = String(repeating: "u", count: safeUnderSubjectLength)
    let nearLimitToken = try await auth.sign(
      subject: largeSubject,
      issuer: "gnorium",
      audience: "web",
      mfaVerified: true,
      expirationInterval: 3600,
      tokenID: "tok-1"
    )
    XCTAssertLessThanOrEqual(nearLimitToken.utf8.count, JWTAuthenticator.maxTokenBytes)
    XCTAssertGreaterThan(nearLimitToken.utf8.count, JWTAuthenticator.maxTokenBytes - 256)

    let verifiedNearLimit = try await auth.verifyAuthenticationToken(
      nearLimitToken, expectedIssuer: "gnorium", expectedAudience: "web")
    XCTAssertEqual(verifiedNearLimit.sub.value, largeSubject)
    XCTAssertEqual(verifiedNearLimit.jti.value, "tok-1")
    XCTAssertTrue(verifiedNearLimit.mfaVerified)

    // Oversized subject just past maxTokenBytes must throw .tokenTooLarge.
    await Self.assertThrowsTokenTooLarge(
      {
        try await auth.sign(
          subject: String(repeating: "u", count: guaranteedOverSubjectLength),
          issuer: "gnorium",
          audience: "web",
          mfaVerified: true,
          expirationInterval: 3600,
          tokenID: "tok-1"
        )
      },
      "Standard sign with oversized subject must throw tokenTooLarge"
    )

    // Oversized issuer, audience, or tokenID must also throw .tokenTooLarge.
    let oversizedClaim = String(repeating: "x", count: JWTAuthenticator.maxTokenBytes)
    await Self.assertThrowsTokenTooLarge(
      {
        try await auth.sign(
          subject: "user-1",
          issuer: oversizedClaim,
          audience: "web",
          tokenID: "tok-over-iss"
        )
      },
      "Standard sign with oversized issuer must throw tokenTooLarge"
    )
    await Self.assertThrowsTokenTooLarge(
      {
        try await auth.sign(
          subject: "user-1",
          issuer: "gnorium",
          audience: oversizedClaim,
          tokenID: "tok-over-aud"
        )
      },
      "Standard sign with oversized audience must throw tokenTooLarge"
    )
    await Self.assertThrowsTokenTooLarge(
      {
        try await auth.sign(
          subject: "user-1",
          issuer: "gnorium",
          audience: "web",
          tokenID: oversizedClaim
        )
      },
      "Standard sign with oversized tokenID must throw tokenTooLarge"
    )
  }

  // MARK: - Helpers

  private struct TokenSizing {
    let headerAndSignatureAndDotsBytes: Int
    let baselinePayloadJSONBytes: Int
    let achievableMaxTokenBytes: Int
    let targetPayloadJSONBytes: Int
  }

  private static func makeS256Challenge(fromVerifier verifier: String) -> String {
    let digest = Data(SHA256.hash(data: Data(verifier.utf8)))
    return digest.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  private static func measureTokenSizing(from baselineToken: String) throws -> TokenSizing {
    let parts = baselineToken.split(separator: ".", omittingEmptySubsequences: false)
    XCTAssertEqual(parts.count, 3)
    guard parts.count == 3 else {
      throw SizingError.malformedJWT
    }

    let headerAndSigAndDots = parts[0].utf8.count + parts[2].utf8.count + 2
    let basePayloadB64Len = parts[1].utf8.count
    let baseRem = basePayloadB64Len % 4
    XCTAssertNotEqual(baseRem, 1)
    let baselinePayloadJSONBytes =
      (basePayloadB64Len / 4) * 3 + (baseRem == 0 ? 0 : baseRem - 1)

    let maxPayloadB64Len = JWTAuthenticator.maxTokenBytes - headerAndSigAndDots
    let achievablePayloadB64Len =
      (maxPayloadB64Len % 4 == 1) ? (maxPayloadB64Len - 1) : maxPayloadB64Len
    let targetRem = achievablePayloadB64Len % 4
    let targetPayloadJSONBytes =
      (achievablePayloadB64Len / 4) * 3 + (targetRem == 0 ? 0 : targetRem - 1)

    return TokenSizing(
      headerAndSignatureAndDotsBytes: headerAndSigAndDots,
      baselinePayloadJSONBytes: baselinePayloadJSONBytes,
      achievableMaxTokenBytes: headerAndSigAndDots + achievablePayloadB64Len,
      targetPayloadJSONBytes: targetPayloadJSONBytes
    )
  }

  private static func assertThrowsTokenTooLarge(
    _ operation: () async throws -> String,
    _ message: String,
    file: StaticString = #filePath,
    line: UInt = #line
  ) async {
    do {
      _ = try await operation()
      XCTFail(message, file: file, line: line)
    } catch let error as JWTAuthenticatorError {
      XCTAssertEqual(error, .tokenTooLarge, message, file: file, line: line)
    } catch {
      XCTFail(
        "Expected JWTAuthenticatorError.tokenTooLarge, got \(error): \(message)",
        file: file, line: line)
    }
  }
}
