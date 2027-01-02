import Foundation
import JWTKit

public enum JWTAuthenticatorError: Error, Sendable, Equatable {
  case weakSecret
  case invalidSubject
  case invalidIssuer
  case invalidAudience
  case invalidTokenID
  case invalidTimestamps
  case tokenTooLarge
}

/// A standard JWT payload for user authentication.
///
/// Enforces non-empty `sub`, `iss`, `aud`, and `jti` claims along with
/// timestamp consistency (`iat <= nbf < exp`, `iat <= now + maximumIssuedAtSkew`,
/// `nbf <= now + maximumNotBeforeSkew`, `now < exp`). Callers verifying this
/// payload type must use
/// `JWTAuthenticator.verifyAuthenticationToken(_:expectedIssuer:expectedAudience:trustedAdditionalAudiences:)`
/// (or `verify(_:expectedIssuer:expectedAudience:trustedAdditionalAudiences:)`) so
/// expected issuer and audience values are enforced with exact identifier matching.
public struct AuthenticationPayload: JWTPayload, Codable, Sendable {
  /// Maximum future clock skew tolerated on `iat` when verifying timestamp consistency.
  public static let maximumIssuedAtSkew: TimeInterval = 60
  /// Maximum future clock skew tolerated on `nbf` when verifying token activation.
  public static let maximumNotBeforeSkew: TimeInterval = 5

  public let sub: SubjectClaim
  public let iss: IssuerClaim
  public let aud: AudienceClaim
  public let jti: IDClaim
  public let iat: IssuedAtClaim
  public let nbf: NotBeforeClaim
  public let exp: ExpirationClaim
  public let mfaVerified: Bool

  public init(
    subject: String,
    issuer: String,
    audience: String,
    mfaVerified: Bool,
    expiration: Date,
    notBefore: Date? = nil,
    issuedAt: Date? = nil,
    tokenID: String = UUID().uuidString
  ) {
    let now = Date()
    let resolvedIssuedAt = issuedAt ?? now
    let resolvedNotBefore = notBefore ?? resolvedIssuedAt
    self.sub = SubjectClaim(value: subject)
    self.iss = IssuerClaim(value: issuer)
    self.aud = AudienceClaim(value: [audience])
    self.jti = IDClaim(value: tokenID)
    self.iat = IssuedAtClaim(value: resolvedIssuedAt)
    self.nbf = NotBeforeClaim(value: resolvedNotBefore)
    self.exp = ExpirationClaim(value: expiration)
    self.mfaVerified = mfaVerified
  }

  public func verify(using signer: some JWTAlgorithm) async throws {
    let now = Date()
    try verifyTimestamps(currentDate: now)
    guard !sub.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
      throw JWTAuthenticatorError.invalidSubject
    }
    guard !iss.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
      throw JWTAuthenticatorError.invalidIssuer
    }
    guard !aud.value.isEmpty,
      aud.value.allSatisfy({ !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty })
    else {
      throw JWTAuthenticatorError.invalidAudience
    }
    guard !jti.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
      throw JWTAuthenticatorError.invalidTokenID
    }
  }

  internal func verifyTimestamps(currentDate: Date) throws {
    let iatSeconds = iat.value.timeIntervalSince1970
    let nbfSeconds = nbf.value.timeIntervalSince1970
    let expSeconds = exp.value.timeIntervalSince1970
    guard iatSeconds.isFinite, nbfSeconds.isFinite, expSeconds.isFinite else {
      throw JWTAuthenticatorError.invalidTimestamps
    }
    guard exp.value > nbf.value, exp.value > iat.value, nbf.value >= iat.value else {
      throw JWTAuthenticatorError.invalidTimestamps
    }
    guard iat.value <= currentDate.addingTimeInterval(Self.maximumIssuedAtSkew) else {
      throw JWTAuthenticatorError.invalidTimestamps
    }
    guard nbf.value <= currentDate.addingTimeInterval(Self.maximumNotBeforeSkew) else {
      throw JWTAuthenticatorError.invalidTimestamps
    }
    try exp.verifyNotExpired(currentDate: currentDate)
  }
}

/// Authenticator for signing and verifying JWTs.
public struct JWTAuthenticator: Sendable {
  public static let minimumSecretBytes = 32
  /// Maximum UTF-8 byte count for an encoded JWT when signing or verifying.
  public static let maxTokenBytes = 16 * 1024

  private let keys: JWTKeyCollection

  public init(keys: JWTKeyCollection) {
    self.keys = keys
  }

  public init(secret: String) async throws {
    guard secret.utf8.count >= Self.minimumSecretBytes else {
      throw JWTAuthenticatorError.weakSecret
    }
    self.keys = JWTKeyCollection()
    await self.keys.add(hmac: HMACKey(stringLiteral: secret), digestAlgorithm: .sha256)
  }

  /// Sign a standard `AuthenticationPayload` for a given subject.
  /// `mfaVerified` defaults to `false` (fail-closed).
  public func sign(
    subject: String,
    issuer: String,
    audience: String,
    mfaVerified: Bool = false,
    expirationInterval: TimeInterval = 60 * 60 * 24 * 7,  // 7 days
    tokenID: String = UUID().uuidString
  ) async throws -> String {
    guard !subject.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
      throw JWTAuthenticatorError.invalidSubject
    }
    guard !issuer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
      throw JWTAuthenticatorError.invalidIssuer
    }
    guard !audience.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
      throw JWTAuthenticatorError.invalidAudience
    }
    guard !tokenID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
      throw JWTAuthenticatorError.invalidTokenID
    }
    guard expirationInterval.isFinite, expirationInterval > 0 else {
      throw JWTAuthenticatorError.invalidTimestamps
    }
    let now = Date()
    let expiration = now.addingTimeInterval(expirationInterval)
    guard expiration.timeIntervalSince1970.isFinite, expiration > now else {
      throw JWTAuthenticatorError.invalidTimestamps
    }
    let payload = AuthenticationPayload(
      subject: subject,
      issuer: issuer,
      audience: audience,
      mfaVerified: mfaVerified,
      expiration: expiration,
      notBefore: now,
      issuedAt: now,
      tokenID: tokenID
    )
    return try await signChecked(payload)
  }

  /// Sign a caller-defined `JWTPayload`.
  public func sign<Payload: JWTPayload>(_ payload: Payload) async throws -> String {
    try await signChecked(payload)
  }

  private func signChecked<Payload: JWTPayload>(_ payload: Payload) async throws -> String {
    let token = try await keys.sign(payload)
    guard token.utf8.count <= Self.maxTokenBytes else {
      throw JWTAuthenticatorError.tokenTooLarge
    }
    return token
  }

  /// Verify a standard `AuthenticationPayload` token and enforce exact expected
  /// issuer and audience claims in addition to signature, subject, token ID,
  /// and timestamp consistency checks.
  ///
  /// By default (`trustedAdditionalAudiences` empty), `aud` must match
  /// `[expectedAudience]` exactly. When `trustedAdditionalAudiences` is
  /// non-empty, `aud` must contain `expectedAudience` and every audience entry
  /// must be either `expectedAudience` or a member of
  /// `trustedAdditionalAudiences`.
  public func verifyAuthenticationToken(
    _ token: String,
    expectedIssuer: String,
    expectedAudience: String,
    trustedAdditionalAudiences: Set<String> = []
  ) async throws -> AuthenticationPayload {
    guard token.utf8.count <= Self.maxTokenBytes else {
      throw JWTAuthenticatorError.tokenTooLarge
    }
    guard !expectedIssuer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
      throw JWTAuthenticatorError.invalidIssuer
    }
    guard !expectedAudience.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
      throw JWTAuthenticatorError.invalidAudience
    }
    guard
      trustedAdditionalAudiences.allSatisfy({
        !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
      })
    else {
      throw JWTAuthenticatorError.invalidAudience
    }
    let payload = try await keys.verify(token, as: AuthenticationPayload.self)
    guard payload.iss.value == expectedIssuer else {
      throw JWTAuthenticatorError.invalidIssuer
    }
    if trustedAdditionalAudiences.isEmpty {
      guard payload.aud.value == [expectedAudience] else {
        throw JWTAuthenticatorError.invalidAudience
      }
    } else {
      let allowedAudiences = trustedAdditionalAudiences.union([expectedAudience])
      guard payload.aud.value.contains(expectedAudience),
        payload.aud.value.allSatisfy({ allowedAudiences.contains($0) })
      else {
        throw JWTAuthenticatorError.invalidAudience
      }
    }
    return payload
  }

  /// Verify a standard `AuthenticationPayload` token and enforce expected
  /// issuer and audience claims. Equivalent to
  /// `verifyAuthenticationToken(_:expectedIssuer:expectedAudience:trustedAdditionalAudiences:)`.
  public func verify(
    _ token: String,
    expectedIssuer: String,
    expectedAudience: String,
    trustedAdditionalAudiences: Set<String> = []
  ) async throws -> AuthenticationPayload {
    try await verifyAuthenticationToken(
      token,
      expectedIssuer: expectedIssuer,
      expectedAudience: expectedAudience,
      trustedAdditionalAudiences: trustedAdditionalAudiences
    )
  }

  /// Disallowed for `AuthenticationPayload`: issuer and audience policy must be
  /// enforced through
  /// `verifyAuthenticationToken(_:expectedIssuer:expectedAudience:trustedAdditionalAudiences:)`.
  @available(
    *, unavailable,
    message:
      "Use verifyAuthenticationToken(_:expectedIssuer:expectedAudience:trustedAdditionalAudiences:) to verify AuthenticationPayload."
  )
  public func verifyCustomPayload(
    _ token: String,
    as type: AuthenticationPayload.Type
  ) async throws -> AuthenticationPayload {
    throw JWTAuthenticatorError.invalidAudience
  }

  /// Verify a token decoded as a caller-defined `JWTPayload`.
  ///
  /// Claim verification policy (such as issuer, audience, or session checks)
  /// is delegated to `Payload.verify(using:)` and the caller. Calling this
  /// method with `AuthenticationPayload.self` is rejected at both compile time
  /// and runtime; use
  /// `verifyAuthenticationToken(_:expectedIssuer:expectedAudience:trustedAdditionalAudiences:)`.
  public func verifyCustomPayload<Payload: JWTPayload>(
    _ token: String,
    as type: Payload.Type
  ) async throws -> Payload {
    if type == AuthenticationPayload.self {
      throw JWTAuthenticatorError.invalidAudience
    }
    guard token.utf8.count <= Self.maxTokenBytes else {
      throw JWTAuthenticatorError.tokenTooLarge
    }
    return try await keys.verify(token, as: type)
  }

  /// Disallowed for `AuthenticationPayload`: issuer and audience policy must be
  /// enforced through
  /// `verify(_:expectedIssuer:expectedAudience:trustedAdditionalAudiences:)`.
  @available(
    *, unavailable,
    message:
      "Use verify(_:expectedIssuer:expectedAudience:trustedAdditionalAudiences:) to verify AuthenticationPayload."
  )
  public func verify(
    _ token: String,
    as type: AuthenticationPayload.Type
  ) async throws -> AuthenticationPayload {
    throw JWTAuthenticatorError.invalidAudience
  }

  /// Verify a token decoded as a caller-defined `JWTPayload`, delegating claim
  /// policy to `Payload.verify(using:)`. Equivalent to
  /// `verifyCustomPayload(_:as:)`. Calling this method with
  /// `AuthenticationPayload.self` is rejected at both compile time and runtime.
  public func verify<Payload: JWTPayload>(_ token: String, as type: Payload.Type) async throws
    -> Payload
  {
    try await verifyCustomPayload(token, as: type)
  }
}
