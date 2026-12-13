import Foundation
import JWTKit

public enum JWTAuthenticatorError: Error, Sendable, Equatable {
  case weakSecret
  case invalidIssuer
  case invalidAudience
  case invalidTokenID
}

/// A standard JWT payload for user authentication.
public struct AuthenticationPayload: JWTPayload, Codable, Sendable {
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
    notBefore: Date = Date(),
    issuedAt: Date = Date(),
    tokenID: String = UUID().uuidString
  ) {
    self.sub = SubjectClaim(value: subject)
    self.iss = IssuerClaim(value: issuer)
    self.aud = AudienceClaim(value: [audience])
    self.jti = IDClaim(value: tokenID)
    self.iat = IssuedAtClaim(value: issuedAt)
    self.nbf = NotBeforeClaim(value: notBefore)
    self.exp = ExpirationClaim(value: expiration)
    self.mfaVerified = mfaVerified
  }

  public func verify(using signer: some JWTAlgorithm) async throws {
    try nbf.verifyNotBefore()
    try exp.verifyNotExpired()
    guard !iss.value.isEmpty else { throw JWTAuthenticatorError.invalidIssuer }
    guard !aud.value.isEmpty else { throw JWTAuthenticatorError.invalidAudience }
    guard !jti.value.isEmpty else { throw JWTAuthenticatorError.invalidTokenID }
  }
}

/// Authenticator for signing and verifying JWTs.
public struct JWTAuthenticator: Sendable {
  public static let minimumSecretBytes = 32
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

  /// Sign a payload for a given subject. `mfaVerified` defaults to `false` (fail-closed).
  public func sign(
    subject: String,
    issuer: String,
    audience: String,
    mfaVerified: Bool = false,
    expirationInterval: TimeInterval = 60 * 60 * 24 * 7,  // 7 days
    tokenID: String = UUID().uuidString
  ) async throws -> String {
    let now = Date()
    let payload = AuthenticationPayload(
      subject: subject,
      issuer: issuer,
      audience: audience,
      mfaVerified: mfaVerified,
      expiration: now.addingTimeInterval(expirationInterval),
      notBefore: now,
      issuedAt: now,
      tokenID: tokenID
    )
    return try await keys.sign(payload)
  }

  public func sign<Payload: JWTPayload>(_ payload: Payload) async throws -> String {
    try await keys.sign(payload)
  }

  /// Verify a token and enforce expected issuer and audience claims.
  public func verify(
    _ token: String,
    expectedIssuer: String,
    expectedAudience: String
  ) async throws -> AuthenticationPayload {
    let payload = try await keys.verify(token, as: AuthenticationPayload.self)
    guard payload.iss.value == expectedIssuer else {
      throw JWTAuthenticatorError.invalidIssuer
    }
    try payload.aud.verifyIntendedAudience(includes: expectedAudience)
    return payload
  }

  public func verify<Payload: JWTPayload>(_ token: String, as type: Payload.Type) async throws
    -> Payload
  {
    try await keys.verify(token, as: type)
  }
}
