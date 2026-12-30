import Foundation

public enum OIDCProviderError: Error, Sendable, Equatable {
  case invalidConfiguration
  case invalidParameter
  case invalidAuthorizationURL
}

/// Provider for generating OAuth/OIDC authorization URLs.
/// Brand-neutral and compatible with Google and Apple.
public struct OIDCProvider: Sendable {
  public enum Provider: String, Sendable {
    case google
    case apple
  }

  /// Validated OIDC client configuration.
  public struct Configuration: Sendable, Equatable {
    public let provider: Provider
    public let clientID: String
    public let redirectUri: String

    public init(
      provider: Provider,
      clientID: String,
      redirectUri: String
    ) throws {
      guard Self.isValidClientID(clientID), Self.isValidRedirectURI(redirectUri) else {
        throw OIDCProviderError.invalidConfiguration
      }
      self.provider = provider
      self.clientID = clientID
      self.redirectUri = redirectUri
    }

    private static func isValidClientID(_ value: String) -> Bool {
      let utf8 = value.utf8
      guard !utf8.isEmpty, utf8.count <= OIDCProvider.maxClientIDBytes else { return false }
      guard !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return false }
      return !utf8.contains(where: { $0 < 0x20 || $0 == 0x7F })
    }

    private static func isValidRedirectURI(_ value: String) -> Bool {
      let utf8 = value.utf8
      guard !utf8.isEmpty, utf8.count <= OIDCProvider.maxRedirectURIBytes else { return false }
      guard !utf8.contains(where: { $0 <= 0x20 || $0 == 0x7F || $0 == 0x5C }) else { return false }
      guard let components = URLComponents(string: value),
        let scheme = components.scheme?.lowercased(),
        let host = components.host, !host.isEmpty,
        components.user == nil,
        components.password == nil,
        components.fragment == nil
      else {
        return false
      }
      if scheme == "https" {
        return true
      }
      if scheme == "http" {
        let normalizedHost = host.lowercased()
        return normalizedHost == "localhost"
          || normalizedHost == "127.0.0.1"
          || normalizedHost == "::1"
      }
      return false
    }
  }

  public static let maxClientIDBytes = 512
  public static let maxRedirectURIBytes = 2048
  public static let maxStateBytes = 2048
  public static let maxNonceBytes = 2048
  public static let maxCodeChallengeBytes = 128

  private let configurationResult: Result<Configuration, OIDCProviderError>

  /// The validated configuration if this provider was initialized with valid settings.
  public var validatedConfiguration: Configuration? {
    try? configurationResult.get()
  }

  /// Creates an `OIDCProvider` from an already-validated configuration.
  public init(configuration: Configuration) {
    self.configurationResult = .success(configuration)
  }

  /// Validates configuration upfront and returns a ready `OIDCProvider`.
  public static func validated(
    provider: Provider,
    clientID: String,
    redirectUri: String
  ) throws -> OIDCProvider {
    OIDCProvider(
      configuration: try Configuration(
        provider: provider, clientID: clientID, redirectUri: redirectUri))
  }

  /// Creates an `OIDCProvider`. Prefer `validated(provider:clientID:redirectUri:)`
  /// or `init(configuration:)` to fail fast on invalid configuration; invalid
  /// configurations are rejected when generating authorization URLs.
  public init(
    provider: Provider,
    clientID: String,
    redirectUri: String
  ) {
    do {
      self.configurationResult = .success(
        try Configuration(provider: provider, clientID: clientID, redirectUri: redirectUri)
      )
    } catch let error as OIDCProviderError {
      self.configurationResult = .failure(error)
    } catch {
      self.configurationResult = .failure(.invalidConfiguration)
    }
  }

  /// Returns `true` if `value` is a canonical 43-character unpadded Base64URL
  /// encoding of a 32-byte SHA-256 digest (RFC 7636 §4.2 S256).
  public static func isValidS256CodeChallenge(_ value: String) -> Bool {
    let utf8 = value.utf8
    guard utf8.count == 43, isValidBase64URLToken(value) else { return false }
    guard let lastByte = utf8.last, let lastValue = base64URLValue(lastByte) else { return false }
    // 43 * 6 = 258 bits for a 256-bit SHA-256 digest; trailing 2 bits must be 0.
    return (lastValue & 0x03) == 0
  }

  /// Generate the authorization URL for the provider with mandatory CSRF `state`,
  /// OIDC `nonce`, and PKCE S256 `codeChallenge`.
  ///
  /// `codeChallenge` must be a canonical 43-character unpadded Base64URL SHA-256
  /// digest (`Self.isValidS256CodeChallenge(_:)`), matching the emitted
  /// `code_challenge_method=S256`.
  ///
  /// All query parameters are percent-encoded using RFC 3986 unreserved characters
  /// only (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`), so `+` is encoded as `%2B`
  /// and reserved delimiters cannot be misinterpreted by form-style query parsers.
  public func authorizationURL(
    state: String,
    nonce: String,
    codeChallenge: String
  ) throws -> String {
    let config = try configurationResult.get()
    guard Self.isValidOpaqueParameter(state, maxBytes: Self.maxStateBytes),
      Self.isValidOpaqueParameter(nonce, maxBytes: Self.maxNonceBytes),
      Self.isValidS256CodeChallenge(codeChallenge)
    else {
      throw OIDCProviderError.invalidParameter
    }

    let endpoint = Self.authorizationEndpoint(for: config.provider)
    let scope = Self.defaultScope(for: config.provider)

    guard var components = URLComponents(string: endpoint) else {
      throw OIDCProviderError.invalidAuthorizationURL
    }
    var params: [(String, String)] = [
      ("client_id", config.clientID),
      ("redirect_uri", config.redirectUri),
      ("response_type", "code"),
      ("scope", scope),
      ("state", state),
      ("nonce", nonce),
      ("code_challenge", codeChallenge),
      ("code_challenge_method", "S256"),
    ]

    if config.provider == .apple {
      params.append(("response_mode", "form_post"))
    }

    components.percentEncodedQuery = params
      .map { "\(Self.percentEncodeQueryComponent($0.0))=\(Self.percentEncodeQueryComponent($0.1))" }
      .joined(separator: "&")

    guard let url = components.url?.absoluteString else {
      throw OIDCProviderError.invalidAuthorizationURL
    }
    return url
  }

  // MARK: - Private Helpers

  private static let hexAlphabet: [UInt8] = Array("0123456789ABCDEF".utf8)

  private static func isValidOpaqueParameter(_ value: String, maxBytes: Int) -> Bool {
    let utf8 = value.utf8
    guard !utf8.isEmpty, utf8.count <= maxBytes else { return false }
    return !utf8.contains(where: { $0 < 0x20 || $0 == 0x7F })
  }

  private static func isValidBase64URLToken(_ value: String) -> Bool {
    let utf8 = value.utf8
    guard !utf8.isEmpty else { return false }
    return utf8.allSatisfy { base64URLValue($0) != nil }
  }

  private static func base64URLValue(_ byte: UInt8) -> UInt8? {
    if byte >= 0x41 && byte <= 0x5A { return byte - 0x41 }
    if byte >= 0x61 && byte <= 0x7A { return byte - 0x61 + 26 }
    if byte >= 0x30 && byte <= 0x39 { return byte - 0x30 + 52 }
    if byte == 0x2D { return 62 }  // -
    if byte == 0x5F { return 63 }  // _
    return nil
  }

  /// Percent-encodes every byte outside RFC 3986 unreserved characters
  /// (`ALPHA / DIGIT / "-" / "." / "_" / "~"`), ensuring `+` becomes `%2B`
  /// and spaces become `%20`.
  private static func percentEncodeQueryComponent(_ value: String) -> String {
    var out: [UInt8] = []
    out.reserveCapacity(value.utf8.count)
    for byte in value.utf8 {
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

  private static func authorizationEndpoint(for provider: Provider) -> String {
    switch provider {
    case .google:
      return "https://accounts.google.com/o/oauth2/v2/auth"
    case .apple:
      return "https://appleid.apple.com/auth/authorize"
    }
  }

  private static func defaultScope(for provider: Provider) -> String {
    switch provider {
    case .google: return "openid email profile"
    case .apple: return "openid email name"
    }
  }
}
