import Foundation
import XCTest

@testable import WebSecurity

final class Wave50TOTPProvisioningLabelTests: XCTestCase {
  private let validSecret = "JBSWY3DPEHPK3PXP"

  func testProvisioningURIRejectsLiteralAndEncodedColonsInIssuerAndAccount() {
    let auth = TOTPAuthenticator()

    let invalidPairs: [(label: String, issuer: String, accountName: String)] = [
      ("literal colon in issuer", "Library:West", "alice"),
      ("leading colon in issuer", ":Gnorium", "alice"),
      ("trailing colon in issuer", "Gnorium:", "alice"),
      ("colon-only issuer", ":", "alice"),
      ("literal colon in account", "Gnorium", "user:1"),
      ("leading colon in account", "Gnorium", ":alice"),
      ("trailing colon in account", "Gnorium", "alice:"),
      ("literal colon in both", "Library:West", "user:1"),
      ("uppercase encoded colon in issuer", "Library%3AWest", "alice"),
      ("lowercase encoded colon in issuer", "Library%3aWest", "alice"),
      ("leading encoded colon in issuer", "%3AGnorium", "alice"),
      ("trailing encoded colon in issuer", "Gnorium%3a", "alice"),
      ("exact encoded colon issuer", "%3A", "alice"),
      ("overlapping percent before encoded colon in issuer", "Library%%3AWest", "alice"),
      ("uppercase encoded colon in account", "Gnorium", "user%3A1"),
      ("lowercase encoded colon in account", "Gnorium", "user%3a1"),
      ("overlapping percent before encoded colon in account", "Gnorium", "user%%3a1"),
    ]

    for spec in invalidPairs {
      XCTAssertThrowsError(
        try auth.provisioningURI(
          secret: validSecret, accountName: spec.accountName, issuer: spec.issuer),
        "Expected invalidLabel for \(spec.label)"
      ) { error in
        XCTAssertEqual(error as? TOTPError, .invalidLabel, "Wrong error for \(spec.label)")
      }
      XCTAssertEqual(
        auth.generateOTPAuthURL(
          secret: validSecret, accountName: spec.accountName, issuer: spec.issuer),
        "",
        "generateOTPAuthURL must return empty string for \(spec.label)"
      )
    }
  }

  func testProvisioningURIRejectsControlCharsWhitespaceOnlyAndOversizedLabels() {
    let auth = TOTPAuthenticator()
    let oversized = String(repeating: "a", count: TOTPAuthenticator.maxLabelBytes + 1)
    let oversizedMultibyte = String(repeating: "é", count: (TOTPAuthenticator.maxLabelBytes / 2) + 1)

    let invalidComponents: [(label: String, value: String)] = [
      ("empty", ""),
      ("single space", " "),
      ("multiple spaces", "   "),
      ("non-breaking space only", "\u{00A0}"),
      ("ideographic space only", "\u{3000}"),
      ("carriage return", "alice\r"),
      ("line feed", "alice\n"),
      ("CRLF injection", "alice\r\nissuer=Evil"),
      ("NUL byte", "alice\0bob"),
      ("tab control", "alice\tbob"),
      ("escape control", "alice\u{1B}bob"),
      ("DEL control", "alice\u{7F}"),
      ("C1 NEL control", "alice\u{0085}bob"),
      ("Unicode line separator", "alice\u{2028}bob"),
      ("Unicode paragraph separator", "alice\u{2029}bob"),
      ("oversized ASCII", oversized),
      ("oversized multibyte UTF-8", oversizedMultibyte),
    ]

    for spec in invalidComponents {
      XCTAssertThrowsError(
        try auth.provisioningURI(
          secret: validSecret, accountName: spec.value, issuer: "Gnorium"),
        "Expected invalidLabel for account \(spec.label)"
      ) { error in
        XCTAssertEqual(error as? TOTPError, .invalidLabel, "Wrong error for account \(spec.label)")
      }
      XCTAssertEqual(
        auth.generateOTPAuthURL(secret: validSecret, accountName: spec.value, issuer: "Gnorium"),
        "",
        "generateOTPAuthURL must return empty string for account \(spec.label)"
      )

      XCTAssertThrowsError(
        try auth.provisioningURI(
          secret: validSecret, accountName: "alice@example.com", issuer: spec.value),
        "Expected invalidLabel for issuer \(spec.label)"
      ) { error in
        XCTAssertEqual(error as? TOTPError, .invalidLabel, "Wrong error for issuer \(spec.label)")
      }
      XCTAssertEqual(
        auth.generateOTPAuthURL(
          secret: validSecret, accountName: "alice@example.com", issuer: spec.value),
        "",
        "generateOTPAuthURL must return empty string for issuer \(spec.label)"
      )
    }
  }

  func testProvisioningURIAcceptsValidLabelsWithUnambiguousSingleColonSeparator() throws {
    let auth = TOTPAuthenticator()
    let maxLengthLabel = String(repeating: "a", count: TOTPAuthenticator.maxLabelBytes)

    let validPairs: [(label: String, issuer: String, accountName: String)] = [
      ("standard Gnorium email", "Gnorium", "alice@example.com"),
      ("plain username", "Gnorium", "alice"),
      ("spaces in issuer and account", "Gnorium Dictionary", "Alice Smith"),
      ("Devanagari Unicode account", "Gnorium", "महिला@उदाहरण.भारत"),
      ("Cyrillic issuer and Greek account", "Гнориум", "Ελλάδα@example.gr"),
      ("reserved URI chars without colon", "Gnorium/Admin", "user+tag&digits=8"),
      ("non-colon percent literals", "100% Pure", "a%3B%3%20%"),
      ("exact maxLabelBytes boundary", maxLengthLabel, maxLengthLabel),
    ]

    for spec in validPairs {
      let uri = try auth.provisioningURI(
        secret: validSecret, accountName: spec.accountName, issuer: spec.issuer)
      XCTAssertEqual(
        auth.generateOTPAuthURL(
          secret: validSecret, accountName: spec.accountName, issuer: spec.issuer),
        uri,
        "generateOTPAuthURL must match provisioningURI for \(spec.label)"
      )
      XCTAssertTrue(uri.hasPrefix("otpauth://totp/"), "Unexpected prefix for \(spec.label): \(uri)")

      let withoutSchemeAndType = String(uri.dropFirst("otpauth://totp/".count))
      let pathAndQuery = withoutSchemeAndType.split(
        separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
      XCTAssertEqual(pathAndQuery.count, 2, "Expected path and query for \(spec.label)")
      let rawLabel = String(pathAndQuery[0])

      // Exactly one unencoded colon separating issuer and account, and no %3A/%3a anywhere in label.
      XCTAssertFalse(
        rawLabel.lowercased().contains("%3a"),
        "Encoded colon must never appear in path label for \(spec.label): \(rawLabel)"
      )
      let labelParts = rawLabel.split(separator: ":", omittingEmptySubsequences: false)
      XCTAssertEqual(
        labelParts.count, 2,
        "Path label must contain exactly one ':' separator for \(spec.label): \(rawLabel)"
      )
      XCTAssertEqual(
        String(labelParts[0]).removingPercentEncoding, spec.issuer,
        "Decoded issuer label mismatch for \(spec.label)"
      )
      XCTAssertEqual(
        String(labelParts[1]).removingPercentEncoding, spec.accountName,
        "Decoded account label mismatch for \(spec.label)"
      )

      let components = try XCTUnwrap(URLComponents(string: uri))
      XCTAssertEqual(components.scheme, "otpauth")
      XCTAssertEqual(components.host, "totp")
      let query = Dictionary(
        uniqueKeysWithValues: (components.queryItems ?? []).map { ($0.name, $0.value ?? "") })
      XCTAssertEqual(query["issuer"], spec.issuer, "Query issuer mismatch for \(spec.label)")
      XCTAssertEqual(query["secret"], validSecret)
      XCTAssertEqual(query["algorithm"], "SHA1")
      XCTAssertEqual(query["digits"], "6")
      XCTAssertEqual(query["period"], "30")
    }
  }

  func testProvisioningURIPreservesConfigurationErrorPrecedenceOverLabelValidation() {
    let invalidConfigAuth = TOTPAuthenticator(digits: 5, timeStep: 30, algorithm: "SHA1")
    XCTAssertThrowsError(
      try invalidConfigAuth.provisioningURI(
        secret: validSecret, accountName: "user:1", issuer: "Library:West")
    ) { error in
      XCTAssertEqual(error as? TOTPError, .invalidConfiguration)
    }

    let unsupportedAlgAuth = TOTPAuthenticator(digits: 6, timeStep: 30, algorithm: "MD5")
    XCTAssertThrowsError(
      try unsupportedAlgAuth.provisioningURI(
        secret: validSecret, accountName: "user:1", issuer: "Library:West")
    ) { error in
      XCTAssertEqual(error as? TOTPError, .unsupportedAlgorithm)
    }
  }
}
