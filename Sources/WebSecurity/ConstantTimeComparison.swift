import Crypto
import Foundation

/// Centralized byte-sequence equality backed by `swift-crypto`'s `SymmetricKey`
/// comparison primitive (which delegates to Apple `corecrypto` on Darwin and
/// `swift-crypto`'s non-short-circuiting comparison on Linux and Windows).
///
/// - Note: Callers must only compare values whose lengths are fixed or public
///   (such as an Argon2id hash digest or a fixed-width TOTP code). Buffers of
///   different lengths return `false` immediately; this helper does not conceal
///   input lengths and makes no measured binary-level timing claim beyond the
///   underlying library primitive.
public enum ConstantTimeComparison: Sendable {
  /// Compares two contiguous byte buffers of equal length without short-circuiting
  /// on mismatched bytes. Returns `false` if their byte counts differ.
  public static func equal<LHS: ContiguousBytes, RHS: ContiguousBytes>(
    _ lhs: LHS,
    _ rhs: RHS
  ) -> Bool {
    let lhsCount = lhs.withUnsafeBytes(\.count)
    let rhsCount = rhs.withUnsafeBytes(\.count)
    guard lhsCount == rhsCount else { return false }
    if lhsCount == 0 { return true }
    return SymmetricKey(data: lhs) == SymmetricKey(data: rhs)
  }
}
