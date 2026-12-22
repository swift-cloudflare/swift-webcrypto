public enum WebCryptoError: Error, Equatable, Sendable {
  /// The host has no `crypto.subtle`. Browsers hide it on pages that are not served over HTTPS or localhost.
  case unavailable
  case invalidKeySize(Int)
  /// The bytes of a public key are not an uncompressed point on the curve.
  case invalidPoint
  case invalidNonceSize(Int)
  case invalidSealedBox
  /// The ciphertext, tag, nonce, key or authenticated data does not match.
  case authenticationFailure
  /// The host rejected the operation with a `DOMException` or another JavaScript error.
  case operationFailed(name: String, message: String)
}
