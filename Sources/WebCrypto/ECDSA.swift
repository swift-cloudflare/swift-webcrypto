import JavaScriptKit

public protocol EllipticCurve: Sendable {
  static var webCryptoName: String { get }
  static var coordinateByteCount: Int { get }
}

public enum P256: EllipticCurve {
  public static let webCryptoName = "P-256"
  public static let coordinateByteCount = 32
}

public enum P384: EllipticCurve {
  public static let webCryptoName = "P-384"
  public static let coordinateByteCount = 48
}

/// Signatures are `r` and `s` joined, each as long as a coordinate. JWT uses this form. X.509 and App Attest use DER.
public enum ECDSA<Curve: EllipticCurve, Hash: HashFunction> {
  /// A non-extractable `CryptoKey` that only signs.
  public struct PrivateKey {
    let key: JSObject

    /// The DER bytes of a PKCS #8 key, which is what a PEM file headed `BEGIN PRIVATE KEY` holds in Base64.
    public init(pkcs8 der: [UInt8]) async throws(WebCryptoError) {
      key = try await importKey("pkcs8", der, usage: "sign")
    }

    /// Hashes `data` and signs the hash. Signing the same data again gives another signature.
    public func signature(for data: [UInt8]) async throws(WebCryptoError) -> [UInt8] {
      let signature = try await Host.subtleBytes("sign", [algorithm(), key, JSUint8Array(data).jsValue])
      guard signature.count == 2 * Curve.coordinateByteCount else {
        throw .operationFailed(name: "TypeError", message: "sign returned \(signature.count) bytes")
      }
      return signature
    }
  }

  /// A `CryptoKey` that only verifies.
  public struct PublicKey {
    let key: JSObject

    /// An uncompressed point: 4, then the two coordinates.
    ///
    /// Throws `invalidPoint` for other forms and for a point that is not on the curve.
    public init(x963 point: [UInt8]) async throws(WebCryptoError) {
      guard point.count == 1 + 2 * Curve.coordinateByteCount else { throw .invalidKeySize(point.count) }
      guard point[0] == 4 else { throw .invalidPoint }
      do {
        key = try await importKey("raw", point, usage: "verify")
      } catch .operationFailed(name: "DataError", _) {
        throw .invalidPoint
      }
    }

    /// Hashes `data` and checks the signature of the hash. A signature of the wrong length is not valid.
    public func isValid(_ signature: [UInt8], for data: [UInt8]) async throws(WebCryptoError) -> Bool {
      guard signature.count == 2 * Curve.coordinateByteCount else { return false }
      return try await Host.subtle(
        "verify", [algorithm(), key, JSUint8Array(signature).jsValue, JSUint8Array(data).jsValue]
      ).boolean ?? false
    }
  }

  private static func importKey(
    _ format: String,
    _ data: [UInt8],
    usage: String
  ) async throws(WebCryptoError) -> JSObject {
    try await Host.subtleObject(
      "importKey",
      [
        format, JSUint8Array(data).jsValue, Host.object(["name": "ECDSA", "namedCurve": Curve.webCryptoName]), false,
        [usage],
      ])
  }

  private static func algorithm() -> JSObject {
    Host.object(["name": "ECDSA", "hash": Hash.webCryptoName])
  }
}
