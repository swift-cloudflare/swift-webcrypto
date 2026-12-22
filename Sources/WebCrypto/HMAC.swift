import JavaScriptKit

public enum HMAC<Hash: HashFunction> {
  /// A non-extractable `CryptoKey`. The raw bytes cannot be read back through the host.
  public struct Key {
    let key: JSObject

    public init(data: [UInt8]) async throws(WebCryptoError) {
      guard !data.isEmpty else { throw .invalidKeySize(0) }
      key = try await Host.subtleObject(
        "importKey",
        [
          "raw", JSUint8Array(data).jsValue, Host.object(["name": "HMAC", "hash": Hash.webCryptoName]), false,
          ["sign", "verify"],
        ])
    }

    public func authenticationCode(for data: [UInt8]) async throws(WebCryptoError) -> [UInt8] {
      try await Host.subtleBytes("sign", ["HMAC", key, JSUint8Array(data).jsValue])
    }

    /// Compares through `crypto.subtle.verify`, so the timing does not depend on where the codes differ.
    public func isValid(_ code: [UInt8], for data: [UInt8]) async throws(WebCryptoError) -> Bool {
      try await Host.subtle("verify", ["HMAC", key, JSUint8Array(code).jsValue, JSUint8Array(data).jsValue]).boolean ?? false
    }
  }
}
