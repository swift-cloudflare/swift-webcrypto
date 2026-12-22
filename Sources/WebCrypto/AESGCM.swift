import JavaScriptKit

public enum AES {
  public enum GCM {
    public static let nonceByteCount = 12
    public static let tagByteCount = 16

    /// A 96-bit nonce. Never seal two messages with the same key and nonce.
    public struct Nonce: Sendable, Equatable {
      public let bytes: [UInt8]

      public init() throws(WebCryptoError) {
        bytes = try SecureRandom.bytes(count: nonceByteCount)
      }

      public init(data: [UInt8]) throws(WebCryptoError) {
        guard data.count == nonceByteCount else { throw .invalidNonceSize(data.count) }
        bytes = data
      }
    }

    public struct SealedBox: Sendable, Equatable {
      public let nonce: Nonce
      public let ciphertext: [UInt8]
      public let tag: [UInt8]

      public init(
        nonce: Nonce,
        ciphertext: [UInt8],
        tag: [UInt8]
      ) throws(WebCryptoError) {
        guard tag.count == tagByteCount else { throw .invalidSealedBox }
        self.nonce = nonce
        self.ciphertext = ciphertext
        self.tag = tag
      }

      /// Nonce, ciphertext and tag joined, in the layout CryptoKit and swift-crypto use.
      public init(combined: [UInt8]) throws(WebCryptoError) {
        guard combined.count >= nonceByteCount + tagByteCount else { throw .invalidSealedBox }
        nonce = try Nonce(data: Array(combined.prefix(nonceByteCount)))
        ciphertext = Array(combined.dropFirst(nonceByteCount).dropLast(tagByteCount))
        tag = Array(combined.suffix(tagByteCount))
      }

      public var combined: [UInt8] { nonce.bytes + ciphertext + tag }
    }

    /// A non-extractable `CryptoKey`. The raw bytes cannot be read back through the host.
    public struct Key {
      let key: JSObject

      /// 16, 24 or 32 bytes. Some browsers do not support 24.
      public init(data: [UInt8]) async throws(WebCryptoError) {
        guard [16, 24, 32].contains(data.count) else { throw .invalidKeySize(data.count) }
        key = try await Host.subtleObject(
          "importKey", ["raw", JSUint8Array(data).jsValue, "AES-GCM", false, ["encrypt", "decrypt"]])
      }

      /// Omit `nonce` to use a random one.
      public func seal(
        _ plaintext: [UInt8],
        nonce: Nonce? = nil,
        authenticating additionalData: [UInt8] = []
      ) async throws(WebCryptoError) -> SealedBox {
        let used: Nonce
        if let nonce { used = nonce } else { used = try Nonce() }
        let sealed = try await Host.subtleBytes(
          "encrypt", [parameters(used, additionalData), key, JSUint8Array(plaintext).jsValue])
        return try SealedBox(
          nonce: used, ciphertext: Array(sealed.dropLast(tagByteCount)), tag: Array(sealed.suffix(tagByteCount)))
      }

      public func open(
        _ box: SealedBox,
        authenticating additionalData: [UInt8] = []
      ) async throws(WebCryptoError) -> [UInt8] {
        do {
          return try await Host.subtleBytes(
            "decrypt", [parameters(box.nonce, additionalData), key, JSUint8Array(box.ciphertext + box.tag).jsValue])
        } catch .operationFailed(name: "OperationError", _) {
          throw .authenticationFailure
        }
      }

      private func parameters(_ nonce: Nonce, _ additionalData: [UInt8]) -> JSObject {
        Host.object([
          "name": "AES-GCM", "iv": JSUint8Array(nonce.bytes).jsValue, "additionalData": JSUint8Array(additionalData).jsValue,
          "tagLength": tagByteCount * 8,
        ])
      }
    }
  }
}
