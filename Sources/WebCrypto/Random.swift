import JavaScriptKit

public enum SecureRandom {
  static let maximumRequest = 65_536

  /// Cryptographically secure random bytes from `crypto.getRandomValues`.
  public static func bytes(count: Int) throws(WebCryptoError) -> [UInt8] {
    precondition(count >= 0, "count must not be negative")
    let crypto = try Host.crypto()
    var result: [UInt8] = []
    result.reserveCapacity(count)
    while result.count < count {
      let chunk = JSUint8Array(length: min(count - result.count, maximumRequest))
      _ = crypto.getRandomValues!(chunk)
      chunk.withUnsafeBytes { result.append(contentsOf: $0) }
    }
    return result
  }
}
