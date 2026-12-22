import JavaScriptKit

public protocol HashFunction: Sendable {
  static var webCryptoName: String { get }
  static var byteCount: Int { get }
}

extension HashFunction {
  public static func hash(_ data: [UInt8]) async throws(WebCryptoError) -> [UInt8] {
    try await Host.subtleBytes("digest", [webCryptoName, JSUint8Array(data).jsValue])
  }
}

public enum SHA256: HashFunction {
  public static let webCryptoName = "SHA-256"
  public static let byteCount = 32
}

public enum SHA384: HashFunction {
  public static let webCryptoName = "SHA-384"
  public static let byteCount = 48
}

public enum SHA512: HashFunction {
  public static let webCryptoName = "SHA-512"
  public static let byteCount = 64
}
