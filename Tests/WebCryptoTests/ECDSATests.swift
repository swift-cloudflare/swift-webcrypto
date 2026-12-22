import Testing

@testable import WebCrypto

/// The published test keys and signatures of RFC 6979, A.2.5 and A.2.6.
private enum RFC6979 {
  static let message = Array("sample".utf8)

  static let p256Key = hex(
    "3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")
  static let p256Point = hex(
    "04 60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6 7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299")
  static let p256SHA256 = hex(
    "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716 f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8")

  static let p384Key = hex(
    "304e020100301006072a8648ce3d020106052b810400220437303502010104306b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5")
  static let p384Point = hex(
    "04 ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13 8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720")
  static let p384SHA256 = hex(
    "21b13d1e013c7fa1392d03c5f99af8b30c570c6f98d4ea8e354b63a21d3daa33bde1e888e63355d92fa2b3c36d8fb2cd f3aa443fb107745bf4bd77cb3891674632068a10ca67e3d45db2266fa7d1feebefdc63eccd1ac42ec0cb8668a4fa0ab0")
  static let p384SHA384 = hex(
    "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46 99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8")
}

@Suite struct EllipticCurveSignatures {
  @Test func acceptsTheRFC6979Signatures() async throws {
    #expect(try await ECDSA<P256, SHA256>.PublicKey(x963: RFC6979.p256Point).isValid(RFC6979.p256SHA256, for: RFC6979.message))
    #expect(try await ECDSA<P384, SHA256>.PublicKey(x963: RFC6979.p384Point).isValid(RFC6979.p384SHA256, for: RFC6979.message))
    #expect(try await ECDSA<P384, SHA384>.PublicKey(x963: RFC6979.p384Point).isValid(RFC6979.p384SHA384, for: RFC6979.message))
    #expect(try await !ECDSA<P384, SHA384>.PublicKey(x963: RFC6979.p384Point).isValid(RFC6979.p384SHA256, for: RFC6979.message))
  }

  @Test func signsWhatThePublicKeyAccepts() async throws {
    let p256 = try await ECDSA<P256, SHA256>.PrivateKey(pkcs8: RFC6979.p256Key).signature(for: RFC6979.message)
    #expect(p256.count == 64)
    #expect(try await ECDSA<P256, SHA256>.PublicKey(x963: RFC6979.p256Point).isValid(p256, for: RFC6979.message))
    let p384 = try await ECDSA<P384, SHA384>.PrivateKey(pkcs8: RFC6979.p384Key).signature(for: RFC6979.message)
    #expect(p384.count == 96)
    #expect(try await ECDSA<P384, SHA384>.PublicKey(x963: RFC6979.p384Point).isValid(p384, for: RFC6979.message))
  }

  @Test func refusesAnythingThatWasChanged() async throws {
    let key = try await ECDSA<P256, SHA256>.PublicKey(x963: RFC6979.p256Point)
    let signature = RFC6979.p256SHA256
    #expect(try await !key.isValid(signature, for: RFC6979.message + [0]))
    for index in [0, 31, 32, 63] {
      var changed = signature
      changed[index] ^= 1
      #expect(try await !key.isValid(changed, for: RFC6979.message))
    }
    #expect(try await !key.isValid(Array(signature[32...] + signature[..<32]), for: RFC6979.message))
    #expect(try await !key.isValid([UInt8](repeating: 0, count: 64), for: RFC6979.message))
    for wrongLength in [[], Array(signature.dropLast()), signature + [0]] {
      #expect(try await !key.isValid(wrongLength, for: RFC6979.message))
    }
  }

  @Test func refusesAPublicKeyThatIsNotAnUncompressedPoint() async {
    let point = RFC6979.p256Point
    await #expect(throws: WebCryptoError.invalidKeySize(33)) {
      _ = try await ECDSA<P256, SHA256>.PublicKey(x963: [3] + point[1...32])
    }
    await #expect(throws: WebCryptoError.invalidKeySize(65)) { _ = try await ECDSA<P384, SHA256>.PublicKey(x963: point) }
    // 6 と 7 は偶奇も示す古い形式。長さが同じなので、先頭の値で見分ける。
    await #expect(throws: WebCryptoError.invalidPoint) { _ = try await ECDSA<P256, SHA256>.PublicKey(x963: [7] + point[1...]) }
    var outside = point
    outside[64] ^= 1
    await #expect(throws: WebCryptoError.invalidPoint) { _ = try await ECDSA<P256, SHA256>.PublicKey(x963: outside) }
  }

  @Test func refusesAPrivateKeyOfAnotherCurveOrForm() async {
    await #expect(throws: WebCryptoError.self) { _ = try await ECDSA<P384, SHA384>.PrivateKey(pkcs8: RFC6979.p256Key) }
    await #expect(throws: WebCryptoError.self) { _ = try await ECDSA<P256, SHA256>.PrivateKey(pkcs8: Array(RFC6979.p256Key.dropLast())) }
    await #expect(throws: WebCryptoError.self) { _ = try await ECDSA<P256, SHA256>.PrivateKey(pkcs8: []) }
  }
}
