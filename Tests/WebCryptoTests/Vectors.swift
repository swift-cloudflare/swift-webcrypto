import Testing

@testable import WebCrypto

func hex(_ text: String) -> [UInt8] {
  let digits = text.filter { !$0.isWhitespace }.map { UInt8($0.hexDigitValue!) }
  return stride(from: 0, to: digits.count, by: 2).map { digits[$0] << 4 | digits[$0 + 1] }
}

@Suite struct Hashing {
  @Test func matchesTheFIPS180Examples() async throws {
    #expect(try await SHA256.hash(Array("abc".utf8)) == hex("ba7816bf 8f01cfea 414140de 5dae2223 b00361a3 96177a9c b410ff61 f20015ad"))
    #expect(try await SHA256.hash([]) == hex("e3b0c442 98fc1c14 9afbf4c8 996fb924 27ae41e4 649b934c a495991b 7852b855"))
    #expect(
      try await SHA384.hash(Array("abc".utf8))
        == hex("cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"))
    #expect(
      try await SHA512.hash(Array("abc".utf8))
        == hex(
          "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        ))
  }

  @Test func handlesInputLargerThanAWasmPage() async throws {
    let million = [UInt8](repeating: UInt8(ascii: "a"), count: 1_000_000)
    #expect(try await SHA256.hash(million) == hex("cdc76e5c 9914fb92 81a1c7e2 84d73e67 f1809a48 a497200e 046d39cc c7112cd0"))
  }
}

@Suite struct MessageAuthentication {
  @Test func matchesRFC4231Case2() async throws {
    let data = Array("what do ya want for nothing?".utf8)
    let sha256 = try await HMAC<SHA256>.Key(data: Array("Jefe".utf8))
    #expect(try await sha256.authenticationCode(for: data) == hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"))
    let sha512 = try await HMAC<SHA512>.Key(data: Array("Jefe".utf8))
    #expect(
      try await sha512.authenticationCode(for: data)
        == hex(
          "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
        ))
  }

  @Test func acceptsOnlyTheMatchingCode() async throws {
    let key = try await HMAC<SHA256>.Key(data: Array("Jefe".utf8))
    var code = try await key.authenticationCode(for: [1, 2, 3])
    #expect(try await key.isValid(code, for: [1, 2, 3]))
    #expect(try await !key.isValid(code, for: [1, 2, 4]))
    #expect(try await !key.isValid(Array(code.dropLast()), for: [1, 2, 3]))
    code[31] ^= 1
    #expect(try await !key.isValid(code, for: [1, 2, 3]))
  }

  @Test func refusesAnEmptyKey() async {
    await #expect(throws: WebCryptoError.invalidKeySize(0)) { _ = try await HMAC<SHA256>.Key(data: []) }
  }
}

@Suite struct AESGCM {
  let key = hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
  let nonce = hex("cafebabefacedbaddecaf888")
  let plaintext = hex(
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
  let additionalData = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2")

  @Test func matchesTheGCMSpecificationCase16() async throws {
    let box = try await AES.GCM.Key(data: key).seal(
      plaintext, nonce: AES.GCM.Nonce(data: nonce), authenticating: additionalData)
    #expect(
      box.ciphertext
        == hex(
          "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
        ))
    #expect(box.tag == hex("76fc6ece0f4e1768cddf8853bb2d551b"))
  }

  @Test func matchesTheGCMSpecificationCase1ForAnEmptyMessage() async throws {
    let box = try await AES.GCM.Key(data: [UInt8](repeating: 0, count: 16)).seal(
      [], nonce: AES.GCM.Nonce(data: [UInt8](repeating: 0, count: 12)))
    #expect(box.ciphertext.isEmpty)
    #expect(box.tag == hex("58e2fccefa7e3061367f1d57a4e7455a"))
  }

  @Test func opensWhatItSealedThroughTheCombinedForm() async throws {
    let key = try await AES.GCM.Key(data: key)
    let combined = try await key.seal(plaintext, authenticating: additionalData).combined
    #expect(try await key.open(AES.GCM.SealedBox(combined: combined), authenticating: additionalData) == plaintext)
  }

  @Test func usesANewNonceForEachMessage() async throws {
    let key = try await AES.GCM.Key(data: key)
    let first = try await key.seal(plaintext)
    let second = try await key.seal(plaintext)
    #expect(first.nonce != second.nonce)
    #expect(first.ciphertext != second.ciphertext)
  }

  @Test func refusesAnythingThatWasChanged() async throws {
    let aes = try await AES.GCM.Key(data: key)
    let box = try await aes.seal(plaintext, authenticating: additionalData)
    var tampered = box.combined
    tampered[12] ^= 1
    let changed = try AES.GCM.SealedBox(combined: tampered)
    await #expect(throws: WebCryptoError.authenticationFailure) { _ = try await aes.open(changed, authenticating: additionalData) }
    await #expect(throws: WebCryptoError.authenticationFailure) { _ = try await aes.open(box) }
    let other = try await AES.GCM.Key(data: Array(key.reversed()))
    await #expect(throws: WebCryptoError.authenticationFailure) { _ = try await other.open(box, authenticating: additionalData) }
  }

  @Test func refusesWrongSizes() async {
    await #expect(throws: WebCryptoError.invalidKeySize(15)) { _ = try await AES.GCM.Key(data: [UInt8](repeating: 0, count: 15)) }
    #expect(throws: WebCryptoError.invalidNonceSize(16)) { _ = try AES.GCM.Nonce(data: [UInt8](repeating: 0, count: 16)) }
    #expect(throws: WebCryptoError.invalidSealedBox) { _ = try AES.GCM.SealedBox(combined: [UInt8](repeating: 0, count: 27)) }
  }
}

@Suite struct Randomness {
  // 65,536 バイトを超える長さも試すのは、getRandomValues が 1 回でそこまでしか返さず、
  // 分けずに呼ぶと QuotaExceededError になるため。
  @Test(arguments: [0, 1, 32, 65_536, 65_537, 200_000]) func returnsTheRequestedLength(count: Int) throws {
    #expect(try SecureRandom.bytes(count: count).count == count)
  }

  @Test func doesNotRepeat() throws {
    #expect(try SecureRandom.bytes(count: 32) != SecureRandom.bytes(count: 32))
    let tail = try SecureRandom.bytes(count: 70_000).suffix(1_000)
    #expect(Set(tail).count > 100)
  }
}
