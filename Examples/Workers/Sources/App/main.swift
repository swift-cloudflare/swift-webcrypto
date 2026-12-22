import JavaScriptEventLoop
import JavaScriptKit
import WebCrypto

JavaScriptEventLoop.installGlobalExecutor()

func hex(_ bytes: [UInt8]) -> String {
  bytes.map { $0 < 16 ? "0" + String($0, radix: 16) : String($0, radix: 16) }.joined()
}

func demo(_ message: String) async throws(WebCryptoError) -> String {
  let message = Array(message.utf8)
  let key = try await AES.GCM.Key(data: SecureRandom.bytes(count: 32))
  let sealed = try await key.seal(message)
  let opened = try await key.open(AES.GCM.SealedBox(combined: sealed.combined))
  let code = try await HMAC<SHA256>.Key(data: Array("Jefe".utf8)).authenticationCode(for: message)
  let signer = try await ECDSA<P256, SHA256>.PrivateKey(pkcs8: exampleKey)
  let verifier = try await ECDSA<P256, SHA256>.PublicKey(x963: examplePoint)
  let signature = try await signer.signature(for: message)
  let valid = try await verifier.isValid(signature, for: message)
  let forged = try await verifier.isValid(signature, for: message + [0])
  return """
    sha256 \(hex(try await SHA256.hash(message)))
    hmac \(hex(code))
    sealed \(sealed.combined.count) bytes
    opened \(String(decoding: opened, as: UTF8.self))
    ecdsa \(signature.count) bytes, valid \(valid), forged \(forged)

    """
}

JSObject.global.handle = .object(
  JSClosure.async { (arguments: [JSValue]) throws(JSException) -> JSValue in
    do {
      return .string(try await demo(arguments[0].string ?? ""))
    } catch {
      return .string("failed: \(error)")
    }
  })
