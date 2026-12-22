# swift-webcrypto

[Web Crypto](https://developer.mozilla.org/docs/Web/API/Web_Crypto_API) for Swift compiled to WebAssembly. It calls the `crypto` object of the host (a browser, Cloudflare Workers or Node.js) through [JavaScriptKit](https://github.com/swiftwasm/JavaScriptKit), so no cryptography is compiled into your module and you write no JavaScript for it. In a release build for Workers, the library and its example add about 15 KB (gzip) to a module that already uses JavaScriptKit.

> [!WARNING]
> This is a prototype. The API can change, and nobody has reviewed its security.

```swift
import WebCrypto

let key = try await AES.GCM.Key(data: SecureRandom.bytes(count: 32))
let sealed = try await key.seal(Array("hello".utf8))
let opened = try await key.open(AES.GCM.SealedBox(combined: sealed.combined))

let digest = try await SHA256.hash(opened)

let mac = try await HMAC<SHA256>.Key(data: secret)
let code = try await mac.authenticationCode(for: message)
let valid = try await mac.isValid(code, for: message)

let signer = try await ECDSA<P256, SHA256>.PrivateKey(pkcs8: der)
let signature = try await signer.signature(for: message)
let verifier = try await ECDSA<P256, SHA256>.PublicKey(x963: point)
let genuine = try await verifier.isValid(signature, for: message)
```

| | Web Crypto |
|---|---|
| `SecureRandom.bytes(count:)` | `crypto.getRandomValues` |
| `SHA256`, `SHA384`, `SHA512` | `subtle.digest` |
| `AES.GCM.Key` | `subtle.encrypt`, `subtle.decrypt` |
| `HMAC<Hash>.Key` | `subtle.sign`, `subtle.verify` |
| `ECDSA<Curve, Hash>.PrivateKey`, `.PublicKey` with `P256` or `P384` | `subtle.sign`, `subtle.verify` |

## Differences from swift-crypto

- Everything except random bytes is `async`, because Web Crypto returns promises. This is not a drop-in replacement for CryptoKit or swift-crypto.
- Data is `[UInt8]`. The library does not import Foundation.
- `AES.GCM.SealedBox.combined` uses the same layout (nonce, ciphertext, tag), so data can move between them.
- ECDSA signatures are `[UInt8]` in the form of `rawRepresentation`. There is no DER form.
- Keys are non-extractable `CryptoKey` objects. The bytes you pass in still live in the memory of your module.
- Keys are not `Sendable`, because a JavaScript object belongs to the thread that created it.

## Setup

Install the JavaScriptKit executor once at startup.

```swift
import JavaScriptEventLoop

JavaScriptEventLoop.installGlobalExecutor()
```

`crypto.subtle` exists only in secure contexts (HTTPS or localhost). Elsewhere the calls throw `WebCryptoError.unavailable`.

## Development

Needs Swift 6.4.4 from [swiftly](https://www.swift.org/install/), its Swift SDK for WebAssembly, and Node.js.

```bash
swift package --disable-sandbox --swift-sdk swift-6.4.4-RELEASE_wasm js test --environment node
```

[`Examples/Workers`](Examples/Workers) runs the library on Cloudflare Workers:

```bash
cd Examples/Workers && npm install && npm run build && npm run dev
```
