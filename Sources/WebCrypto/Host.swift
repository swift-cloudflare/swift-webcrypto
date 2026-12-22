import JavaScriptEventLoop
import JavaScriptKit

enum Host {
  static func crypto() throws(WebCryptoError) -> JSObject {
    guard let crypto = JSObject.global.crypto.object else { throw .unavailable }
    return crypto
  }

  static func subtle(_ method: String, _ arguments: [any ConvertibleToJSValue]) async throws(WebCryptoError) -> JSValue {
    guard let subtle = try crypto().subtle.object, let function = subtle[method].function else { throw .unavailable }
    let returned: JSValue
    do {
      returned = try function.throws(this: subtle, arguments: arguments)
    } catch {
      throw WebCryptoError((error as? JSException)?.thrownValue ?? .undefined)
    }
    guard let promise = JSPromise(from: returned) else { return returned }
    do {
      return try await promise.value()
    } catch {
      throw WebCryptoError(error.thrownValue)
    }
  }

  static func subtleBytes(_ method: String, _ arguments: [any ConvertibleToJSValue]) async throws(WebCryptoError) -> [UInt8] {
    let buffer = try await subtle(method, arguments)
    return bytes(JSUint8Array(unsafelyWrapping: JSUint8Array.constructor!.new(buffer)))
  }

  static func subtleObject(_ method: String, _ arguments: [any ConvertibleToJSValue]) async throws(WebCryptoError) -> JSObject {
    guard let object = try await subtle(method, arguments).object else {
      throw .operationFailed(name: "TypeError", message: "\(method) returned no object")
    }
    return object
  }

  static func bytes(_ view: JSUint8Array) -> [UInt8] {
    let length = view.length
    return unsafe [UInt8](unsafeUninitializedCapacity: length) { buffer, count in
      unsafe view.copyMemory(to: buffer)
      count = length
    }
  }

  static func object(_ properties: KeyValuePairs<String, any ConvertibleToJSValue>) -> JSObject {
    let object = JSObject()
    for (key, value) in properties { object[key] = value.jsValue }
    return object
  }
}

extension WebCryptoError {
  init(_ thrown: JSValue) {
    self = .operationFailed(
      name: thrown.object?.name.string ?? "Error", message: thrown.object?.message.string ?? "\(thrown)")
  }
}
