import CryptoKit
import Foundation
import LocalAuthentication
import Security

private let enclaveKeychainService = "sh.locksmith.v2.enclave"

private func setError(_ outErr: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?, _ message: String) {
    guard let outErr = outErr else { return }
    outErr.pointee = strdup(message)
}

private func copyBytesToOut(
    _ data: Data,
    _ outData: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?,
    _ outLen: UnsafeMutablePointer<Int>?,
    _ outErr: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?
) -> Int32 {
    guard let outData = outData, let outLen = outLen else {
        setError(outErr, "output buffer pointer must not be null")
        return -1
    }
    let count = data.count
    guard count > 0 else {
        outData.pointee = nil
        outLen.pointee = 0
        return 0
    }
    guard let buf = malloc(count)?.assumingMemoryBound(to: UInt8.self) else {
        setError(outErr, "out of memory allocating Secure Enclave output buffer")
        return -1
    }
    data.copyBytes(to: buf, count: count)
    outData.pointee = buf
    outLen.pointee = count
    return 0
}

private func saveEnclaveBlob(tag: String, blob: Data) -> OSStatus {
    let addQuery: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: enclaveKeychainService,
        kSecAttrAccount as String: tag,
        kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        kSecValueData as String: blob,
    ]
    let status = SecItemAdd(addQuery as CFDictionary, nil)
    if status != errSecDuplicateItem {
        return status
    }
    let matchQuery: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: enclaveKeychainService,
        kSecAttrAccount as String: tag,
    ]
    let updateAttrs: [String: Any] = [
        kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        kSecValueData as String: blob,
    ]
    return SecItemUpdate(matchQuery as CFDictionary, updateAttrs as CFDictionary)
}

private func loadEnclaveBlob(tag: String) -> (Data?, OSStatus) {
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: enclaveKeychainService,
        kSecAttrAccount as String: tag,
        kSecReturnData as String: true,
        kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard status == errSecSuccess, let data = item as? Data else {
        return (nil, status)
    }
    return (data, errSecSuccess)
}

@_cdecl("enclave_ck_is_available")
public func enclaveCKIsAvailable() -> Bool {
    return SecureEnclave.isAvailable
}

@_cdecl("enclave_ck_generate_p256")
public func enclaveCKGenerateP256(
    _ tagPtr: UnsafePointer<CChar>?,
    _ requireBiometrics: Bool,
    _ outData: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?,
    _ outLen: UnsafeMutablePointer<Int>?,
    _ outErr: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?
) -> Int32 {
    guard let tagPtr = tagPtr else {
        setError(outErr, "enclave key tag must not be empty")
        return -1
    }
    let tag = String(cString: tagPtr)
    if tag.isEmpty {
        setError(outErr, "enclave key tag must not be empty")
        return -1
    }
    guard SecureEnclave.isAvailable else {
        setError(outErr, "Apple Secure Enclave hardware is not available on this host")
        return -1
    }

    var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
    if requireBiometrics {
        flags.insert(.biometryCurrentSet)
    }
    var accessErr: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
        kCFAllocatorDefault,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        flags,
        &accessErr
    ) else {
        let msg = (accessErr?.takeRetainedValue() as Error?)?.localizedDescription
            ?? "failed to create Secure Enclave access control"
        setError(outErr, msg)
        return -1
    }

    do {
        let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
        var wrappedBlob = key.dataRepresentation
        defer {
            wrappedBlob.resetBytes(in: 0..<wrappedBlob.count)
        }
        let pubX963 = key.publicKey.x963Representation
        let status = saveEnclaveBlob(tag: tag, blob: wrappedBlob)
        if status != errSecSuccess {
            setError(outErr, "failed to store Secure Enclave key handle in macOS Keychain (OSStatus \(status))")
            return -1
        }
        return copyBytesToOut(pubX963, outData, outLen, outErr)
    } catch {
        setError(outErr, "Secure Enclave P-256 key generation failed: \(error.localizedDescription)")
        return -1
    }
}

@_cdecl("enclave_ck_sign_p256")
public func enclaveCKSignP256(
    _ tagPtr: UnsafePointer<CChar>?,
    _ dataPtr: UnsafePointer<UInt8>?,
    _ dataLen: Int,
    _ outData: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?,
    _ outLen: UnsafeMutablePointer<Int>?,
    _ outErr: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?
) -> Int32 {
    guard let tagPtr = tagPtr else {
        setError(outErr, "enclave key tag must not be empty")
        return -1
    }
    let tag = String(cString: tagPtr)
    if tag.isEmpty {
        setError(outErr, "enclave key tag must not be empty")
        return -1
    }
    guard SecureEnclave.isAvailable else {
        setError(outErr, "Apple Secure Enclave hardware is not available on this host")
        return -1
    }

    let (maybeBlob, status) = loadEnclaveBlob(tag: tag)
    guard var wrappedBlob = maybeBlob, status == errSecSuccess else {
        setError(outErr, "Secure Enclave key handle not found in macOS Keychain (OSStatus \(status))")
        return -1
    }
    defer {
        wrappedBlob.resetBytes(in: 0..<wrappedBlob.count)
    }

    let payload: Data
    if let dataPtr = dataPtr, dataLen > 0 {
        payload = Data(bytes: dataPtr, count: dataLen)
    } else {
        payload = Data()
    }

    let context = LAContext()
    context.localizedReason = "Locksmith SSH Agent: sign with Secure Enclave key"
    context.localizedFallbackTitle = ""

    do {
        let key = try SecureEnclave.P256.Signing.PrivateKey(
            dataRepresentation: wrappedBlob,
            authenticationContext: context
        )
        let signature = try key.signature(for: payload)
        var derSig = signature.derRepresentation
        defer {
            derSig.resetBytes(in: 0..<derSig.count)
        }
        return copyBytesToOut(derSig, outData, outLen, outErr)
    } catch {
        setError(outErr, "Secure Enclave signing failed: \(error.localizedDescription)")
        return -1
    }
}

@_cdecl("enclave_ck_delete_p256")
public func enclaveCKDeleteP256(
    _ tagPtr: UnsafePointer<CChar>?,
    _ outErr: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?
) -> Int32 {
    guard let tagPtr = tagPtr else {
        setError(outErr, "enclave key tag must not be empty")
        return -1
    }
    let tag = String(cString: tagPtr)
    if tag.isEmpty {
        setError(outErr, "enclave key tag must not be empty")
        return -1
    }

    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: enclaveKeychainService,
        kSecAttrAccount as String: tag,
    ]
    let status = SecItemDelete(query as CFDictionary)
    if status != errSecSuccess && status != errSecItemNotFound {
        setError(outErr, "failed to delete Secure Enclave key handle (OSStatus \(status))")
        return -1
    }
    return 0
}
