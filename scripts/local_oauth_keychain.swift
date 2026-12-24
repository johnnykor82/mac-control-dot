// Mac Control Dot local OAuth helper. Never exports the key or accepts a password.
// Built, code-signed and pinned by the owner-led installer. One key per installation.
import Foundation
import Security
import LocalAuthentication
import CryptoKit
import Darwin

enum AuthFailure: Error { case invalid, keychain, denied, unavailable }
let service = "org.maccontrol.dot.local-oauth.hmac.v1"

func requireOwner(_ reason: String) throws {
    let context = LAContext()
    context.touchIDAuthenticationAllowableReuseDuration = 0
    var e: NSError?
    guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &e) else {
        throw AuthFailure.unavailable
    }
    let finished = DispatchSemaphore(value: 0)
    // Only the system authenticates the device owner; no application credential.
    final class Outcome: @unchecked Sendable { var ok = false }
    let outcome = Outcome()
    context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, _ in
        outcome.ok = success
        finished.signal()
    }
    guard finished.wait(timeout: .now() + 150) == .success else {
        context.invalidate()
        throw AuthFailure.denied
    }
    context.invalidate()
    guard outcome.ok else { throw AuthFailure.denied }
}

func loginKeychain() throws -> SecKeychain {
    // Explicit local, file-based login keychain. No sync, no system keychain,
    // no default-keychain changes and no automatic unlocking.
    let path = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Keychains/login.keychain-db").path
    var chain: SecKeychain?
    let status = path.withCString { SecKeychainOpen($0, &chain) }
    guard status == errSecSuccess, let value = chain else {
        throw AuthFailure.keychain
    }
    return value
}

func findKey(_ id: String, _ chain: SecKeychain) throws -> Data? {
    let query: [CFString: Any] = [
        kSecClass: kSecClassGenericPassword,
        kSecAttrService: service, kSecAttrAccount: id,
        kSecMatchSearchList: [chain], kSecMatchLimit: kSecMatchLimitOne,
        kSecReturnData: true
    ]
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let value = result as? Data, value.count == 32 else {
        throw AuthFailure.keychain
    }
    return value
}

func createKey(_ id: String, _ chain: SecKeychain) throws {
    if try findKey(id, chain) != nil { return }
    var key = Data(count: 32)
    let status = key.withUnsafeMutableBytes { bytes in
        SecRandomCopyBytes(kSecRandomDefault, bytes.count, bytes.baseAddress!)
    }
    guard status == errSecSuccess else { throw AuthFailure.keychain }
    defer { key.resetBytes(in: 0..<key.count) }
    // Only the dedicated executable is trusted for automatic key access.
    // Do not allow arbitrary apps, the security CLI, or the Python interpreter.
    var application: SecTrustedApplication?
    guard SecTrustedApplicationCreateFromPath(nil, &application) == errSecSuccess,
          let trusted = application else { throw AuthFailure.keychain }
    var access: SecAccess?
    guard SecAccessCreate("Mac Control Dot OAuth" as CFString,
                          [trusted] as CFArray, &access) == errSecSuccess,
          let acl = access else { throw AuthFailure.keychain }
    let attrs: [CFString: Any] = [
        kSecClass: kSecClassGenericPassword,
        kSecAttrService: service, kSecAttrAccount: id,
        kSecAttrLabel: "Mac Control Dot OAuth " + id,
        kSecAttrAccess: acl, kSecUseKeychain: chain, kSecValueData: key
    ]
    let added = SecItemAdd(attrs as CFDictionary, nil)
    if added == errSecDuplicateItem {
        guard try findKey(id, chain) != nil else { throw AuthFailure.keychain }
        return
    }
    guard added == errSecSuccess else { throw AuthFailure.keychain }
}

struct Input: Decodable { let value: String; let domain: String?; let proof: String? }
func input() throws -> Input {
    // Bound stdin regardless of caller; never echo it in errors.
    let data = FileHandle.standardInput.readData(ofLength: 16385)
    guard data.count <= 16384 else { throw AuthFailure.invalid }
    let value = try JSONDecoder().decode(Input.self, from: data)
    guard !value.value.isEmpty, value.value.utf8.count <= 12000 else {
        throw AuthFailure.invalid
    }
    return value
}
func message(_ domain: String, _ value: String) -> Data {
    Data(("mac-control-dot/oauth/v1/" + domain + "\u{0}" + value).utf8)
}
func hex(_ bytes: [UInt8]) -> String { bytes.map { String(format: "%02x", $0) }.joined() }
func fromHex(_ value: String) -> Data? {
    let chars = Array(value.utf8)
    guard chars.count == 64 else { return nil }
    var data = Data()
    for i in stride(from: 0, to: chars.count, by: 2) {
        guard let x = UInt8(String(bytes: chars[i..<i+2], encoding: .utf8) ?? "", radix: 16) else {
            return nil
        }
        data.append(x)
    }
    return data
}

func run() throws {
    let args = CommandLine.arguments
    guard args.count == 3, getuid() != 0, geteuid() == getuid(),
          let uuid = UUID(uuidString: args[2]),
          uuid.uuidString.lowercased() == args[2] else { throw AuthFailure.invalid }
    let op = args[1], id = args[2]
    let interactive = op == "init" || op == "approve" || op == "delete"
    // Runtime checks will NOT show keychain password prompts. A locked keychain
    // produces a failure instead of an insecure fallback.
    guard SecKeychainSetUserInteractionAllowed(interactive) == errSecSuccess else {
        throw AuthFailure.keychain
    }
    if op == "init" {
        try requireOwner("Configure Mac Control Dot local OAuth on this Mac")
        let chain = try loginKeychain()
        try createKey(id, chain)
        guard try findKey(id, chain) != nil else { throw AuthFailure.keychain }
        print("ready")
        return
    }
    let chain = try loginKeychain()
    if op == "delete" {
        try requireOwner("Permanently remove this Mac Control Dot OAuth key")
        let query: [CFString: Any] = [kSecClass: kSecClassGenericPassword,
            kSecAttrService: service, kSecAttrAccount: id, kSecMatchSearchList: [chain]]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw AuthFailure.keychain }
        print("deleted")
        return
    }
    guard var key = try findKey(id, chain) else { throw AuthFailure.keychain }
    defer { key.resetBytes(in: 0..<key.count) }
    let secret = SymmetricKey(data: key)
    if op == "probe" {
        print("ready")
        return
    }
    let request = try input()
    if op == "digest" {
        guard let domain = request.domain, ["code", "access", "refresh"].contains(domain),
              request.proof == nil else { throw AuthFailure.invalid }
        print(hex(Array(HMAC<SHA256>.authenticationCode(for: message(domain, request.value), using: secret))))
    } else if op == "approve" {
        guard request.domain == nil, request.proof == nil else { throw AuthFailure.invalid }
        guard let record = try JSONSerialization.jsonObject(with: Data(request.value.utf8)) as? [String: Any],
              record["owner"] as? String == id, let purpose = record["purpose"] as? String else {
            throw AuthFailure.invalid
        }
        if purpose == "pair" {
            guard let display = record["display"] as? String,
                  display.range(of: "^[0-9A-F]{10}$", options: .regularExpression) != nil else {
                throw AuthFailure.invalid
            }
            try requireOwner("Approve Mac Control Dot connection " + display + " (match the browser code)")
        } else if purpose == "revoke" {
            guard let grant = record["grant"] as? String,
                  grant == "all" || grant.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil else {
                throw AuthFailure.invalid
            }
            try requireOwner(grant == "all" ? "Revoke all Mac Control Dot OAuth connections" :
                "Revoke Mac Control Dot connection " + String(grant.prefix(8)))
        } else { throw AuthFailure.invalid }
        print(hex(Array(HMAC<SHA256>.authenticationCode(for: message("owner-approval", request.value), using: secret))))
    } else if op == "verify-approval" {
        guard request.domain == nil, let proof = request.proof, let data = fromHex(proof) else {
            throw AuthFailure.invalid
        }
        guard HMAC<SHA256>.isValidAuthenticationCode(data,
                  authenticating: message("owner-approval", request.value), using: secret) else {
            throw AuthFailure.denied
        }
        print("valid")
    } else {
        throw AuthFailure.invalid
    }
}

do { try run() }
catch {
    // Fixed messages only; never output input, keychain contents or passwords.
    switch error {
    case AuthFailure.denied: fputs("owner_authorization_denied\n", stderr)
    case AuthFailure.unavailable: fputs("owner_authorization_unavailable\n", stderr)
    case AuthFailure.keychain: fputs("local_keychain_unavailable\n", stderr)
    default: fputs("local_oauth_helper_invalid_request\n", stderr)
    }
    exit(1)
}
