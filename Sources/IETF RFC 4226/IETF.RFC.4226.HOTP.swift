extension IETF.RFC.`4226` {

    public struct HOTP: Sendable {

        public let secret: [UInt8]

        public let digits: Cardinal

        public let hmac: IETF.RFC.`2104`.HMAC

        public init(
            secret: [UInt8],
            digits: Cardinal = Cardinal(6),
            hash: IETF.RFC.`2104`.Hash = .sha1
        ) throws(IETF.RFC.`4226`.Error) {
            guard !secret.isEmpty else { throw .emptySecret }
            guard digits >= Cardinal(6), digits <= Cardinal(9) else { throw .digits(Int(clamping: digits)) }
            guard hash.outputLength >= 20 else { throw .hashOutputLength(hash.outputLength) }
            self.secret = secret
            self.digits = digits
            self.hmac = IETF.RFC.`2104`.HMAC(hash)
        }

        @available(*, deprecated, message: "rewrite: .init(secret: $0, digits: Cardinal(UInt(clamping: $1)), hash: $2)")
        public init(
            secret: [UInt8],
            digits: Int,
            hash: IETF.RFC.`2104`.Hash
        ) throws(IETF.RFC.`4226`.Error) {
            guard digits >= 0 else { throw .digits(digits) }
            try self.init(secret: secret, digits: Cardinal(UInt(digits)), hash: hash)
        }

        @available(*, deprecated, message: "rewrite: .init(secret: $0, digits: Cardinal(UInt(clamping: $1)))")
        public init(
            secret: [UInt8],
            digits: Int
        ) throws(IETF.RFC.`4226`.Error) {
            try self.init(secret: secret, digits: digits, hash: .sha1)
        }
    }
}

extension IETF.RFC.`4226`.HOTP {

    public static func truncate(_ hmac: [UInt8]) -> UInt32 {
        precondition(hmac.count >= 20, "dynamic truncation reads from a value of at least 20 bytes")
        let offset = Int(hmac[hmac.endIndex - 1] & 0x0f)
        var value: UInt32 = 0
        for index in (offset..<(offset + 4)) {
            value = value << 8 | UInt32(hmac[index])
        }
        return value & 0x7fff_ffff
    }

    public func value(counter: UInt64) -> UInt32 {
        var message = [UInt8](repeating: 0, count: 8)
        for index in (0..<8) {
            message[index] = UInt8(truncatingIfNeeded: counter >> (56 - 8 * UInt64(index)))
        }
        let modulus = repeatElement(UInt32(10), count: Int(bitPattern: digits)).reduce(1, *)
        return Self.truncate(hmac.code(for: message, key: secret)) % modulus
    }

    public func code(counter: UInt64) -> String {
        let decimal = String(value(counter: counter))
        let width = Int(bitPattern: digits)
        return String(repeating: "0", count: width - decimal.count) + decimal
    }

    public func validate(_ code: String, counter: UInt64, lookAhead: UInt64 = 0) -> UInt64? {
        let candidate = Array(code.utf8)
        let last = counter.addingReportingOverflow(lookAhead).overflow ? UInt64.max : counter + lookAhead
        var matched: UInt64? = nil
        var current = counter
        while true {
            let expected = Array(self.code(counter: current).utf8)
            var difference: UInt8 = candidate.count == expected.count ? 0 : 1
            for index in (0..<min(candidate.count, expected.count)) {
                difference |= candidate[index] ^ expected[index]
            }
            if difference == 0, matched == nil { matched = current }
            if current == last { break }
            current += 1
        }
        return matched
    }
}
