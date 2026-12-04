extension IETF.RFC.`4226` {

    /// A HOTP generator: a shared secret, a code length and the hash HMAC runs on (section 5).
    ///
    /// RFC 4226 defines HOTP over HMAC-SHA-1, the default here; RFC 6238 also uses HMAC-SHA-256 and HMAC-SHA-512.
    public struct HOTP: Sendable {

        /// `K`: the shared secret.
        public let secret: [UInt8]

        /// `Digit`: the number of decimal digits in a code.
        public let digits: Cardinal

        /// The HMAC the codes are computed with.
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

    /// `DT` (section 5.3): four bytes of `hmac` at the offset its last byte's low nibble names, as a 31-bit number.
    ///
    /// `hmac` must be at least 20 bytes long.
    public static func truncate(_ hmac: [UInt8]) -> UInt32 {
        precondition(hmac.count >= 20, "dynamic truncation reads from a value of at least 20 bytes")
        let offset = Int(hmac[hmac.endIndex - 1] & 0x0f)
        var value: UInt32 = 0
        (offset..<(offset + 4)).forEach { index in
            value = value << 8 | UInt32(hmac[index])
        }
        return value & 0x7fff_ffff
    }

    /// `HOTP(K, C)` as a number: the truncated HMAC of the counter, modulo 10 to the power of `digits`.
    public func value(counter: UInt64) -> UInt32 {
        var message = [UInt8](repeating: 0, count: 8)
        (0..<8).forEach { index in
            message[index] = UInt8(truncatingIfNeeded: counter >> (56 - 8 * UInt64(index)))
        }
        let modulus = repeatElement(UInt32(10), count: Int(bitPattern: digits)).reduce(1, *)
        return Self.truncate(hmac.code(for: message, key: secret)) % modulus
    }

    /// `HOTP(K, C)` as the code a person types: `digits` decimal digits, leading zeros kept.
    public func code(counter: UInt64) -> String {
        let decimal = String(value(counter: counter))
        let width = Int(bitPattern: digits)
        return String(repeating: "0", count: width - decimal.count) + decimal
    }

    /// The counter in `counter...counter + lookAhead` whose code is `code`, or `nil` when none is (section 7.2 and
    /// the look-ahead window of section 7.4).
    ///
    /// Every counter in the window is computed and compared without stopping at a match, so the time taken does
    /// not depend on where, or whether, the code matched. A server stores the returned counter plus one, so that
    /// no code is accepted twice.
    public func validate(_ code: String, counter: UInt64, lookAhead: UInt64 = 0) -> UInt64? {
        let candidate = Array(code.utf8)
        let last = counter.addingReportingOverflow(lookAhead).overflow ? UInt64.max : counter + lookAhead
        var matched: UInt64? = nil
        var current = counter
        while true {
            let expected = Array(self.code(counter: current).utf8)
            var difference: UInt8 = candidate.count == expected.count ? 0 : 1
            (0..<min(candidate.count, expected.count)).forEach { index in
                difference |= candidate[index] ^ expected[index]
            }
            if difference == 0, matched == nil { matched = current }
            if current == last { break }
            current += 1
        }
        return matched
    }
}
