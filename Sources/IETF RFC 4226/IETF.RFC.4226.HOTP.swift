extension IETF.RFC.`4226` {

    public struct HOTP: Sendable {

        public let secret: [UInt8]

        public let digits: Cardinal

        public let hmac: IETF.RFC.`2104`.HMAC

        let modulus: UInt32

        public init(
            secret: [UInt8],
            digits: Cardinal = Cardinal(6),
            hash: IETF.RFC.`2104`.Hash = .sha1
        ) throws(IETF.RFC.`4226`.Error) {
            guard !secret.isEmpty else { throw .emptySecret }
            let modulus: UInt32
            switch digits {
            case 6: modulus = 1_000_000
            case 7: modulus = 10_000_000
            case 8: modulus = 100_000_000
            case 9: modulus = 1_000_000_000
            default: throw .digits(Int(clamping: digits))
            }
            guard hash.outputLength >= 20 else { throw .hashOutputLength(hash.outputLength) }
            self.secret = secret
            self.digits = digits
            self.modulus = modulus
            self.hmac = IETF.RFC.`2104`.HMAC(hash)
        }
    }
}

extension IETF.RFC.`4226`.HOTP {

    public static func truncate(_ hmac: [UInt8]) throws(IETF.RFC.`4226`.Error) -> UInt32 {
        guard hmac.count >= 20, let last = hmac.last else { throw .hashOutputLength(hmac.count) }
        let offset = Int(last & 0x0f)
        var value: UInt32 = 0
        for index in (offset..<(offset + 4)) {
            value = value << 8 | UInt32(hmac[index])
        }
        return value & 0x7fff_ffff
    }

    public func value(counter: UInt64) throws(IETF.RFC.`4226`.Error) -> UInt32 {
        var message: [UInt8] = []
        message.reserveCapacity(8)
        for shift in [56, 48, 40, 32, 24, 16, 8, 0] {
            message.append(UInt8(truncatingIfNeeded: counter >> shift))
        }
        return try Self.truncate(hmac.code(for: message, key: secret)) % modulus
    }

    public func code(counter: UInt64) throws(IETF.RFC.`4226`.Error) -> String {
        String(String(modulus &+ (try value(counter: counter))).dropFirst())
    }

    public func validate(
        _ code: String,
        counter: UInt64,
        lookAhead: UInt64 = 0
    ) throws(IETF.RFC.`4226`.Error) -> UInt64? {
        let candidate = code.utf8
        let end = counter.addingReportingOverflow(lookAhead)
        let last = end.overflow ? UInt64.max : end.partialValue
        var matched: UInt64? = nil
        var current = counter
        while true {
            let expected = try self.code(counter: current).utf8
            var difference: UInt8 = candidate.count == expected.count ? 0 : 1
            for (given, wanted) in zip(candidate, expected) {
                difference |= given ^ wanted
            }
            if difference == 0, matched == nil { matched = current }
            if current == last { break }
            current &+= 1
        }
        return matched
    }
}
