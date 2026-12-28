internal import CPU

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
        CPU.Secret.mark(hmac.span.bytes)
        guard hmac.count >= 20, let last = hmac.last else { throw .hashOutputLength(hmac.count) }
        let offset = UInt32(last & 0x0f)
        var word: UInt32 = 0
        var value: UInt32 = 0
        for index in 0..<19 {
            word = word << 8 | UInt32(hmac[index])
            guard index >= 3 else { continue }
            let distance = offset ^ UInt32(index - 3)
            let mask = UInt32(bitPattern: Int32(bitPattern: distance &- 1) >> 31)
            value |= word & mask
        }
        return value & 0x7fff_ffff
    }

    public func value(counter: UInt64) throws(IETF.RFC.`4226`.Error) -> UInt32 {
        CPU.Secret.mark(secret.span.bytes)
        var message: [UInt8] = []
        message.reserveCapacity(8)
        for shift in [56, 48, 40, 32, 24, 16, 8, 0] {
            message.append(UInt8(truncatingIfNeeded: counter >> shift))
        }
        let truncated = try Self.truncate(hmac.code(for: message, key: secret))
        return switch modulus {
        case 1_000_000: truncated % 1_000_000
        case 10_000_000: truncated % 10_000_000
        case 100_000_000: truncated % 100_000_000
        default: truncated % 1_000_000_000
        }
    }

    public func code(counter: UInt64) throws(IETF.RFC.`4226`.Error) -> String {
        let value = CPU.Secret.release(try value(counter: counter))
        return String(String(modulus &+ value).dropFirst())
    }

    public func validate(
        _ code: String,
        counter: UInt64,
        lookAhead: UInt64 = 0
    ) throws(IETF.RFC.`4226`.Error) -> UInt64? {
        CPU.Secret.mark(secret.span.bytes)
        let candidate = code.utf8
        guard candidate.count == Int(clamping: digits) else { return nil }
        let end = counter.addingReportingOverflow(lookAhead)
        let last = end.overflow ? UInt64.max : end.partialValue
        var matched: UInt64? = nil
        var current = counter
        while true {
            var remaining = try value(counter: current)
            var difference: UInt8 = 0
            for given in candidate.reversed() {
                difference |= given ^ (UInt8(ascii: "0") &+ UInt8(truncatingIfNeeded: remaining % 10))
                remaining /= 10
            }
            if CPU.Secret.release(difference) == 0, matched == nil { matched = current }
            if current == last { break }
            current &+= 1
        }
        return matched
    }
}
