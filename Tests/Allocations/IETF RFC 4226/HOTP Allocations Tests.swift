#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import Cardinal
    import IETF_RFC_4226
    import Testing

    extension Allocations {
        static let hmac: [UInt8] = Array(0..<20)
        static let hotp: IETF.RFC.`4226`.HOTP = {
            do throws(IETF.RFC.`4226`.Error) {
                return try IETF.RFC.`4226`.HOTP(secret: Array("12345678901234567890".utf8))
            } catch {
                preconditionFailure("the RFC 4226 test secret is valid")
            }
        }()

        @Test
        func `HOTP.truncate(_:) reads four bytes of the code`() {
            Self.record("IETF.RFC.`4226`.HOTP.truncate(_:)", expected: 0) {
                do throws(IETF.RFC.`4226`.Error) { Benchmark.consume(try IETF.RFC.`4226`.HOTP.truncate(Self.hmac)) } catch {}
            }
        }

        @Test
        func `HOTP.value(counter:) computes one HMAC of twelve allocations`() {
            Self.record("IETF.RFC.`4226`.HOTP.value(counter:)", expected: 12) {
                do throws(IETF.RFC.`4226`.Error) { Benchmark.consume(try Self.hotp.value(counter: 1)) } catch {}
            }
        }

        @Test
        func `HOTP.code(counter:) formats one code of one HMAC`() {
            Self.record("IETF.RFC.`4226`.HOTP.code(counter:)", expected: 12) {
                do throws(IETF.RFC.`4226`.Error) { Benchmark.consume(try Self.hotp.code(counter: 1)) } catch {}
            }
        }

        @Test
        func `HOTP.validate(_:counter:lookAhead:) compares the code of one counter`() {
            Self.record("IETF.RFC.`4226`.HOTP.validate(_:counter:lookAhead:)", expected: 12) {
                do throws(IETF.RFC.`4226`.Error) { Benchmark.consume(try Self.hotp.validate("287082", counter: 1)) } catch {}
            }
        }
    }
#endif
