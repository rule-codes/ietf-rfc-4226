extension IETF.RFC.`4226` {

    public enum Error: Swift.Error, Sendable, Equatable {

        case emptySecret

        case digits(Int)

        case hashOutputLength(Int)
    }
}
