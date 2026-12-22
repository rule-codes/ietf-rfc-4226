extension IETF.RFC.`4226` {

    public enum Error: Swift.Error, Equatable {

        case emptySecret

        case digits(Int)

        case hashOutputLength(Int)
    }
}

extension IETF.RFC.`4226`.Error: Swift.Hashable {}
