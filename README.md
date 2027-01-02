# ietf-rfc-4226

An independent implementation of IETF RFC 4226. Not affiliated with, endorsed by or certified by the IETF.

Use this package for counter-based one-time passwords (HOTP), the six-to-nine digit codes of hardware tokens, either to generate them or to check one a person typed.

Class: standard.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €2,000 a year.

Only this package's own tests cover it: no public test program and no public test data does.

## Install

- `.package(url: "https://github.com/rule-codes/ietf-rfc-4226", branch: "main")`
- `.product(name: "IETF RFC 4226", package: "ietf-rfc-4226")`

Module `Tagged` here has the same name as the one of pointfreeco/swift-tagged; to use both, write:

`.product(name: "Tagged", package: "swift-tagged", moduleAliases: ["Tagged": "PointFreeTagged"])`

## Products

- `IETF RFC 4226` (library)

## Platforms

- macOS 27
- iOS 27
- tvOS 27
- watchOS 27
- visionOS 27

## Interface

### IETF_RFC_4226

- `IETF.RFC.4226` (enum)
- `IETF.RFC.4226.Error` (enum)
- `IETF.RFC.4226.HOTP` (struct)
