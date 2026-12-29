# Contributing

Thanks for your interest in Dtls.Core.

## Building

```sh
git clone https://github.com/Agash/Dtls.Core
cd Dtls.Core
dotnet build Dtls.Core.slnx
dotnet test --solution Dtls.Core.slnx
```

The build targets .NET 11 and treats warnings as errors.

## How it is built

`DtlsConnection` runs an `Association` over an `IDatagramTransport`. The association does no I/O: it is
handed datagrams and told when its timer is due, and it queues datagrams to send, so a test can drive both
sides without a network or a clock.

| Folder | Holds |
| --- | --- |
| `Protocol` | The association and its parts: the handshake as one flow per version and role, flights and retransmission, acknowledgements, connection IDs, path validation, key updates |
| `Handshake` | Handshake messages and extensions, fragments and reassembly |
| `Records` | Epochs, record protection, replay windows, datagrams |
| `Crypto` | Cipher suites, key exchange, key schedules, signatures |
| `Wire` | The reader and writer of the TLS presentation language |

The RFCs are the specification, and code that follows one cites the section. Options, certificate
validation and exceptions follow .NET's `SslStream` and `QuicConnection`. `external/` is ignored by git
and holds local checkouts of other implementations and the RFCs for reference.

## Rules

- Fix a diagnostic at its source. A suppression says why the rule does not apply.
- No `!` without a comment that gives the reason.
- All I/O is asynchronous, with a `CancellationToken` accepted and passed on, and all timing runs on the
  connection's `TimeProvider`.
- Public API carries XML documentation.
- The package is trim and AOT compatible; CI publishes and runs a native program.
- Nothing a peer sends is trusted. Every length is checked against the bytes present, nothing is buffered
  without a bound, and unauthenticated input is dropped rather than allowed to end a connection.

## Tests

Tests are named `{Method}_{Scenario}_{ExpectedResult}`. A test that connects two sides derives from
`ConnectionTest`, which prints what both logged when the test fails; one that needs a clock or an exact
order of datagrams uses an `AssociationPair`. Every test has a time limit of a minute, after which its
cancellation token fires (`testconfig.json`).

The interop tests run handshakes with other implementations and compare the keying material both export:

- `OpenSslInteropTests`: OpenSSL's `s_server` and `s_client`. `DTLS_OPENSSL` names the binary; on macOS
  Homebrew's `openssl@3` is used, since `/usr/bin/openssl` is LibreSSL, which has its own test. The
  `s_server` cases do not run on Windows, whose builds do not serve DTLS when stdin is a pipe.
- `SchannelInteropTests`: Schannel through SSPI, on Windows.
- `NetworkFrameworkInteropTests`: Network.framework through `tests/NetworkFrameworkPeer/peer.swift`, run
  with `swift` on macOS.
- `WolfSslInteropTests`: wolfSSL's example client and server, when `DTLS_WOLFSSL_EXAMPLES` names the
  examples directory of a built wolfSSL. `.github/workflows/build.yml` has the options to build it with.

`DTLS_FUZZ_ITERATIONS` raises the number of inputs `ParserFuzzTests` tries.

## Pull requests

Keep changes focused. Make sure the build is clean and the tests pass.

## License

By contributing you agree that your contributions are licensed under the MIT License.
