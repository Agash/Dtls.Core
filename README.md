# Dtls.Core

[![NuGet](https://img.shields.io/nuget/v/Dtls.Core.svg)](https://www.nuget.org/packages/Dtls.Core)
[![build](https://github.com/Agash/Dtls.Core/actions/workflows/build.yml/badge.svg)](https://github.com/Agash/Dtls.Core/actions/workflows/build.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

DTLS 1.2 ([RFC 6347](https://www.rfc-editor.org/rfc/rfc6347)) and DTLS 1.3
([RFC 9147](https://www.rfc-editor.org/rfc/rfc9147)) for .NET 11, on the platform's own cryptography:
an authenticated, encrypted datagram channel to one peer, and with DTLS-SRTP
([RFC 5764](https://www.rfc-editor.org/rfc/rfc5764)) the keys for its media. It is what WebRTC runs its
handshake with, and it interoperates with Chrome, Edge, Firefox, OpenSSL, Schannel, Network.framework
and wolfSSL in both directions.

The API follows `QuicConnection` and `SslStream`: a connection is made with `ConnectAsync` or
`AcceptAsync`, configured with `SslClientAuthenticationOptions` or `SslServerAuthenticationOptions`,
and certificates are validated with a `RemoteCertificateValidationCallback`.

- Native AOT compatible, with no native dependencies: AES-GCM, AES-CCM, ChaCha20-Poly1305, ECDH and the
  signatures come from `System.Security.Cryptography`.
- Near zero allocation on the data path: records are opened in place and datagrams are built in pooled
  buffers.
- The handshake retransmits, fragments to the path's MTU, exchanges a cookie before doing any work for
  an unverified address, and drops what does not authenticate or is replayed rather than letting it end
  the connection.
- Connection IDs keep a connection alive when the peer's address changes, as a phone moving from Wi-Fi to
  cellular or a NAT rebinding does, and record size limits let a constrained receiver bound what it is
  sent.
- Logs through `Microsoft.Extensions.Logging` and runs on a `TimeProvider`.

> **Alpha.** Expect breaking changes before 1.0.

## Install

```sh
dotnet add package Dtls.Core
```

## WebRTC-style peers

Each side has a self-signed certificate, and the peers learn each other's fingerprint from signalling
(SDP's `a=fingerprint`). The fingerprint is what authenticates the peer:

```csharp
using X509Certificate2 certificate = DtlsCertificates.CreateSelfSigned();
DtlsFingerprint mine = DtlsFingerprint.Compute(certificate);        // signal mine.ToString()
DtlsFingerprint theirs = DtlsFingerprint.Parse(remoteSdpFingerprint);

await using DtlsConnection connection = await DtlsConnection.ConnectAsync(
    transport,
    new DtlsClientConnectionOptions
    {
        ClientAuthenticationOptions = new SslClientAuthenticationOptions
        {
            ClientCertificates = [certificate],
            RemoteCertificateValidationCallback = theirs.CreateValidationCallback(),
        },
        SrtpProtectionProfiles = [SrtpProtectionProfile.AeadAes128Gcm, SrtpProtectionProfile.Aes128CmHmacSha180],
    },
    cancellationToken);

SrtpKeyingMaterial keys = connection.SrtpKeyingMaterial!;
```

The server side is the same with `DtlsConnection.AcceptAsync`, `DtlsServerConnectionOptions` and
`SslServerAuthenticationOptions` (`ServerCertificate`, and `ClientCertificateRequired = true` so the
client authenticates too).

## Serving many clients

`DtlsListener` accepts connections from any number of clients on one UDP socket:

```csharp
await using DtlsListener listener = DtlsListener.Listen(new DtlsListenerOptions
{
    ListenEndPoint = new IPEndPoint(IPAddress.IPv6Any, 5684),
    ConnectionOptions = new DtlsServerConnectionOptions
    {
        ServerAuthenticationOptions = new SslServerAuthenticationOptions { ServerCertificate = certificate },
        ConnectionIdLength = 8,  // keeps a client's connection when its address changes
    },
});

while (true)
{
    DtlsConnection connection = await listener.AcceptConnectionAsync(cancellationToken);
    _ = ServeAsync(connection);  // disposes the connection when it is done
}
```

A client gets a connection only after it has shown, by returning a cookie, that it receives at its address, so
ClientHellos from forged addresses cost the server next to nothing. Failed handshakes are logged and never reach
`AcceptConnectionAsync`. `Backlog` limits the connections that are in their handshake or not accepted yet. A client
that starts over from the same port gets a new connection, and the old one ends. Set `ConnectionOptions` again to
bring in a renewed certificate. Disposing the listener leaves accepted connections running.

## Pre-shared keys

Devices that share a key with their server need no certificates, as CoAP and LwM2M use DTLS:

```csharp
DtlsClientConnectionOptions client = new()
{
    PreSharedKeys = [new DtlsPreSharedKey("sensor-7", key)],
};

DtlsServerConnectionOptions server = new()
{
    PreSharedKeySelector = identity => FindKey(identity),  // null for an identity it does not know
};
```

`DtlsConnection.PreSharedKeyIdentity` says which key was used. The key must be random bytes, at least 16 of
them; a password can be guessed from a recorded handshake. The identity is sent in the clear.

Each connection also makes an ephemeral key exchange, so recorded ones stay secret when the key is learned
later. A device that cannot afford it sets `UsePreSharedKeyAlone` for DTLS 1.3, which takes effect when the
server sets it too, and names a `TLS_PSK_WITH_` suite in `CipherSuites` for DTLS 1.2, such as
`TLS_PSK_WITH_AES_128_CCM_8` for CoAP (RFC 7252).

A server that also has a certificate serves clients of both kinds.

## Raw public keys

A device can authenticate with a key pair whose public half its peer knows, without a certificate
([RFC 7250](https://www.rfc-editor.org/rfc/rfc7250)):

```csharp
DtlsClientConnectionOptions client = new()
{
    AuthenticationKey = deviceKey,                     // ECDSA P-256 or P-384, or RSA
    RemotePublicKeyValidationCallback = key =>
        key.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(serverPublicKey),
};
```

The callback is all that authenticates the peer, so it has to compare the key with one it knows. The server has
the same two options, and asks for the client's key with `ClientCertificateRequired`. Each side chooses for
itself: one can have a key and the other a certificate, and a side with both gives its certificate to a peer that
does not take raw keys. With the callback set, a certificate is accepted only when the authentication options say
how to validate it (`RemoteCertificateValidationCallback` or `CertificateChainPolicy`).
`DtlsConnection.RemotePublicKey` is the key the peer proved to hold.

## Asking for the client's certificate later

A DTLS 1.3 server can ask for the client's certificate during the connection, when the client reaches for
something that needs one. The client has to allow it:

```csharp
DtlsClientConnectionOptions client = new() { AllowPostHandshakeAuthentication = true };

// On the server, at any time:
bool authenticated = await connection.RequestClientCertificateAsync(cancellationToken);
```

It returns false when the client has none to give; a certificate that does not validate ends the connection.
`RemoteCertificate` is the client's certificate from then on. A session that is resumed later does not carry it, so
ask again.

## Resuming sessions

A client that connects to the same server again can resume its session: the handshake is shorter and carries
no certificates. The client keeps the session, the server nothing.

```csharp
DtlsSessionCache cache = new();                       // one for all connections of a client
DtlsClientConnectionOptions client = new() { SessionCache = cache };

DtlsSessionTickets tickets = new(TimeSpan.FromHours(12));  // one for all connections of a service
DtlsServerConnectionOptions server = new() { SessionTickets = tickets };
```

`DtlsConnection.IsResumed` says whether it was. `RemoteCertificate` is the one from the full handshake, and it
is validated again each time with the options of the new connection, so a certificate that is no longer trusted
is refused. A session ends when the tickets' lifetime since its full handshake has passed; resuming it does not
extend it. Sessions are kept by `TargetHost`; a client without one uses a cache for each server.

DTLS 1.3 still makes an ephemeral key exchange when it resumes, and DTLS 1.2 does not: whoever learns a ticket
key can read the DTLS 1.2 connections it covers. The keys are replaced once per lifetime.

## Transports

A connection runs over an `IDatagramTransport`: send and receive whole datagrams to and from one peer.
`UdpDatagramTransport` wraps a UDP socket; an ICE implementation, which demultiplexes DTLS from SRTP and
STUN on one socket, implements the interface to hand the connection its DTLS datagrams.

```csharp
// Connected to one address.
using UdpDatagramTransport transport = UdpDatagramTransport.Connect(new IPEndPoint(address, port));

// Bound but not connected: receives from any address, so the connection can follow a peer that moves.
using UdpDatagramTransport mobile = UdpDatagramTransport.Bind(new IPEndPoint(address, port));
```

## Connection IDs and moving peers

With connection IDs (RFC 9146 for DTLS 1.2, RFC 9147 section 9 for DTLS 1.3) every protected record
carries an identifier the receiver chose, so the receiver recognises its peer's records from any address.
`ConnectionIdLength` sets the length this side asks for: 0 by default, which offers the extension without
asking for an identifier but still gives the peer one when it asks; null leaves the extension out.

```csharp
options.ConnectionIdLength = 8;  // ask the peer to put an 8-byte identifier in every record it sends
```

`LocalConnectionId` and `RemoteConnectionId` show what was agreed. Over a transport that implements
`IMobileDatagramTransport`, such as a bound `UdpDatagramTransport`, the connection follows the peer to a
new address when a record arrives from there that carries this side's identifier, authenticates, and is
newer than every record before it (RFC 9146 section 6), and the address passes a return routability check
(RFC 9853). A replayed, forged or diverted datagram cannot redirect it.

`PeerAddressValidation` says how the address is checked:

| Value | What happens |
|---|---|
| `ReturnRoutabilityCheck` (default) | The old address is asked first, and a peer that still answers there stays. The new one is asked once the old one is silent, for three round trips, or says that the peer has left. |
| `BasicReturnRoutabilityCheck` | Only the new address is asked. The peer is followed sooner, and someone who relays its datagrams faster than they arrive by themselves can take its place. |
| `Application` | The peer is followed at once, for an application that validates addresses itself, as ICE does. |

A transport that changes networks on purpose and still hears the old one says so with
`LastReceivedOnFormerPath`, and the peer then follows without waiting.

DTLS 1.3 also changes identifiers during the connection: `IssueConnectionIdsAsync` gives the peer new
ones, to use at once or keep as spares; `RequestConnectionIdsAsync` asks the peer for spares and returns
how many came; and
`TryUseNextConnectionId` switches to the next spare, which RFC 9147 asks for on a new path so the two
paths cannot be linked by their identifier.

## Record size limits

`RecordSizeLimit` (RFC 8449) is the most plaintext this side takes in a protected record, 16384 bytes by
default. It is always advertised, and the peer's limit, `PeerRecordSizeLimit`, bounds
`MaximumApplicationDataSize`.

## Data

DTLS keeps datagram boundaries: each `SendAsync` arrives as one `ReceiveAsync`, whole, or not at all,
in any order. `MaximumApplicationDataSize` is the most one datagram carries. The connection reads the
transport in the background, so it answers the peer's retransmissions and alerts whether or not the
application reads; `ReceiveAsync` returns 0 once the peer has closed the connection.

`MaximumDatagramSize` is the path MTU less the IP and UDP headers, and can be set at any time. When the
transport reports that the path refuses a datagram as too large, the connection lowers it, and a handshake
flight goes out again in smaller fragments; one that keeps going unanswered is tried in smaller fragments too.
`MaximumApplicationDataSizeChanged` tells a protocol with its own packets, such as SCTP for WebRTC data
channels, that what fits one datagram has changed.

`ExportKeyingMaterial` is the RFC 5705 exporter, for protocols that derive their own keys from the
handshake.

## Dependency injection

`AddDtls` registers a `DtlsConnectionFactory`, which makes connections that log through the
application's `ILoggerFactory` and run on its `TimeProvider`. Options can be configured once by name:

```csharp
services.AddDtlsClient("webrtc", options =>
{
    options.ClientAuthenticationOptions = new SslClientAuthenticationOptions { ... };
    options.SrtpProtectionProfiles = [SrtpProtectionProfile.AeadAes128Gcm];
});

DtlsConnection connection = await factory.ConnectAsync(transport, "webrtc", cancellationToken);
```

`factory.Listen(endPoint, name)` makes a listener from server options configured with `AddDtlsServer`.

## Statistics and metrics

`DtlsConnection.Statistics` counts datagrams, dropped records, authentication failures, retransmissions
and application data per connection. The meter `Dtls.Core` (for `dotnet-counters` or OpenTelemetry's
`AddMeter("Dtls.Core")`) records `dtls.handshake.duration` by version, role and outcome, and counts
retransmissions and dropped records. Nothing secret is logged or measured.

## Versions

The version is negotiated: a client offers every version in `EnabledProtocols` (DTLS 1.2 and 1.3 by
default) in one ClientHello, and the server picks the highest both allow. `NegotiatedProtocol` says
which. A server that allows DTLS 1.3 marks a DTLS 1.2 handshake (RFC 9846 section 4.2.3), so a client that
also allows 1.3 detects an attacker who strips the 1.3 offer and fails rather than falling back.
Nothing retries with a lower version after a failure: that would undo the protection.

## Errors

A handshake that fails throws `AuthenticationException` with a `DtlsException` inside, as `SslStream`
does; `DtlsException.Alert` is the alert, and `IsRemote` says whether the peer sent it. A handshake that
does not finish within `HandshakeTimeout` throws `TimeoutException`. Once connected, a failure is a
`DtlsException`, which is an `IOException`.

## What it implements

| | |
| --- | --- |
| Versions | DTLS 1.2, DTLS 1.3 |
| DTLS 1.3 cipher suites | `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_CCM_SHA256` (`TLS_AES_128_CCM_8_SHA256` is left out: RFC 9147 section 4.5.3 forbids it without extra forgery safeguards) |
| DTLS 1.2 cipher suites | `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`, `..._AES_256_GCM_SHA384`, `..._CHACHA20_POLY1305_SHA256`, and the `ECDHE_RSA` equivalents; `TLS_ECDHE_ECDSA_WITH_AES_128_CCM` and `..._AES_256_CCM` (RFC 7251); `..._AES_128_CCM_8` and `..._AES_256_CCM_8` when named in `CipherSuites`, for CoAP (RFC 7252), with RFC 9147's limit of 128 failed records per key. AES-CCM runs where .NET provides `AesCcm`: Windows and Linux, not macOS |
| Session resumption | tickets, in DTLS 1.2 (RFC 5077) and DTLS 1.3 (RFC 9846) |
| Authentication | X.509 certificates, raw public keys (RFC 7250), pre-shared keys |
| Pre-shared keys | DTLS 1.3 with an ephemeral key exchange, or alone with `UsePreSharedKeyAlone`; DTLS 1.2 `TLS_ECDHE_PSK_WITH_` AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 and AES-128-CCM (RFC 8442, RFC 7905), and when named AES-128-CCM-8 and the `TLS_PSK_WITH_` suites with AES-GCM, AES-CCM, AES-CCM-8 and ChaCha20-Poly1305 (RFC 5487, RFC 6655) |
| Groups | X25519, P-256, P-384; in DTLS 1.3 also the post-quantum X25519MLKEM768 (RFC 10024) where .NET provides `MLKem`. A client names it and a server asks for it along with its cookie; `SendPostQuantumKeyShare` sends the 1216-byte share at once |
| Signatures | ECDSA with SHA-256 and SHA-384, RSA-PSS, RSA PKCS #1 (DTLS 1.2) |
| DTLS 1.3 | HelloRetryRequest with cookie, ACKs, KeyUpdate, client authentication after the handshake, record number encryption, NewConnectionId and RequestConnectionId |
| DTLS 1.2 | extended master secret (required by default), `renegotiation_info`, HelloVerifyRequest cookie |
| Both | `use_srtp`, ALPN, connection IDs and peer address updates, `record_size_limit`, the keying material exporter |
| Not implemented | 0-RTT, renegotiation (refused), DTLS 1.0, compression, Ed25519 (.NET has none) |

## Interoperability

The tests run handshakes, compare exported keys and exchange data with the platforms' own DTLS
implementations, in both roles where the peer has them:

| Peer | Versions | Dtls.Core as client | Dtls.Core as server | DTLS-SRTP |
| --- | --- | --- | --- | --- |
| Chrome, Edge, Firefox (WebRTC) | 1.3, 1.2 | yes | yes | yes, checked on the SRTP they send |
| wolfSSL 5.9 (Linux) | 1.3, 1.2, and either; connection IDs, pre-shared keys and resumption in both; the client's certificate after the handshake | yes | yes | yes |
| OpenSSL (Linux, macOS; as a client also Windows) | 1.2, and 1.3 from OpenSSL 4 on; pre-shared keys, raw public keys and resumption in both; the client's certificate after the handshake | yes | yes | yes |
| Schannel (Windows) | 1.2 | yes | yes | yes |
| Network.framework (macOS) | 1.2 | yes | yes | not in its API |
| LibreSSL (macOS) | 1.2 | | yes, with `RequireExtendedMasterSecret` off | yes |

Against a peer that speaks only DTLS 1.2, Dtls.Core's default settings negotiate 1.2. LibreSSL has no
extended master secret, which Dtls.Core requires by default.

## Samples

- [Echo](samples/Echo): a server for many clients and a client for it, which knows the server by its fingerprint.
- [SrtpKeys](samples/SrtpKeys): two WebRTC-style peers that authenticate each other by fingerprint and agree on SRTP
  keys.

## Protocol support

What is and is not implemented, the invariants the tests hold the implementation to, and how a
connection closes: [docs/protocol-support.md](docs/protocol-support.md).

## Building

See [CONTRIBUTING.md](CONTRIBUTING.md). What changed between versions is in [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE).
