# Changelog

## Unreleased

The public API has grown and nothing in it was renamed or removed. Two defaults changed: clients now offer X25519 first,
and a certificate whose key usage does not allow signatures is refused.

### Added

- `DtlsListener` accepts connections from many clients on one UDP socket. A client is told apart by its address, or by
  its connection ID when it moves, and nothing is started for one that has not shown that it receives at its address.
  `DtlsConnectionFactory.Listen` makes one from named options, and `DtlsConnection.RemoteEndPoint` is the client's
  address.
- Pre-shared keys in both versions, with `PreSharedKeys` on the client and `PreSharedKeySelector` on the server.
- Session resumption with tickets in both versions, with `DtlsSessionCache` and `DtlsSessionTickets`.
- Raw public keys (RFC 7250), with `AuthenticationKey` and `RemotePublicKeyValidationCallback`.
- `RequestClientCertificateAsync` asks a DTLS 1.3 client for its certificate during the connection.
- X25519, and the post-quantum X25519MLKEM768 where .NET provides ML-KEM.
- `MaximumApplicationDataSizeChanged` says when the size that fits one datagram changes.

### Changed

- A flight that keeps going unanswered goes out again in smaller fragments, for paths that drop large datagrams without
  a word.
- Only the fragments the peer has not acknowledged are sent again in DTLS 1.3, and each datagram is acknowledged once.
- The specifications followed are the current ones, RFC 9846 in place of RFC 8446.

### Fixed

- Data sent the moment a connection was made could overtake the end of the handshake, and the peer dropped it. Datagrams
  now go out in their order.
- A forged plaintext ACK could make a DTLS 1.3 connection believe that its encrypted messages had arrived.
- A made-up cookie ended the server's handshake.
- A client that shares no version or cipher suite with the server waited for its time limit. It is now told at once.
- A datagram the network refused as too large ended the connection.
- Genuine fragments of a message were dropped along with forged ones.
- A ServerHello of DTLS 1.3 repeated the client's session ID, which RFC 9147 section 5 forbids.
