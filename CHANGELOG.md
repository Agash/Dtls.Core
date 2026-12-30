# Changelog

## Unreleased

The public API has grown and nothing in it was renamed or removed. Four things behave differently:

- Clients offer X25519 first.
- A certificate whose key usage does not allow signatures is refused.
- `RequestConnectionIdsAsync` completes when the peer has answered, with the number of spare IDs that came, and needs the
  peer to be reading. It used to complete once the request was sent.
- A peer that moves is followed after its old address has been silent for three round trips. Set
  `PeerAddressValidation` to `BasicReturnRoutabilityCheck` for the check of the new address alone.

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
- The return routability check is the one of RFC 9853, enhanced or basic. Lost challenges are sent again, and a new
  address gets a spare connection ID.
- `IDatagramTransport.LastReceivedOnFormerPath`, for a transport that changes networks on purpose.
- `MaximumApplicationDataSizeChanged` says when the size that fits one datagram changes.

### Changed

- A flight that keeps going unanswered goes out again in smaller fragments, for paths that drop large datagrams without
  a word.
- Only the fragments the peer has not acknowledged are sent again in DTLS 1.3, and each datagram is acknowledged once.
- The specifications followed are the current ones, RFC 9846 in place of RFC 8446.

### Fixed

- A peer was followed to wherever the answer of a return routability check came from, so someone who copied the answer
  and delivered it faster could take the peer's place. Only the address that was asked counts.
- Data sent the moment a connection was made could overtake the end of the handshake, and the peer dropped it. Datagrams
  now go out in their order.
- A forged plaintext ACK could make a DTLS 1.3 connection believe that its encrypted messages had arrived.
- A made-up cookie ended the server's handshake.
- A `CryptographicException` from the application's certificate validation callback was reported as an unreadable chain,
  and any exception from it left the peer's certificate undisposed.
- A client that shares no version or cipher suite with the server waited for its time limit. It is now told at once.
- A datagram the network refused as too large ended the connection.
- Genuine fragments of a message were dropped along with forged ones.
- A ServerHello of DTLS 1.3 repeated the client's session ID, which RFC 9147 section 5 forbids.
