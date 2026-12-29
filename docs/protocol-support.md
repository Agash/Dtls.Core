# Protocol support and invariants

## Supported

| Area | DTLS 1.3 (RFC 9147) | DTLS 1.2 (RFC 6347) |
| --- | --- | --- |
| Key exchange | X25519MLKEM768 (RFC 10024) where the platform has ML-KEM; ECDHE on X25519, P-256, P-384 | ECDHE on X25519, P-256, P-384 |
| Cipher suites | AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305, AES-128-CCM | ECDHE-ECDSA/RSA with AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305; ECDHE-ECDSA with AES-CCM, and AES-CCM-8 when named; ECDHE-PSK with AES-GCM, ChaCha20-Poly1305 and AES-128-CCM, and when named AES-128-CCM-8 and plain PSK |
| Authentication | X.509 certificates and raw public keys (RFC 7250), both sides; ECDSA (curve-bound), RSA-PSS; external pre-shared keys with ECDHE, or alone when both sides ask for it | X.509 certificates and raw public keys (RFC 7250), both sides; ECDSA, RSA-PSS, RSA PKCS #1; pre-shared keys (RFC 4279), whose identity hint is ignored and never sent |
| Session resumption | Tickets (RFC 9846 section 4.7.1), one after each handshake, with ECDHE | Tickets (RFC 5077), only for sessions with the extended master secret |
| Address validation | Stateless HelloRetryRequest cookie | Stateless HelloVerifyRequest cookie |
| Reliability | Flight retransmission with ACKs; fragmentation to the path MTU | Flight retransmission; fragmentation to the path MTU |
| Path MTU | Lowered when the transport refuses a datagram as too large; flights that stay unanswered are tried in smaller fragments (RFC 9147 section 4.4) | The same |
| After the handshake | KeyUpdate (both ways), NewConnectionId and RequestConnectionId, NewSessionTicket, client authentication (RFC 9846 section 4.7.2) when the client allows it | No renegotiation (refused with no_renegotiation) |
| Extensions | use_srtp, ALPN, supported_groups, signature_algorithms, client_certificate_type, server_certificate_type, post_handshake_auth, cookie, connection_id, rrc, record_size_limit | use_srtp, ALPN, extended master secret, renegotiation_info, client_certificate_type, server_certificate_type, connection_id, rrc, record_size_limit |
| Connection IDs | In the unified header (RFC 9147 section 9); changed during the connection | `tls12_cid` records (RFC 9146) |
| Moving peers | Followed to a new address once a return routability check (RFC 9853, enhanced or basic) shows it answers, or at once when the application validates addresses | The same (RFC 9146 section 6) |
| Keys out | RFC 9846 exporter; DTLS-SRTP keying material | RFC 5705 exporter; DTLS-SRTP keying material |

## Not supported, deliberately

- **0-RTT (early data).** DTLS makes replay of early data easy; it is not offered or accepted.
- **DTLS 1.0**: deprecated by RFC 8996.
- **Renegotiation and compression**: never negotiated.
- **Ed25519 signatures**: `System.Security.Cryptography` has none, and the library brings no cryptography of its own.
  A peer whose only certificate is an Ed25519 one is refused.

## Invariants

These hold for every datagram, whatever it contains, and the tests check them (`AdversarialTests`
feeds thousands of random and mutated datagrams during and after handshakes):

- **An unauthenticated datagram cannot end a connection.** Records that fail to parse, authenticate or
  belong to a readable epoch are dropped and counted. Unprotected handshake messages that are
  malformed, out of place or contradict what came before are dropped and the handshake waits for the
  genuine retransmission; only a well-formed negotiation that fails (no shared version, suite, group,
  profile, application protocol or pre-shared key, or a refused certificate) ends it. A handshake that then runs out
  of time reports the last message it refused. A server that exchanges cookies answers such a
  ClientHello with the alert and goes on waiting until a client has proven its address, because the
  ClientHello may come from a forged one.
- **Replay protection moves only on authenticated records.** The window of an epoch advances after a
  record authenticates, never on unprotected ones, so a forged sequence number cannot make genuine
  records look old.
- **Nothing a peer declares is allocated before it is checked.** Record lengths are checked against
  the bytes present, handshake message lengths against `MaximumHandshakeMessageSize` before any buffer
  exists, and at most 8 messages are reassembled at once.
- **Fragments may overlap but not disagree.** A contradicting fragment in an authenticated record is an
  illegal_parameter; in unprotected ones either may be forged, so up to four versions are kept and the oldest to
  complete is used.
- **Epochs and sequence numbers never wrap.** A 48-bit record sequence number, a 16-bit message_seq or
  an epoch that would wrap ends the connection with a DtlsException. Dtls.Core counts epochs in 16 bits,
  which allows 65,532 DTLS 1.3 key updates.
- **DTLS 1.3 post-handshake messages come under the application keys.** Once connected, epoch 2
  carries only retransmissions of the handshake.
- **DTLS 1.3 keys have a forgery budget.** Past 2^36 records failing to authenticate under one key
  (RFC 9147 section 4.5.3), the connection ends.
- **Secrets live as long as they are used.** Handshake traffic secrets are zeroed once both Finished
  messages are done; everything else when the connection is disposed.
- **A server keeps no state before the cookie.** Both versions answer a ClientHello without a valid
  cookie from what it carries alone. A `DtlsListener` keeps the parts of ClientHellos that take several datagrams
  for at most 64 clients, and the oldest makes room. Its cookies are good for one address, under a key that is
  replaced every two minutes.
- **A client that starts over ends its old connection only when the new handshake has completed** (RFC 9147
  section 5.11). A connection whose client sends connection IDs does not depend on the address and stays.
- **Only an authenticated, newer record moves a connection.** The peer's address is updated only for a
  record that carries this side's connection ID, authenticates, and is newer than every record before it;
  a replayed record is dropped by the replay window first. A new address is then checked: an answer counts only from
  the address that was asked, one from the old address ends the check wherever it arrives from, and an address that has
  not answered is sent at most three times what came from it. Without agreed connection IDs, a record that
  carries one is dropped.
- **Connection IDs are rationed.** At most 8 spare IDs from the peer are kept; at most 64 are issued over
  a connection, and a request beyond that is answered with fewer, down to none (RFC 9147 section 9).
  More than 128 requests end the connection with too_many_cids_requested.
- **Records respect the peer's limit.** No protected record carries more plaintext than the peer's
  record_size_limit; a limit below 64 bytes is an illegal_parameter.
- **Accepting raw public keys accepts nothing else.** With a callback for raw keys, a certificate is refused
  unless the options say how to validate one. A certificate whose key usage leaves out digitalSignature is refused
  before the application sees it.
- **A certificate counts only with its proof.** After the handshake as in it, the peer's certificate appears on the
  connection once its CertificateVerify and Finished have verified. A certificate request the client did not allow,
  and an answer nobody asked for, end the connection.
- **A pre-shared key is proven before it is used.** A DTLS 1.3 server checks the binder of the one key it
  chose, after the client has proven its address when cookies are exchanged, and looks at no more than 8
  identities. A DTLS 1.2 handshake with another key fails to authenticate the client's Finished and times out.
- **A resumed session is no weaker than its first handshake.** Tickets are sealed with AES-256-GCM under keys
  that stay in memory and are replaced once per lifetime. The peer's certificate is validated again, a server
  that requires a client certificate takes no ticket without one, and resuming does not extend the lifetime,
  which is at most 7 days. A client uses each session once, except a DTLS 1.2 one the server resumed without
  giving a new ticket.

## Closing

- `CloseAsync` sends close_notify and stops the connection; it does not wait for the peer's.
  `DisposeAsync` does the same if the connection is still open, then releases it.
- After the peer's close_notify, `ReceiveAsync` returns what was already queued, then 0; `SendAsync`
  throws a `DtlsException` whose `IsRemote` is true.
- A lost close_notify is not retransmitted (DTLS has no reliable close): the peer notices through its
  own timeouts.
- After a failure, both throw the failure.
