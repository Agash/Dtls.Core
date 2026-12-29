namespace Dtls.Core.Handshake;

// One key a client offers (RFC 9846 section 4.3.11). The age is a ticket's, and 0 for a key from elsewhere.
internal readonly record struct PskIdentity(byte[] Identity, uint ObfuscatedTicketAge);
