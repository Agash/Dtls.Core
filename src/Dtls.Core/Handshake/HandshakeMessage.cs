namespace Dtls.Core.Handshake;

// A complete handshake message, reassembled.
internal readonly record struct HandshakeMessage(
    HandshakeType Type,
    ushort MessageSeq,
    byte[] Body
);
