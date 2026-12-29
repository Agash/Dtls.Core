namespace Dtls.Core.Protocol;

// Where a handshake is, to go back to when a message turns out unusable.
internal readonly record struct HandshakePosition(HandshakeStep Step, int TranscriptLength);
