namespace Dtls.Core.Protocol;

// What a HelloRetryRequest's cookie brings back: the first ClientHello's hash, which the transcript needs, and the
// group the server asked a key share for, or none.
internal readonly record struct RetryCookie(byte[] FirstHelloHash, DtlsNamedGroup Group);
