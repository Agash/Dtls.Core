namespace Dtls.Core.Protocol;

// Lower limits than the AEAD's own on what one key does (RFC 9147 section 4.5.3): the records it protects, and the
// records that may fail to authenticate under it.
internal sealed record KeyUsageLimits(ulong Records, long Failures);
