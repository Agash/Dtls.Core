using Dtls.Core.Wire;

namespace Dtls.Core.Handshake;

// A ticket with which the client can resume the session. The DTLS 1.2 message (RFC 5077 section 3.3) has only the
// lifetime and the ticket, which is empty when the server has none after all.
internal sealed record NewSessionTicket(
    uint LifetimeSeconds,
    uint AgeAdd,
    byte[] Nonce,
    byte[] Ticket
)
{
    public static NewSessionTicket Decode12(ReadOnlySpan<byte> body)
    {
        WireReader reader = new(body);
        uint lifetime = reader.ReadUInt32();
        byte[] ticket = reader.ReadVector16().ToArray();
        reader.ExpectEnd();
        return new NewSessionTicket(lifetime, 0, [], ticket);
    }

    // RFC 9846 section 4.7.1. No extension matters here: the one there is allows early data.
    public static NewSessionTicket Decode13(ReadOnlySpan<byte> body)
    {
        WireReader reader = new(body);
        uint lifetime = reader.ReadUInt32();
        uint ageAdd = reader.ReadUInt32();
        byte[] nonce = reader.ReadVector8().ToArray();
        byte[] ticket = reader.ReadVector16().ToArray();
        _ = Extensions.Decode(ref reader);
        reader.ExpectEnd();
        return ticket.Length > 0
            ? new NewSessionTicket(lifetime, ageAdd, nonce, ticket)
            : throw DtlsException.Decode("an empty ticket");
    }

    public void Encode12(WireWriter writer)
    {
        writer.WriteUInt32(LifetimeSeconds);
        writer.WriteVector16(Ticket);
    }

    public void Encode13(WireWriter writer)
    {
        writer.WriteUInt32(LifetimeSeconds);
        writer.WriteUInt32(AgeAdd);
        writer.WriteVector8(Nonce);
        writer.WriteVector16(Ticket);
        new Extensions().Encode(writer);
    }
}
