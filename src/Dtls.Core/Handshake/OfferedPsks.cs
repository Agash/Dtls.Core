using System.Collections.Immutable;
using Dtls.Core.Wire;

namespace Dtls.Core.Handshake;

// pre_shared_key in a ClientHello (RFC 9846 section 4.3.11): the keys offered by name, and for each a binder that proves
// the client holds it. The binders cover the ClientHello up to themselves, so they are its last bytes and are filled in
// once the rest is encoded.
internal sealed record OfferedPsks(
    ImmutableArray<PskIdentity> Identities,
    ImmutableArray<byte[]> Binders
)
{
    // The bytes the binders take at the end of the ClientHello.
    public int BindersLength => 2 + Binders.Sum(static binder => 1 + binder.Length);

    // Reads the extension of a ClientHello; null when it has none.
    public static OfferedPsks? From(Extensions extensions)
    {
        if (!extensions.TryGet(ExtensionType.PreSharedKey, out ReadOnlySpan<byte> data))
        {
            return null;
        }

        if (extensions.Types.Last() != ExtensionType.PreSharedKey)
        {
            throw DtlsException.IllegalParameter("pre_shared_key is not the last extension");
        }

        WireReader reader = new(data);
        WireReader identities = new(reader.ReadVector16());
        WireReader binders = new(reader.ReadVector16());
        reader.ExpectEnd();
        ImmutableArray<PskIdentity>.Builder names = ImmutableArray.CreateBuilder<PskIdentity>();
        while (!identities.IsEmpty)
        {
            byte[] identity = identities.ReadVector16().ToArray();
            names.Add(new PskIdentity(identity, identities.ReadUInt32()));
        }

        ImmutableArray<byte[]>.Builder proofs = ImmutableArray.CreateBuilder<byte[]>();
        while (!binders.IsEmpty)
        {
            proofs.Add(binders.ReadVector8().ToArray());
        }

        return names.Count > 0 && names.Count == proofs.Count
            ? new OfferedPsks(names.ToImmutable(), proofs.ToImmutable())
            : throw DtlsException.IllegalParameter(
                "the pre-shared keys and their binders do not match"
            );
    }

    public byte[] ToArray()
    {
        WireWriter writer = new(256);
        WireWriter.Vector identities = writer.BeginVector16();
        foreach (PskIdentity identity in Identities)
        {
            writer.WriteVector16(identity.Identity);
            writer.WriteUInt32(identity.ObfuscatedTicketAge);
        }

        identities.End();
        WriteBinders(writer);
        return writer.ToArray();
    }

    public void WriteBinders(WireWriter writer)
    {
        WireWriter.Vector binders = writer.BeginVector16();
        foreach (byte[] binder in Binders)
        {
            writer.WriteVector8(binder);
        }

        binders.End();
    }
}
