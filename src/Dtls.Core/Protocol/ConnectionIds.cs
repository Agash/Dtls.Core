using System.Globalization;
using Dtls.Core.Handshake;
using Dtls.Core.Wire;

namespace Dtls.Core.Protocol;

// The connection IDs of both directions (RFC 9146), and in DTLS 1.3 their management after the handshake (RFC 9147
// section 9): NewConnectionId gives the peer IDs for the records it sends, to use at once or keep as spares, and
// RequestConnectionId asks the peer for spares. An endpoint should use a new ID on a new path, so this side keeps the
// peer's spares to switch to.
internal sealed class ConnectionIds(HandshakeContext context, Func<int, byte[]> create)
{
    // The peer's spares kept, and the most given at once; extras are discarded, which RFC 9147 section 9 allows.
    public const int MaximumSpares = 8;

    // What this side gives out over a connection; requests beyond it are answered with fewer, down to none, as RFC
    // 9147 section 9 allows.
    private const int MaximumIssued = 64;

    // The requests answered before more are excessive and close the connection.
    private const int MaximumRequests = 128;

    private const byte UseImmediately = 0;
    private const byte UseAsSpare = 1;

    private readonly Queue<byte[]> _spares = new();
    private bool _requestOutstanding;
    private int _issued;
    private int _requests;
    private byte[] _remote = [];

    // The ID this side asks the peer to put in its records: null when the extension is not used, empty when used
    // without asking for one. It is made when it is first needed, which is after a client has proven its address.
    public byte[]? Offered =>
        field ??= context.Settings.ConnectionIdLength is { } length ? create(length) : null;

    public bool AreAgreed { get; private set; }

    // Whether both sides run the return routability check (RFC 9853 section 3).
    public bool ChecksReturnRoutability { get; set; }

    // The ID the peer's records carry, empty for none.
    public ReadOnlyMemory<byte> Local { get; private set; }

    // The ID this side's records carry, empty for none.
    public ReadOnlyMemory<byte> Remote => _remote;

    public int Spares => _spares.Count;

    // How many spares the peer's answer to the last request brought; null until it comes.
    public int? Requested { get; private set; }

    // Both sides use the extension: the peer's records carry the ID offered, this side's the one the peer chose.
    public void Agree(byte[] remote)
    {
        AreAgreed = true;
        // ! IDs are agreed only after this side offered one.
        byte[] local = Offered!;
        Local = local;
        context.Reader.UseConnectionId(local);
        Use(remote);
    }

    // Gives the peer more IDs: spares, or one to use at once and the rest spares.
    public void Issue(int count, bool immediately)
    {
        RequireManagement();
        if (Local.Length == 0)
        {
            throw new InvalidOperationException(
                "This side receives no connection ID, so it has none to give (RFC 9147 section 9)."
            );
        }

        ArgumentOutOfRangeException.ThrowIfLessThan(count, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, MaximumSpares);
        Send(count, immediately);
    }

    // Asks the peer for spares; one request at a time.
    public void Request(int count)
    {
        RequireManagement();
        if (Remote.Length == 0)
        {
            throw new InvalidOperationException(
                "This side sends no connection ID, so it may not ask for more (RFC 9147 section 9)."
            );
        }

        ArgumentOutOfRangeException.ThrowIfLessThan(count, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, byte.MaxValue);
        if (_requestOutstanding)
        {
            throw new InvalidOperationException(
                "A request for connection IDs is still unanswered (RFC 9147 section 9)."
            );
        }

        _requestOutstanding = true;
        Requested = null;
        context.Flights.Queue(HandshakeType.RequestConnectionId, writer =>
            writer.WriteUInt8((byte)count)
        );
    }

    // Switches this side's records to the peer's next spare, as on a new path.
    public bool TryUseNext()
    {
        if (TakeSpare() is not { } next)
        {
            return false;
        }

        Use(next);
        return true;
    }

    public byte[]? TakeSpare() => _spares.TryDequeue(out byte[]? spare) ? spare : null;

    // The ID this side's records carry from here on.
    public void Use(byte[] connectionId)
    {
        _remote = connectionId;
        context.Writer.UseConnectionId(connectionId);
    }

    // Puts another of the peer's IDs in the records written next, until this is called without one.
    public void WriteWith(byte[]? connectionId) =>
        context.Writer.UseConnectionId(connectionId ?? _remote);

    public void ReceiveNew(byte[] body)
    {
        // Only a side that receives a non-empty ID may give more of them out.
        if (Remote.Length == 0)
        {
            throw DtlsException.Unexpected("NewConnectionId without a connection ID agreed");
        }

        WireReader reader = new(body);
        WireReader list = new(reader.ReadVector16());
        byte usage = reader.ReadUInt8();
        reader.ExpectEnd();
        List<byte[]> ids = [];
        while (!list.IsEmpty)
        {
            ids.Add(list.ReadVector8().ToArray());
        }

        if (usage > UseAsSpare || (usage == UseImmediately && ids.Count == 0))
        {
            throw DtlsException.IllegalParameter("a NewConnectionId");
        }

        if (usage == UseImmediately)
        {
            Use(ids[0]);
            ids.RemoveAt(0);
        }

        int before = _spares.Count;
        foreach (byte[] id in ids.Take(MaximumSpares - before))
        {
            _spares.Enqueue(id);
        }

        if (_requestOutstanding)
        {
            _requestOutstanding = false;
            Requested = _spares.Count - before;
        }
    }

    public void ReceiveRequest(byte[] body)
    {
        // Only a side that sends a non-empty ID may ask for more.
        if (Local.Length == 0)
        {
            throw DtlsException.Unexpected("RequestConnectionId without a connection ID agreed");
        }

        if (body is not [var count])
        {
            throw DtlsException.Decode("a RequestConnectionId");
        }

        if (++_requests > MaximumRequests)
        {
            throw new DtlsException(
                DtlsAlert.TooManyCidsRequested,
                isRemote: false,
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"The peer asked for connection IDs {_requests} times."
                )
            );
        }

        // Always answered, with fewer or none when the request is excessive, which fulfils it and lets the peer ask
        // again.
        Send(
            Math.Min(Math.Min((int)count, MaximumSpares), Math.Max(MaximumIssued - _issued, 0)),
            immediately: false
        );
    }

    private void Send(int count, bool immediately)
    {
        _issued += count;
        context.Flights.Queue(HandshakeType.NewConnectionId, writer =>
        {
            WireWriter.Vector list = writer.BeginVector16();
            for (int i = 0; i < count; i++)
            {
                byte[] id = create(Local.Length);
                context.Reader.AcceptConnectionId(id);
                writer.WriteVector8(id);
            }

            list.End();
            writer.WriteUInt8(immediately ? UseImmediately : UseAsSpare);
        });
    }

    private void RequireManagement()
    {
        if (!context.Negotiated.Is13 || !AreAgreed)
        {
            throw new InvalidOperationException(
                "Connection IDs are managed only on a connected DTLS 1.3 association that agreed on them."
            );
        }
    }
}
