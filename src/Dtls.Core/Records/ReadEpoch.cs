namespace Dtls.Core.Records;

// One epoch's records as they arrive: its keys, which record numbers have been seen, and how many records failed to
// authenticate. Epoch 0 has no keys, a DTLS 1.2 epoch a RecordCipher and a DTLS 1.3 epoch a RecordCipher13.
internal sealed class ReadEpoch(ushort epoch, RecordCipher? cipher, RecordCipher13? cipher13)
    : IDisposable
{
    private ReplayWindow _window;

    public ushort Epoch { get; } = epoch;

    public RecordCipher? Cipher { get; } = cipher;

    public RecordCipher13? Cipher13 { get; } = cipher13;

    public ulong NextExpected => _window.NextExpected;

    public long AuthenticationFailures { get; private set; }

    // How many records may fail to authenticate under these keys (RFC 9147 section 4.5.3).
    public long IntegrityLimit { get; } =
        cipher?.IntegrityLimit ?? cipher13?.IntegrityLimit ?? long.MaxValue;

    public bool IsFresh(ulong sequence) => _window.IsFresh(sequence);

    // Only a record that authenticated moves the window, so a forged sequence number cannot make genuine records
    // look old.
    public void MarkSeen(ulong sequence) => _window.MarkSeen(sequence);

    public void CountFailure() => AuthenticationFailures++;

    public void Dispose()
    {
        Cipher?.Dispose();
        Cipher13?.Dispose();
    }
}
