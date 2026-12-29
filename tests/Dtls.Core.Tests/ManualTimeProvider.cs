namespace Dtls.Core.Tests;

// A clock that moves only when told.
internal sealed class ManualTimeProvider : TimeProvider
{
    private static readonly DateTimeOffset _start = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private long _ticks;

    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    public override long GetTimestamp() => _ticks;

    public override DateTimeOffset GetUtcNow() => _start + TimeSpan.FromTicks(_ticks);

    public void Advance(TimeSpan span) => _ticks += span.Ticks;
}
