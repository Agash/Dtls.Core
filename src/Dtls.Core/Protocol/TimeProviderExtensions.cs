namespace Dtls.Core.Protocol;

internal static class TimeProviderExtensions
{
    // The timestamp a span from now.
    public static long TimestampAfter(this TimeProvider time, TimeSpan span) =>
        time.GetTimestamp() + (long)(span.TotalSeconds * time.TimestampFrequency);
}
