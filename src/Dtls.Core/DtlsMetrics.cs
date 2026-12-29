using System.Diagnostics.Metrics;
using Dtls.Core.Protocol;

namespace Dtls.Core;

// The library's instruments, on a meter named "Dtls.Core" as System.Net names its own: listen with
// MeterListener, dotnet-counters or OpenTelemetry's AddMeter("Dtls.Core"). Nothing secret is recorded.
internal static class DtlsMetrics
{
    public const string MeterName = "Dtls.Core";

    private static readonly Meter s_meter = new(MeterName);

    private static Histogram<double> HandshakeDuration { get; } =
        s_meter.CreateHistogram<double>(
            "dtls.handshake.duration",
            "s",
            "How long DTLS handshakes took, by version, role and outcome."
        );

    public static Counter<long> Retransmissions { get; } =
        s_meter.CreateCounter<long>(
            "dtls.retransmissions",
            "{flight}",
            "Handshake flights sent again."
        );

    public static Counter<long> RecordsDropped { get; } =
        s_meter.CreateCounter<long>(
            "dtls.records.dropped",
            "{record}",
            "Records dropped: malformed, replayed, from an unknown epoch or not authentic."
        );

    public static Counter<long> ApplicationRecordsDropped { get; } =
        s_meter.CreateCounter<long>(
            "dtls.application_records.dropped",
            "{record}",
            "Application data dropped because a receive queue was full."
        );

    public static void RecordHandshake(
        TimeSpan duration,
        DtlsProtocols version,
        DtlsRole role,
        string outcome
    ) =>
        HandshakeDuration.Record(
            duration.TotalSeconds,
            new KeyValuePair<string, object?>(
                "dtls.protocol.version",
                version switch
                {
                    DtlsProtocols.Dtls13 => "1.3",
                    DtlsProtocols.Dtls12 => "1.2",
                    _ => null,
                }
            ),
            new KeyValuePair<string, object?>(
                "dtls.role",
                role == DtlsRole.Client ? "client" : "server"
            ),
            new KeyValuePair<string, object?>("dtls.handshake.outcome", outcome)
        );
}
