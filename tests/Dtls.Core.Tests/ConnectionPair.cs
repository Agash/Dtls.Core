namespace Dtls.Core.Tests;

// A client and a server connected to each other, with the certificates they authenticated with.
internal sealed class ConnectionPair(
    DtlsConnection client,
    DtlsConnection server,
    CertificatePair certificates
) : IAsyncDisposable
{
    public DtlsConnection Client => client;

    public DtlsConnection Server => server;

    public CertificatePair Certificates => certificates;

    public async ValueTask DisposeAsync()
    {
        await client.DisposeAsync();
        await server.DisposeAsync();
        certificates.Dispose();
    }
}
