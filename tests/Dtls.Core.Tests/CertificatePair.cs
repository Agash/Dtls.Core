using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace Dtls.Core.Tests;

// A client's and a server's certificate, and options with which each side accepts only the other's, as WebRTC peers do
// with the fingerprints they signaled.
internal sealed class CertificatePair(DtlsKeyType keyType = DtlsKeyType.EcdsaP256) : IDisposable
{
    private static readonly SrtpProtectionProfile[] _profiles =
    [
        SrtpProtectionProfile.AeadAes128Gcm,
        SrtpProtectionProfile.Aes128CmHmacSha180,
    ];

    public X509Certificate2 Client { get; } = DtlsCertificates.CreateSelfSigned(keyType);

    public X509Certificate2 Server { get; } = DtlsCertificates.CreateSelfSigned(keyType);

    public DtlsClientConnectionOptions ClientOptions() =>
        new()
        {
            ClientAuthenticationOptions = new SslClientAuthenticationOptions
            {
                ClientCertificates = [Client],
                RemoteCertificateValidationCallback = Only(Server),
            },
            SrtpProtectionProfiles = _profiles,
        };

    public DtlsServerConnectionOptions ServerOptions() =>
        new()
        {
            ServerAuthenticationOptions = new SslServerAuthenticationOptions
            {
                ServerCertificate = Server,
                ClientCertificateRequired = true,
                RemoteCertificateValidationCallback = Only(Client),
            },
            SrtpProtectionProfiles = _profiles,
        };

    public void Dispose()
    {
        Client.Dispose();
        Server.Dispose();
    }

    private static RemoteCertificateValidationCallback Only(X509Certificate2 certificate) =>
        DtlsFingerprint.Compute(certificate).CreateValidationCallback();
}
