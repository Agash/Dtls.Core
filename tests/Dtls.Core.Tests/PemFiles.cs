using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Dtls.Core.Tests;

// A certificate and its key as PEM files for a peer program.
internal sealed class PemFiles : IDisposable
{
    private PemFiles() { }

    public string Certificate { get; } = Path.GetTempFileName();

    public string PublicKey { get; } = Path.GetTempFileName();

    public string Key { get; } = Path.GetTempFileName();

    public static async Task<PemFiles> WriteAsync(
        X509Certificate2 certificate,
        CancellationToken cancellationToken
    )
    {
        PemFiles files = new();
        await File.WriteAllTextAsync(
            files.Certificate,
            certificate.ExportCertificatePem(),
            cancellationToken
        );
        using AsymmetricAlgorithm? key = (AsymmetricAlgorithm?)certificate.GetECDsaPrivateKey()
            ?? certificate.GetRSAPrivateKey();
        Assert.IsNotNull(key);
        await File.WriteAllTextAsync(files.Key, key.ExportPkcs8PrivateKeyPem(), cancellationToken);
        await File.WriteAllTextAsync(
            files.PublicKey,
            key.ExportSubjectPublicKeyInfoPem(),
            cancellationToken
        );
        return files;
    }

    public void Dispose()
    {
        File.Delete(Certificate);
        File.Delete(PublicKey);
        File.Delete(Key);
    }
}
