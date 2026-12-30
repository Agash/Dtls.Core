using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Dtls.Core.Protocol;

// Validates the peer's certificate the way SslStream and QuicConnection do: build its chain under the
// options' policy for the peer's role, check the host name when there is one, and let the
// RemoteCertificateValidationCallback decide with the result; without a callback, any error fails.
// WebRTC peers, whose certificates are self-signed, pass a callback that checks the signalled
// fingerprint (DtlsFingerprint.CreateValidationCallback).
internal sealed class RemoteCertificateValidator(
    RemoteCertificateValidationCallback? callback,
    X509ChainPolicy? chainPolicy,
    X509RevocationMode revocationMode,
    string? targetHost,
    bool validatingServer,
    Func<PublicKey, bool>? keyCallback
)
{
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";
    private const string ClientAuthentication = "1.3.6.1.5.5.7.3.2";

    // Returns the peer's raw public key when it is accepted; throws otherwise. Nothing but the application can say whose
    // it is (RFC 7250 section 4.3).
    public PublicKey ValidateKey(IReadOnlyList<byte[]> chain)
    {
        if (chain is not [var encoded])
        {
            throw DtlsException.IllegalParameter("more than one raw public key");
        }

        PublicKey key;
        int read;
        try
        {
            key = PublicKey.CreateFromSubjectPublicKeyInfo(encoded, out read);
        }
        catch (CryptographicException error)
        {
            throw DtlsException.CorruptCertificate(
                $"its raw public key could not be read ({error.Message})"
            );
        }

        if (read != encoded.Length)
        {
            throw DtlsException.CorruptCertificate("data follows its raw public key");
        }

        return keyCallback?.Invoke(key) == true
            ? key
            : throw DtlsException.BadCertificate(
                "the remote public key validation callback refused it"
            );
    }

    // Returns the peer's certificate when it is accepted; throws otherwise.
    public X509Certificate2 Validate(object sender, IReadOnlyList<byte[]> chainDer)
    {
        X509Certificate2 certificate;
        try
        {
            certificate = X509CertificateLoader.LoadCertificate(chainDer[0]);
        }
        catch (CryptographicException error)
        {
            throw DtlsException.CorruptCertificate($"it could not be read ({error.Message})");
        }

        bool accepted = false;
        try
        {
            // RFC 9846 section 4.5.1.2, RFC 5246 section 7.4.2: it signs the handshake.
            if (
                certificate.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault() is { } usage
                && !usage.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature)
            )
            {
                throw DtlsException.BadCertificate("its key usage does not include signatures");
            }

            Decide(sender, certificate, chainDer);
            accepted = true;
            return certificate;
        }
        finally
        {
            if (!accepted)
            {
                certificate.Dispose();
            }
        }
    }

    private static SslPolicyErrors Build(
        X509Chain chain,
        X509Certificate2 certificate,
        IReadOnlyList<byte[]> chainDer,
        List<X509Certificate2> intermediates
    )
    {
        try
        {
            foreach (byte[] encoded in chainDer.Skip(1))
            {
                intermediates.Add(X509CertificateLoader.LoadCertificate(encoded));
            }

            chain.ChainPolicy.ExtraStore.AddRange(intermediates.ToArray());

            return chain.Build(certificate)
                ? SslPolicyErrors.None
                : SslPolicyErrors.RemoteCertificateChainErrors;
        }
        catch (CryptographicException error)
        {
            throw DtlsException.CorruptCertificate(
                $"its chain could not be read ({error.Message})"
            );
        }
    }

    // Throws unless the certificate is accepted. What the application's callback throws reaches the caller as it is.
    private void Decide(object sender, X509Certificate2 certificate, IReadOnlyList<byte[]> chainDer)
    {
        using X509Chain chain = new();
        chain.ChainPolicy = Policy();
        List<X509Certificate2> intermediates = [];
        try
        {
            SslPolicyErrors errors = Build(chain, certificate, chainDer, intermediates);
            if (!string.IsNullOrEmpty(targetHost) && !certificate.MatchesHostname(targetHost))
            {
                errors |= SslPolicyErrors.RemoteCertificateNameMismatch;
            }

            if (callback is null)
            {
                if (errors != SslPolicyErrors.None)
                {
                    throw DtlsException.BadCertificate($"its validation failed ({errors})");
                }
            }
            else if (!callback(sender, certificate, chain, errors))
            {
                throw DtlsException.BadCertificate(
                    "the remote certificate validation callback refused it"
                );
            }
        }
        finally
        {
            foreach (X509ChainElement element in chain.ChainElements)
            {
                if (!ReferenceEquals(element.Certificate, certificate))
                {
                    element.Certificate.Dispose();
                }
            }

            foreach (X509Certificate2 intermediate in intermediates)
            {
                intermediate.Dispose();
            }
        }
    }

    private X509ChainPolicy Policy()
    {
        X509ChainPolicy policy = chainPolicy?.Clone()
            ?? new X509ChainPolicy
            {
                RevocationMode = revocationMode,
                RevocationFlag = X509RevocationFlag.ExcludeRoot,
            };
        if (policy.ApplicationPolicy.Count == 0)
        {
            _ = policy.ApplicationPolicy.Add(
                new Oid(validatingServer ? ServerAuthentication : ClientAuthentication)
            );
        }

        return policy;
    }
}
