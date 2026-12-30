using System.Diagnostics.CodeAnalysis;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Dtls.Core.Protocol;

namespace Dtls.Core.Tests;

[TestClass]
public sealed class RemoteCertificateValidatorTests
{
    [TestMethod]
    public void Validate_CallbackThrows_ItsExceptionArrivesAndTheCertificateIsDisposed()
    {
        using X509Certificate2 peer = DtlsCertificates.CreateSelfSigned();
        X509Certificate? seen = null;
        RemoteCertificateValidator validator = Validator(
            (_, certificate, _, _) =>
            {
                seen = certificate;
                throw new CryptographicException("the pin store is locked");
            }
        );

        CryptographicException error = Assert.ThrowsExactly<CryptographicException>(() =>
            validator.Validate(this, [peer.RawData])
        );

        Assert.AreEqual("the pin store is locked", error.Message);
        Assert.IsNotNull(seen);
        Assert.AreEqual(0, seen.Handle);
    }

    [TestMethod]
    [SuppressMessage(
        "Security",
        "CA5359:Do Not Disable Certificate Validation",
        Justification = "What the callback decides is not what the test is about."
    )]
    public void Validate_IntermediateCannotBeRead_IsACorruptCertificate()
    {
        using X509Certificate2 peer = DtlsCertificates.CreateSelfSigned();
        RemoteCertificateValidator validator = Validator(static (_, _, _, _) => true);

        DtlsException error = Assert.ThrowsExactly<DtlsException>(() =>
            validator.Validate(this, [peer.RawData, [1, 2, 3]])
        );

        Assert.AreEqual(DtlsAlert.BadCertificate, error.Alert);
    }

    [TestMethod]
    [SuppressMessage(
        "Security",
        "CA5359:Do Not Disable Certificate Validation",
        Justification = "What the callback decides is not what the test is about."
    )]
    public void Validate_PolicyWithIntermediates_LeavesTheApplicationsOwnAlone()
    {
        using X509Certificate2 peer = DtlsCertificates.CreateSelfSigned();
        using X509Certificate2 own = DtlsCertificates.CreateSelfSigned();
        X509ChainPolicy policy = new() { RevocationMode = X509RevocationMode.NoCheck };
        _ = policy.ExtraStore.Add(own);
        RemoteCertificateValidator validator = Validator(static (_, _, _, _) => true, policy);

        using X509Certificate2 accepted = validator.Validate(this, [peer.RawData]);

        Assert.AreEqual(peer.Thumbprint, accepted.Thumbprint);
        Assert.AreNotEqual(0, own.Handle);
        Assert.HasCount(1, policy.ExtraStore);
    }

    private static RemoteCertificateValidator Validator(
        RemoteCertificateValidationCallback callback,
        X509ChainPolicy? policy = null
    ) =>
        new(
            callback,
            policy,
            X509RevocationMode.NoCheck,
            targetHost: null,
            validatingServer: true,
            keyCallback: null
        );
}
