using System.Security.Cryptography;

namespace Dtls.Core.Crypto;

// A traffic secret's keys; secrets, zeroed on Dispose.
internal sealed record TrafficKeys(byte[] Key, byte[] Iv, byte[] SequenceKey) : IDisposable
{
    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(Key);
        CryptographicOperations.ZeroMemory(Iv);
        CryptographicOperations.ZeroMemory(SequenceKey);
    }
}
