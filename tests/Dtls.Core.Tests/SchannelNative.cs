#pragma warning disable IDE0380 // The modifier makes the callers vouch for what they pass (see the safety notes); the rule only looks at the body.
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Dtls.Core.Tests;

// What SchannelPeer uses of SSPI (sspi.h, schannel.h).
[SupportedOSPlatform("windows")]
internal static partial class SchannelNative
{
    public const uint SecpkgCredInbound = 1;
    public const uint SecpkgCredOutbound = 2;
    public const uint SchannelCredVersion = 4;
    public const uint SpProtDtls12Server = 0x00040000;
    public const uint SpProtDtls12Client = 0x00080000;
    public const uint SchCredManualCredValidation = 0x00000008;
    public const uint SchCredNoDefaultCreds = 0x00000010;

    public const uint IscReqConfidentiality = 0x00000010;
    public const uint IscReqUseSuppliedCreds = 0x00000080;
    public const uint IscReqAllocateMemory = 0x00000100;
    public const uint IscReqDatagram = 0x00000400;
    public const uint IscReqExtendedError = 0x00004000;
    public const uint IscReqManualCredValidation = 0x00080000;
    public const uint AscReqMutualAuth = 0x00000002;
    public const uint AscReqConfidentiality = 0x00000010;
    public const uint AscReqAllocateMemory = 0x00000100;
    public const uint AscReqDatagram = 0x00000400;
    public const uint AscReqExtendedError = 0x00008000;

    public const uint SecbufferEmpty = 0;
    public const uint SecbufferData = 1;
    public const uint SecbufferToken = 2;
    public const uint SecbufferExtra = 5;
    public const uint SecbufferStreamTrailer = 6;
    public const uint SecbufferStreamHeader = 7;
    public const uint SecbufferAlert = 17;
    public const uint SecbufferSrtpProtectionProfiles = 19;

    public const uint SecpkgAttrStreamSizes = 4;
    public const uint SecpkgAttrRemoteCertContext = 0x53;
    public const uint SecpkgAttrCipherInfo = 0x64;
    public const uint SecpkgAttrKeyingMaterialInfo = 0x6a;
    public const uint SecpkgAttrKeyingMaterial = 0x6b;
    public const uint SecpkgAttrSrtpParameters = 0x6c;

    public const int SecEOk = 0;
    public const int SecIContinueNeeded = 0x00090312;
    public const int SecIMessageFragment = 0x00090364;
    public const int SecEInvalidHandle = unchecked((int)0x80090301);

    [LibraryImport("secur32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static unsafe partial int AcquireCredentialsHandleW(
        string? principal,
        string package,
        uint credentialUse,
        nint logonId,
        void* authenticationData,
        nint getKeyFunction,
        nint getKeyArgument,
        out SecHandle credential,
        long* expiry
    );

    [LibraryImport("secur32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static unsafe partial int InitializeSecurityContextW(
        ref SecHandle credential,
        SecHandle* context,
        string? targetName,
        uint contextRequirements,
        uint reserved1,
        uint targetDataRepresentation,
        SecBufferDesc* input,
        uint reserved2,
        ref SecHandle newContext,
        SecBufferDesc* output,
        uint* contextAttributes,
        long* expiry
    );

    [LibraryImport("secur32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static unsafe partial int AcceptSecurityContext(
        ref SecHandle credential,
        SecHandle* context,
        SecBufferDesc* input,
        uint contextRequirements,
        uint targetDataRepresentation,
        ref SecHandle newContext,
        SecBufferDesc* output,
        uint* contextAttributes,
        long* expiry
    );

    [LibraryImport("secur32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static unsafe partial int QueryContextAttributesW(
        ref SecHandle context,
        uint attribute,
        void* buffer
    );

    [LibraryImport("secur32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static unsafe partial int SetContextAttributesW(
        ref SecHandle context,
        uint attribute,
        void* info,
        uint size
    );

    [LibraryImport("secur32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static unsafe partial int EncryptMessage(
        ref SecHandle context,
        uint qualityOfProtection,
        SecBufferDesc* message,
        uint sequence
    );

    [LibraryImport("secur32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static unsafe partial int DecryptMessage(
        ref SecHandle context,
        SecBufferDesc* message,
        uint sequence,
        uint* qualityOfProtection
    );

    [LibraryImport("secur32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static unsafe partial int FreeContextBuffer(void* buffer);

    [LibraryImport("secur32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static safe partial int DeleteSecurityContext(ref SecHandle context);

    [LibraryImport("secur32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static safe partial int FreeCredentialsHandle(ref SecHandle credential);

    [LibraryImport("crypt32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static unsafe partial int CertFreeCertificateContext(void* context);

    [StructLayout(LayoutKind.Sequential)]
    internal struct SecHandle
    {
        public nuint Lower;
        public nuint Upper;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct SecBuffer(uint type, int size, void* buffer)
    {
        public uint Size = (uint)size;
        public uint Type = type;
        public byte* Buffer = (byte*)buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct SecBufferDesc(SecBuffer* buffers, int count)
    {
        public uint Version = 0;
        public uint Count = (uint)count;
        public SecBuffer* Buffers = buffers;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct SchannelCred
    {
        public uint Version;
        public uint CredentialCount;
        public nint Credentials;
        public nint RootStore;
        public uint MapperCount;
        public nint Mappers;
        public uint SupportedAlgorithmCount;
        public nint SupportedAlgorithms;
        public uint EnabledProtocols;
        public uint MinimumCipherStrength;
        public uint MaximumCipherStrength;
        public uint SessionLifespan;
        public uint Flags;
        public uint CredentialFormat;
    }

    internal struct CertContext;

    [StructLayout(LayoutKind.Sequential)]
    internal struct KeyingMaterialInfo
    {
        public ushort LabelSize;
        public byte* Label;
        public ushort ContextValueSize;
        public byte* ContextValue;
        public uint KeyingMaterialSize;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct KeyingMaterialResult
    {
        public uint Size;
        public byte* Material;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct SrtpParameters
    {
        public ushort ProtectionProfile;
        public byte MasterKeyIdentifierSize;
        public byte* MasterKeyIdentifier;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct StreamSizes
    {
        public uint Header;
        public uint Trailer;
        public uint MaximumMessage;
        public uint Buffers;
        public uint BlockSize;
    }

    // SecPkgContext_CipherInfo, whose names and lengths after the suite are not read.
    [StructLayout(LayoutKind.Sequential, Size = 680)]
    internal struct CipherInfo
    {
        public uint Version;
        public uint Protocol;
        public uint CipherSuite;
    }
}
