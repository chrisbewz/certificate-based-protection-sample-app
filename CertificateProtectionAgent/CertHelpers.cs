using System.Security.Cryptography.X509Certificates;
using Ardalis.GuardClauses;

namespace CertificateProtectionAgent;

internal static class CertHelpers
{
    public static X509Certificate2 LoadCertificate(string path, string? password)
    {
        _ = Guard.Against.NullOrWhiteSpace(path, nameof(path), "A certificate path must be provided.");
        _ = Guard.Against.InvalidInput(path, nameof(path), File.Exists, "The provided certificate path is invalid.");
        FileInfo certFileInfo = new FileInfo(path);
        
        _ = Guard.Against.InvalidInput(certFileInfo.Extension, nameof(certFileInfo.Length), ext => ext == ".pfx" && password != null, "The provided certificate requires a password.");
        
        X509Certificate2 cert = certFileInfo.Extension is ".pfx"
            ? new X509Certificate2(path, password, X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.Exportable)
            : new X509Certificate2(path);

        return cert;
    }

    public static X509Certificate2? FindInStoreByThumbprint(string thumbprint, StoreLocation location)
    {
        using X509Store store = new X509Store(StoreName.My, location);
        store.Open(OpenFlags.ReadOnly);
        X509Certificate2Collection matches = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false);
        return matches.Count > 0 ? matches[0] : null;
    }
}