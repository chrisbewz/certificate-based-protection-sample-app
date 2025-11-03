using CliFx;

// Single-file CLI app using CliFx with two commands: protect and unprotect.
// It uses hybrid encryption: AES-GCM for content, protected with RSA-OAEP-256 using the provided certificate's public/private key.

namespace CertificateProtectionAgent;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        CliApplication app = new CliApplicationBuilder()
            .AddCommandsFromThisAssembly()
            .Build();

        return await app.RunAsync();
    }
}