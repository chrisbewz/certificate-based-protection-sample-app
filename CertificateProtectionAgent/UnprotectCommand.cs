using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Ardalis.GuardClauses;
using CliFx;
using CliFx.Attributes;
using CliFx.Exceptions;
using CliFx.Infrastructure;

namespace CertificateProtectionAgent;

[Command("unprotect", Description = "Protects a sensitive value using an X.509 certificate and writes a JSON payload to a file.")]
public sealed class UnprotectCommand : ICommand
{
    [CommandOption("cert-path", 'c', Description = "Path to the certificate file (.cer for public key, or .pfx/.p12 when a private key is included).", IsRequired = true)]
    public string CertPath { get; init; } = default!;

    [CommandOption("cert-password", 'w', Description = "Password for the certificate when loading .pfx/.p12.")]
    public string? CertPassword { get; init; }

    [CommandOption("in", 'i', Description = "Optional path to a text file containing the plaintext to protect (UTF-8). Ignored if --value is set.")]
    public string? InFile { get; init; }

    [CommandOption("out", 'o', Description = "Path to the output file that will receive the protected JSON payload.", IsRequired = true)]
    public string OutFile { get; init; } = default!;

    public async ValueTask ExecuteAsync(IConsole console)
    {
        _ = Guard.Against.NullOrWhiteSpace(CertPath, nameof(CertPath), "A certificate path must be provided.");
        _ = Guard.Against.NullOrWhiteSpace(OutFile, nameof(OutFile), "An output file path must be provided.");
        
        string content = await File.ReadAllTextAsync(InFile!, Encoding.UTF8);

        X509Certificate2 cert = CertHelpers.LoadCertificate(CertPath, CertPassword);

        JsonSerializerOptions options = JsonSerializerOptions.Default;
        IDictionary<string, string>? contentDict = JsonSerializer.Deserialize<IDictionary<string, string>>(content);

        Dictionary<string, string> unprotected = contentDict.Where(pair => pair.Value != null)
            .Select(pair => (pair.Key, 
                Encoding.UTF8.GetString(
                    CryptoHelpers.Decrypt(cert, Convert.FromBase64String(pair.Value)
                    ))))
            .ToDictionary();

        await File.WriteAllTextAsync(OutFile, JsonSerializer.Serialize(unprotected), Encoding.UTF8);
        await console.Output.WriteLineAsync($"Unprotected payload written to: {OutFile}");
    }
}