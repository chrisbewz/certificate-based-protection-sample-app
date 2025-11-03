using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using CliFx;
using CliFx.Attributes;
using CliFx.Exceptions;
using CliFx.Infrastructure;

namespace CertificateProtectionAgent;

[Command("protect", Description = "Protects a sensitive value using an X.509 certificate and writes a JSON payload to a file.")]
public sealed class ProtectCommand : ICommand
{
    [CommandOption("cert-path", 'c', Description = "Path to the certificate file (.cer for public key, or .pfx/.p12 when a private key is included).", IsRequired = true)]
    public string CertPath { get; init; } = default!;

    [CommandOption("cert-password", 'w', Description = "Password for the certificate when loading .pfx/.p12.")]
    public string? CertPassword { get; init; }

    [CommandOption("value", 'v', Description = "The plaintext string to protect. If omitted, --in must be provided.")]
    public string? Value { get; init; }

    [CommandOption("in", 'i', Description = "Optional path to a text file containing the plaintext to protect (UTF-8). Ignored if --value is set.")]
    public string? InFile { get; init; }

    [CommandOption("out", 'o', Description = "Path to the output file that will receive the protected JSON payload.", IsRequired = true)]
    public string OutFile { get; init; } = default!;

    public async ValueTask ExecuteAsync(IConsole console)
    {
        string content;
        if (!string.IsNullOrEmpty(Value))
            content = Value!;
        else if (!string.IsNullOrWhiteSpace(InFile))
            content = await File.ReadAllTextAsync(InFile!, Encoding.UTF8);
        else
            throw new CommandException("You must provide either --value or --in.");

        X509Certificate2 cert = CertHelpers.LoadCertificate(CertPath, CertPassword);
        if (cert.GetRSAPublicKey() is null)
            throw new CommandException("The provided certificate does not contain an RSA public key.");

        JsonSerializerOptions options = JsonSerializerOptions.Default;
        IDictionary<string, string>? contentDict = JsonSerializer.Deserialize<IDictionary<string, string>>(content);

        IDictionary<string, string> @protected = contentDict.Where(pair => pair.Value != null)
            .Select(pair => Environment.GetEnvironmentVariable(pair.Value) != null ? (pair.Key, Environment.GetEnvironmentVariable(pair.Value)) : (
                pair.Key, pair.Value))
            .Select(pair => (pair.Key, Convert.ToBase64String(CryptoHelpers.Encrypt(cert, Encoding.UTF8.GetBytes(pair.Item2!)))))
            .ToDictionary();
        
        
        string json = JsonSerializer.Serialize(@protected, options);
        string? dir = Path.GetDirectoryName(OutFile);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir!);

        await File.WriteAllTextAsync(OutFile, json, Encoding.UTF8);
        await console.Output.WriteLineAsync($"Protected payload written to: {OutFile}");
    }
}