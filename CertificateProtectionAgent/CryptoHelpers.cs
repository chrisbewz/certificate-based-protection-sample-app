using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace CertificateProtectionAgent;

internal static class CryptoHelpers
{
    public static byte[] Encrypt(X509Certificate2 targetCert, byte[] data)
    {
        ContentInfo contentInfo = new ContentInfo(data);
        EnvelopedCms cms = new EnvelopedCms(contentInfo);
        CmsRecipient recipient = new CmsRecipient(SubjectIdentifierType.SubjectKeyIdentifier, targetCert);
        cms.Encrypt(recipient);

        return cms.Encode();
    }

    public static byte[] Decrypt(X509Certificate2 recipientCert, byte[] encrypted)
    {
        EnvelopedCms cms = new EnvelopedCms();
        cms.Decode(encrypted);
        cms.Decrypt(new X509Certificate2Collection(recipientCert));
        return cms.ContentInfo.Content;
    }
    
    public static byte[] EncryptString(X509Certificate2 targetCert, string message, Encoding encoding = null)
    {
        return Encrypt(targetCert, (encoding ?? Encoding.UTF8).GetBytes(message));
    }

    public static byte[] DecryptString(X509Certificate2 targetCert, string message, Encoding encoding = null)
    {
        return Decrypt(targetCert, (encoding ?? Encoding.UTF8).GetBytes(message));
    }
}