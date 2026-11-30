using System.Security.Cryptography;

internal static class PasswordSecurity
{
    internal static byte[] Derive(string password, byte[] salt) =>
        Rfc2898DeriveBytes.Pbkdf2(
            password, salt, 210_000, HashAlgorithmName.SHA256, 32);
}
