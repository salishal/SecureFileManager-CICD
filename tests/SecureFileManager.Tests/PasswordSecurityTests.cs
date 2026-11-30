using Xunit;

public class PasswordSecurityTests
{
    [Fact]
    public void SamePasswordAndSaltProduceSameHash()
    {
        var salt = new byte[16];
        var first = PasswordSecurity.Derive("correct horse battery", salt);
        var second = PasswordSecurity.Derive("correct horse battery", salt);

        Assert.Equal(first, second);
        Assert.Equal(32, first.Length);
    }

    [Fact]
    public void DifferentSaltsProduceDifferentHashes()
    {
        var first = PasswordSecurity.Derive("correct horse battery", new byte[16]);
        var second = PasswordSecurity.Derive("correct horse battery", Enumerable.Repeat((byte)1, 16).ToArray());

        Assert.NotEqual(first, second);
    }

    [Fact]
    public void DifferentPasswordsProduceDifferentHashes()
    {
        var salt = new byte[16];
        var first = PasswordSecurity.Derive("password-one", salt);
        var second = PasswordSecurity.Derive("password-two", salt);

        Assert.NotEqual(first, second);
    }
}
