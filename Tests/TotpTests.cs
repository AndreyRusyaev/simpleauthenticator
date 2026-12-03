using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace simpleauthenticator.Tests;

[TestClass]
public class TotpTests
{
    [TestMethod]
    public void GenerateBasicTotpToken()
    {
        byte[] secretKey = BaseEncodings.FromBase32String("ABCD EFGH IJKL");
        DateTimeOffset initialDateTime =
            new(2025, 1, 1, 0, 0, 0, TimeSpan.Zero);

        Assert.AreEqual(88855042, Totp.Generate(secretKey, initialDateTime, tokenLength: 8).Value);
        Assert.AreEqual(8855042, Totp.Generate(secretKey, initialDateTime, tokenLength: 7).Value);
        Assert.AreEqual(855042, Totp.Generate(secretKey, initialDateTime, tokenLength: 6).Value);
        Assert.AreEqual(55042, Totp.Generate(secretKey, initialDateTime, tokenLength: 5).Value);
        Assert.AreEqual(5042, Totp.Generate(secretKey, initialDateTime, tokenLength: 4).Value);
        Assert.AreEqual(42, Totp.Generate(secretKey, initialDateTime, tokenLength: 3).Value);
        Assert.AreEqual(42, Totp.Generate(secretKey, initialDateTime, tokenLength: 2).Value);
        Assert.AreEqual(2, Totp.Generate(secretKey, initialDateTime, tokenLength: 1).Value);
    }

    [TestMethod]
    [DataRow(59, 94287082)]
    [DataRow(1111111109, 7081804)]
    [DataRow(1111111111, 14050471)]
    [DataRow(1234567890, 89005924)]
    [DataRow(2000000000, 69279037)]
    [DataRow(20000000000, 65353130)]
    public void Rfc6238_AppendixB_Sha1_MatchesRfc(long initialDateTimeInSeconds, int expectedToken)
    {
        byte[] secretKey = Encoding.ASCII.GetBytes("12345678901234567890");

        var actualToken = Totp.Generate(
            secretKey,
            TimeSpan.FromSeconds(initialDateTimeInSeconds),
            timeStepInSeconds: 30,
            tokenLength: 8,
            hmacAlgorithm: HmacAlgorithm.Sha1);

        Assert.AreEqual(expectedToken, actualToken.Value);
    }

    [TestMethod]
    [DataRow(59,          46119246)]
    [DataRow(1111111109,  68084774)]
    [DataRow(1111111111,  67062674)]
    [DataRow(1234567890,  91819424)]
    [DataRow(2000000000,  90698825)]
    [DataRow(20000000000, 77737706)]
    public void Rfc6238_AppendixB_Sha256_MatchesRfc(long initialDateTimeInSeconds, int expectedToken)
    {
        byte[] secretKey = Encoding.ASCII.GetBytes("12345678901234567890123456789012");

        var actualToken = Totp.Generate(
            secretKey,
            TimeSpan.FromSeconds(initialDateTimeInSeconds),
            timeStepInSeconds: 30,
            tokenLength: 8,
            hmacAlgorithm: HmacAlgorithm.Sha2_256);

        Assert.AreEqual(expectedToken, actualToken.Value);
    }

    [TestMethod]
    [DataRow(59,          90693936)]
    [DataRow(1111111109,  25091201)]
    [DataRow(1111111111,  99943326)]
    [DataRow(1234567890,  93441116)]
    [DataRow(2000000000,  38618901)]
    [DataRow(20000000000, 47863826)]
    public void Rfc6238_AppendixB_Sha512_MatchesRfc(long initialDateTimeInSeconds, int expectedToken)
    {
        byte[] secretKey = Encoding.ASCII.GetBytes("1234567890123456789012345678901234567890123456789012345678901234");

        var actualToken = Totp.Generate(
            secretKey,
            TimeSpan.FromSeconds(initialDateTimeInSeconds),
            timeStepInSeconds: 30,
            tokenLength: 8,
            hmacAlgorithm: HmacAlgorithm.Sha2_512);

        Assert.AreEqual(expectedToken, actualToken.Value);
    }
}
