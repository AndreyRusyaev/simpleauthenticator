using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace simpleauthenticator.Tests;

[TestClass]
public class TotpTests
{
    private static readonly byte[] ValidSecretKey = BaseEncodings.FromBase32String("ABCD EFGH IJKL");

    [TestMethod]
    [DataRow(8, 88855042)]
    [DataRow(7, 8855042)]
    [DataRow(6, 855042)]
    [DataRow(5, 55042)]
    [DataRow(4, 5042)]
    [DataRow(3, 42)]
    [DataRow(2, 42)]
    [DataRow(1, 2)]
    public void SpecificKeyAndTime_Success(int tokenLength, int expectedToken)
    {
        var secretKey = BaseEncodings.FromBase32String("ABCD EFGH IJKL");
        var currentTime = new DateTimeOffset(2025, 1, 1, 0, 0, 0, TimeSpan.Zero);

        var actualToken = Totp.Generate(secretKey, tokenLength, currentTime);

        Assert.AreEqual(expectedToken, actualToken.Value);
    }

    [TestMethod]
    [DataRow(0)]
    [DataRow(-30)]
    public void InvalidTimeStep_ShouldBeRejected(int timeStepInSeconds)
    {
        Assert.Throws<ArgumentOutOfRangeException>(
            () => Totp.Generate(ValidSecretKey, Totp.DefaultTokenLength, TimeSpan.FromSeconds(59), timeStepInSeconds, Totp.DefaultHmacAlgorithm));
    }

    [TestMethod]
    public void CurrentTimeBeforeUnixEpoch_ShouldBeRejected()
    {
        DateTimeOffset beforeUnixEpoch = new(1969, 12, 31, 23, 59, 59, TimeSpan.Zero);

        Assert.Throws<ArgumentOutOfRangeException>(
            () => Totp.Generate(ValidSecretKey, null, beforeUnixEpoch));
    }

    [TestMethod]
    public void ValidCurrentTime_ShouldBeAccepted()
    {
        TimeSpan maxTimeSinceUnixEpoch =
            DateTimeOffset.MaxValue - DateTimeOffset.UnixEpoch;

        // Accepted, not thrown
        Totp.Generate(ValidSecretKey, Totp.DefaultTokenLength, TimeSpan.Zero, Totp.DefaultTimeStepInSeconds, Totp.DefaultHmacAlgorithm);
        Totp.Generate(ValidSecretKey, Totp.DefaultTokenLength, maxTimeSinceUnixEpoch - TimeSpan.FromTicks(1), Totp.DefaultTimeStepInSeconds, Totp.DefaultHmacAlgorithm);
        Totp.Generate(ValidSecretKey, Totp.DefaultTokenLength, maxTimeSinceUnixEpoch, Totp.DefaultTimeStepInSeconds, Totp.DefaultHmacAlgorithm);
    }

    [TestMethod]
    public void OutOfBoundsCurrentTime_ShouldBeRejected()
    {
        TimeSpan maxTimeSinceUnixEpoch =
            DateTimeOffset.MaxValue - DateTimeOffset.UnixEpoch;

        Assert.Throws<ArgumentOutOfRangeException>(
            () => Totp.Generate(ValidSecretKey, Totp.DefaultTokenLength, TimeSpan.FromTicks(-1), Totp.DefaultTimeStepInSeconds, Totp.DefaultHmacAlgorithm));
        Assert.Throws<ArgumentOutOfRangeException>(
            () => Totp.Generate(ValidSecretKey, Totp.DefaultTokenLength, maxTimeSinceUnixEpoch + TimeSpan.FromTicks(1), Totp.DefaultTimeStepInSeconds, Totp.DefaultHmacAlgorithm));
        Assert.Throws<ArgumentOutOfRangeException>(
            () => Totp.Generate(ValidSecretKey, Totp.DefaultTokenLength, TimeSpan.MaxValue, Totp.DefaultTimeStepInSeconds, Totp.DefaultHmacAlgorithm));
    }

    [TestMethod]
    [DataRow(0)]
    [DataRow(9)]
    public void InvalidTokenLength_ShouldBeRejected(int tokenLength)
    {
        Assert.Throws<ArgumentOutOfRangeException>(
            () => Totp.Generate(ValidSecretKey, tokenLength));
    }

    [TestMethod]
    public void EmptySecretKey_ShouldBeRejected()
    {
        byte[] secretKey = [];

        Assert.Throws<ArgumentOutOfRangeException>(
            () => Totp.Generate(secretKey));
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
            tokenLength: 8,
            timeSinceUnixEpoch: TimeSpan.FromSeconds(initialDateTimeInSeconds),
            timeStepInSeconds: 30,
            hmacAlgorithm: HmacAlgorithm.Sha1);

        Assert.AreEqual(expectedToken, actualToken.Value);
    }

    [TestMethod]
    [DataRow(59, 46119246)]
    [DataRow(1111111109, 68084774)]
    [DataRow(1111111111, 67062674)]
    [DataRow(1234567890, 91819424)]
    [DataRow(2000000000, 90698825)]
    [DataRow(20000000000, 77737706)]
    public void Rfc6238_AppendixB_Sha256_MatchesRfc(long initialDateTimeInSeconds, int expectedToken)
    {
        byte[] secretKey = Encoding.ASCII.GetBytes("12345678901234567890123456789012");

        var actualToken = Totp.Generate(
            secretKey,
            tokenLength: 8,
            TimeSpan.FromSeconds(initialDateTimeInSeconds),
            timeStepInSeconds: 30,
            hmacAlgorithm: HmacAlgorithm.Sha2_256);

        Assert.AreEqual(expectedToken, actualToken.Value);
    }

    [TestMethod]
    [DataRow(59, 90693936)]
    [DataRow(1111111109, 25091201)]
    [DataRow(1111111111, 99943326)]
    [DataRow(1234567890, 93441116)]
    [DataRow(2000000000, 38618901)]
    [DataRow(20000000000, 47863826)]
    public void Rfc6238_AppendixB_Sha512_MatchesRfc(long initialDateTimeInSeconds, int expectedToken)
    {
        byte[] secretKey = Encoding.ASCII.GetBytes("1234567890123456789012345678901234567890123456789012345678901234");

        var actualToken = Totp.Generate(
            secretKey,
            tokenLength: 8,
            TimeSpan.FromSeconds(initialDateTimeInSeconds),
            timeStepInSeconds: 30,
            hmacAlgorithm: HmacAlgorithm.Sha2_512);

        Assert.AreEqual(expectedToken, actualToken.Value);
    }
}
