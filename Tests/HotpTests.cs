using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace simpleauthenticator.Tests;

[TestClass]
public class HotpTests
{
    [TestMethod]
    public void GenerateBasicHotpToken()
    {
        byte[] secretKey = BaseEncodings.FromBase32String("ABCD EFGH IJKL");
        long counter = 123456;

        Assert.AreEqual(47973251, Hotp.Generate(secretKey, counter, tokenLength: 8).Value);
        Assert.AreEqual(7973251, Hotp.Generate(secretKey, counter, tokenLength: 7).Value);
        Assert.AreEqual(973251, Hotp.Generate(secretKey, counter, tokenLength: 6).Value);
        Assert.AreEqual(73251, Hotp.Generate(secretKey, counter, tokenLength: 5).Value);
        Assert.AreEqual(3251, Hotp.Generate(secretKey, counter, tokenLength: 4).Value);
        Assert.AreEqual(251, Hotp.Generate(secretKey, counter, tokenLength: 3).Value);
        Assert.AreEqual(51, Hotp.Generate(secretKey, counter, tokenLength: 2).Value);
        Assert.AreEqual(1, Hotp.Generate(secretKey, counter, tokenLength: 1).Value);
    }

    [TestMethod]
    public void EmptySecretKey_ShouldBeRejected()
    {
        byte[] secretKey = [];
        long counter = 123456;

        Assert.Throws<ArgumentOutOfRangeException>(() => Hotp.Generate(secretKey, counter));
    }

    [TestMethod]
    [DataRow(0)]
    [DataRow(7)]
    [DataRow(9)]
    public void InvalidCounterSize_ShouldBeRejected(int counterSize)
    {
        byte[] secretKey = Encoding.ASCII.GetBytes("12345678901234567890");

        Assert.Throws<ArgumentOutOfRangeException>(
            () => Hotp.Generate(secretKey, new byte[counterSize], 6, HmacAlgorithm.Sha1));
    }

    [TestMethod]
    [DataRow(0)]
    [DataRow(-1)]
    [DataRow(9)]
    public void InvalidTokenLength_ShouldBeRejected(int tokenLength)
    {
        byte[] secretKey = Encoding.ASCII.GetBytes("12345678901234567890");

        Assert.Throws<ArgumentOutOfRangeException>(
            () => Hotp.Generate(secretKey, 123456, tokenLength));
    }

    [TestMethod]
    public void InvalidHmacAlgorithm_ShouldBeRejected()
    {
        byte[] secretKey = Encoding.ASCII.GetBytes("12345678901234567890");

        Assert.Throws<ArgumentOutOfRangeException>(
            () => Hotp.Generate(secretKey, 123456, 6, (HmacAlgorithm)int.MaxValue));
    }

    [TestMethod]
    [DataRow(0, 755224)]
    [DataRow(1, 287082)]
    [DataRow(2, 359152)]
    [DataRow(3, 969429)]
    [DataRow(4, 338314)]
    [DataRow(5, 254676)]
    [DataRow(6, 287922)]
    [DataRow(7, 162583)]
    [DataRow(8, 399871)]
    [DataRow(9, 520489)]
    public void Rfc4226_AppendixD_TruncatedHotp_MatchesRfc(long counter, int expectedHotp)
    {
        var secretKey = Encoding.ASCII.GetBytes("12345678901234567890");

        HotpToken token = Hotp.Generate(secretKey, counter, tokenLength: 6, hmacAlgorithm: HmacAlgorithm.Sha1);

        Assert.AreEqual(expectedHotp, token.Value);
    }

    /// <summary>
    /// Appendix D full sequence for counts 0..9 (one shot).
    /// </summary>
    [TestMethod]
    public void Rfc4226_AppendixD_Sequence_MatchesRfc()
    {
        var secretKey = Encoding.ASCII.GetBytes("12345678901234567890");

        int[] expected = [755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489];

        for (long counter = 0; counter < expected.Length; counter += 1)
        {
            var actualToken = Hotp.Generate(secretKey, counter, tokenLength: 6, hmacAlgorithm: HmacAlgorithm.Sha1);
            Assert.AreEqual(expected[counter], actualToken.Value, $"count {counter}");
        }
    }
}
