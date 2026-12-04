using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace simpleauthenticator.Tests;

[TestClass]
public class Base32Tests
{
    [TestMethod]
    [DataRow("", "")]
    [DataRow("", " \t\r\n")]
    [DataRow("f", "MY")]
    [DataRow("fo", "MZXQ====")]
    [DataRow("foo", "MZXW6===")]
    [DataRow("foob", "MZXW6YQ=")]
    [DataRow("fooba", "MZXW6YTB")]
    [DataRow("foobar", "MZXW6YTBOI======")]
    [DataRow("message", "NVSXG43BM5SQ====")]
    [DataRow("message", "NVSX\tG43B\rM5SQ\n====")]
    public void CanProperlyDecodeBase32(string expected, string input)
    {
        // https://datatracker.ietf.org/doc/html/rfc4648#section-10
        var actualResult = Encoding.UTF8.GetString(BaseEncodings.FromBase32String(input));
        Assert.AreEqual(expected, actualResult);
    }

    [TestMethod]
    [DataRow("message", "NVSXG43BM5SQ====")]
    [DataRow("message", "NVSX G43B M5SQ====")]
    [DataRow("message", "NVSX G43B M5SQ")]
    [DataRow("message", "nvsxg43bm5sq====")]
    [DataRow("message", "nvsxg43bm5sq")]
    [DataRow("message", "nvsx g43b m5sq")]
    [DataRow("message", "NVSX\ng43b\tM5SQ     ")]
    public void CanProperlyDecodeWithSpacesAndWithoutPadding(string expected, string input)
    {
        var actualResult = Encoding.UTF8.GetString(BaseEncodings.FromBase32String(input));

        Assert.AreEqual(expected, actualResult, "TestCase failed.");
    }

    [TestMethod]
    [DataRow("NVSX = G43B")]
    [DataRow("ABCD 0101")]
    [DataRow("{}")]
    public void InvalidInputRejected(string input)
    {
        Assert.Throws<FormatException>(() => BaseEncodings.FromBase32String(input));
    }
}