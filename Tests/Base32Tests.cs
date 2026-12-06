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
    [DataRow("0")]
    [DataRow("1")]
    [DataRow("8")]
    [DataRow("9")]
    [DataRow("-")]
    [DataRow("_")]
    [DataRow("{")]
    [DataRow("}")]
    [DataRow("!")]
    [DataRow("#")]
    public void InvalidBase32SymbolsRejected(string input)
    {
        Assert.Throws<FormatException>(() => BaseEncodings.FromBase32String(input));
    }

    [TestMethod]
    [DataRow("\0")]                // zero symbol
    [DataRow("M")]                 // invalid encoded length (1)
    [DataRow("MYA")]               // invalid encoded length (3)
    [DataRow("MZXW6Y")]            // invalid encoded length (6)
    [DataRow("=MY")]               // data after padding
    [DataRow("M=Y")]
    [DataRow("MY=A")]
    [DataRow("MY======A")]         // data after padding
    [DataRow("NVSX = G43B")]       // data after padding
    public void InvalidInputRejected(string input)
    {
        Assert.Throws<FormatException>(() => BaseEncodings.FromBase32String(input));
    }

    // 'ı' (U+0131) and 'ſ' (U+017F) are Unicode lookalikes of base32 alphabet
    // letters that case normalization can fold into 'I' and 'S' (invariant
    // char.ToUpper folds 'ſ'; Turkish culture folds 'ı'), so a
    // normalize-then-lookup implementation would silently accept such input.
    // Each input is a valid base32 encoded length, so the rejection comes from
    // the illegal-character check, not the length check.
    [TestMethod]
    [DataRow("ıııı")]              // dotless i only
    [DataRow("ſſſſ")]              // long s only
    [DataRow("ıMZXW6Y")]           // leading dotless i mixed with ASCII
    [DataRow("MZXſW6Y")]           // middle long s mixed with ASCII
    [DataRow("MZXW6Yı")]           // trailing dotless i mixed with ASCII
    [DataRow("NVSXſG43Bı")]        // both lookalikes mixed with ASCII
    public void UnicodeCharactersRejected(string input)
    {
        Assert.Throws<FormatException>(() => BaseEncodings.FromBase32String(input));
    }
}