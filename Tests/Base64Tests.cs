using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace simpleauthenticator.Tests;

[TestClass]
public class Base64Tests
{
    [TestMethod]
    [DataRow("", "")]
    [DataRow("", " \t\r\n")]
    [DataRow("f", "Zg==")]
    [DataRow("fo", "Zm8=")]
    [DataRow("foo", "Zm9v")]
    [DataRow("foob", "Zm9vYg==")]
    [DataRow("fooba", "Zm9vYmE=")]
    [DataRow("foobar", "Zm9vYmFy")]
    [DataRow("message", "bWVzc2FnZQ==")]
    public void CanProperlyDecode(string expected, string input)
    {
        // https://datatracker.ietf.org/doc/html/rfc4648#section-10

        var actualResult = Encoding.UTF8.GetString(BaseEncodings.FromBase64String(input));
        Assert.AreEqual(expected, actualResult);
    }

    [TestMethod]
    [DataRow("message", "bWVzc2FnZQ==")]
    [DataRow("message", "bWVz c2Fn ZQ==")]
    [DataRow("message", "bWVzc2FnZQ")]
    [DataRow("message", "bWVz c2Fn ZQ")]
    [DataRow("message", "bWVz\nc2Fn\t ZQ       ")]
    [DataRow("message", "bWVz\tc2Fn\rZQ\n==  ")]
    public void CanProperlyDecodeWithSpacesAndWithoutPadding(string expected, string input)
    {
        var actualResult = Encoding.UTF8.GetString(BaseEncodings.FromBase64String(input));

        Assert.AreEqual(expected, actualResult);
    }

    [TestMethod]
    [DataRow("-")]
    [DataRow("_")]
    [DataRow("{")]
    [DataRow("}")]
    [DataRow("!")]
    [DataRow("#")]
    public void InvalidBase64SymbolsRejected(string input)
    {
        Assert.Throws<FormatException>(() => BaseEncodings.FromBase64String(input));
    }

    [TestMethod]
    [DataRow("ABCD #$%")]      // Not allowed symbols
    [DataRow("ABCD {}")]       // Not allowed symbols
    [DataRow("Z")]             // invalid length (len % 4 == 1 symbol)
    [DataRow("ABCDE")]         // invalid length (len % 4 == 1 symbol)
    [DataRow("=Zg")]           // data after padding
    [DataRow("Z=g")]           // data after padding
    [DataRow("Zg=A")]          // data after padding
    [DataRow("Zg==A")]         // data after padding
    [DataRow("Zm9v = c2FnZQ")] // data after padding
    public void InvalidInputRejected(string input)
    {
        Assert.Throws<FormatException>(() => BaseEncodings.FromBase64String(input));
    }
}