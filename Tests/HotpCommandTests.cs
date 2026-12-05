using System.CommandLine;
using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace simpleauthenticator.Tests;

[TestClass]
public class HotpCommandTests
{
    [TestMethod]
    public void ValidBase32Key_PrintsTokenAndExitsZero()
    {
        var base32Key = "ABCD EFGH IJKL";
        var counter = 123456L;

        var hotpToken = Hotp.Generate(BaseEncodings.FromBase32String(base32Key), counter);
        var expectedStdOut = HotpCommand.FormatSuccessMessage(hotpToken) + Environment.NewLine;

        var hotpCommandResult = InvokeHotpCommand($"--counter {counter} --secretkey-base32 \"{base32Key}\"");

        Assert.AreEqual(ExitCodes.Success, hotpCommandResult.ExitCode);
        Assert.AreEqual(expectedStdOut, hotpCommandResult.StdOut);
    }

    [TestMethod]
    public void ValidBase64Key_PrintsTokenAndExitsZero()
    {
        var secretKey = Encoding.UTF8.GetBytes("Secret key");
        string base64Key = Convert.ToBase64String(secretKey);
        var counter = 123456L;

        var hotpToken = Hotp.Generate(secretKey, counter);
        var expectedStdOut = HotpCommand.FormatSuccessMessage(hotpToken) + Environment.NewLine;

        var hotpCommandResult = InvokeHotpCommand($"--counter {counter} --secretkey-base64 \"{base64Key}\"");

        Assert.AreEqual(ExitCodes.Success, hotpCommandResult.ExitCode);
        Assert.AreEqual(expectedStdOut, hotpCommandResult.StdOut);
    }

    [TestMethod]
    public void MissingSecretKey_ExitsFailedWithError()
    {
        var hotpCommandResult = InvokeHotpCommand("--counter 123456");

        Assert.AreEqual(ExitCodes.Failed, hotpCommandResult.ExitCode);
        StringAssert.Contains(hotpCommandResult.StdErr, "must be specified");
    }

    [TestMethod]
    public void BothSecretKeys_ExitsFailedWithError()
    {
        var hotpCommandResult = InvokeHotpCommand(
            "--counter 123456 --secretkey-base32 \"ABCD EFGH IJKL\" --secretkey-base64 \"B3Et Uf5X KF54 ww==\"");

        Assert.AreEqual(ExitCodes.Failed, hotpCommandResult.ExitCode);
        StringAssert.Contains(hotpCommandResult.StdErr, "cannot be used together");
    }

    [TestMethod]
    public void InvalidBase32Key_ExitsFailedWithDecodeError()
    {
        var hotpCommandResult = InvokeHotpCommand("--counter 123456 --secretkey-base32 \"!!!\"");

        Assert.AreEqual(ExitCodes.Failed, hotpCommandResult.ExitCode);
        Assert.IsEmpty(hotpCommandResult.StdOut);
        StringAssert.Contains(
            hotpCommandResult.StdErr,
            "Failed to decode secret key. Reason: Base32 encoded secret key invalid.");
    }

    [TestMethod]
    public void InvalidBase64Key_ExitsFailedWithDecodeError()
    {
        var hotpCommandResult = InvokeHotpCommand("--counter 123456 --secretkey-base64 \"!!!\"");

        Assert.AreEqual(ExitCodes.Failed, hotpCommandResult.ExitCode);
        Assert.IsEmpty(hotpCommandResult.StdOut);
        StringAssert.Contains(
            hotpCommandResult.StdErr,
            "Failed to decode secret key. Reason: Base64 encoded secret key invalid.");
    }

    [TestMethod]
    public void InvalidTokenLength_ExitsFailedWithGenerateError()
    {
        var hotpCommandResult = InvokeHotpCommand(
            "--counter 123456 --secretkey-base32 \"ABCD EFGH IJKL\" --token-length 0");

        Assert.AreEqual(ExitCodes.Failed, hotpCommandResult.ExitCode);
        Assert.IsEmpty(hotpCommandResult.StdOut);
        StringAssert.Contains(hotpCommandResult.StdErr, "Failed to generate Hotp token.");
        StringAssert.Contains(hotpCommandResult.StdErr, "Token length must be between 1 and 8");
    }

    [TestMethod]
    [DataRow(973251, 6, "Token: 973251.")]
    [DataRow(42, 6, "Token: 000042.")]
    [DataRow(88855042, 8, "Token: 88855042.")]
    public void FormatSuccessMessage_FormatsToken(int tokenValue, int tokenLength, string expectedMessage)
    {
        var hotpToken = new HotpToken(tokenValue, tokenLength);

        var actualMessage = HotpCommand.FormatSuccessMessage(hotpToken);

        Assert.AreEqual(expectedMessage, actualMessage);
    }

    private record HotpCommandResult(ExitCodes ExitCode, string StdOut, string StdErr);

    private static HotpCommandResult InvokeHotpCommand(string arguments)
    {
        var command = HotpCommand.Create();

        using var output = new StringWriter();
        using var error = new StringWriter();

        var exitCode = command.Parse(arguments).Invoke(
            new InvocationConfiguration { Output = output, Error = error }
        );

        return new HotpCommandResult((ExitCodes)exitCode, output.ToString(), error.ToString());
    }
}