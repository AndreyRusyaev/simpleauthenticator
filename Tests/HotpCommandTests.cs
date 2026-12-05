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
        var expectedStdOut = HotpCommand.Messages.SuccessHotpGenerate(hotpToken);

        var hotpCommandResult = InvokeHotpCommand($"--counter {counter} --secretkey-base32 \"{base32Key}\"");

        Assert.AreEqual(ExitCodes.Success, hotpCommandResult.ExitCode);
        Assert.Contains(expectedStdOut, hotpCommandResult.StdOut);
    }

    [TestMethod]
    public void ValidBase64Key_PrintsTokenAndExitsZero()
    {
        var secretKey = Encoding.UTF8.GetBytes("Secret key");
        string base64Key = Convert.ToBase64String(secretKey);
        var counter = 123456L;

        var hotpCommandResult = InvokeHotpCommand($"--counter {counter} --secretkey-base64 \"{base64Key}\"");
        var expectedStdOut = HotpCommand.Messages.SuccessHotpGenerate(Hotp.Generate(secretKey, counter));

        Assert.AreEqual(ExitCodes.Success, hotpCommandResult.ExitCode);
        Assert.Contains(expectedStdOut, hotpCommandResult.StdOut);
    }

    [TestMethod]
    public void MissingSecretKey_ExitsFailedWithError()
    {
        var hotpCommandResult = InvokeHotpCommand("--counter 123456");

        Assert.AreEqual(ExitCodes.Failed, hotpCommandResult.ExitCode);
        Assert.Contains("must be specified", hotpCommandResult.StdErr);
    }

    [TestMethod]
    public void BothSecretKeys_ExitsFailedWithError()
    {
        var hotpCommandResult = InvokeHotpCommand(
            "--counter 123456 --secretkey-base32 \"ABCD EFGH IJKL\" --secretkey-base64 \"B3Et Uf5X KF54 ww==\"");

        Assert.AreEqual(ExitCodes.Failed, hotpCommandResult.ExitCode);
        Assert.Contains("cannot be used together", hotpCommandResult.StdErr);
    }

    [TestMethod]
    public void InvalidBase32Key_ExitsFailedWithDecodeError()
    {
        var hotpCommandResult = InvokeHotpCommand("--counter 123456 --secretkey-base32 \"!!!\"");
        var expectedStdErr = HotpCommand.Messages.ErrorDecodeSecretKey("Base32 encoded secret key invalid");

        Assert.AreEqual(ExitCodes.Failed, hotpCommandResult.ExitCode);
        Assert.IsEmpty(hotpCommandResult.StdOut);
        Assert.Contains(expectedStdErr, hotpCommandResult.StdErr);
    }

    [TestMethod]
    public void InvalidBase64Key_ExitsFailedWithDecodeError()
    {
        var hotpCommandResult = InvokeHotpCommand("--counter 123456 --secretkey-base64 \"!!!\"");
        var expectedStdErr = HotpCommand.Messages.ErrorDecodeSecretKey("Base64 encoded secret key invalid");

        Assert.AreEqual(ExitCodes.Failed, hotpCommandResult.ExitCode);
        Assert.IsEmpty(hotpCommandResult.StdOut);
        Assert.Contains(expectedStdErr, hotpCommandResult.StdErr);
    }

    [TestMethod]
    public void InvalidTokenLength_ExitsFailedWithGenerateError()
    {
        var hotpCommandResult = InvokeHotpCommand(
            "--counter 123456 --secretkey-base32 \"ABCD EFGH IJKL\" --token-length 0");
        var expectedStdErr =
            HotpCommand.Messages.ErrorHotpGenerate("Token length must be between 1 and 8 (Parameter 'tokenLength')\nActual value was 0.");

        Assert.AreEqual(ExitCodes.Failed, hotpCommandResult.ExitCode);
        Assert.IsEmpty(hotpCommandResult.StdOut);
        Assert.Contains(expectedStdErr, hotpCommandResult.StdErr);
    }

    [TestMethod]
    [DataRow(973251, 6, "Token: 973251.")]
    [DataRow(42, 6, "Token: 000042.")]
    [DataRow(88855042, 8, "Token: 88855042.")]
    public void SuccessHotpGenerate_FormatsToken(int tokenValue, int tokenLength, string expectedMessage)
    {
        var hotpToken = new HotpToken(tokenValue, tokenLength);

        var actualMessage = HotpCommand.Messages.SuccessHotpGenerate(hotpToken);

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