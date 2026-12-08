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
        Assert.Contains(SecretKeys.Messages.ErrorOneOfSecretKeyOptionsMustBeSpecified, hotpCommandResult.StdErr);
    }

    [TestMethod]
    public void BothSecretKeys_ExitsFailedWithError()
    {
        var hotpCommandResult = InvokeHotpCommand(
            "--counter 123456 --secretkey-base32 \"ABCD EFGH IJKL\" --secretkey-base64 \"B3Et Uf5X KF54 ww==\"");

        Assert.AreEqual(ExitCodes.Failed, hotpCommandResult.ExitCode);
        Assert.Contains(SecretKeys.Messages.ErrorSecretKeysOptionsMutuallyExclusive, hotpCommandResult.StdErr);
    }

    [TestMethod]
    // Both values decode to an empty secret key: "" is empty from the start,
    // "   " becomes empty after whitespaces are stripped during decoding.
    [DataRow("")]
    [DataRow("   ")]
    public void EmptySecretKeyInBase32_ExitsFailedWithValidationError(string secretKey)
    {
        var hotpCommandResult = InvokeHotpCommand($"--counter 123456 --secretkey-base32 \"{secretKey}\"");

        Assert.AreEqual(ExitCodes.Failed, hotpCommandResult.ExitCode);
        Assert.IsEmpty(hotpCommandResult.StdOut);
        Assert.Contains(SecretKeys.Messages.ErrorEmptySecretKeyInBase32, hotpCommandResult.StdErr);
    }

    [TestMethod]
    // Same rationale as the Base32 case: "" is empty, "   " strips to empty.
    [DataRow("")]
    [DataRow("   ")]
    public void EmptySecretKeyInBase64_ExitsFailedWithValidationError(string secretKey)
    {
        var hotpCommandResult = InvokeHotpCommand($"--counter 123456 --secretkey-base64 \"{secretKey}\"");

        Assert.AreEqual(ExitCodes.Failed, hotpCommandResult.ExitCode);
        Assert.IsEmpty(hotpCommandResult.StdOut);
        Assert.Contains(SecretKeys.Messages.ErrorEmptySecretKeyInBase64, hotpCommandResult.StdErr);
    }

    [TestMethod]
    public void InvalidBase32Key_ExitsFailedWithDecodeError()
    {
        var hotpCommandResult = InvokeHotpCommand("--counter 123456 --secretkey-base32 \"!!!\"");

        Assert.AreEqual(ExitCodes.Failed, hotpCommandResult.ExitCode);
        Assert.IsEmpty(hotpCommandResult.StdOut);
        Assert.Contains(SecretKeys.Messages.ErrorBase32EncodedKeyInvalid, hotpCommandResult.StdErr);
    }

    [TestMethod]
    public void InvalidBase64Key_ExitsFailedWithDecodeError()
    {
        var hotpCommandResult = InvokeHotpCommand("--counter 123456 --secretkey-base64 \"!!!\"");

        Assert.AreEqual(ExitCodes.Failed, hotpCommandResult.ExitCode);
        Assert.IsEmpty(hotpCommandResult.StdOut);
        Assert.Contains(SecretKeys.Messages.ErrorBase64EncodedKeyInvalid, hotpCommandResult.StdErr);
    }

    [TestMethod]
    public void InvalidTokenLength_ExitsFailedWithValidationError()
    {
        var hotpCommandResult = InvokeHotpCommand("--counter 123456 --secretkey-base32 \"ABCD EFGH IJKL\" --token-length 0");
        var expectedStdErr = HotpCommand.Messages.InvalidTokenLength;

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
        using var output = new StringWriter();
        using var error = new StringWriter();

        var exitCode = HotpCommand.Create().Parse(arguments).Invoke(
            new InvocationConfiguration { Output = output, Error = error }
        );

        return new HotpCommandResult((ExitCodes)exitCode, output.ToString(), error.ToString());
    }
}