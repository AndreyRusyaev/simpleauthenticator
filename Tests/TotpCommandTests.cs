using System.CommandLine;
using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace simpleauthenticator.Tests;

[TestClass]
public class TotpCommandTests
{
    private static readonly DateTimeOffset FixedUtcNow = new(2025, 1, 1, 0, 0, 0, TimeSpan.Zero);

    [TestMethod]
    public void ValidBase32Key_PrintsTokenAndExitsZero()
    {
        var base32Key = "ABCD EFGH IJKL";
        var timeProvider = new FakeTimeProvider(FixedUtcNow);

        var totpToken = Totp.Generate(BaseEncodings.FromBase32String(base32Key), timeProvider: timeProvider);
        var expectedStdOut = TotpCommand.FormatSuccessMessage(totpToken) + Environment.NewLine;

        var totpCommandResult = InvokeTotpCommand($"--secretkey-base32 \"{base32Key}\"", timeProvider);

        Assert.AreEqual(ExitCodes.Success, totpCommandResult.ExitCode);
        Assert.AreEqual(expectedStdOut, totpCommandResult.StdOut);
    }

    [TestMethod]
    public void ValidBase64Key_PrintsTokenAndExitsZero()
    {
        var secretKey = Encoding.UTF8.GetBytes("Secret key");
        string base64Key = Convert.ToBase64String(secretKey);

        var timeProvider = new FakeTimeProvider(FixedUtcNow);

        var totpToken = Totp.Generate(secretKey, timeProvider: timeProvider);
        var expectedStdOut = TotpCommand.FormatSuccessMessage(totpToken) + Environment.NewLine;

        var totpCommandResult = InvokeTotpCommand($"--secretkey-base64 \"{base64Key}\"", timeProvider);

        Assert.AreEqual(ExitCodes.Success, totpCommandResult.ExitCode);
        Assert.AreEqual(expectedStdOut, totpCommandResult.StdOut);
    }

    [TestMethod]
    public void MissingSecretKey_ExitsFailedWithError()
    {
        var totpCommandResult = InvokeTotpCommand("");

        Assert.AreEqual(ExitCodes.Failed, totpCommandResult.ExitCode);
        StringAssert.Contains(totpCommandResult.StdErr, "must be specified");
    }

    [TestMethod]
    public void BothSecretKeys_ExitsFailedWithError()
    {
        var totpCommandResult = InvokeTotpCommand(
            "--secretkey-base32 \"ABCD EFGH IJKL\" --secretkey-base64 \"B3Et Uf5X KF54 ww==\"");

        Assert.AreEqual(ExitCodes.Failed, totpCommandResult.ExitCode);
        StringAssert.Contains(totpCommandResult.StdErr, "cannot be used together");
    }

    [TestMethod]
    public void InvalidBase32Key_ExitsFailedWithDecodeError()
    {
        var totpCommandResult = InvokeTotpCommand("--secretkey-base32 \"!!!\"");

        Assert.AreEqual(ExitCodes.Failed, totpCommandResult.ExitCode);
        Assert.IsEmpty(totpCommandResult.StdOut);
        StringAssert.Contains(
            totpCommandResult.StdErr,
            "Failed to decode secret key. Reason: Base32 encoded secret key invalid.");
    }

    [TestMethod]
    public void InvalidBase64Key_ExitsFailedWithDecodeError()
    {
        var totpCommandResult = InvokeTotpCommand("--secretkey-base64 \"!!!\"");

        Assert.AreEqual(ExitCodes.Failed, totpCommandResult.ExitCode);
        Assert.IsEmpty(totpCommandResult.StdOut);
        StringAssert.Contains(
            totpCommandResult.StdErr,
            "Failed to decode secret key. Reason: Base64 encoded secret key invalid.");
    }

    [TestMethod]
    public void InvalidTokenLength_ExitsFailedWithGenerateError()
    {
        var timeProvider = new FakeTimeProvider(FixedUtcNow);

        var totpCommandResult = InvokeTotpCommand(
            "--secretkey-base32 \"ABCD EFGH IJKL\" --token-length 0",
            timeProvider);

        Assert.AreEqual(ExitCodes.Failed, totpCommandResult.ExitCode);
        Assert.IsEmpty(totpCommandResult.StdOut);
        StringAssert.Contains(totpCommandResult.StdErr, "Failed to generate Totp token.");
        StringAssert.Contains(totpCommandResult.StdErr, "Token length must be between 1 and 8");
    }

    [TestMethod]
    [DataRow(855042, 6, 30, "Token: 855042 (valid for 30 seconds).")]
    [DataRow(42, 6, 1, "Token: 000042 (valid for 1 second).")]
    [DataRow(973251, 6, 3600, "Token: 973251 (valid for 3600 seconds).")]
    public void FormatSuccessMessage_FormatsToken(int tokenValue, int tokenLength, int lifeTimeInSeconds, string expectedMessage)
    {
        var totpToken = new TotpToken(tokenValue, tokenLength, TimeSpan.FromSeconds(lifeTimeInSeconds));

        var actualMessage = TotpCommand.FormatSuccessMessage(totpToken);

        Assert.AreEqual(expectedMessage, actualMessage);
    }

    private sealed class FakeTimeProvider(DateTimeOffset utcNow) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => utcNow;
    }

    private record TotpCommandResult(ExitCodes ExitCode, string StdOut, string StdErr);

    private static TotpCommandResult InvokeTotpCommand(string arguments, TimeProvider? timeProvider = null)
    {
        var command = TotpCommand.Create(timeProvider);

        using var output = new StringWriter();
        using var error = new StringWriter();

        var exitCode = command.Parse(arguments).Invoke(
            new InvocationConfiguration { Output = output, Error = error }
        );

        return new TotpCommandResult((ExitCodes)exitCode, output.ToString(), error.ToString());
    }
}