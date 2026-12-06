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

        var totpCommandResult = InvokeTotpCommand($"--secretkey-base32 \"{base32Key}\"", timeProvider);
        var expectedStdOut = TotpCommand.Messages.SuccessTotpGenerate(
            Totp.Generate(BaseEncodings.FromBase32String(base32Key), timeProvider: timeProvider));

        Assert.AreEqual(ExitCodes.Success, totpCommandResult.ExitCode);
        Assert.Contains(expectedStdOut, totpCommandResult.StdOut);
    }

    [TestMethod]
    public void ValidBase64Key_PrintsTokenAndExitsZero()
    {
        var secretKey = Encoding.UTF8.GetBytes("Secret key");
        string base64Key = Convert.ToBase64String(secretKey);

        var timeProvider = new FakeTimeProvider(FixedUtcNow);

        var totpCommandResult = InvokeTotpCommand($"--secretkey-base64 \"{base64Key}\"", timeProvider);
        var expectedStdOut = TotpCommand.Messages.SuccessTotpGenerate(Totp.Generate(secretKey, timeProvider: timeProvider));

        Assert.AreEqual(ExitCodes.Success, totpCommandResult.ExitCode);
        Assert.Contains(expectedStdOut, totpCommandResult.StdOut);
    }

    [TestMethod]
    public void MissingSecretKey_ExitsFailedWithError()
    {
        var totpCommandResult = InvokeTotpCommand("");

        Assert.AreEqual(ExitCodes.Failed, totpCommandResult.ExitCode);
        Assert.Contains(SecretKeys.Messages.ErrorOneOfSecretKeyOptionsMustBeSpecified, totpCommandResult.StdErr);
    }

    [TestMethod]
    public void BothSecretKeys_ExitsFailedWithError()
    {
        var totpCommandResult = InvokeTotpCommand(
            "--secretkey-base32 \"ABCD EFGH IJKL\" --secretkey-base64 \"B3Et Uf5X KF54 ww==\"");

        Assert.AreEqual(ExitCodes.Failed, totpCommandResult.ExitCode);
        Assert.Contains(SecretKeys.Messages.ErrorSecretKeysOptionsMutuallyExclusive, totpCommandResult.StdErr);
    }

    [TestMethod]
    public void InvalidBase32Key_ExitsFailedWithDecodeError()
    {
        var totpCommandResult = InvokeTotpCommand("--secretkey-base32 \"!!!\"");
        var expectedStdErr = TotpCommand.Messages.ErrorDecodeSecretKey("Base32 encoded secret key invalid");

        Assert.AreEqual(ExitCodes.Failed, totpCommandResult.ExitCode);
        Assert.IsEmpty(totpCommandResult.StdOut);
        Assert.Contains(expectedStdErr, totpCommandResult.StdErr);
    }

    [TestMethod]
    public void InvalidBase64Key_ExitsFailedWithDecodeError()
    {
        var totpCommandResult = InvokeTotpCommand("--secretkey-base64 \"!!!\"");
        var expectedStdErr = TotpCommand.Messages.ErrorDecodeSecretKey("Base64 encoded secret key invalid");

        Assert.AreEqual(ExitCodes.Failed, totpCommandResult.ExitCode);
        Assert.IsEmpty(totpCommandResult.StdOut);
        Assert.Contains(expectedStdErr, totpCommandResult.StdErr);
    }

    [TestMethod]
    public void InvalidTokenLength_ExitsFailedWithValidationError()
    {
        var totpCommandResult = InvokeTotpCommand("--secretkey-base32 \"ABCD EFGH IJKL\" --token-length 0");
        var expectedStdErr = TotpCommand.Messages.InvalidTokenLength("--token-length");

        Assert.AreEqual(ExitCodes.Failed, totpCommandResult.ExitCode);
        Assert.IsEmpty(totpCommandResult.StdOut);
        Assert.Contains(expectedStdErr, totpCommandResult.StdErr);
    }

    [TestMethod]
    public void InvalidTimeStep_ExitsFailedWithValidationError()
    {
        var totpCommandResult = InvokeTotpCommand("--secretkey-base32 \"ABCD EFGH IJKL\" --time-step 0");
        var expectedStdErr = TotpCommand.Messages.InvalidTimeStep("--time-step");

        Assert.AreEqual(ExitCodes.Failed, totpCommandResult.ExitCode);
        Assert.IsEmpty(totpCommandResult.StdOut);
        Assert.Contains(expectedStdErr, totpCommandResult.StdErr);
    }

    [TestMethod]
    [DataRow(855042, 6, 30, "Token: 855042 (valid for 30 seconds).")]
    [DataRow(42, 6, 1, "Token: 000042 (valid for 1 second).")]
    [DataRow(973251, 6, 3600, "Token: 973251 (valid for 3600 seconds).")]
    public void SuccessTotpGenerate_FormatsToken(int tokenValue, int tokenLength, int lifeTimeInSeconds, string expectedMessage)
    {
        var totpToken = new TotpToken(tokenValue, tokenLength, TimeSpan.FromSeconds(lifeTimeInSeconds));

        var actualMessage = TotpCommand.Messages.SuccessTotpGenerate(totpToken);

        Assert.AreEqual(expectedMessage, actualMessage);
    }

    private sealed class FakeTimeProvider(DateTimeOffset utcNow) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => utcNow;
    }

    private record TotpCommandResult(ExitCodes ExitCode, string StdOut, string StdErr);

    private static TotpCommandResult InvokeTotpCommand(string arguments, TimeProvider? timeProvider = null)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();

        var exitCode = TotpCommand.Create(timeProvider).Parse(arguments).Invoke(
            new InvocationConfiguration { Output = output, Error = error }
        );

        return new TotpCommandResult((ExitCodes)exitCode, output.ToString(), error.ToString());
    }
}