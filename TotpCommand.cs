namespace simpleauthenticator;

internal static class TotpCommand
{
    public static Command Create(TimeProvider? timeProvider = null)
    {
        Option<int?> timeStepOption = new("--time-step", "--period")
        {
            Description = "Time step in seconds. Default: 30."
        };

        Option<int?> tokenLengthOption = new("--token-length", "-l")
        {
            Description = "Token length. Default: 6."
        };

        Option<HmacAlgorithm?> hmacAlgorithmOption = new("--hmac", "-m")
        {
            Description = "HMAC algorithm to use. Default: Sha1. Allowed values: Sha1, Sha2_256, Sha2_512, Sha3_256, Sha3_512."
        };

        var command = new Command("totp", "Generates time based one time password (TOTP token, RFC 6238).");

        SecretKeys.AddSecretKeyOptions(command);

        command.Options.Add(tokenLengthOption);
        command.Options.Add(timeStepOption);
        command.Options.Add(hmacAlgorithmOption);

        command.SetAction(
            parseResult =>
            {
                byte[] secretKey;
                try
                {
                    secretKey = SecretKeys.DecodeSecretKey(parseResult);
                }
                catch (Exception ex)
                {
                    parseResult.InvocationConfiguration.Error.WriteLine($"Failed to decode secret key. Reason: {ex.Message}.");
                    return (int)ExitCodes.Failed;
                }

                return GenerateTotp(
                    secretKey,
                    parseResult.GetValue(tokenLengthOption),
                    parseResult.GetValue(timeStepOption),
                    parseResult.GetValue(hmacAlgorithmOption),
                    timeProvider,
                    parseResult.InvocationConfiguration);
            });

        return command;
    }

    public static string FormatSuccessMessage(TotpToken totpToken)
    {
        return string.Format(
            "Token: {0} (valid for {1} {2}).",
            totpToken.FormattedValue,
            totpToken.LifeTime.TotalSeconds,
            totpToken.LifeTime.TotalSeconds > 1 ? "seconds" : "second");
    }

    private static int GenerateTotp(
        byte[] secretKey,
        int? tokenLength,
        int? timeStepInSeconds,
        HmacAlgorithm? hmacAlgorithm,
        TimeProvider? timeProvider,
        InvocationConfiguration invocationConfiguration)
    {
        try
        {
            var token = Totp.Generate(secretKey, tokenLength, timeStepInSeconds, hmacAlgorithm, timeProvider);

            invocationConfiguration.Output.WriteLine(FormatSuccessMessage(token));
        }
        catch (Exception ex)
        {
            invocationConfiguration.Error.WriteLine($"Failed to generate Totp token. Reason: {ex.Message}.");
            return (int)ExitCodes.Failed;
        }

        return (int)ExitCodes.Success;
    }
}