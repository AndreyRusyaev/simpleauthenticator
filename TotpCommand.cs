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

        command.Validators.Add(
            commandResult =>
            {
                var tokenLength = commandResult.GetValue(tokenLengthOption);
                if (tokenLength is not null && (tokenLength < 1 || tokenLength > 8))
                {
                    commandResult.AddError(Messages.InvalidTokenLength(tokenLengthOption.Name));
                }                
            });

        command.Validators.Add(
            commandResult =>
            {
                var timeStep = commandResult.GetValue(timeStepOption);
                if (timeStep is not null && timeStep <= 0)
                {
                    commandResult.AddError(Messages.InvalidTimeStep(timeStepOption.Name));
                }
            });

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
                    parseResult.InvocationConfiguration.Error.WriteLine(Messages.ErrorDecodeSecretKey(ex.Message));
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
            var totpToken = Totp.Generate(secretKey, tokenLength, timeStepInSeconds, hmacAlgorithm, timeProvider);

            invocationConfiguration.Output.WriteLine(Messages.SuccessTotpGenerate(totpToken));
            return (int)ExitCodes.Success;
        }
        catch (Exception ex)
        {
            invocationConfiguration.Error.WriteLine(Messages.ErrorTotpGenerate(ex.Message));
            return (int)ExitCodes.Failed;
        }
    }

    public static class Messages
    {
        public static string SuccessTotpGenerate(TotpToken totpToken) =>
            string.Format(
                "Token: {0} (valid for {1} {2}).",
                totpToken.FormattedValue,
                totpToken.LifeTime.TotalSeconds,
                totpToken.LifeTime.TotalSeconds > 1 ? "seconds" : "second");

        public static string ErrorTotpGenerate(string reason) => $"Failed to generate TOTP token. Reason: {reason}.";

        public static string ErrorDecodeSecretKey(string reason) => $"Failed to decode secret key. Reason: {reason}.";

        public static string InvalidTokenLength(string optionName) => $"Option '{optionName}' must be between 1 and 8.";

        public static string InvalidTimeStep(string optionName) => $"Option '{optionName}' must be greater than 0.";
    }
}