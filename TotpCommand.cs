namespace simpleauthenticator;

internal static class TotpCommand
{
    private static Option<int?> TimeStepOption { get; } = new("--time-step", "--period")
    {
        Description = "Time step in seconds. Default: 30."
    };

    private static Option<int?> TokenLengthOption { get; } = new("--token-length", "-l")
    {
        Description = "Token length. Default: 6."
    };

    private static Option<HmacAlgorithm?> HmacAlgorithmOption { get; } = new("--hmac", "-m")
    {
        Description = "HMAC algorithm to use. Default: Sha1. Allowed values: Sha1, Sha2_256, Sha2_512, Sha3_256, Sha3_512."
    };

    public static Command Create(TimeProvider? timeProvider = null)
    {
        var command = new Command("totp", "Generates time based one time password (TOTP token, RFC 6238).");

        SecretKeys.AddSecretKeyOptions(command);

        command.Options.Add(TokenLengthOption);
        command.Options.Add(TimeStepOption);
        command.Options.Add(HmacAlgorithmOption);

        command.Validators.Add(
            commandResult =>
            {
                var tokenLength = commandResult.GetValue(TokenLengthOption);
                if (tokenLength is not null && (tokenLength < 1 || tokenLength > 8))
                {
                    commandResult.AddError(Messages.InvalidTokenLength);
                }
            });

        command.Validators.Add(
            commandResult =>
            {
                var timeStep = commandResult.GetValue(TimeStepOption);
                if (timeStep is not null && timeStep <= 0)
                {
                    commandResult.AddError(Messages.InvalidTimeStep);
                }
            });

        command.SetAction(
            parseResult =>
            {
                var decodeResult = SecretKeys.DecodeSecretKey(parseResult);
                if (!decodeResult.IsSuccess)
                {
                    parseResult.InvocationConfiguration.Error.WriteLine(decodeResult.FailureMessage);
                    return (int)ExitCodes.Failed;
                }

                var secretKey = decodeResult.SecretKey!;

                return GenerateTotp(
                    secretKey,
                    parseResult.GetValue(TokenLengthOption),
                    parseResult.GetValue(TimeStepOption),
                    parseResult.GetValue(HmacAlgorithmOption),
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
            invocationConfiguration.Error.WriteLine(Messages.ErrorTotpGenerate(ex));
            return (int)ExitCodes.Failed;
        }
    }

    public static class Messages
    {
        public static string SuccessTotpGenerate(TotpToken totpToken)
        {
            // Show only full seconds remaining for Totp
            var lifeTimeInSeconds = (int)Math.Floor(totpToken.RemainingTime.TotalSeconds);

            return string.Format(
                "Token: {0} (valid for {1} {2}).",
                totpToken.FormattedValue,
                lifeTimeInSeconds,
                lifeTimeInSeconds > 1 ? "seconds" : "second");
        }

        public static string ErrorTotpGenerate(Exception exception) => $"Failed to generate TOTP token. Reason: {exception.Message}.";

        public static string InvalidTokenLength => $"Option '{TokenLengthOption.Name}' must be between 1 and 8.";

        public static string InvalidTimeStep => $"Option '{TimeStepOption.Name}' must be greater than 0.";
    }
}