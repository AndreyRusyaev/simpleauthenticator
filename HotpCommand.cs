namespace simpleauthenticator;

internal static class HotpCommand
{
    private static Option<long> CounterOption { get; } = new("--counter", "-c")
    {
        Description = @"8-byte counter value, the moving factor. This counter MUST be synchronized between the HOTP generator (client) and the HOTP validator (server).",
        Required = true
    };

    private static Option<int?> TokenLengthOption { get; } = new("--token-length", "-l")
    {
        Description = "Token length. Default: 6."
    };

    private static Option<HmacAlgorithm?> HmacAlgorithmOption { get; } = new("--hmac", "-m")
    {
        Description = "HMAC algorithm to use. Default: Sha1. Allowed values: Sha1, Sha2_256, Sha2_512, Sha3_256, Sha3_512."
    };

    public static Command Create()
    {
        var command = new Command("hotp", "Generates hmac based one time password (HOTP token, RFC 4226).");

        SecretKeys.AddSecretKeyOptions(command);

        command.Options.Add(CounterOption);
        command.Options.Add(TokenLengthOption);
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

                return GenerateHotp(
                    secretKey,
                    parseResult.GetRequiredValue(CounterOption),
                    parseResult.GetValue(TokenLengthOption),
                    parseResult.GetValue(HmacAlgorithmOption),
                    parseResult.InvocationConfiguration);
            });

        return command;
    }

    private static int GenerateHotp(
        byte[] secretKey,
        long counter,
        int? tokenLength,
        HmacAlgorithm? hmacAlgorithm,
        InvocationConfiguration invocationConfiguration)
    {
        try
        {
            var hotpToken = Hotp.Generate(secretKey, counter, tokenLength, hmacAlgorithm);

            invocationConfiguration.Output.WriteLine(Messages.SuccessHotpGenerate(hotpToken));
            return (int)ExitCodes.Success;
        }
        catch (Exception ex)
        {
            invocationConfiguration.Error.WriteLine(Messages.ErrorHotpGenerate(ex));
            return (int)ExitCodes.Failed;
        }
    }

    public static class Messages
    {
        public static string SuccessHotpGenerate(HotpToken hotpToken) =>
            string.Format("Token: {0}.", hotpToken.FormattedValue);

        public static string ErrorHotpGenerate(Exception exception) => $"Failed to generate HOTP token. Reason: {exception.Message}.";

        public static string InvalidTokenLength => $"Option '{TokenLengthOption.Name}' must be between 1 and 8.";
    }
}