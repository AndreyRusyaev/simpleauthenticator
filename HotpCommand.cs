namespace simpleauthenticator;

internal static class HotpCommand
{
    public static Command Create()
    {
        Option<long> counterOption = new("--counter", "-c")
        {
            Description = @"8-byte counter value, the moving factor. This counter MUST be synchronized between the HOTP generator (client) and the HOTP validator (server).",
            Required = true
        };

        Option<int?> tokenLengthOption = new("--token-length", "-l")
        {
            Description = "Token length. Default: 6."
        };

        Option<HmacAlgorithm?> hmacAlgorithmOption = new("--hmac", "-m")
        {
            Description = "HMAC algorithm to use. Default: Sha1. Allowed values: Sha1, Sha2_256, Sha2_512, Sha3_256, Sha3_512."
        };

        var command = new Command("hotp", "Generates hmac based one time password (HOTP token, RFC 4226).");

        SecretKeys.AddSecretKeyOptions(command);

        command.Options.Add(counterOption);
        command.Options.Add(tokenLengthOption);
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

                return GenerateHotp(
                    secretKey,
                    parseResult.GetRequiredValue(counterOption),
                    parseResult.GetValue(tokenLengthOption),
                    parseResult.GetValue(hmacAlgorithmOption),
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
            var token = Hotp.Generate(secretKey, counter, tokenLength, hmacAlgorithm);

            invocationConfiguration.Output.WriteLine(Messages.SuccessHotpGenerate(token));
        }
        catch (Exception ex)
        {
            invocationConfiguration.Error.WriteLine(Messages.ErrorHotpGenerate(ex.Message));
            return (int)ExitCodes.Failed;
        }

        return (int)ExitCodes.Success;
    }

    public static class Messages
    {
        public static string SuccessHotpGenerate(HotpToken hotpToken) =>
            string.Format("Token: {0}.", hotpToken.FormattedValue);

        public static string ErrorHotpGenerate(string reason) => $"Failed to generate HOTP token. Reason: {reason}.";

        public static string ErrorDecodeSecretKey(string reason) => $"Failed to decode secret key. Reason: {reason}.";

        public static string InvalidTokenLength(string optionName) => $"Option '{optionName}' must be between 1 and 8.";
    }
}