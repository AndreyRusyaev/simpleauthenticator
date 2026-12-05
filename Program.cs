using simpleauthenticator;

RootCommand rootCommand = new("Generates one time passwords (HOTP and TOTP tokens).")
{
    TotpCommand.Create(),
    HotpCommand.Create()
};

return rootCommand.Parse(args).Invoke();
