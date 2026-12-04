# chat-xdk .NET Framework 4.7.2 console sample

A minimal `.NET Framework 4.7.2` (`net472`) console app demonstrating
`XDevPlatform.ChatXdk` (via its `netstandard2.0` target):

- Configures TLS 1.2 (`ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12`).
- Unlocks X Chat keys via Juicebox PIN (`CHAT_PIN`) — zeroing the PIN buffer immediately — or imports an exported key blob (`CHAT_PRIVATE_KEYS_B64` + `CHAT_SIGNING_KEY_VERSION`).
- Resolves participant public keys, sends an encrypted X Chat message, and reads & decrypts it back end to end.
- Includes an offline `--self-test` mode exercising key wrapping, message encryption/decryption, and media encryption/decryption without credentials.

## Offline self-test (Windows)

Build `chat_xdk_ffi.dll` for your process architecture (`x86_64-pc-windows-msvc`
for x64 or `i686-pc-windows-msvc` for x86), place it in
`runtimes/win-x64/native/` or `runtimes/win-x86/native/` (automatic when
consuming the published `XDevPlatform.ChatXdk` NuGet package), then run:

```powershell
dotnet build examples\dotnet\ChatBot.Net472\ChatBot.Net472.csproj
.\examples\dotnet\ChatBot.Net472\bin\Debug\net472\ChatBot.Net472.exe --self-test
```

## Live end-to-end run against a test account

```powershell
$env:X_ACCESS_TOKEN = "<oauth2-user-token>"
$env:CHAT_CONVERSATION_ID = "<conversation-id>"   # or CHAT_RECIPIENT_USER_ID
$env:CHAT_PIN = "<your-x-chat-pin>"               # or CHAT_PRIVATE_KEYS_B64 + CHAT_SIGNING_KEY_VERSION
$env:CHAT_MESSAGE = "Hello from .NET Framework 4.7.2!"
.\examples\dotnet\ChatBot.Net472\bin\Debug\net472\ChatBot.Net472.exe
```

> **Note:** `.NET Framework 4.7.2` projects default to C# 7.3 unless
> `<LangVersion>11</LangVersion>` or `<LangVersion>latest</LangVersion>` is set
> in the `.csproj` (required for the SDK's `init` and `required` properties).
