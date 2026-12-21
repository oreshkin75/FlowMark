# FlowMark

[Русский](README.ru.md) · [Download FlowMark.exe](https://github.com/oreshkin75/FlowMark/releases/latest/download/FlowMark.exe) · [Build from source](BUILD.md)

FlowMark is a Windows 11 x64 app for marking outgoing traffic by application, protocol and destination port. Choose an XKeen preset or enter a DSCP value from 0 to 63. Your router decides how to route marked traffic.

![FlowMark in English showing a Steam rule for TCP port 80 with DSCP 62](docs/flowmark-en.jpg)

## Quick start

1. Run `FlowMark.exe` with [Windows App Runtime 1.8 x64](https://aka.ms/windowsappsdk/1.8/latest/windowsappruntimeinstall-x64.exe) installed. Use **EN** or **RU** to switch languages.
2. Select **New rule**, choose an app, set the protocol, port and DSCP, then **Save**. Windows asks for administrator access. Reconnect the app to apply the rule to new connections.
3. Optionally, install [Npcap x64](https://npcap.com/#download) and select **Check DSCP** to inspect outgoing packets. Rule editing works without Npcap.
