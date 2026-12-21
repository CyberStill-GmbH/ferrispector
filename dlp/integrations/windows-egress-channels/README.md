# Browser egress

RabbitDLP encrypts what reaches a USB drive or a folder. It does not see browser uploads: the
file travels over HTTPS and never touches a destination disk. `set-browser-egress-block.ps1`
closes the most common doors by blocking sites through browser policies (Edge, Chrome, Brave,
Firefox). It works with any Microsoft 365 license.

```powershell
.\set-browser-egress-block.ps1                        # Show status, change nothing
.\set-browser-egress-block.ps1 -Mode Apply -WhatIf    # Show what would change
.\set-browser-egress-block.ps1 -Mode Apply            # Apply (as administrator)
.\set-browser-egress-block.ps1 -Mode Remove           # Remove only what this script set
```

Default list: `web.whatsapp.com`, `web.telegram.org`, `wetransfer.com`, `dropbox.com`,
`mega.nz`, `drive.google.com`. Change it with `-Sites`. Confirm no team relies on these sites
before applying fleet-wide.

Not covered:

- WhatsApp and Telegram desktop apps. Block them with AppLocker or WDAC, or uninstall them.
- Sites not in the list and other browsers (Opera, Vivaldi, portable browsers).
- Phones and unmanaged devices.
- A local administrator can remove the policies.
- If a domain GPO already manages these lists, add the sites there: a GPO refresh can replace
  what this script wrote.

`test-browser-egress-block.ps1` exercises everything in a temporary registry branch without
touching real policies.
