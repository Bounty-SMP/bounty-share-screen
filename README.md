# Bounty Share Screen (app source)

This is the Windows app BountySMP players run during a screenshare. It is public so you can check what it does.
It is **not open source**: see [LICENSE](LICENSE).

- What it collects: https://screenshare.bountysmp.vip/privacy
- Download it only from https://screenshare.bountysmp.vip

It does nothing without a one-time PIN from BountySMP staff and your agreement. It installs nothing.
The detection rules and server are private.

## Check that a download came from this code

The official `.exe` is built by [GitHub Actions](.github/workflows/build.yml), which signs a record of the build.
With the [GitHub CLI](https://cli.github.com):

```
gh attestation verify BountyShareScreen.exe --repo Bounty-SMP/bounty-share-screen
```

This shows the file was built from this repository. It does not by itself prove the code is safe: read it for that.
