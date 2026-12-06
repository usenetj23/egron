# Releasing

Official builds update themselves with [Sparkle](https://sparkle-project.org). The app reads its feed from
`https://github.com/Azzurriii/egron/releases/latest/download/appcast.xml`, so **every release must attach an
`appcast.xml`** and must be published as the latest release (not a draft or pre-release). Otherwise update checks
fail with a missing feed.

Sparkle's tools come with the package. After Xcode has resolved packages they are in
`~/Library/Developer/Xcode/DerivedData/Egron-*/SourcePackages/artifacts/sparkle/Sparkle/bin`
(or `build/DerivedData/SourcePackages/...` when building with `-derivedDataPath build/DerivedData`).

```bash
SPARKLE_BIN=$(dirname "$(find ~/Library/Developer/Xcode/DerivedData build/DerivedData -path '*sparkle/Sparkle/bin/generate_appcast' 2>/dev/null | head -1)")
```

## One time: the update signing key

1. Run `"$SPARKLE_BIN/generate_keys"`. It stores a private EdDSA key in your login keychain and prints the public key.
2. Put the public key in `App/Egron.xcconfig` as `EGRON_UPDATE_PUBLIC_KEY`. Until it is set, the updater stays off.
3. Back up the private key: `"$SPARKLE_BIN/generate_keys" -x egron-sparkle-private.key`, then store that file
   somewhere safe (a password manager) and delete the local copy. If the key is lost, installed copies can no
   longer verify updates, and users have to download the next version by hand.

## Every release

1. Raise `MARKETING_VERSION` and `CURRENT_PROJECT_VERSION` in the project. Sparkle compares the build number
   (`CFBundleVersion`), so it must always go up.
2. Archive, export with Developer ID, build `Egron-<version>.dmg`, notarize and staple it. Do this before the next
   step: the update signature covers the DMG's exact bytes, and stapling changes them.
3. Put the DMG alone in a new folder, optionally with release notes named `Egron-<version>.html` (an HTML fragment,
   no `<html>` or `<body>`):

   ```bash
   mkdir -p build/updates/1.3 && cp build/Egron-1.3.dmg build/updates/1.3/
   ```

4. Generate the appcast. It signs the DMG with the key from your keychain and writes `appcast.xml` next to it:

   ```bash
   "$SPARKLE_BIN/generate_appcast" --download-url-prefix "https://github.com/Azzurriii/egron/releases/download/v1.3/" --link "https://getegron.com" build/updates/1.3
   ```

   Sparkle only offers the newest item, so an appcast with just this release is enough.

5. Publish the release with the DMG, its checksum and the appcast:

   ```bash
   gh release create v1.3 build/updates/1.3/Egron-1.3.dmg build/updates/1.3/appcast.xml build/Egron-1.3.dmg.sha256 --title "Egron 1.3"
   ```

6. Check the live feed shows the new version:

   ```bash
   curl -sL https://github.com/Azzurriii/egron/releases/latest/download/appcast.xml | grep -E "sparkle:(shortVersionString|version)"
   ```

## Filter extension

The updated app replaces the running filter extension on its next launch (`NetworkExtensionBackend` answers
`.replace`), so the app and its extension always come from the same build.

The extension also provides DNS protection (`DNSProxyProvider`). Both App IDs therefore need the Network Extensions
capability with DNS Proxy besides Content Filter, in the provisioning profiles used to sign. A Developer ID export
uses the `-systemextension` forms of the entitlement values (`content-filter-provider-systemextension`,
`dns-proxy-systemextension`). Before releasing, check on a signed build that turning DNS protection on shows
"On for all apps" and that names still resolve.
