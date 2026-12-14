# Xenoid trademark and naming policy

Under [GPL-3.0 section 7(e)](LICENSE), the Xenoid contributors decline to grant rights under trademark law to the **Xenoid** name, logos, and branding. The `dev.xenoid.daemon` Android package name and `dev.xenoid.*` schema namespace identify official releases and are reserved for that use. This policy governs release identity; it does not change the copyright permissions or obligations in [LICENSE](LICENSE) and [NOTICE](NOTICE).

## What you may do

Use, study, modify, and redistribute the code under its applicable licenses. Describe your project as a fork of or based on Xenoid, preserve upstream attribution, and refer to official package and schema names when documenting interoperability. Identify an unmodified official release as such without implying that your redistribution is operated or endorsed by the project.

## What you may not do

Do not publish a modified fork under the Xenoid name or branding or use them in a way that implies official origin or endorsement. Do not release fork binaries under `dev.xenoid.daemon` or issue fork-owned schemas under `dev.xenoid.*`. Factual references to upstream and the preservation of license notices are not prohibited.

## Fork checklist

| Surface | Where to check | Before distributing |
| --- | --- | --- |
| Android package and Java namespace | [`daemon/app/build.gradle`](daemon/app/build.gradle), daemon sources | Change both `applicationId` and `namespace`. Update Java package declarations and references in the host client and runtime integration. |
| Android manifest and standalone build | [`AndroidManifest.xml`](daemon/app/src/main/AndroidManifest.xml), [`scripts/build-daemon-standalone.sh`](scripts/build-daemon-standalone.sh) | Verify component names resolve under the new package. Update the standalone build's manifest package and the runtime's package references. |
| CLI, package, and UI branding | [`pyproject.toml`](pyproject.toml), launchers, Workbench, documentation | Use a distinct project name, distribution name, CLI entry points, and visual identity. Keep upstream notices and direct support requests to the fork. |
| Schema and ownership namespaces | Schema producers and consumers, Docker resource labels, test fixtures | Use your own namespace for emitted schemas and ownership labels. Update both sides of each contract so a fork cannot be mistaken for an official runtime. |
| Image and release namespaces | `runtime_image_tag`, image labels, release and OTA metadata | Publish to a repository you control instead of `xenoid/redroid`. Keep content-derived image identity and label fork artifacts as fork releases. |
