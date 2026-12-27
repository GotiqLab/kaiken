---
name: mobile-app-analysis
description: "Load for authorized Android and iOS app analysis with MobSF, jadx, apktool, Frida and objection, separating static sandbox work from device testing."
---

# Mobile app analysis

## When to use
- The engagement covers an Android APK/AAB or iOS IPA that you own or have written permission to test.
- You need to review manifest settings, exported components, deep links, network security, WebViews, bundled secrets, certificate pinning or local storage.
- Dynamic instrumentation is planned on a dedicated test device or emulator you control.
- Do not analyse personal apps, store apps or third-party packages outside the recorded scope.

## Tool limits and safety
- The sandbox image ships `jadx`, `apktool`, `ghidra`, `mobsf`, `frida`, `frida-ps` and `objection`. `mobsf` and the Frida/objection clients are installed in `/opt/kaiken/mobile-venv` and exposed on `PATH`.
- The sandbox has no Android emulator, no USB passthrough and no physical device. MobSF dynamic analysis and Frida/objection sessions need an operator-controlled test device or emulator outside the sandbox. Do not claim a dynamic run happened in the sandbox.
- `mobsf` is a full web application and static analyzer. It needs a writable working directory, its own config and loopback web/API port, and it may try to download helper tools on first start. The sandbox has no network during a scan, so check that it starts cleanly offline; if it does not, use an operator-hosted lab instance and treat its report as a lead. The individual static tools `jadx`, `apktool` and `ghidra` work directly on files in the workspace.
- Keep the original app hash and work on copies under `/tmp`. Do not modify the only copy. Do not install apps on a production device, disable security controls on a personal device or bypass controls on an app you do not own.
- Treat certificates, tokens, keystores, passwords and personal data as secrets. Redact them in every case file, report and command output.

## Test steps

### 1. Static analysis in the sandbox
1. Compute and record the SHA-256 of the original file. Identify platform, package identifier, version and signing information.
2. Decode Android resources and manifest with `apktool`, decompile Java/Kotlin with `jadx`, and keep paths under `/tmp`. For iOS, inspect the IPA zip, Info.plist, entitlements and embedded frameworks with `python3` and `plistlib`.
3. Review the Android manifest for exported activities, services, receivers and providers, permissions, `android:debuggable`, `allowBackup`, `usesCleartextTraffic`, network security config and deep links. For iOS review URL schemes, universal links, App Transport Security, keychain groups and background modes.
4. Search decompiled code and resources for hardcoded URLs, API keys, OAuth client IDs, embedded certificates, weak crypto, WebView JavaScript bridges, file providers, logging of sensitive values and unsafe serialization. A public client ID or an embedded public key is not automatically a secret.
5. Use `mobsf` for a broad static report when it runs cleanly, then reproduce each material claim with `jadx`, `apktool`, `ghidra` or `rg`. MobSF scores and labels are leads, not proof.
6. For native libraries, switch to the `binary-and-firmware-reversing` pack and keep the same evidence rules.

```bash
sha256sum /workspace/app.apk
apktool d /workspace/app.apk -o /tmp/apk
jadx -d /tmp/jadx /workspace/app.apk
rg -n -e API_KEY -e password -e secret /tmp/jadx /tmp/apk
```

- The exact flags may vary by tool version. Read `--help` output in the container if a command differs. Do not run unknown binaries from the app on the host.

Expected result: an app hash, a decoded manifest or IPA metadata summary, decompiled source under `/tmp`, and a short list of candidate findings with exact file paths and lines.

### 2. Dynamic analysis outside the sandbox
- Use only a dedicated test device or emulator supplied by the engagement. Install the test build and the matching Frida server on the device; keep device state snapshots so you can reset.
- Confirm the device sees the app with `frida-ps -Uai` and attach with `objection -n PACKAGE start` or a focused `frida` script. Record the device build, app version, script hash and output.
- Certificate pinning bypass, root detection bypass and hooking change app behaviour. Use them only to test an in-scope API or client control with the engagement's approval. A hook that prints "success" is a lead; proof needs an intercepted request or a changed security decision tied to a test account and a control.
- Do not intercept or modify traffic for accounts or services outside scope. Do not exfiltrate user data. Stop instrumentation and restore the device when finished.

Expected result: a recorded device run tied to one test account and one hook or script, plus a control without the hook or with the fixed build.

## Proof rule
- Static findings: cite the exact file path, line or resource, the decompiled or decoded content and the app hash. A secret must be redacted in the report; prove it is live only with a single approved read against the test account or service.
- Exported component findings: show the component is reachable from another app or adb on the test device and the protected action or data reached. The control is the same launch when the component is not exported or with a permission-protected caller.
- Weak network or storage findings: show the test account data leaked or accepted and the control where the fixed build or safe configuration blocks it. Do not use real user data.
- Dynamic findings: record the script or command, target package, device, timestamp, observed behaviour and a control run without the hook or with the fixed build. Hook output alone is not proof.

## False positive check
- Is the string a public value, example, dead branch, library default or test fixture? Check cross-references and runtime use.
- Is the component actually exported or protected by a signature permission? Verify effective permission and caller on a test device.
- Does the app use certificate pinning that was not actually bypassed for the target domain? Confirm the domain and request.
- Does the backend still enforce authorization when the client check is bypassed? A client-only control is not proof of a backend flaw.
- Is the mobile platform's own protection (sandbox, keychain, ATS) misread? Verify behaviour on the stated OS version.

## Limitations
- No emulator, USB or physical device in the sandbox; dynamic work must use operator-hosted lab infrastructure. MobSF dynamic analysis is out of scope for the sandbox.
- MobSF first-start helper downloads will fail offline; run it from an operator-hosted instance or pre-warm its config only if the engagement approves.
- Obfuscated apps, native packers and split APKs may need additional time and tools. State what was not reviewed.
- Frida and objection versions must match the device server. Check versions before testing.

## Retest property
- The app build removes the exported component, secret, cleartext exception or weak permission; the same old test fails and a normal legitimate user flow still works.
- Re-run the static check on the new build and the dynamic check on a fresh test device. Compare app hashes and versions.

## Reporting notes
- Include app name, package or bundle ID, version, hash, platform, test device, file paths, evidence IDs and exact minimal impact.
- Separate static observations from proven runtime effects. Give the smallest fix, such as removing an exported attribute, adding a permission, using server-side auth or rotating an embedded secret.

## With Kaiken
- Tools: `terminal` (MCP: `kaiken_sandbox`) for `jadx`, `apktool`, `binwalk`, `rizin` and local `mobsf`, `python_exec` (MCP: `kaiken_sandbox`) for plist/zip parsing, `read_file` and `search_files` for code and decoded output, `http_request` (MCP: `kaiken_http_request`) for the app's API with approved test accounts, `browser` for an operator-hosted MobSF HTTP UI in scope, `load_skill`.
- Ready call: `terminal("jadx -d /tmp/jadx /workspace/app.apk")` then `read_file("/tmp/jadx/...")`. For an app API, `http_request(method="GET", url="{target_url}/...")` with a test identity and a control.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; sandbox network commands need `shell-network`; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME`. Dynamic device testing runs outside the sandbox under the engagement's approved device process.

## Sources
- https://mobsf.github.io/docs/
- https://github.com/MobSF/Mobile-Security-Framework-MobSF
- https://github.com/skylot/jadx
- https://apktool.org/
- https://github.com/iBotPeaches/Apktool
- https://frida.re/docs/
- https://github.com/sensepost/objection/wiki
- https://developer.android.com/privacy-and-security/security-tips
- https://mas.owasp.org/MASTG/
