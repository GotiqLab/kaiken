---
name: binary-and-firmware-reversing
description: "Load for authorized firmware and binary reverse engineering with Binwalk, Ghidra, rizin/radare2 and FACT, with safe extraction and evidence rules."
---

# Binary and firmware reversing

## When to use
- The engagement covers a firmware image, embedded device, native binary, mobile native library or update package you own or have written permission to test.
- You need to map the filesystem, identify binaries and services, find hardcoded secrets or verify binary protections and unsafe parsers.
- You are working from a copy and will not flash, boot or deploy modified images to production hardware.

## Tool limits and safety
- The sandbox image ships `binwalk`, `binwalk3`, `ghidra`, `rizin`, `radare2`, `rabin2`, `rz-bin`, `file` and `strings`. Ghidra's headless analyzer is under its install tree; check the version's `support/analyzeHeadless` path before use.
- The sandbox workspace is read-only by default. Write extracted files, projects and temporary scripts under `/tmp` or an operator-approved writable path. Do not modify the original image or binary.
- FACT is a firmware analysis platform, not a single binary, and is not bundled in the sandbox. Use an operator-hosted FACT instance if the engagement provides one, and treat its results as leads. Do not stand up random public services in the sandbox.
- There is no guarantee of an emulator or QEMU in the image. Do not execute extracted firmware binaries on your host. Run them only in an isolated lab approved for that purpose.
- Flashing, erasing, bootloader unlocking, RF transmission or modifying a physical device needs explicit approval and a recovery plan. Never do it on production or third-party hardware.

## Test steps
1. Record the original SHA-256 and size before extraction. Work from a copy under `/tmp`.
2. Identify the file type, architecture, endianness and compression. Use `file`, `binwalk3` signatures and `binwalk -e` extraction into a bounded `/tmp` directory. Keep extraction output paths in your notes.
3. Map the extracted filesystem: init scripts, web and CGI binaries, configuration files, private keys, certificates, update clients, debug interfaces and startup services. Search with `rg` and `strings`, but treat every hit as a lead until cross-referenced.
4. For each interesting executable, identify architecture and protections with `file`, `rabin2 -I` or `rz-bin -I`. Open it in `rizin` or `radare2` for symbol, section, string and cross-reference analysis. Use `ghidra` or its headless analyzer for decompilation when the binary is large or the control flow is hard to follow.
5. Trace input from untrusted parsers, network handlers, web interfaces, update checks and file formats to dangerous sinks such as command execution, file writes or authentication decisions. Prefer source when available; otherwise confirm the disassembly.
6. Check authentication and update paths: default credentials, unsigned updates, signature verification, debug consoles, telnet or SSH defaults and hardcoded keys. Redact actual secrets and keys in notes and reports.
7. If an operator-hosted FACT instance is available, upload only the approved copy and correlate its reports with your own evidence. Do not upload third-party or personal firmware to an external service.

```bash
sha256sum /workspace/firmware.bin
file /workspace/firmware.bin
binwalk3 /workspace/firmware.bin
binwalk -e -C /tmp/firmware-extract /workspace/firmware.bin
rizin -A -q -c "iI; afl" /tmp/firmware-extract/squashfs-root/usr/sbin/httpd
```

- Exact Binwalk and rizin flags vary by version. Check `--help` in the container. Never extract into the read-only workspace and never execute an extracted binary on the host.

Expected result: an extraction under `/tmp`, a filesystem and service map with exact paths, and a short list of candidate secrets or risky code paths with offsets, function names and cross-references.

## Proof rule
- Cite the firmware or binary hash, exact extracted path, offset or section, tool version and disassembly or string reference. A raw string is a lead until you show a code cross-reference or a runtime test.
- A secret finding needs the redacted location and a single approved use or verification against the test service or account. Never paste real keys, certificates or passwords into evidence.
- A vulnerability such as command injection, auth bypass or unsafe update needs the code path and, when safe, a lab runtime proof with a control on the fixed or benign path. Do not claim runtime exploitability from a static string alone.
- For binary protections, show the exact header or checker output and explain the concrete effect. A missing canary is not a finding without an exploitable path and impact.

## False positive check
- Is the string in a library, version banner, documentation, test or encrypted blob rather than the target code?
- Does the code path actually parse attacker-controlled input, or is it unreachable, disabled or behind authentication?
- Is the credential a public certificate, public key, example value or test fixture? Check the context before calling it a secret.
- Does the extracted component match the device model, firmware version and architecture? Do not mix files from a different image.
- Did the vendor patch the issue in the target build? Verify on the exact version and include the control.

## Limitations
- Decompiler output can be wrong or incomplete, especially for optimized, packed or obfuscated code. Confirm with a second view or runtime test in an isolated lab.
- The sandbox has no hardware, emulator, JTAG, SPI or RF equipment. Hardware and boot testing is operator-hosted.
- FACT is not bundled and needs its own host infrastructure. Firmware extraction can consume large disk space; bound the extraction and clean `/tmp` afterwards.

## Retest property
- The new firmware or binary removes the secret, fixes the parser or adds signature verification and authentication; the old offset, string or exploit no longer works while the legitimate feature still works.
- Compare original and new hashes, re-run the same static and safe runtime check, and record the difference.

## Reporting notes
- Include vendor, model, firmware version, hash, extracted file path, offset or function, tool version, evidence IDs and redacted snippets.
- Explain the smallest fix: remove the secret and rotate it, sign updates, validate input, disable debug interfaces or add authentication. Note what was not tested.

## With Kaiken
- Tools: `terminal` (MCP: `kaiken_sandbox`) for `sha256sum`, `file`, `binwalk3`, `binwalk`, `rizin`, `radare2`, `rabin2`, `rz-bin`, `ghidra` and `strings`, `python_exec` (MCP: `kaiken_sandbox`) for parsing, `read_file` and `search_files` for workspace artifacts, `http_request` (MCP: `kaiken_http_request`) for an in-scope device or firmware web interface, `load_skill`.
- Ready call: `terminal("file /workspace/firmware.bin && binwalk3 /workspace/firmware.bin")` then copy and extract only under `/tmp`. For an in-scope device web UI, `http_request(method="GET", url="{target_url}/...")` with a control.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; sandbox network commands need `shell-network`; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME`. Firmware flashing, device boot changes and raw hardware work are outside the sandbox and need a separate person-approved plan.

## Sources
- https://github.com/ReFirmLabs/binwalk
- https://github.com/NationalSecurityAgency/ghidra
- https://ghidra-sre.org/
- https://github.com/rizinorg/rizin
- https://rizin.re/
- https://github.com/radareorg/radare2
- https://www.radare.org/n/
- https://github.com/fkie-cad/FACT_core
- https://fkie-cad.github.io/FACT_core/
