---
name: password-cracking
description: "Load for authorized offline password and hash cracking with Hashcat and John, including mode selection, bounded runs, proof and false-positive checks."
---

# Password cracking

## When to use
- An authorized engagement produced a hash or password verifier from an in-scope test asset, dump or application, and you need to show whether it protects a credential.
- You are working offline against hashes in an isolated environment you own or an engagement copy approved for testing.
- A finding depends on proving a weak password, a missing salt or a fast hash on a test account.
- Do not use this pack for online password spraying, credential stuffing or attacks against production login endpoints. Those need explicit approval, lockout math and rate controls in the matching identity pack.

## Tool limits and safety
- The sandbox image ships `hashcat` and `john`. It has no host GPU passthrough, so Hashcat in the sandbox is limited to available CPU or OpenCL backends and is much slower than a host GPU. John's CPU modes work well for small, targeted tests. Do not claim a GPU run happened in the sandbox.
- Wordlists, rules and potfiles must come from the engagement workspace or operator input. Do not download wordlists during a scan. The image's general web wordlist is not a password dictionary; ask the operator for an approved list when one is needed.
- Crack only hashes from assets in written scope. Treat hashes, salts, recovered plaintext and potfiles as secrets. Keep them under `/tmp` or the approved workspace path, redact values in reports and delete cracking artifacts when finished.
- Do not crack real user credentials beyond the minimum needed to prove the weakness. Prefer a test account or a known test vector. Never reuse recovered credentials against other systems or accounts.

## Test steps
1. Identify the hash format, source, account type and acquisition details. Save the source request, file, dump path or evidence ID and a hash of the original artifact.
2. Match the exact Hashcat mode or John format. Many formats share a prefix but use different modes, salts or iteration counts. Record the selected mode and why it fits.
3. Start with a small, bounded test: a known word, a tiny mask or an example from the tool's documentation. Confirm the tool reports the correct backend and hash mode before a long run.
4. Use a bounded wordlist, rule or mask pass with a timeout and a potfile path under `/tmp`. Two short passes with clear limits are easier to defend than one unbounded run.
5. Verify the recovered value with an independent method: a second tool, a known test hash or a single login to an approved test account only. Never test recovered real credentials against production systems.

```bash
sha256sum /workspace/hashes.txt
hashcat -m 0 -a 0 /workspace/hashes.txt /tmp/wordlist.txt --potfile-path /tmp/kaiken.pot --status --runtime 60
john --format=raw-md5 --wordlist=/tmp/wordlist.txt --pot=/tmp/kaiken-john.pot /workspace/hashes.txt
```

- The example uses a generic raw hash mode only to show the command shape. Replace the mode and format with the exact one for the target hash. Do not put a real password or hash into case notes.

Expected result: a bounded run whose log names the hash mode and backend, plus either a verified recovery for a test hash or a clear "not recovered within the budget" result. Clean up `/tmp` potfiles and artifacts afterwards.

## Proof rule
- Record the original artifact hash, the target account or asset, the hash format and mode, the command and the exact evidence that the cracking succeeded.
- For a finding, show the security effect on an approved test identity: the weak hash was recovered and a control with a strong hash, different password or normal authentication fails, or the code-decided check shows the storage weakness. A tool "recovered" line alone is not enough if the value was not verified or the hash source is unclear.
- Redact recovered plaintext, salts and full hash values in reports. If the plaintext itself is the secret, record only that it matched the test account and the required rotation.
- If the finding is weak password hashing, the proof can be the algorithm and work factor plus a recovered test credential; do not claim account takeover without an approved login test.

## False positive check
- Is the mode right for this hash? A wrong mode can produce a false "exhausted" or a bogus recovery. Check a known example hash and confirm the potfile entry.
- Is the hash a placeholder, test fixture, empty password, locked account or disabled credential? Confirm the source and account state.
- Are salts and per-user parameters applied correctly? A rainbow-table or unsalted result does not generalise to salted hashes.
- Did a previous run leave a stale potfile entry that Hashcat or John reports again? Use a fresh potfile or check the timestamp.
- Is the target account in scope and owned by the engagement, or a real user? Stop and ask if not.

## Limitations
- No GPU passthrough in the default sandbox, no host wordlists, no internet and no distributed cracking.
- Cracking time is unpredictable. A failed bounded run is not proof the password is strong; it only means that test did not recover it.
- Hashcat and John default potfiles can persist in the container. Use explicit `/tmp` paths and delete them when finished.
- Offline cracking can be slow and resource intensive. Respect the sandbox CPU and memory limits.

## Retest property
- The password is revoked or rotated, the hashing algorithm is upgraded to a slow salted scheme with a proper work factor, and the old hash no longer verifies for the test account.
- Re-run the same mode and a control on a known hash. The new hash should not crack in the same bounded budget and normal login still works.

## Reporting notes
- Include the hash source, evidence ID, algorithm, mode, work factor, command class, bounded budget, outcome and redaction.
- Explain the smallest fix: migrate the hash, add salt and a slow KDF, remove default accounts, rate-limit online guessing and rotate exposed credentials.

## With Kaiken
- Tools: `terminal` (MCP: `kaiken_sandbox`) for `hashcat` and `john`, `read_file` and `search_files` for the acquired artifact in the project, `python_exec` (MCP: `kaiken_sandbox`) for hash-format parsing and safe verification, `http_request` (MCP: `kaiken_http_request`) for the originating HTTP evidence, `load_skill`.
- Ready call: `terminal("hashcat -m 0 -a 0 /workspace/hashes.txt /tmp/wordlist.txt --potfile-path /tmp/kaiken.pot --runtime 60")` after approved scope and a test-only hash file. For an HTTP login check, use `http_request(method="POST", url="{target_url}/login", body="...")` only with a hypothesis approval and the `http-write` approval.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; sandbox network commands need `shell-network`; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME`.

## Sources
- https://hashcat.net/wiki/
- https://github.com/hashcat/hashcat
- https://www.openwall.com/john/doc/
- https://github.com/openwall/john
