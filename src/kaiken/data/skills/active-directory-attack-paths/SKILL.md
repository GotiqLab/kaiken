---
name: active-directory-attack-paths
description: "Load for authorized Active Directory and Kerberos testing with BloodHound, Impacket, NetExec, Certipy and Rubeus, with proof and control rules."
---

# Active Directory attack paths

## When to use
- The engagement explicitly covers an Active Directory domain, domain controller, Kerberos, LDAP, SMB or AD Certificate Services.
- You have a low-privilege test identity from the scope or an isolated lab account you own.
- You need to verify an attack path such as a delegation edge, writable ACL, AD CS template issue or credential disclosure.
- Do not use this pack on production users you do not own, for broad password spraying, or for changes to the forest, domain or directory policy.

## Tool limits and safety
- Kaiken scope accepts `http(s)` URLs only. Active Directory protocols are not HTTP. The sandbox network is off until the operator records the `shell-network` approval, and its network policy still limits hosts and ports to recorded scope entries. If AD ports such as 88, 389, 445, 464, 636 or 3268 are not represented in scope, stop and ask the operator to record the target and ports explicitly. Never try to bypass the sandbox network policy.
- The sandbox image ships the collectors and clients: `bloodhound-ce-python`, `bloodhound-python`, `sharphound`, `certipy-ad`, `netexec`, `nxc` and `rubeus`, plus the Impacket script suite. The BloodHound CE graph server is not run inside the ephemeral sandbox; import the collected zip into the operator-hosted BloodHound CE instance. The Rubeus and SharpHound packages include Windows binaries; run those on an authorized Windows host you control and paste only redacted results.
- The sandbox is ephemeral and has no GPU. Do not start a directory service, database or long-running server inside it unless the operator explicitly approved an isolated lab setup.
- Use only test accounts and test groups supplied by the engagement. Do not lock out accounts, spray production users, delete objects, change domain policy, create persistence or request forest-wide replication unless the written scope and a person approve that specific action.

## Test steps

### 1. Map the domain
- Resolve the domain and domain controller inside the recorded scope. Record hostnames, IPs, OS versions and timestamps.
- Confirm reachable ports and protocol settings with a connect scan through the approved sandbox network path. A port banner is a lead, not proof.
- Identify LDAP signing and channel binding, SMB signing, Kerberos pre-authentication behaviour and whether NTLM is enabled. Wrong assumptions here cause false attack paths.
- Use only the low-privilege test account. If a supplied credential fails, stop after one or two attempts and ask the operator rather than guessing passwords.

```bash
nmap -sT -Pn -sV --version-light -p 88,389,445,464,636,3268,3269 {target_host}
```

Expected result: a short list of reachable AD services and protocol settings tied to the in-scope domain controller, with no authentication attempts beyond the test identity.

### 2. Collect and analyze attack paths
- Run BloodHound collection with the agreed domain and test identity. Treat collector output, zip files and the graph as sensitive engagement data. Do not upload them to a public service.
- Prefer collection methods that stay read-only. Review the collector options before running so it does not change objects or add computer accounts. If a collection method creates or edits anything, get explicit approval first.
- Import the collected data into the operator-hosted BloodHound CE instance. Look for shortest paths to the agreed test target and confirm each edge is real and reachable, not just a graph hint.
- A graph edge is a lead. Verify the exact permission or delegation with a narrow read, and keep the before and after evidence.

```bash
bloodhound-ce-python -d DOMAIN -u TEST_USER -p "$AD_PASSWORD" -ns DC_IP --zip
```

- `bloodhound-python` and `sharphound` are alternatives in the image. SharpHound.exe runs on a domain-joined Windows host. Confirm the output zip and collector version in your notes.

Expected result: a collector zip or graph export with a named candidate path for the test target, and a short list of edges that still need direct verification.

### 3. Verify each path with minimal reads
- Use `netexec` or `nxc` for protocol enumeration and `impacket-GetADUsers`, `impacket-GetUserSPNs`, `impacket-GetNPUsers` and `impacket-findDelegation` for targeted Kerberos and LDAP checks. Keep output redacted.
- Kerberoast or AS-REP checks only confirm a ticket or hash can be requested for the named test account. Offline cracking belongs in the `password-cracking` pack. Never authenticate with recovered credentials without written approval and a test account that scope allows.
- Delegation: verify constrained or resource-based delegation by checking the actual attribute, the allowed target and a controlled impersonation test only when the engagement permits it.
- Certipy: use `certipy-ad find` to enumerate CAs and templates, then verify one template condition at a time. Issuing a certificate or logging in with it needs a specific approval. Do not modify templates.
- `rubeus` in the image is the Windows binary package. Run it only on an authorized Windows host; do not expect to execute the PE directly on Linux.
- `impacket-secretsdump` and DCSync are high-impact actions. Use them only with explicit written approval, the narrowest possible target and a single read needed to prove the claim. Never dump the whole domain for exploration. Do not store raw hashes or passwords in reports.
- Relay and coercion (`impacket-ntlmrelayx`) can disrupt production authentication and are not default read-only checks. Restrict them to an isolated lab or a separately approved test with a person watching. Prove one relayed read before running more.
- Do not run broad vulnerability scans against domain controllers. Noise can lock accounts or trigger response actions.

Expected result: for each claimed path, a recorded command and a narrow read whose output differs between the unprivileged test identity and the approved path, with the exact attribute or permission cited.

## Proof rule
- Record the exact command, timestamp, target host, port, test identity, output summary and scope reference. Redact passwords, hashes, tickets, keys and personal data before saving case evidence.
- Show the condition and the difference: the same read as the unprivileged test identity fails or returns less, while the approved path succeeds for the claimed reason. For a delegation or ACL finding, cite the attribute value and the successful narrow test.
- Collector output, BloodHound edges, scanner labels and "vulnerable" module text are leads. They become proof only when a named minimal action is reproduced and recorded, or when a code-decided check proves the condition.
- A claimed shell or dump needs the session or command output linked to the target and a control showing the same command without the issue fails. Clean up created artifacts and sessions after proof.

## False positive check
- Is the object in the test domain and scope, or a stale/foreign SID, duplicate or decoy?
- Does the ACL, delegation or template check apply to the exact object and principal named, not to a child, group or different partition?
- Is the path blocked by SMB signing, LDAP signing, channel binding, Conditional Access, tiering or another control that was not tested?
- Did a collector label a permission that the test identity does not actually have? Reproduce the edge with the vendor tool or a direct read.
- For AD CS, confirm the template is published, enabled, usable by the test principal and not patched or blocked by enrollment policy.
- A cracked hash, a requested ticket or an old BloodHound edge is not access proof on its own.

## Limitations
- BloodHound CE server, Neo4j and Windows-only collectors run outside the sandbox unless the operator provides infrastructure.
- Relay, coercion, certificate issuance and credential dumping need explicit approval and a controlled lab or change window.
- Time, credentials, lockout policy and network visibility decide what is reachable. State what you could not test and why.

## Retest property
- The named permission, delegation, template, authentication or patching control is removed; the old path fails while the approved legitimate path still works.
- Re-run the same narrow read and record the new output and control. Do not retest with a full domain dump.

## Reporting notes
- Name the domain, object DN or SID, target host, test identity, command, timestamp and request or evidence ID.
- Separate what was directly observed from what the graph suggests. Give the smallest fix: remove one ACE, disable one template flag, require signing, block one delegation or rotate one exposed credential.

## With Kaiken
- Tools: `terminal` (MCP: `kaiken_sandbox`) for the image's AD clients after `shell-network` approval, `python_exec` (MCP: `kaiken_sandbox`) for local parsing, `read_file` and `search_files` for captured output, `http_request` (MCP: `kaiken_http_request`) for HTTP interfaces such as AD CS Web Enrollment or a directory API, `http_diff` for two-identity responses and `load_skill`.
- Ready call: `load_skill("active-directory-attack-paths")` then `terminal("nmap -sT -Pn -p 88,389,445 {target_host}")` after scope and approval. For an HTTP AD CS or directory endpoint, `http_request(method="GET", url="{target_url}/...")`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; sandbox network commands need `shell-network`; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` or the matching scan flags. Keep a person in the loop for every credential, delegation, certificate or dump action.

## Sources
- https://bloodhound.specterops.io/
- https://github.com/SpecterOps/BloodHound
- https://github.com/fortra/impacket
- https://github.com/Pennyw0rth/NetExec
- https://www.netexec.wiki/
- https://github.com/ly4k/Certipy
- https://github.com/GhostPack/Rubeus
