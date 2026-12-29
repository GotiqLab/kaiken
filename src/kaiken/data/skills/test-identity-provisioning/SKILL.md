---
name: test-identity-provisioning
description: "Load when authenticated testing needs a real signup and no test account exists yet."
---

# Test identity provisioning

## When to use
- A hypothesis needs a logged-in user (IDOR, session, role boundary, business logic) and `scope.identities` has no named user that fits.
- The target's signup flow needs an email you can receive mail at (a verification link, a code, an OTP).
- Do not invent an email address, guess at a mailbox you don't control, or skip authenticated testing because "no account exists." Provision one.

## How
1. Call `kaiken_provision_identity` with a short `label` (for example `kreator` or `brand`, matching the role you're signing up as). It needs the `identity-provisioning` approval, the same way sandbox tools need `shell-network`: if it isn't approved yet, the tool tells you the exact command for the user to run in their own terminal. Show it and wait; never run it yourself.
2. Sign up on the target with the returned `address`, through `kaiken_http_request` as usual, like any other in-scope traffic. Pick your own password and keep a note of it for cleanup later.
3. If the target emails a verification link or code, call `kaiken_check_inbox` with the `provider` and `token` `kaiken_provision_identity` returned to list what's arrived, then again with `message_id` to read one message's subject and body.
4. Finish the signup (click the link, submit the code) through `kaiken_http_request`, same as any other target request.

## What this is and isn't
- `kaiken_provision_identity` and `kaiken_check_inbox` talk to a disposable mail provider, never the target. That traffic is not scope-checked, doesn't use the request budget, and isn't logged as target evidence: it exists only to receive one signup email.
- This is for creating your own test accounts, not for anything that touches a real customer's identity or inbox.
- At the end of the case, list every mailbox and account you created (address, role, where you signed up) so a human can clean it up. Kaiken does not delete test accounts for you.
- MCP only for now: these two tools are not in the own agent loop (`kaiken run`/`kaiken scan`), only the MCP server used by a host coding agent.

## With Kaiken
- Tools: `kaiken_provision_identity`, `kaiken_check_inbox`, then `kaiken_http_request` to sign up and verify.
- Ready call: `kaiken_provision_identity(label="kreator")`, then `kaiken_http_request(method="POST", url="{target_url}/signup", body='{"email": "<address>", "password": "<your-pick>"}')`.
- Approval: `kaiken_provision_identity` and `kaiken_check_inbox` need the `identity-provisioning` approval; never self-approve. Read-only GET requests to sign up need no approval; any write request needs the `http-write` approval, and an active test needs its hypothesis approval. The user records approvals with `kaiken approve identity-provisioning --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
