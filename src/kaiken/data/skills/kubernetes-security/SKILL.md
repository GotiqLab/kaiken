---
name: kubernetes-security
description: "Load to review a Kubernetes cluster, kubelet, etcd, dashboard or container workload for defensive misconfigurations: detect, explain the risk, and fix. Read-only verification only."
---

# Kubernetes security review

## When to use
- Reviewing a cluster, pod spec, Helm chart, Kustomize overlay or container image for misconfiguration.
- A manifest, service, certificate or dashboard names Kubernetes, OpenShift, kubelet, etcd or a container registry.
- You want to confirm a hardening control is present and prove it holds, not to attack the cluster.
- This pack is detection and remediation only. It gives no exploitation steps. For adversarial testing load `kubernetes-and-containers`.
- Only review clusters, workloads and manifests in recorded scope, with the operator's authorization. Read-only checks first; any live-cluster query must be in scope and non-mutating.
- Tool limits: the sandbox image has no Kubernetes client. Test in-scope API server, kubelet and dashboard endpoints with `http_request`; read manifests, Helm values and `NetworkPolicy` objects with `read_file`, `search_files` and `rg`. RBAC enumeration that needs a cluster client uses operator-provided output from outside the sandbox.

## API server and kubelet exposure
- Check: send an unauthenticated `http_request` to `/version`, `/api` and `/apis` and confirm a 401/403, not a 200 with objects. Review which anonymous or unauthenticated identities are granted access in the operator-provided cluster-role output.
- Check: kubelet read-only port 10255 should be closed; the authenticated port 10250 should reject anonymous `/pods` and `/metrics` reads. A plain GET returning pod data is the finding, not the open port alone.
- Risk: anonymous API or kubelet read exposes workloads, secrets references and the cluster's internal shape to anyone who can reach the port.
- Fix: set `--anonymous-auth=false` on the API server and kubelet, enable kubelet `--authorization-mode=Webhook`, and restrict ports 6443/10250/10255 to the control plane subnet. Re-run the anonymous query and confirm it now denies.

## Dashboard and exposed consoles
- Check: look for the Kubernetes Dashboard, Argo CD, Rancher, Kubeflow, Grafana or Prometheus reachable without auth or with skip-login enabled. Confirm each prompts for a credential and is not published to the internet.
- Risk: an unauthenticated dashboard is a direct read (and often write) path into every namespace.
- Fix: require authentication, disable skip-login, put the console behind an authenticating ingress or VPN, and bind its service account to the least role it needs.

## RBAC and service accounts
- Check: from the operator-provided `ClusterRoleBinding`/`RoleBinding` output, flag bindings of `cluster-admin` (or wildcard `verbs: ["*"]` / `resources: ["*"]`) to users, groups, `system:anonymous`, `system:authenticated` or default service accounts, and confirm what a low-privilege identity can actually do.
- Check: pods that mount the default service account token they do not use; look for `automountServiceAccountToken: true` where it is not needed.
- Risk: over-broad RBAC and auto-mounted tokens widen what any single compromised workload can reach.
- Fix: replace wildcards with explicit verbs and resources, scope bindings to namespaces, give each workload its own minimal service account, and set `automountServiceAccountToken: false` by default. Verify against the re-checked RBAC output.

## Pod and container hardening
- Check: scan specs for `privileged: true`, `hostPID`, `hostIPC`, `hostNetwork`, `hostPath` mounts, added capabilities (`SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`) and a missing or weak `securityContext`. `search_files(query="privileged", glob="*.yaml")` surfaces these fast.
- Check: containers running as root (`runAsNonRoot` unset), writable root filesystems, and mounted container sockets (`docker.sock`, containerd, CRI-O).
- Risk: these settings weaken the pod/node boundary; a privileged or host-mounted pod effectively shares the node.
- Fix: set `runAsNonRoot: true`, drop all capabilities and add back only what is needed, set `readOnlyRootFilesystem: true`, remove host namespaces and `hostPath`, and enforce a Pod Security Admission `restricted` profile. Re-apply and confirm the admission controller rejects the old spec.

## Network policy
- Check: confirm each namespace has a default-deny `NetworkPolicy` and that pods cannot freely reach other namespaces, the API server or internal databases. No policy means flat, open pod networking.
- Risk: flat networking lets one compromised pod talk to everything, with no segmentation.
- Fix: apply a default-deny ingress/egress policy per namespace and allow only required flows. Verify a disallowed connection is now refused.

## Secrets, etcd and transport
- Check: look for secrets passed as plain env vars or stored in ConfigMaps, and confirm etcd uses encryption-at-rest (`EncryptionConfiguration`) rather than storing Secret objects in plaintext.
- Check: etcd ports 2379/2380 should require client certificates and never answer unauthenticated v2/v3 reads. Confirm ingress serves valid TLS and redirects HTTP.
- Risk: secrets in env/ConfigMaps or unencrypted etcd expose credentials to anyone with read access or an etcd backup; exposed etcd is full cluster state.
- Fix: use Secret objects mounted as files (or an external secrets manager), enable etcd encryption-at-rest, restrict etcd to mutual TLS on the control-plane network, and enforce TLS with HSTS at ingress. Record only masked key names, never values.

## Container image hygiene
- Check: flag images pinned to `latest` or no tag, images that run as root, and registries that allow anonymous pull of images with baked-in secrets. Prefer digests over mutable tags.
- Risk: mutable tags make deploys non-reproducible and let a poisoned tag ship silently; root images remove a layer of isolation.
- Fix: pin images by digest, scan images in CI, set a non-root user in the Dockerfile, and require signed images via admission policy.

## Prove it and verify the fix
- A finding needs evidence: the exact manifest field, endpoint response or `can-i` result that shows the misconfiguration, captured read-only.
- An open port, version banner or 403 with a hint is not a finding on its own. Show the setting, the denied-vs-allowed behavior, and the identity involved.
- A fix needs verification: re-run the same read-only check after remediation and confirm the control now holds while normal workloads keep running. Redact tokens, secret values and full kubeconfigs.

## Reporting notes
- Name the cluster or workload, the object and field, the identity evaluated, and whether the issue is reachable from the internet or only from a compromised pod; severity and fix differ.
- Tie every finding to an observed response or manifest line. Do not list open ports or versions without demonstrated impact.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`) for in-scope API server, kubelet and dashboard reads, `http_diff` (MCP: `kaiken_http_diff`), `read_file` and `search_files` for manifests, `terminal` (MCP: `kaiken_sandbox`) for `rg`, `opengrep` and read-only `curl`, `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/version")` to confirm the anonymous-auth posture; `search_files(query="privileged", glob="*.yaml")` and `search_files(query="hostPath", glob="*.yaml")` to review pod specs; `read_file` on Helm values and `NetworkPolicy` manifests.
- Approval: read-only GET requests and manifest reads need no approval. Any write request, method override or request with a body needs the `http-write` approval; live active checks need a hypothesis approval; sandbox network commands need `shell-network`; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
