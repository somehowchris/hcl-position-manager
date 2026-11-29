# HCL Position Manager — Terraform / OpenTofu Deployment Module

Provisions the PodSecurity `restricted` Kubernetes namespaces (`hpm` and optional `hpm-signer`), an ephemeral CSPRNG `X-HPM-Session` Secret (`random_password`, 64 chars, or an explicitly supplied sensitive token >= 32 chars), and the hardened [`infra/helm/hpm-stack`](../helm/hpm-stack) Helm release with kernel-enforced RPC-only Calico `NetworkPolicy` isolation (`ADR-001`).

## Quick Start (Local Minikube with Calico CNI)

`kube_context` is **required** so Terraform/OpenTofu never silently targets an ambient kubeconfig context. Always review the saved plan file before applying:

```bash
tofu -chdir=infra/terraform init
tofu -chdir=infra/terraform plan \
  -var='kube_context=hpm-e2e' \
  -var='image_pull_policy=Never' \
  -var='hpm_api_image_repository=hpm-api' \
  -var='hpm_api_image_tag=local' \
  -var='hpm_web_image_repository=hpm-web' \
  -var='hpm_web_image_tag=local' \
  -var='storage_class_name=standard' \
  -var='erpc_egress_allowed_cidrs=["203.0.113.10/32"]' \
  -var='enable_smoke=true' \
  -out=tfplan
tofu -chdir=infra/terraform apply tfplan
```

## Security Guarantees

- **Explicit Cluster Target:** `var.kube_context` is required and validated non-empty (no silent fallback to the active context).
- **PodSecurity Admission `restricted`:** Applied to both `hpm` and `hpm-signer` namespaces (`v1.32`).
- **Zero Hardcoded or Predictable Secrets:** `HPM_SESSION_TOKEN` is never committed and Helm `auth.createSecret` stays `false`; either pass `-var="session_token=..."` (`sensitive = true`, >= 32 chars) from a secret manager or let `random_password.session_token` mint a 64-character CSPRNG secret at apply time.
- **Strict Default-Deny eRPC Egress:** `erpc_egress_allowed_cidrs` defaults to `[]` (never `0.0.0.0/0`); operators explicitly pin allowed RPC upstream `/32` or provider CIDRs.
- **Swappable RPC Upstreams:** Override `mainnet_rpc_upstreams` / `base_rpc_upstreams` to swap public RPCs for self-hosted Reth / Base-Reth nodes without changing workload code.
- **Trivy IaC Compliance:** Validated with `trivy config --severity CRITICAL,HIGH --exit-code 1 infra/terraform/`.
