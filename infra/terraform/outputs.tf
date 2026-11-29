output "namespace" {
  description = "PodSecurity-restricted Kubernetes namespace hosting the HCL Position Manager stack."
  value       = kubernetes_namespace_v1.hpm.metadata[0].name
}

output "signer_namespace" {
  description = "Isolated signer namespace name when provisioned, else null."
  value       = var.create_signer_namespace ? kubernetes_namespace_v1.hpm_signer[0].metadata[0].name : null
}

output "release_name" {
  description = "Deployed Helm release name."
  value       = helm_release.hpm_stack.name
}

output "release_status" {
  description = "Helm release status after atomic deployment."
  value       = helm_release.hpm_stack.status
}

output "api_service_url" {
  description = "Cluster-internal service URL for hpm-api."
  value       = "http://hpm-api.${kubernetes_namespace_v1.hpm.metadata[0].name}.svc.cluster.local:8787"
}

output "web_service_url" {
  description = "Cluster-internal service URL for the Firn & Ice Next.js web UI."
  value       = "http://hpm-web.${kubernetes_namespace_v1.hpm.metadata[0].name}.svc.cluster.local:3000"
}

output "erpc_service_url" {
  description = "Cluster-internal RPC-only eRPC gateway base URL."
  value       = "http://erpc.${kubernetes_namespace_v1.hpm.metadata[0].name}.svc.cluster.local:4000"
}

output "ingress_host" {
  description = "Configured Ingress hostname for hpm-web."
  value       = var.ingress_enabled ? var.ingress_host : null
}
