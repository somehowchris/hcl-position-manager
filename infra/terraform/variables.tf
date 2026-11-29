variable "kubeconfig_path" {
  description = "Path to the Kubernetes kubeconfig file used by the Kubernetes and Helm providers."
  type        = string
  default     = "~/.kube/config"
}

variable "kube_context" {
  description = "Required explicit kubeconfig context name (e.g., hpm-e2e). Prevents accidental targeting of the ambient active cluster."
  type        = string

  validation {
    condition     = length(trimspace(var.kube_context)) > 0
    error_message = "kube_context must be explicitly specified and non-empty to prevent accidental deployment to the ambient kubeconfig context."
  }
}

variable "namespace" {
  description = "Target Kubernetes namespace enforced with PodSecurity Standards `restricted`."
  type        = string
  default     = "hpm"
}

variable "pod_security_version" {
  description = "Kubernetes PodSecurity Standards version label applied to managed namespaces."
  type        = string
  default     = "v1.32"
}

variable "create_signer_namespace" {
  description = "Whether to provision the isolated `hpm-signer` namespace for optional air-gapped signing workloads."
  type        = bool
  default     = true
}

variable "signer_namespace" {
  description = "Name of the isolated signer namespace when `create_signer_namespace` is enabled."
  type        = string
  default     = "hpm-signer"
}

variable "release_name" {
  description = "Helm release name for the HCL Position Manager stack."
  type        = string
  default     = "hpm"
}

variable "chart_path" {
  description = "Local filesystem path to the hpm-stack Helm chart."
  type        = string
  default     = "../helm/hpm-stack"
}

variable "image_pull_policy" {
  description = "Container imagePullPolicy (`IfNotPresent`, `Always`, or `Never` for local Minikube images)."
  type        = string
  default     = "IfNotPresent"
}

variable "hpm_api_image_repository" {
  description = "Container image repository for hpm-api and hpm-worker."
  type        = string
  default     = "ghcr.io/hcl-position-manager/hpm-api"
}

variable "hpm_api_image_tag" {
  description = "Pinned container image tag for hpm-api and hpm-worker (never `:latest`)."
  type        = string
  default     = "1.0.0"
}

variable "hpm_web_image_repository" {
  description = "Container image repository for the Firn & Ice Next.js web UI."
  type        = string
  default     = "ghcr.io/hcl-position-manager/hpm-web"
}

variable "hpm_web_image_tag" {
  description = "Pinned container image tag for hpm-web (never `:latest`)."
  type        = string
  default     = "1.0.0"
}

variable "erpc_image_tag" {
  description = "Pinned container image tag for ghcr.io/erpc/erpc."
  type        = string
  default     = "0.5.0"
}

variable "otel_image_tag" {
  description = "Pinned container image tag for otel/opentelemetry-collector-contrib."
  type        = string
  default     = "0.120.0"
}

variable "persistence_size" {
  description = "PersistentVolumeClaim storage request for durable redb/rkyv state."
  type        = string
  default     = "1Gi"
}

variable "storage_class_name" {
  description = "Optional StorageClass name for the hpm-data PVC (empty uses cluster default)."
  type        = string
  default     = ""
}

variable "enable_network_policy" {
  description = "Enforce default-deny and strict RPC-only Kubernetes NetworkPolicies (ADR-001)."
  type        = bool
  default     = true
}

variable "enable_smoke" {
  description = "Deploy the ephemeral Anvil node and in-cluster E2E smoke verification Job."
  type        = bool
  default     = false
}

variable "ingress_enabled" {
  description = "Create a Kubernetes Ingress routing traffic to hpm-web."
  type        = bool
  default     = true
}

variable "ingress_host" {
  description = "Hostname configured on the hpm-web Ingress resource."
  type        = string
  default     = "hpm.local"
}

variable "erpc_egress_allowed_cidrs" {
  description = "Explicit operator-pinned IPv4 CIDRs permitted for eRPC TCP/443 upstream RPC egress (empty by default for strict default-deny; never default to 0.0.0.0/0)."
  type        = list(string)
  default     = []
}

variable "session_token" {
  description = "Optional explicit X-HPM-Session root secret (>= 32 chars). When omitted, a 64-char CSPRNG random_password is generated in encrypted Terraform state."
  type        = string
  default     = ""
  sensitive   = true

  validation {
    condition     = var.session_token == "" || length(var.session_token) >= 32
    error_message = "When supplied, session_token must be at least 32 characters of high-entropy secret material."
  }
}

variable "mainnet_rpc_upstreams" {
  description = "Ethereum Mainnet (chainId 1) JSON-RPC upstreams configured on the eRPC gateway."
  type = list(object({
    id                       = string
    endpoint                 = string
    rateLimitBudget          = string
    maxAvailableRecentBlocks = optional(number)
    getLogsMaxAllowedRange   = number
  }))
  default = [
    {
      id                     = "drpc-eth-archive-1"
      endpoint               = "https://eth.drpc.org"
      rateLimitBudget        = "drpc-archive-budget"
      getLogsMaxAllowedRange = 1000
    },
    {
      id                     = "pokt-nodies-eth-archive-1"
      endpoint               = "https://eth-pokt.nodies.app"
      rateLimitBudget        = "pokt-archive-budget"
      getLogsMaxAllowedRange = 1000
    },
    {
      id                       = "publicnode-eth-recent-1"
      endpoint                 = "https://ethereum-rpc.publicnode.com"
      rateLimitBudget          = "publicnode-budget"
      maxAvailableRecentBlocks = 128
      getLogsMaxAllowedRange   = 1000
    },
  ]
}

variable "base_rpc_upstreams" {
  description = "Base Mainnet (chainId 8453) JSON-RPC upstreams configured on the eRPC gateway."
  type = list(object({
    id                       = string
    endpoint                 = string
    rateLimitBudget          = string
    maxAvailableRecentBlocks = optional(number)
    getLogsMaxAllowedRange   = number
  }))
  default = [
    {
      id                     = "official-base-archive-8453"
      endpoint               = "https://mainnet.base.org"
      rateLimitBudget        = "sequencer-archive-budget"
      getLogsMaxAllowedRange = 1000
    },
    {
      id                     = "drpc-base-archive-8453"
      endpoint               = "https://base.drpc.org"
      rateLimitBudget        = "drpc-archive-budget"
      getLogsMaxAllowedRange = 1000
    },
    {
      id                       = "publicnode-base-recent-8453"
      endpoint                 = "https://base-rpc.publicnode.com"
      rateLimitBudget          = "publicnode-budget"
      maxAvailableRecentBlocks = 128
      getLogsMaxAllowedRange   = 1000
    },
  ]
}
