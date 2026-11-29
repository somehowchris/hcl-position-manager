locals {
  pod_security_labels = {
    "pod-security.kubernetes.io/enforce"         = "restricted"
    "pod-security.kubernetes.io/enforce-version" = var.pod_security_version
    "pod-security.kubernetes.io/audit"           = "restricted"
    "pod-security.kubernetes.io/audit-version"   = var.pod_security_version
    "pod-security.kubernetes.io/warn"            = "restricted"
    "pod-security.kubernetes.io/warn-version"    = var.pod_security_version
    "app.kubernetes.io/part-of"                  = "hpm-stack"
    "app.kubernetes.io/managed-by"               = "terraform"
  }

  effective_session_token = var.session_token != "" ? var.session_token : random_password.session_token[0].result

  helm_values = {
    namespace = {
      create = false
      name   = var.namespace
    }
    networkPolicy = {
      enabled = var.enable_network_policy
    }
    auth = {
      createSecret   = false
      existingSecret = kubernetes_secret_v1.hpm_session.metadata[0].name
      secretKey      = "HPM_SESSION_TOKEN"
    }
    persistence = {
      enabled          = true
      size             = var.persistence_size
      storageClassName = var.storage_class_name
    }
    erpc = {
      egressAllowedCidrs = var.erpc_egress_allowed_cidrs
      image = {
        tag        = var.erpc_image_tag
        pullPolicy = "IfNotPresent"
      }
      upstreams = {
        mainnet = var.mainnet_rpc_upstreams
        base    = var.base_rpc_upstreams
      }
    }
    otelCollector = {
      enabled = true
      image = {
        tag        = var.otel_image_tag
        pullPolicy = "IfNotPresent"
      }
    }
    api = {
      image = {
        repository = var.hpm_api_image_repository
        tag        = var.hpm_api_image_tag
        pullPolicy = var.image_pull_policy
      }
    }
    worker = {
      enabled = true
      image = {
        repository = var.hpm_api_image_repository
        tag        = var.hpm_api_image_tag
        pullPolicy = var.image_pull_policy
      }
    }
    web = {
      image = {
        repository = var.hpm_web_image_repository
        tag        = var.hpm_web_image_tag
        pullPolicy = var.image_pull_policy
      }
    }
    ingress = {
      enabled = var.ingress_enabled
      host    = var.ingress_host
    }
    smoke = {
      enabled = var.enable_smoke
      anvil = {
        enabled = var.enable_smoke
      }
      job = {
        image = {
          repository = var.hpm_api_image_repository
          tag        = var.hpm_api_image_tag
          pullPolicy = var.image_pull_policy
        }
      }
    }
  }
}

resource "kubernetes_namespace_v1" "hpm" {
  metadata {
    name   = var.namespace
    labels = local.pod_security_labels
  }
}

resource "kubernetes_namespace_v1" "hpm_signer" {
  count = var.create_signer_namespace ? 1 : 0

  metadata {
    name   = var.signer_namespace
    labels = local.pod_security_labels
  }
}

resource "random_password" "session_token" {
  count   = var.session_token == "" ? 1 : 0
  length  = 64
  special = false
}

resource "kubernetes_secret_v1" "hpm_session" {
  metadata {
    name      = "hpm-session"
    namespace = kubernetes_namespace_v1.hpm.metadata[0].name
    labels = {
      "app.kubernetes.io/name"       = "hpm-api"
      "app.kubernetes.io/part-of"    = "hpm-stack"
      "app.kubernetes.io/managed-by" = "terraform"
    }
  }

  type = "Opaque"

  data = {
    HPM_SESSION_TOKEN = local.effective_session_token
  }
}

resource "helm_release" "hpm_stack" {
  name             = var.release_name
  namespace        = kubernetes_namespace_v1.hpm.metadata[0].name
  chart            = var.chart_path
  create_namespace = false
  atomic           = true
  cleanup_on_fail  = true
  wait             = true
  timeout          = 300

  values = [
    yamlencode(local.helm_values),
  ]

  depends_on = [
    kubernetes_secret_v1.hpm_session,
  ]
}
