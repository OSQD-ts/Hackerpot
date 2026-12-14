/**
 * `[secrets]`: where secret references are resolved from, and how often.
 * @experimental
 */
export interface SecretsConfig {
  /** Re-resolve every reference this often and apply what changed. 0 (the default) is off. */
  refreshSeconds: number;
  /** Deadline on each provider call, ms. */
  timeoutMs: number;
  vault: VaultSecretsConfig;
  aws: AwsSecretsConfig;
  gcp: GcpSecretsConfig;
  azure: AzureSecretsConfig;
}

/**
 * `[secrets.vault]`: HashiCorp Vault, KV version 2.
 * @experimental
 */
export interface VaultSecretsConfig {
  /** `https://vault.internal:8200`. Falls back to VAULT_ADDR. */
  address: string;
  /** Enterprise namespace, sent as X-Vault-Namespace. Falls back to VAULT_NAMESPACE. */
  namespace: string;
  /** PEM bundle trusted for the Vault's certificate. Falls back to VAULT_CACERT. */
  caFile: string;
  auth: "token" | "approle" | "kubernetes";
  /** For `auth = "token"`: the token, literally or as `file:`/`env:`. Falls back to VAULT_TOKEN. */
  token: string;
  /** Where the auth method is mounted. Empty means its default path (`approle`, `kubernetes`). */
  authMount: string;
  /** For AppRole. */
  roleId: string;
  /** For AppRole: the secret id, literally or as `file:`/`env:`. */
  secretId: string;
  /** For Kubernetes auth: the Vault role. */
  role: string;
  /** For Kubernetes auth: the service-account token presented to Vault. */
  jwtFile: string;
}

/**
 * `[secrets.aws]`: AWS Secrets Manager.
 * @experimental
 */
export interface AwsSecretsConfig {
  /** Region. Falls back to AWS_REGION / AWS_DEFAULT_REGION; an ARN's own region wins for that secret. */
  region: string;
  /** Override for the Secrets Manager endpoint (a VPC endpoint). Empty means the regional default. */
  endpoint: string;
  /** Override for the STS endpoint used for web identity. Empty means the regional default. */
  stsEndpoint: string;
  /** Override for the KMS endpoint used by `[store.file] kms = "aws-kms:…"`. Empty means `https://kms.<key region>.amazonaws.com`. */
  kmsEndpoint: string;
  /** Instance metadata service. */
  imdsEndpoint: string;
  /** Where credentials come from. `auto` tries the environment, then web identity, then IMDSv2. */
  credentials: "auto" | "env" | "web-identity" | "imds";
}

/**
 * `[secrets.gcp]`: Google Secret Manager.
 * @experimental
 */
export interface GcpSecretsConfig {
  /** A service-account JSON key. Empty uses GOOGLE_APPLICATION_CREDENTIALS, else the metadata server. */
  credentialsFile: string;
  endpoint: string;
  metadataEndpoint: string;
  /** Cloud KMS, for `[store.file] kms = "gcp-kms:…"`. A regional endpoint (`https://cloudkms.<location>.rep.googleapis.com`) keeps calls in the key's location. */
  kmsEndpoint: string;
}

/**
 * `[secrets.azure]`: Azure Key Vault.
 * @experimental
 */
export interface AzureSecretsConfig {
  auth: "managed-identity" | "client-credentials" | "workload-identity";
  /** Falls back to AZURE_TENANT_ID. */
  tenantId: string;
  /** For a user-assigned identity or an app registration. Falls back to AZURE_CLIENT_ID. */
  clientId: string;
  /** For client credentials, literally or as `file:`/`env:`. Falls back to AZURE_CLIENT_SECRET. */
  clientSecret: string;
  /** DNS suffix of the vaults: `vault.azure.net`, or a sovereign cloud's. */
  vaultSuffix: string;
  /** Override for the vault URL, with `{vault}` standing for the vault name. Empty means `https://{vault}.<vault_suffix>`. */
  endpoint: string;
  authority: string;
  imdsEndpoint: string;
  /** For workload identity: the federated token file. Falls back to AZURE_FEDERATED_TOKEN_FILE. */
  federatedTokenFile: string;
}

/** @experimental */
export function defaultSecretsConfig(): SecretsConfig {
  return {
    refreshSeconds: 0,
    timeoutMs: 5_000,
    vault: { address: "", namespace: "", caFile: "", auth: "token", token: "", authMount: "", roleId: "", secretId: "", role: "", jwtFile: "/var/run/secrets/kubernetes.io/serviceaccount/token" },
    aws: { region: "", endpoint: "", stsEndpoint: "", kmsEndpoint: "", imdsEndpoint: "http://169.254.169.254", credentials: "auto" },
    gcp: { credentialsFile: "", endpoint: "https://secretmanager.googleapis.com", metadataEndpoint: "http://metadata.google.internal", kmsEndpoint: "https://cloudkms.googleapis.com" },
    azure: {
      auth: "managed-identity",
      tenantId: "",
      clientId: "",
      clientSecret: "",
      vaultSuffix: "vault.azure.net",
      endpoint: "",
      authority: "https://login.microsoftonline.com",
      imdsEndpoint: "http://169.254.169.254",
      federatedTokenFile: "",
    },
  };
}
