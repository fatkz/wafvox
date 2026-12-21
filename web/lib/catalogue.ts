export interface CatalogueItem {
  id: string;
  name: string;
}

export const TRAFFIC_ENTRIES = ["inline", "nginx", "apache", "adapter"] as const;

export const CONNECTOR_PROFILES: readonly CatalogueItem[] = [
  { id: "cloudflare", name: "Cloudflare WAF" },
  { id: "aws_waf", name: "AWS WAFv2" },
  { id: "google_cloud_armor", name: "Google Cloud Armor" },
  { id: "azure_front_door", name: "Azure Front Door WAF" },
  { id: "fastly_edge_acl", name: "Fastly Edge ACL" },
  { id: "akamai_client_lists", name: "Akamai Client Lists" },
  { id: "oci_waf", name: "Oracle Cloud Infrastructure WAF" },
  { id: "tencent_edgeone", name: "Tencent Cloud EdgeOne" },
  { id: "nginx_plus", name: "NGINX Plus" },
  { id: "haproxy", name: "HAProxy Runtime API" },
  { id: "crowdsec", name: "CrowdSec" },
  { id: "fortigate", name: "FortiGate External Feed" },
  { id: "panos", name: "Palo Alto PAN-OS EDL" },
];

export const PLANNED_ITEMS = ["liveVerification"] as const;

export const INSTALL_COMMANDS = ["make preflight", "make install"].join("\n");
export const DEMO_COMMANDS = ["cp .env.example .env", "make demo", "make smoke"].join("\n");
export const ADMIN_COMMAND = "make install-admin";
export const TRUST_COMMAND = "curl --cacert .local/install/pki/ca.crt https://localhost:7443/healthz";
export const AGENT_COMMANDS = [
  "sh scripts/install.sh token",
  "ORIGIN_URL=https://app.internal:8443 make install-agent",
].join("\n");
export const STOP_COMMAND = "make install-stop";
export const REMOVE_COMMAND = "make install-remove";

export const LOCAL_ADDRESSES = [
  { address: "https://localhost:7442", key: "panel" },
  { address: "https://localhost:7443", key: "control" },
  { address: "https://localhost:7444", key: "nginx" },
  { address: "https://localhost:7445", key: "inline" },
] as const;

export const NGINX_FLOW =
  "Client → NGINX (TLS, HTTP/1.1, HTTP/2) → agent pool (mutual TLS, 8444) → private origin";
export const NGINX_VERSION = "NGINX 1.30.9";
export const NGINX_UPLOAD = [
  "location = /images {",
  "  client_max_body_size 17m;",
  "  client_body_buffer_size 64k;",
  "  client_body_timeout 30s;",
  "  proxy_pass https://waf_agents;",
  "  error_page 502 504 =503 @waf_unavailable;",
  "}",
].join("\n");
export const NGINX_RELOAD = "nginx -t && nginx -s reload";
export const NGINX_VERIFY = ["make integration-nginx", "make qa-03"].join("\n");

export const APACHE_FLOW =
  "Client → Apache (TLS, HTTP/1.1, HTTP/2) → agent pool (mutual TLS, 8444) → private origin";
export const APACHE_VERSION = "Apache HTTP Server 2.4.72";
export const APACHE_UPLOAD = [
  "RewriteCond expr \"%{REQUEST_URI} != '/images' && %{HTTP:Content-Length} -gt 1048576\"",
  'RewriteRule "^" "-" [R=413,L]',
  "RewriteCond expr \"%{REQUEST_URI} == '/images' && %{HTTP:Content-Length} -gt 17825792\"",
  'RewriteRule "^" "-" [R=413,L]',
  "",
  '<Location "/images">',
  "  LimitRequestBody 17825792",
  "</Location>",
].join("\n");
export const APACHE_RELOAD = "httpd -t && httpd -k graceful";
export const APACHE_VERIFY = ["make integration-apache", "make qa-04"].join("\n");

export const PROMPT_INJECTION_CLASS = "prompt_injection";
export const FORBIDDEN_CLASSES = ["html_tag", "control", PROMPT_INJECTION_CLASS] as const;
export const PROMPT_INJECTION_REASON = "SECURITY_PROMPT_INJECTION";
export const RESPONSE_LEAK_REASON = "RESPONSE_LEAK";
export const CANARY_PREFIX = "wvxc-";
export const CANARY_TOKEN_LENGTH = 32;
export const MAX_CANARIES = 16;
