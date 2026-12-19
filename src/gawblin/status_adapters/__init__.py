"""Provider account metadata adapters, constructed without importing SDKs."""


def default_adapters():
    from .aws_iam import AwsIamAdapter
    from .azure_devops import AzureDevopsAdapter
    from .cloudflare import CloudflareAdapter
    from .databricks import DatabricksAdapter
    from .entra import EntraAdapter
    from .gitlab import GitlabAdapter
    from .google_iam import GoogleIamAdapter
    from .hcp_terraform import HcpTerraformAdapter
    from .oci_iam import OciIamAdapter
    from .snowflake import SnowflakeAdapter
    from .vault import VaultAdapter

    return {
        "aws": AwsIamAdapter(),
        "gcp": GoogleIamAdapter(),
        "oci": OciIamAdapter(),
        "cloudflare": CloudflareAdapter(),
        "gitlab": GitlabAdapter(),
        "entra": EntraAdapter(),
        "databricks": DatabricksAdapter(),
        "azure-devops": AzureDevopsAdapter(),
        "snowflake": SnowflakeAdapter(),
        "vault": VaultAdapter(),
        "hcp-terraform": HcpTerraformAdapter(),
    }
