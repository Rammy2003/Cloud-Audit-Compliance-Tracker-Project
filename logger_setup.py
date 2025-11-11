import logging
from opencensus.ext.azure.log_exporter import AzureLogHandler
from azure.identity import DefaultAzureCredential
from azure.keyvault.secrets import SecretClient

# Your Key Vault URL
KEY_VAULT_URL = "https://kv-cloud-audit.vault.azure.net/"

# Authenticate using DefaultAzureCredential
credential = DefaultAzureCredential()
kv_client = SecretClient(vault_url=KEY_VAULT_URL, credential=credential)

# Fetch the Application Insights Connection String from Key Vault
APP_INSIGHTS_KEY = kv_client.get_secret("appinsights").value

def get_logger():
    logger = logging.getLogger("cloud_audit_logger")
    handler = AzureLogHandler(connection_string=APP_INSIGHTS_KEY)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    return logger

if __name__ == "__main__":
    logger = get_logger()
    logger.error("CLOUDAUDIT-TEST: Logger test to trigger Azure alert")

