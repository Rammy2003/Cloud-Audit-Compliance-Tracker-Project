from azure.identity import DefaultAzureCredential
from azure.keyvault.secrets import SecretClient

# ✅ Replace with your actual Key Vault name
vault_url = "https://kv-cloud-audit.vault.azure.net/"

# ✅ Authenticate using your Azure login (az login) or Managed Identity
credential = DefaultAzureCredential()

# ✅ Create Key Vault client
client = SecretClient(vault_url=vault_url, credential=credential)

# ✅ Try to fetch secrets
try:
    print("Connecting to Azure Key Vault...")

    client_id = client.get_secret("client-id").value
    tenant_id = client.get_secret("tenant-id").value
    client_secret = client.get_secret("client-secret").value
    connection_string = client.get_secret("connection-string").value
    cosmos_key = client.get_secret("cosmos-key").value
    cosmos_url = client.get_secret("cosmos-url").value
    subscription_id = client.get_secret("subscription-id").value

    print("\n✅ Successfully connected to Key Vault and fetched secrets!\n")
    print(f"client-id: {client_id}")
    print(f"tenant-id: {tenant_id}")
    print(f"client-secret: {client_secret[:6]}********")  # partially hidden
    print(f"connection-string: {connection_string[:40]}...")
    print(f"cosmos-key: {cosmos_key[:40]}...")
    print(f"cosmos-url: {cosmos_url}")
    print(f"subscription-id: {subscription_id}")

except Exception as e:
    print(f"\n❌ Failed to connect or fetch secrets: {e}\n")
