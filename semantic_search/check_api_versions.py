import requests
from azure.identity import DefaultAzureCredential
from azure.keyvault.secrets import SecretClient

VAULT_URL = "https://kv-cloud-audit.vault.azure.net/"
credential = DefaultAzureCredential()
kv_client = SecretClient(vault_url=VAULT_URL, credential=credential)

endpoint = kv_client.get_secret("search-endpoint").value
key = kv_client.get_secret("search-key").value

url = f"{endpoint}/indexes?api-version=2020-06-30"
resp = requests.get(url, headers={"api-key": key})

if resp.status_code == 200:
    print("✅ Your service supports legacy API 2020-06-30 — use this version.")
else:
    print("❌ Status", resp.status_code, "— newer API supported. Try 2023-11-01 next.")
