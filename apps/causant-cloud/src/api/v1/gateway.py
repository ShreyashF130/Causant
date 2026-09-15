import os
import httpx
from fastapi import FastAPI, HTTPException, Header, Request
from fastapi.responses import StreamingResponse
import boto3 # Assuming AWS KMS for Envelope Encryption
from base64 import b64decode

app = FastAPI()
kms_client = boto3.client('kms', region_name='us-east-1')
KMS_MASTER_KEY_ID = os.getenv("KMS_MASTER_KEY_ID") # The only .env variable your server needs

async def decrypt_secret(ciphertext_base64: str) -> str:
    """Decrypts the API key in-memory using the Cloud KMS."""
    try:
        response = kms_client.decrypt(
            CiphertextBlob=b64decode(ciphertext_base64),
            KeyId=KMS_MASTER_KEY_ID
        )
        return response['Plaintext'].decode('utf-8')
    except Exception as e:
        raise HTTPException(status_code=500, detail="KMS Decryption Failure")




@router.post("/{model_alias}/chat/completions")
async def secure_ai_proxy(
    model_alias: str, 
    payload: dict, 
    workspace_api_key: str = Header(...)
):
    """
    Proxies requests without exposing infrastructure.
    Inherits global middlewares and rate limiters from main.py.
    """
    # 1. Fetch encrypted config from DB using your connection pool
    # ... [DB fetching logic] ...
    
    # 2. Decrypt using your existing AES-GCM engine
    plaintext_provider_key = decrypt_vault_secret(encrypted_data, nonce)

    headers = {
        "Authorization": f"Bearer {plaintext_provider_key}",
        "Content-Type": "application/json"
    }

    client = httpx.AsyncClient(timeout=60.0)
    
    async def stream_generator():
        async with client.stream("POST", target_url, headers=headers, json=payload) as response:
            async for chunk in response.aiter_bytes():
                yield chunk

    return StreamingResponse(stream_generator(), media_type="text/event-stream")