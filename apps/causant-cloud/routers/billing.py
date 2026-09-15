import stripe
from fastapi import APIRouter, Request, HTTPException
from main import db_pool  # Your global asyncpg connection pool

router = APIRouter(prefix="/v1/billing", tags=["Billing"])
stripe.api_key = os.getenv("STRIPE_SECRET_KEY")
ENDPOINT_SECRET = os.getenv("STRIPE_WEBHOOK_SECRET")

@router.post("/webhook")
async def stripe_webhook(request: Request):
    payload = await request.body()
    sig_header = request.headers.get("stripe-signature")

    try:
        event = stripe.Webhook.construct_event(
            payload, sig_header, ENDPOINT_SECRET
        )
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid payload")
    except stripe.error.SignatureVerificationError:
        raise HTTPException(status_code=400, detail="Invalid signature")

    # Handle the successful payment
    if event['type'] == 'checkout.session.completed':
        session = event['data']['object']
        org_id = session.get("client_reference_id") # Passed during checkout
        
        # Upgrade the organization to PRO and unlock 30-day retention
        async with db_pool.acquire() as conn:
            await conn.execute(
                """
                UPDATE organizations 
                SET plan_type = 'PRO', retention_days = 30 
                WHERE org_id = $1
                """,
                org_id
            )
            
    return {"status": "success"}