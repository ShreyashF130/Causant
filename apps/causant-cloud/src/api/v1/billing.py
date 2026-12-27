import os
import logging
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, Request, status
import asyncpg
from pydantic import BaseModel
# import stripe  # Uncomment when you pip install stripe

from src.core.security import require_workspace_access
from src.core.database import get_db_conn

logger = logging.getLogger("causant.cloud.billing")
router = APIRouter(prefix="/billing", tags=["Billing & Subscriptions"])

# Stripe Configuration (Monopoly Standard: Secrets in Env)
# stripe.api_key = os.getenv("STRIPE_SECRET_KEY")
# STRIPE_WEBHOOK_SECRET = os.getenv("STRIPE_WEBHOOK_SECRET")

# Hard limits for the Free Tier
FREE_TIER_EVENT_LIMIT = 10_000

# ==========================================
# SCHEMAS
# ==========================================
class UsageResponse(BaseModel):
    plan_type: str
    events_this_month: int
    event_limit: int | None
    is_exhausted: bool
    billing_period_start: str

class CheckoutRequest(BaseModel):
    success_url: str
    cancel_url: str

# ==========================================
# 1. USAGE METERING (The Dashboard Endpoint)
# ==========================================
@router.get("/usage/{workspace_id}", response_model=UsageResponse)
async def get_workspace_usage(
    workspace_id: str,
    verified_workspace_id: str = Depends(require_workspace_access),
    conn: asyncpg.Connection = Depends(get_db_conn)
):
    """
    Calculates how many telemetry events this workspace has consumed this month.
    Used by the Next.js frontend to show the usage progress bar.
    """
    # 1. Get the Organization's Plan Type
    org_record = await conn.fetchrow(
        """
        SELECT o.org_id, o.plan_type 
        FROM workspaces w
        JOIN organizations o ON w.org_id = o.org_id
        WHERE w.workspace_id = $1
        """,
        verified_workspace_id
    )
    
    if not org_record:
        raise HTTPException(status_code=404, detail="Workspace organization not found.")
        
    plan_type = (org_record["plan_type"] or "FREE").upper()
    org_id = org_record["org_id"]

    # 2. Calculate usage for the current calendar month
    current_month_start = datetime.utcnow().replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    
    events_count = await conn.fetchval(
        """
        SELECT COUNT(*)
        FROM public.telemetry_sessions ts
        JOIN public.workspaces w ON ts.workspace_id = w.workspace_id
        WHERE w.org_id = $1 AND ts.created_at >= $2
        """,
        org_id, current_month_start
    ) or 0

    # 3. Apply Enforcement Logic
    limit = FREE_TIER_EVENT_LIMIT if plan_type == "FREE" else None
    is_exhausted = (plan_type == "FREE" and events_count >= FREE_TIER_EVENT_LIMIT)

    return UsageResponse(
        plan_type=plan_type,
        events_this_month=events_count,
        event_limit=limit,
        is_exhausted=is_exhausted,
        billing_period_start=current_month_start.isoformat()
    )

# ==========================================
# 2. CHECKOUT GENERATOR (The Upsell Engine)
# ==========================================
@router.post("/checkout/{workspace_id}")
async def create_checkout_session(
    workspace_id: str,
    request: CheckoutRequest,
    verified_workspace_id: str = Depends(require_workspace_access),
    conn: asyncpg.Connection = Depends(get_db_conn)
):
    """
    Generates a secure Stripe Checkout URL. 
    The Next.js frontend redirects the user to this URL when they click "Upgrade".
    """
    stripe_key = os.getenv("STRIPE_SECRET_KEY", "").strip()
    if not stripe_key:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="Stripe billing is not configured: STRIPE_SECRET_KEY is unset.",
        )

    try:
        import stripe
        stripe.api_key = stripe_key
        session = stripe.checkout.Session.create(
            payment_method_types=["card"],
            line_items=[{
                "price": os.getenv("STRIPE_PRO_PRICE_ID"),
                "quantity": 1,
            }],
            mode="subscription",
            success_url=request.success_url,
            cancel_url=request.cancel_url,
            client_reference_id=verified_workspace_id,
        )
        return {"checkout_url": session.url}
    except ImportError:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="Stripe SDK is not installed on this server.",
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# ==========================================
# 3. STRIPE WEBHOOK (The Source of Truth)
# ==========================================
@router.post("/webhook")
async def stripe_webhook(request: Request, conn: asyncpg.Connection = Depends(get_db_conn)):
    """
    Listens for Stripe payment success events.
    Verifies stripe-signature via STRIPE_WEBHOOK_SECRET and fails closed with HTTP 501
    when Stripe billing is not configured.
    """
    stripe_secret = os.getenv("STRIPE_SECRET_KEY", "").strip()
    webhook_secret = os.getenv("STRIPE_WEBHOOK_SECRET", "").strip()
    if not stripe_secret or not webhook_secret:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="Stripe webhook is not configured.",
        )

    payload = await request.body()
    sig_header = request.headers.get("stripe-signature") or request.headers.get("Stripe-Signature")
    if not sig_header:
        raise HTTPException(status_code=400, detail="Missing Stripe-Signature header.")

    try:
        import stripe
        stripe.api_key = stripe_secret
        event = stripe.Webhook.construct_event(payload, sig_header, webhook_secret)
    except ImportError:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="Stripe SDK is not installed on this server.",
        )
    except Exception as e:
        logger.error(f"Stripe Webhook Error: {str(e)}")
        raise HTTPException(status_code=400, detail="Invalid Stripe signature")

    if event.get("type") == "checkout.session.completed":
        session = event.get("data", {}).get("object", {})
        workspace_id = session.get("client_reference_id")
        if workspace_id and conn is not None:
            await conn.execute(
                """
                UPDATE organizations SET plan_type = 'PRO'
                WHERE org_id = (SELECT org_id FROM workspaces WHERE workspace_id = $1)
                """,
                workspace_id,
            )
            logger.info(f"[*] Upgraded workspace {workspace_id} to PRO tier.")

    return {"status": "processed"}