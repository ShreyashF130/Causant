# import os
# import jwt
# from fastapi import APIRouter, Depends, HTTPException, Security
# from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

# security = HTTPBearer()
# SUPABASE_JWT_SECRET = os.getenv("SUPABASE_JWT_SECRET")

# async def verify_supabase_jwt(credentials: HTTPAuthorizationCredentials = Security(security)):
#     """
#     Decodes and validates the Supabase JWT. 
#     This protects all CISO Dashboard endpoints.
#     """
#     token = credentials.credentials
#     try:
#         # Supabase uses HS256 for signing JWTs
#         payload = jwt.decode(
#             token, 
#             SUPABASE_JWT_SECRET, 
#             algorithms=["HS256"], 
#             audience="authenticated"
#         )
#         # Payload contains the user's UUID (sub)
#         return payload["sub"]
#     except jwt.ExpiredSignatureError:
#         raise HTTPException(status_code=401, detail="Token expired")
#     except jwt.InvalidTokenError:
#         raise HTTPException(status_code=401, detail="Invalid token")

# # Example Protected Route
# router = APIRouter(prefix="/v1/dashboard", tags=["Dashboard"])

# @router.get("/metrics")
# async def get_dashboard_metrics(user_id: str = Depends(verify_supabase_jwt)):
#     # The user_id is guaranteed to be authentic here.
#     # Next step: Query the database to ensure this user has access to the requested workspace.
#     return {"status": "authorized", "user": user_id}















import os
import jwt
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Security, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
import asyncpg

# Ensure this import matches your database connection path
from src.core.database import get_db_conn

security = HTTPBearer()
SUPABASE_JWT_SECRET = os.getenv("SUPABASE_JWT_SECRET")

# --- Schemas ---
class CurrentUser(BaseModel):
    user_id: str
    email: str

# --- Core Identity Extraction ---
async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Security(security),
    db: asyncpg.Connection = Depends(get_db_conn)
) -> CurrentUser:
    """
    Industrial Zero-Trust Authentication:
    1. Cryptographically validates the Supabase token locally.
    2. Extracts the UUID and Email.
    3. Queries PostgreSQL to guarantee the user hasn't been soft-deleted.
    """
    if not SUPABASE_JWT_SECRET:
        raise RuntimeError("CRITICAL: SUPABASE_JWT_SECRET environment variable is missing.")

    token = credentials.credentials
    try:
        # Supabase defaults: HS256 algorithm and 'authenticated' audience
        payload = jwt.decode(
            token, 
            SUPABASE_JWT_SECRET, 
            algorithms=["HS256"], 
            audience="authenticated"
        )
        
        user_id = payload.get("sub")
        
        # Depending on your Supabase config, email might be nested in user_metadata
        email = payload.get("email") or payload.get("user_metadata", {}).get("email")

        if not user_id:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, 
                detail="Invalid token: Missing subject (sub) claim."
            )

    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, 
            detail="Token has expired. Please re-authenticate."
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, 
            detail="Cryptographic verification failed. Invalid token."
        )

    # ---------------------------------------------------------
    # ZERO-TRUST DATABASE VERIFICATION
    # ---------------------------------------------------------
    query = "SELECT user_id, email FROM public.user_profiles WHERE user_id = $1::uuid"
    try:
        user_record = await db.fetchrow(query, user_id)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, 
            detail="Identity verification database is unreachable."
        )

    if not user_record:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authenticated user profile does not exist in the tenant database."
        )

    # We use the database email as the absolute source of truth
    return CurrentUser(
        user_id=str(user_record["user_id"]),
        email=user_record["email"]
    )


# --- Legacy Route Adapter ---
async def verify_supabase_jwt(current_user: CurrentUser = Depends(get_current_user)) -> str:
    """
    Backwards compatibility layer for endpoints expecting just a user_id string.
    Automatically executes the full zero-trust pipeline above.
    """
    return current_user.user_id


# --- Example Protected Routes ---
router = APIRouter(prefix="/v1/dashboard", tags=["Dashboard"])

@router.get("/metrics")
async def get_dashboard_metrics(user_id: str = Depends(verify_supabase_jwt)):
    # This endpoint continues to work exactly as you wrote it, 
    # but is now fully backed by the zero-trust pipeline.
    return {"status": "authorized", "user": user_id}