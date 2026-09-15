import secrets
import uuid
from datetime import datetime, timezone, timedelta
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, EmailStr
import asyncpg
from routers.auth import get_current_user, CurrentUser
# Adjust these imports to match your actual project structure
from src.core.database import get_db_conn
# from src.core.auth import get_current_user  <-- Assume this returns an object with .user_id

router = APIRouter(prefix="/orgs/{org_slug}/team", tags=["Team & RBAC"])

# --- Pydantic Schemas ---
class InviteMemberSchema(BaseModel):
    email: EmailStr
    role: str



# --- Core Helpers ---
def is_valid_uuid(val: str) -> bool:
    try:
        uuid.UUID(str(val))
        return True
    except ValueError:
        return False

async def resolve_org_id(db: asyncpg.Connection, identifier: str) -> str:
    """Dynamically resolves whether the frontend sent a UUID org_id or a text slug."""
    if is_valid_uuid(identifier):
        query = "SELECT org_id, slug FROM public.organizations WHERE org_id = $1::uuid"
    else:
        query = "SELECT org_id, slug FROM public.organizations WHERE slug = $1"
        
    row = await db.fetchrow(query, identifier)
    
    if not row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, 
            detail=f"Organization '{identifier}' not found."
        )
    return str(row["org_id"])

async def verify_admin_or_owner(db: asyncpg.Connection, org_id: str, user_id: str) -> str:
    """Verifies RBAC clearance via raw SQL. Returns the role if authorized."""
    query = """
        SELECT role FROM public.organization_members
        WHERE org_id = $1::uuid AND user_id = $2::uuid
    """
    row = await db.fetchrow(query, org_id, user_id)
    
    if not row or row["role"] not in ["OWNER", "ADMIN"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: ADMIN or OWNER clearance required."
        )
    return row["role"]

# --- Endpoints ---

@router.get("")
async def get_team_overview(
    org_slug: str,
    db: asyncpg.Connection = Depends(get_db_conn),
    current_user: CurrentUser = Depends(get_current_user)
):
    """Fetches members, pending invitations, and the requester's actual RBAC role."""
    
    # 1. Dynamically resolve the Organization ID
    org_id = await resolve_org_id(db, org_slug)

    # 2. Fetch Requester's Role
    my_role_query = """
        SELECT role FROM public.organization_members
        WHERE org_id = $1::uuid AND user_id = $2::uuid
    """
    my_membership = await db.fetchrow(my_role_query, org_id, current_user.user_id)
    
    if not my_membership:
        raise HTTPException(status_code=403, detail="You are not a member of this organization.")

    # 3. Fetch Active Members (JOIN user_profiles)
    members_query = """
        SELECT 
            up.user_id, 
            up.email, 
            up.full_name, 
            om.role, 
            om.joined_at
        FROM public.organization_members om
        JOIN public.user_profiles up ON om.user_id = up.user_id
        WHERE om.org_id = $1::uuid
        ORDER BY om.joined_at ASC
    """
    members_records = await db.fetch(members_query, org_id)
    
    members_list = [{
        "user_id": str(r["user_id"]),
        "email": r["email"],
        "full_name": r["full_name"] or r["email"].split("@")[0],
        "role": r["role"],
        "joined_at": r["joined_at"].isoformat() if r["joined_at"] else None
    } for r in members_records]

    # 4. Fetch Pending Invitations
    invites_query = """
        SELECT invite_id, email, role, expires_at 
        FROM public.organization_invitations
        WHERE org_id = $1::uuid
        ORDER BY created_at DESC
    """
    invites_records = await db.fetch(invites_query, org_id)
    
    invites_list = [{
        "id": str(r["invite_id"]),
        "email": r["email"],
        "role": r["role"],
        "expires_at": r["expires_at"].isoformat() if r["expires_at"] else None
    } for r in invites_records]

    return {
        "org_id": org_id,
        "org_slug": org_slug,
        "my_role": my_membership["role"],
        "members": members_list,
        "invites": invites_list
    }


@router.post("/invite")
async def create_invitation(
    org_slug: str,
    payload: InviteMemberSchema,
    db: asyncpg.Connection = Depends(get_db_conn),
    current_user: CurrentUser = Depends(get_current_user)
):
    """Generates a secure cryptographic invite token and queues the email."""
    
    # 1. Dynamically resolve the Organization ID
    org_id = await resolve_org_id(db, org_slug)

    # 2. RBAC Guard: Verify Admin/Owner status
    await verify_admin_or_owner(db, org_id, current_user.user_id)

    # 3. Check if target user is already a member
    existing_user = await db.fetchrow("SELECT user_id FROM public.user_profiles WHERE email = $1", payload.email)
    if existing_user:
        is_member = await db.fetchrow(
            "SELECT 1 FROM public.organization_members WHERE org_id = $1::uuid AND user_id = $2::uuid",
            org_id, str(existing_user["user_id"])
        )
        if is_member:
            raise HTTPException(status_code=400, detail="User is already an active member of this organization.")

    # 4. Generate Token & Upsert Invitation
    raw_token = secrets.token_urlsafe(32)
    expires_at = datetime.now(timezone.utc) + timedelta(days=7)

    upsert_query = """
        INSERT INTO public.organization_invitations (org_id, email, role, token, invited_by, expires_at)
        VALUES ($1::uuid, $2, $3::public.user_role, $4, $5::uuid, $6)
        ON CONFLICT (org_id, email) 
        DO UPDATE SET 
            token = EXCLUDED.token,
            role = EXCLUDED.role,
            expires_at = EXCLUDED.expires_at,
            created_at = now()
        RETURNING invite_id;
    """
    
    try:
        invite_record = await db.fetchrow(
            upsert_query, 
            org_id, 
            payload.email, 
            payload.role, 
            raw_token, 
            current_user.user_id, 
            expires_at
        )
    except asyncpg.exceptions.InvalidTextRepresentationError:
        raise HTTPException(status_code=400, detail="Invalid role specified. Must be ADMIN, DEVELOPER, or VIEWER.")

    return {
        "status": "success", 
        "message": f"Secure invitation generated for {payload.email}.",
        "invite_id": str(invite_record["invite_id"])
    }