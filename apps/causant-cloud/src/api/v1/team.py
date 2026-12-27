import secrets
import uuid
from datetime import datetime, timezone, timedelta
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, EmailStr
import asyncpg
from routers.auth import get_current_user, CurrentUser
from src.core.database import get_db_conn
from src.core.security import verify_supabase_jwt

router = APIRouter(prefix="/orgs/{org_slug}/team", tags=["Team & RBAC"])
orgs_router = APIRouter(prefix="/orgs", tags=["Team & RBAC"])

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
        SELECT invitation_id, email, role, expires_at 
        FROM public.organization_invitations
        WHERE org_id = $1::uuid
        ORDER BY created_at DESC
    """
    invites_records = await db.fetch(invites_query, org_id)
    
    invites_list = [{
        "id": str(r["invitation_id"]),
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
        RETURNING invitation_id;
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
        "invite_id": str(invite_record["invitation_id"]),
        "invitation_id": str(invite_record["invitation_id"]),
    }


class UpdateMemberRoleSchema(BaseModel):
    role: str


@router.delete("/invites/{invite_id}")
async def revoke_invitation(
    org_slug: str,
    invite_id: str,
    db: asyncpg.Connection = Depends(get_db_conn),
    current_user: CurrentUser = Depends(get_current_user),
):
    """Revokes a pending invitation token (ADMIN/OWNER only)."""
    org_id = await resolve_org_id(db, org_slug)
    await verify_admin_or_owner(db, org_id, current_user.user_id)
    deleted = await db.fetchval(
        """
        DELETE FROM public.organization_invitations
        WHERE invitation_id = $1::uuid AND org_id = $2::uuid
        RETURNING invitation_id
        """,
        invite_id,
        org_id,
    )
    if not deleted:
        raise HTTPException(status_code=404, detail="Invitation not found.")
    return {"status": "revoked", "invitation_id": str(deleted)}


@router.delete("/members/{user_id}")
async def remove_member(
    org_slug: str,
    user_id: str,
    db: asyncpg.Connection = Depends(get_db_conn),
    current_user: CurrentUser = Depends(get_current_user),
):
    """Removes a member from the organization (ADMIN/OWNER only)."""
    org_id = await resolve_org_id(db, org_slug)
    await verify_admin_or_owner(db, org_id, current_user.user_id)
    if str(user_id) == str(current_user.user_id):
        raise HTTPException(status_code=400, detail="Cannot remove yourself from the organization.")
    deleted = await db.fetchval(
        """
        DELETE FROM public.organization_members
        WHERE org_id = $1::uuid AND user_id = $2::uuid
        RETURNING user_id
        """,
        org_id,
        user_id,
    )
    if not deleted:
        raise HTTPException(status_code=404, detail="Member not found.")
    return {"status": "removed", "user_id": str(deleted)}


@router.patch("/members/{user_id}")
async def update_member_role(
    org_slug: str,
    user_id: str,
    payload: UpdateMemberRoleSchema,
    db: asyncpg.Connection = Depends(get_db_conn),
    current_user: CurrentUser = Depends(get_current_user),
):
    """Updates an organization member's RBAC role (ADMIN/OWNER only)."""
    org_id = await resolve_org_id(db, org_slug)
    await verify_admin_or_owner(db, org_id, current_user.user_id)
    try:
        updated = await db.fetchval(
            """
            UPDATE public.organization_members
            SET role = $3::public.user_role
            WHERE org_id = $1::uuid AND user_id = $2::uuid
            RETURNING user_id
            """,
            org_id,
            user_id,
            payload.role.upper(),
        )
    except asyncpg.exceptions.InvalidTextRepresentationError:
        raise HTTPException(status_code=400, detail="Invalid role. Must be OWNER, ADMIN, DEVELOPER, or VIEWER.")
    if not updated:
        raise HTTPException(status_code=404, detail="Member not found.")
    return {"status": "updated", "user_id": str(updated), "role": payload.role.upper()}


class AcceptInviteSchema(BaseModel):
    token: str


@orgs_router.post("/accept-invite")
async def accept_invitation(
    payload: AcceptInviteSchema,
    user_id: str = Depends(verify_supabase_jwt),
    db: asyncpg.Connection = Depends(get_db_conn),
):
    """
    Redeems a single-use organization invitation token for the authenticated user.
    Validates expiration, email match, adds user to organization_members, removes/marks
    the invitation consumed, and returns {org_slug, workspace_slug} for clean redirect.
    """
    token = (payload.token or "").strip()
    if not token:
        raise HTTPException(status_code=400, detail="Invitation token is required.")

    if db is None:
        raise HTTPException(status_code=503, detail="Database connection unavailable.")

    user_row = await db.fetchrow(
        "SELECT email FROM public.user_profiles WHERE user_id = $1::uuid",
        user_id,
    )
    user_email = (user_row["email"] if user_row and user_row.get("email") else "").strip().lower()

    async with db.transaction():
        invite = await db.fetchrow(
            """
            SELECT invitation_id, org_id, email, role, expires_at
            FROM public.organization_invitations
            WHERE token = $1
            FOR UPDATE
            """,
            token,
        )
        if not invite:
            raise HTTPException(status_code=404, detail="Invitation token is invalid or already used.")

        expires_at = invite["expires_at"]
        if expires_at is not None and expires_at < datetime.now(timezone.utc):
            raise HTTPException(status_code=410, detail="Invitation token has expired.")

        invite_email = (invite["email"] or "").strip().lower()
        if user_email and invite_email and user_email != invite_email:
            raise HTTPException(
                status_code=403,
                detail="This invitation token was issued to a different email address.",
            )

        org_id = invite["org_id"]
        await db.execute(
            """
            INSERT INTO public.organization_members (org_id, user_id, role)
            VALUES ($1::uuid, $2::uuid, $3::public.user_role)
            ON CONFLICT (org_id, user_id) DO NOTHING
            """,
            org_id,
            user_id,
            str(invite["role"]).upper(),
        )

        # Mark invite accepted / single-use consumed
        await db.execute(
            "DELETE FROM public.organization_invitations WHERE invitation_id = $1::uuid",
            invite["invitation_id"],
        )

        org_row = await db.fetchrow(
            "SELECT slug FROM public.organizations WHERE org_id = $1::uuid",
            org_id,
        )
        ws_row = await db.fetchrow(
            """
            SELECT slug FROM public.workspaces
            WHERE org_id = $1::uuid
            ORDER BY created_at ASC
            LIMIT 1
            """,
            org_id,
        )

    return {
        "status": "accepted",
        "org_id": str(org_id),
        "org_slug": str(org_row["slug"]) if org_row else "default",
        "workspace_slug": str(ws_row["slug"]) if ws_row else "prod",
    }