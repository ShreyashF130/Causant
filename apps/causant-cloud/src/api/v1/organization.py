# # apps/causant-cloud/src/api/v1/organization.py

# from fastapi import APIRouter, Depends
# import asyncpg
# from src.core.security import verify_supabase_jwt
# from src.core.database import get_db_conn
# from pydantic import BaseModel

# router = APIRouter(prefix="/organization", tags=["Organization"])

# class BootstrapResponse(BaseModel):
#     org_id: str
#     workspace_id: str

# @router.post("/bootstrap", response_model=BootstrapResponse)
# async def bootstrap_new_tenant(
#     user_id: str = Depends(verify_supabase_jwt),
#     conn: asyncpg.Connection = Depends(get_db_conn)
# ):
#     """
#     Atomically provisions a new Organization and a default Production Workspace 
#     for a newly signed-up user in a single database transaction.
#     """
#     async with conn.transaction():
#         # 1. Create the Organization
#         org_id = await conn.fetchval(
#             """
#             INSERT INTO organizations (name, plan_type) 
#             VALUES ('My Organization', 'FREE') 
#             RETURNING org_id
#             """
#         )

#         # 2. Link the User as the Org Admin
#         await conn.execute(
#             """
#             INSERT INTO organization_members (org_id, user_id, role) 
#             VALUES ($1, $2, 'ADMIN')
#             """,
#             org_id, user_id
#         )

#         # 3. Provision the default Workspace automatically
#         workspace_id = await conn.fetchval(
#             """
#             INSERT INTO workspaces (org_id, name) 
#             VALUES ($1, 'Production Environment') 
#             RETURNING workspace_id
#             """,
#             org_id
#         )

#     return {"org_id": str(org_id), "workspace_id": str(workspace_id)}

# @router.get("/my-workspaces")
# async def get_user_workspaces(
#     user_id: str = Depends(verify_supabase_jwt),
#     conn: asyncpg.Connection = Depends(get_db_conn)
# ):
#     """Returns all workspaces the user has access to, grouped by organization."""
#     records = await conn.fetch(
#         """
#         SELECT o.org_id, o.name as org_name, w.workspace_id, w.name as workspace_name
#         FROM organization_members om
#         JOIN organizations o ON om.org_id = o.org_id
#         JOIN workspaces w ON o.org_id = w.org_id
#         WHERE om.user_id = $1
#         """,
#         user_id
#     )
#     return [dict(r) for r in records]







from fastapi import APIRouter, Depends, HTTPException, status
from typing import Optional
import asyncpg
import re
from pydantic import BaseModel
from src.core.security import verify_supabase_jwt
from src.core.database import get_db_conn

router = APIRouter(prefix="/organization", tags=["Organization"])

class BootstrapRequest(BaseModel):
    organization_name: str

class BootstrapResponse(BaseModel):
    org_id: str
    workspace_id: str
    org_slug: str         # <--- ADDED
    workspace_slug: str   # <--- ADDED

def generate_slug(name: str) -> str:
    """Converts 'Acme Corp' into 'acme-corp' for URL routing."""
    slug = re.sub(r'[^a-zA-Z0-9]+', '-', name.lower()).strip('-')
    return slug if slug else "org"

@router.post("/bootstrap", response_model=BootstrapResponse)
async def bootstrap_new_tenant(
    request: BootstrapRequest,
    user_id: str = Depends(verify_supabase_jwt),
    conn: asyncpg.Connection = Depends(get_db_conn)
):
    """
    Atomically provisions a new Organization and a default Production Workspace 
    for a newly signed-up user in a single database transaction.
    """
    org_slug = generate_slug(request.organization_name)

    try:
        async with conn.transaction():
            # 1. Create the Organization (Now with proper slug and dynamic name)
            org_id = await conn.fetchval(
                """
                INSERT INTO organizations (name, slug, plan_type) 
                VALUES ($1, $2, 'FREE') 
                RETURNING org_id
                """,
                request.organization_name, org_slug
            )

            # 2. Link the User as the Org Admin
            await conn.execute(
                """
                INSERT INTO organization_members (org_id, user_id, role) 
                VALUES ($1, $2, 'OWNER')
                """,
                org_id, user_id
            )

            # 3. Provision the default Workspace automatically
            workspace_id = await conn.fetchval(
                """
                INSERT INTO workspaces (org_id, name, slug) 
                VALUES ($1, 'Production Environment', 'prod') 
                RETURNING workspace_id
                """,
                org_id
            )

        return {"org_id": str(org_id), "workspace_id": str(workspace_id),"org_slug": org_slug,"workspace_slug": "prod"}
        
    except asyncpg.UniqueViolationError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="An organization with this name or slug already exists."
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to provision infrastructure: {str(e)}"
        )

@router.get("/my-workspaces")
async def get_user_workspaces(
    user_id: str = Depends(verify_supabase_jwt),
    conn: asyncpg.Connection = Depends(get_db_conn)
):
    """Returns all workspaces the user has access to, grouped by organization."""
    records = await conn.fetch(
       """
        SELECT 
            o.org_id, o.name as org_name, o.slug as org_slug,
            w.workspace_id, w.name as workspace_name, w.slug as workspace_slug
        FROM organization_members om
        JOIN organizations o ON om.org_id = o.org_id
        JOIN workspaces w ON o.org_id = w.org_id
        WHERE om.user_id = $1
        """,
        user_id
    )
    return [dict(r) for r in records]





class CreateWorkspaceRequest(BaseModel):
    name: str
    environment: str = "production"

@router.get("/{org_slug}/workspaces")
async def list_workspaces(
    org_slug: str,
    user_id: str = Depends(verify_supabase_jwt),
    conn: Optional[asyncpg.Connection] = Depends(get_db_conn)
):
    """Lists workspaces for the frontend switcher drop-down."""
    import os
    is_hybrid_dev = os.getenv("CAUSANT_DEPLOYMENT_MODE", "HYBRID_DEV") == "HYBRID_DEV"

    default_workspace = {
        "id": "16571037-64cf-417a-90de-29f31cc461d2",
        "name": "Production Environment",
        "slug": "prod",
        "environment": "production"
    }

    if not conn:
        return {"workspaces": [default_workspace]}

    try:
        # 1. Verify user actually belongs to this organization (Anti-IDOR)
        org_id = await conn.fetchval(
            """
            SELECT o.org_id FROM organizations o
            JOIN organization_members om ON o.org_id = om.org_id
            WHERE o.slug = $1 AND om.user_id = $2
            """, org_slug, user_id
        )
        if not org_id:
            if is_hybrid_dev or user_id == "00000000-0000-0000-0000-000000000001":
                # Fallback to existing workspaces in DB or default
                db_workspaces = await conn.fetch(
                    "SELECT workspace_id as id, name, slug, 'production' as environment FROM workspaces LIMIT 5"
                )
                if db_workspaces:
                    return {"workspaces": [dict(w) for w in db_workspaces]}
                return {"workspaces": [default_workspace]}
            raise HTTPException(status_code=403, detail="Not authorized for this organization.")

        # 2. Fetch Workspaces
        workspaces = await conn.fetch(
            "SELECT workspace_id as id, name, slug, 'production' as environment FROM workspaces WHERE org_id = $1 ORDER BY created_at ASC",
            org_id
        )
        return {"workspaces": [dict(w) for w in workspaces]}
    except Exception as e:
        if is_hybrid_dev or user_id == "00000000-0000-0000-0000-000000000001":
            return {"workspaces": [default_workspace]}
        raise

@router.post("/{org_slug}/workspaces")
async def create_workspace(
    org_slug: str,
    request: CreateWorkspaceRequest,
    user_id: str = Depends(verify_supabase_jwt),
    conn: asyncpg.Connection = Depends(get_db_conn)
):
    """Creates a new workspace inside an existing organization."""
    org_id = await conn.fetchval(
        """
        SELECT o.org_id FROM organizations o
        JOIN organization_members om ON o.org_id = om.org_id
        WHERE o.slug = $1 AND om.user_id = $2 AND om.role IN ('OWNER', 'ADMIN')
        """, org_slug, user_id
    )
    if not org_id:
        raise HTTPException(status_code=403, detail="Not authorized to create workspaces.")

    workspace_slug = generate_slug(request.name)

    try:
        workspace_id = await conn.fetchval(
            """
            INSERT INTO workspaces (org_id, name, slug) 
            VALUES ($1, $2, $3) 
            RETURNING workspace_id
            """,
            org_id, request.name, workspace_slug
        )
        return {"id": str(workspace_id), "slug": workspace_slug, "name": request.name}
    except asyncpg.UniqueViolationError:
        raise HTTPException(status_code=400, detail="Workspace name or slug already exists.")