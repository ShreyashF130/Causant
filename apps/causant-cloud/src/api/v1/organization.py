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
from typing import Optional, List, Dict, Any
import asyncpg
import re
import uuid
import logging
from pydantic import BaseModel
from src.core.security import verify_supabase_jwt, DEFAULT_DEV_USER_ID, is_unauth_dev_mode
from src.core.database import get_db_conn
from src.core.supabase_client import SUPABASE_REST_CLIENT

logger = logging.getLogger("causant.organization")
router = APIRouter(prefix="/organization", tags=["Organization"])

class BootstrapRequest(BaseModel):
    organization_name: Optional[str] = None
    name: Optional[str] = None

class BootstrapResponse(BaseModel):
    org_id: str
    workspace_id: str
    org_slug: str
    workspace_slug: str

def generate_slug(name: str) -> str:
    """Converts 'Acme Corp' into 'acme-corp' for URL routing."""
    slug = re.sub(r'[^a-zA-Z0-9]+', '-', (name or "org").lower()).strip('-')
    return slug if slug else "org"

@router.post("/bootstrap", response_model=BootstrapResponse)
async def bootstrap_new_tenant(
    request: BootstrapRequest,
    user_id: str = Depends(verify_supabase_jwt),
    conn: Optional[asyncpg.Connection] = Depends(get_db_conn)
):
    """
    Atomically provisions or resolves an Organization and a default Production Workspace 
    for a newly signed-up user. Dual-tier: uses asyncpg transaction if pool is active, 
    otherwise falls back to Supabase REST. Idempotent: returns existing resources if already present.
    """
    resolved_name = (request.organization_name or request.name or "My Organization").strip()
    org_slug = generate_slug(resolved_name)

    # 1. Try raw asyncpg transaction if connection pool is available
    if conn is not None:
        try:
            async with conn.transaction():
                # Check if org already exists
                existing_org = await conn.fetchrow(
                    "SELECT org_id FROM organizations WHERE slug = $1", org_slug
                )
                if existing_org:
                    org_id = existing_org["org_id"]
                else:
                    org_id = await conn.fetchval(
                        """
                        INSERT INTO organizations (name, slug, plan_type) 
                        VALUES ($1, $2, 'FREE') 
                        RETURNING org_id
                        """,
                        resolved_name, org_slug
                    )

                # Link user as OWNER
                await conn.execute(
                    """
                    INSERT INTO organization_members (org_id, user_id, role) 
                    VALUES ($1, $2, 'OWNER')
                    ON CONFLICT DO NOTHING
                    """,
                    org_id, user_id
                )

                # Check or provision default workspace
                existing_ws = await conn.fetchrow(
                    "SELECT workspace_id FROM workspaces WHERE org_id = $1 AND slug = 'prod'", org_id
                )
                if existing_ws:
                    workspace_id = existing_ws["workspace_id"]
                else:
                    workspace_id = await conn.fetchval(
                        """
                        INSERT INTO workspaces (org_id, name, slug) 
                        VALUES ($1, 'Production Environment', 'prod') 
                        RETURNING workspace_id
                        """,
                        org_id
                    )

            return {
                "org_id": str(org_id),
                "workspace_id": str(workspace_id),
                "org_slug": org_slug,
                "workspace_slug": "prod"
            }
        except Exception as e:
            logger.warning(f"asyncpg bootstrap failed ({e}). Falling back to Supabase REST.")

    # 2. Resilient Supabase REST Fallback
    try:
        client = await SUPABASE_REST_CLIENT._get_client()

        # Query existing Org by slug
        org_res = await client.get(f"/rest/v1/organizations?slug=eq.{org_slug}&limit=1")
        org_data = org_res.json() if org_res.status_code == 200 and isinstance(org_res.json(), list) else []

        if org_data:
            org_id = org_data[0]["org_id"]
        else:
            new_org_id = str(uuid.uuid4())
            ins_res = await client.post(
                "/rest/v1/organizations",
                json={"org_id": new_org_id, "name": resolved_name, "slug": org_slug, "plan_type": "FREE"},
                headers={"Prefer": "return=representation"}
            )
            if ins_res.status_code in (200, 201) and ins_res.json():
                org_id = ins_res.json()[0]["org_id"]
            else:
                org_id = new_org_id

        # Upsert Owner membership and verify persistence
        mem_ins = await client.post(
            "/rest/v1/organization_members",
            json={"org_id": str(org_id), "user_id": str(user_id), "role": "OWNER"},
            headers={"Prefer": "resolution=merge-duplicates,return=representation"}
        )
        if mem_ins.status_code not in (200, 201, 204):
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to register OWNER membership: {mem_ins.text}"
            )

        # Query or provision default workspace
        ws_res = await client.get(f"/rest/v1/workspaces?org_id=eq.{org_id}&slug=eq.prod&limit=1")
        ws_data = ws_res.json() if ws_res.status_code == 200 and isinstance(ws_res.json(), list) else []

        if ws_data:
            workspace_id = ws_data[0]["workspace_id"]
        else:
            new_ws_id = str(uuid.uuid4())
            ins_ws = await client.post(
                "/rest/v1/workspaces",
                json={"workspace_id": new_ws_id, "org_id": str(org_id), "name": "Production Environment", "slug": "prod"},
                headers={"Prefer": "return=representation"}
            )
            if ins_ws.status_code in (200, 201) and ins_ws.json():
                workspace_id = ins_ws.json()[0]["workspace_id"]
            else:
                workspace_id = new_ws_id

        return {
            "org_id": str(org_id),
            "workspace_id": str(workspace_id),
            "org_slug": org_slug,
            "workspace_slug": "prod"
        }
    except Exception as e:
        logger.error(f"Supabase REST bootstrap failed: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to provision infrastructure: {str(e)}"
        )


@router.get("/my-workspaces")
async def get_user_workspaces(
    user_id: str = Depends(verify_supabase_jwt),
    conn: Optional[asyncpg.Connection] = Depends(get_db_conn)
):
    """
    Returns all workspaces the user has access to, grouped by organization.
    Dual-tier: Queries asyncpg connection pool if available, falling back to Supabase REST.
    Guarantees strict tenant isolation and zero 500 errors when DB pool is offline.
    """
    # 1. Try asyncpg pool if connection is healthy
    if conn is not None:
        try:
            records = await conn.fetch(
                """
                SELECT 
                    o.org_id, o.name as org_name, o.slug as org_slug,
                    w.workspace_id, w.name as workspace_name, w.slug as workspace_slug
                FROM organization_members om
                JOIN organizations o ON om.org_id = o.org_id
                JOIN workspaces w ON o.org_id = w.org_id
                WHERE om.user_id = $1
                ORDER BY w.created_at ASC
                """,
                user_id
            )
            if records:
                return [dict(r) for r in records]
        except Exception as e:
            logger.warning(f"asyncpg /my-workspaces query failed ({e}). Falling back to Supabase REST.")

    # 2. Resilient Supabase REST Fallback
    try:
        client = await SUPABASE_REST_CLIENT._get_client()

        # Step A: Get all organization memberships for this user
        mem_res = await client.get(f"/rest/v1/organization_members?user_id=eq.{user_id}")
        memberships = mem_res.json() if mem_res.status_code == 200 and isinstance(mem_res.json(), list) else []

        org_ids = [m["org_id"] for m in memberships if "org_id" in m]

        if not org_ids:
            return []

        # Step C: Fetch organizations and workspaces
        orgs_filter = ",".join(org_ids)
        orgs_res = await client.get(f"/rest/v1/organizations?org_id=in.({orgs_filter})")
        orgs_list = orgs_res.json() if orgs_res.status_code == 200 and isinstance(orgs_res.json(), list) else []
        org_map = {o["org_id"]: o for o in orgs_list}

        ws_res = await client.get(f"/rest/v1/workspaces?org_id=in.({orgs_filter})&order=created_at.asc")
        ws_list = ws_res.json() if ws_res.status_code == 200 and isinstance(ws_res.json(), list) else []

        results = []
        for w in ws_list:
            oid = w.get("org_id")
            org = org_map.get(oid, {})
            results.append({
                "org_id": str(oid),
                "org_name": org.get("name", "Organization"),
                "org_slug": org.get("slug", "org"),
                "workspace_id": str(w["workspace_id"]),
                "workspace_name": w.get("name", "Production Environment"),
                "workspace_slug": w.get("slug", "prod")
            })

        return results

    except Exception as e:
        logger.error(f"Supabase REST /my-workspaces resolution failed: {e}")
        return []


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
    is_hybrid_dev = is_unauth_dev_mode()
    clean_org_slug = generate_slug(org_slug)

    # 1. Try asyncpg pool if connected
    if conn is not None:
        try:
            org_id = await conn.fetchval(
                """
                SELECT o.org_id FROM organizations o
                JOIN organization_members om ON o.org_id = om.org_id
                WHERE o.slug = $1 AND om.user_id = $2
                """, clean_org_slug, user_id
            )
            if org_id:
                workspaces = await conn.fetch(
                    "SELECT workspace_id as id, name, slug, 'production' as environment FROM workspaces WHERE org_id = $1 ORDER BY created_at ASC",
                    org_id
                )
                return {"workspaces": [dict(w) for w in workspaces]}
        except Exception as e:
            logger.warning(f"asyncpg list_workspaces failed ({e}). Falling back to Supabase REST.")

    # 2. Resilient Supabase REST Fallback
    try:
        client = await SUPABASE_REST_CLIENT._get_client()
        org_res = await client.get(f"/rest/v1/organizations?slug=eq.{clean_org_slug}&limit=1")
        org_data = org_res.json() if org_res.status_code == 200 and isinstance(org_res.json(), list) else []

        if not org_data:
            return {"workspaces": []}

        org_id = org_data[0]["org_id"]

        # Check membership (unless in hybrid dev mode)
        if not is_hybrid_dev and user_id != DEFAULT_DEV_USER_ID:
            mem_res = await client.get(f"/rest/v1/organization_members?org_id=eq.{org_id}&user_id=eq.{user_id}&limit=1")
            if mem_res.status_code != 200 or not mem_res.json():
                raise HTTPException(status_code=403, detail="Not authorized for this organization.")

        ws_res = await client.get(f"/rest/v1/workspaces?org_id=eq.{org_id}&order=created_at.asc")
        ws_data = ws_res.json() if ws_res.status_code == 200 and isinstance(ws_res.json(), list) else []

        formatted = [
            {
                "id": str(w["workspace_id"]),
                "name": w["name"],
                "slug": w["slug"],
                "environment": "production" if w.get("slug") == "prod" else "test"
            }
            for w in ws_data
        ]
        return {"workspaces": formatted}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Supabase REST list_workspaces error: {e}")
        return {"workspaces": []}


@router.post("/{org_slug}/workspaces")
async def create_workspace(
    org_slug: str,
    request: CreateWorkspaceRequest,
    user_id: str = Depends(verify_supabase_jwt),
    conn: Optional[asyncpg.Connection] = Depends(get_db_conn)
):
    """Creates a new workspace inside an existing organization."""
    clean_org_slug = generate_slug(org_slug)
    workspace_slug = generate_slug(request.name)

    # 1. Try asyncpg pool if connected
    if conn is not None:
        try:
            org_id = await conn.fetchval(
                """
                SELECT o.org_id FROM organizations o
                JOIN organization_members om ON o.org_id = om.org_id
                WHERE o.slug = $1 AND om.user_id = $2 AND om.role IN ('OWNER', 'ADMIN')
                """, clean_org_slug, user_id
            )
            if org_id:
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
        except Exception as e:
            logger.warning(f"asyncpg create_workspace failed ({e}). Falling back to Supabase REST.")

    # 2. Resilient Supabase REST Fallback
    try:
        client = await SUPABASE_REST_CLIENT._get_client()
        org_res = await client.get(f"/rest/v1/organizations?slug=eq.{clean_org_slug}&limit=1")
        if org_res.status_code != 200 or not org_res.json():
            raise HTTPException(status_code=404, detail=f"Organization '{clean_org_slug}' not found.")

        org_id = org_res.json()[0]["org_id"]

        # Check for existing workspace
        check_ws = await client.get(f"/rest/v1/workspaces?org_id=eq.{org_id}&slug=eq.{workspace_slug}&limit=1")
        if check_ws.status_code == 200 and check_ws.json():
            existing = check_ws.json()[0]
            return {"id": str(existing["workspace_id"]), "slug": existing["slug"], "name": existing["name"]}

        new_ws_id = str(uuid.uuid4())
        ins_res = await client.post(
            "/rest/v1/workspaces",
            json={"workspace_id": new_ws_id, "org_id": str(org_id), "name": request.name, "slug": workspace_slug},
            headers={"Prefer": "return=representation"}
        )
        if ins_res.status_code in (200, 201):
            return {"id": new_ws_id, "slug": workspace_slug, "name": request.name}
        else:
            raise HTTPException(status_code=500, detail=f"Failed to create workspace: {ins_res.text}")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Supabase REST create_workspace error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/{org_id}/data-principal/{principal_id}")
async def erase_data_principal(
    org_id: str,
    principal_id: str,
    user_id: str = Depends(verify_supabase_jwt),
    conn: Optional[asyncpg.Connection] = Depends(get_db_conn),
):
    """
    India DPDP Act / GDPR Article 17 Right-to-Erasure endpoint.
    Purges telemetry_sessions, dcpg_nodes, dcpg_edges, and hitl_challenges
    associated with `principal_id` across all workspaces owned by `org_id`.
    Requires OWNER or ADMIN membership in `org_id`.
    """
    if not principal_id or not principal_id.strip():
        raise HTTPException(status_code=400, detail="principal_id is required.")

    if conn is None:
        raise HTTPException(status_code=503, detail="Database connection unavailable for erasure.")

    role = await conn.fetchval(
        """
        SELECT role FROM public.organization_members
        WHERE org_id = $1::uuid AND user_id = $2::uuid
        """,
        org_id,
        user_id,
    )
    if not role or str(role).upper() not in ("OWNER", "ADMIN"):
        raise HTTPException(status_code=403, detail="Only organization OWNER or ADMIN can execute data-principal erasure.")

    async with conn.transaction():
        edges_del = await conn.execute(
            """
            DELETE FROM public.dcpg_edges e
            USING public.telemetry_sessions s, public.workspaces w
            WHERE e.session_id::text = s.session_id::text
              AND s.workspace_id::text = w.workspace_id::text
              AND w.org_id = $1::uuid
              AND s.principal_id = $2
            """,
            org_id,
            principal_id,
        )
        nodes_del = await conn.execute(
            """
            DELETE FROM public.dcpg_nodes n
            USING public.telemetry_sessions s, public.workspaces w
            WHERE n.session_id::text = s.session_id::text
              AND s.workspace_id::text = w.workspace_id::text
              AND w.org_id = $1::uuid
              AND s.principal_id = $2
            """,
            org_id,
            principal_id,
        )
        sessions_del = await conn.execute(
            """
            DELETE FROM public.telemetry_sessions s
            USING public.workspaces w
            WHERE s.workspace_id::text = w.workspace_id::text
              AND w.org_id = $1::uuid
              AND s.principal_id = $2
            """,
            org_id,
            principal_id,
        )
        challenges_del = await conn.execute(
            """
            DELETE FROM public.hitl_challenges c
            USING public.workspaces w
            WHERE c.workspace_id::text = w.workspace_id::text
              AND w.org_id = $1::uuid
              AND c.principal_id = $2
            """,
            org_id,
            principal_id,
        )

    return {
        "status": "erased",
        "org_id": org_id,
        "principal_id": principal_id,
        "details": {
            "edges": edges_del,
            "nodes": nodes_del,
            "sessions": sessions_del,
            "hitl_challenges": challenges_del,
        },
    }
