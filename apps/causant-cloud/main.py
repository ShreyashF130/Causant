
# # import os
# # import uvicorn
# # import logging
# # from contextlib import asynccontextmanager
# # from fastapi import FastAPI, Request, status
# # from fastapi.middleware.cors import CORSMiddleware
# # from fastapi.responses import JSONResponse
# # from fastapi import FastAPI, Request, status
# # from fastapi.exceptions import RequestValidationError
# # from fastapi.responses import JSONResponse
# # import logging
# # from src.core.config import get_settings
# # from src.core.database import init_db_pool, close_db_pool
# # from src.core.rate_limiter import rate_limiter, redis_client


# # # Import API Routers
# # from src.api.v1 import api_keys, policy, models, telemetry, billing, dashboard,organization,analytics,forensics,vault_gateway,analytics

# # # Configure logging
# # logging.basicConfig(
# #     level=logging.INFO,
# #     format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
# # )
# # logger = logging.getLogger("causant.gateway")

# # settings = get_settings()
# # ENVIRONMENT = os.getenv("CAUSANT_ENV", "dev")



# # @asynccontextmanager
# # async def lifespan(app: FastAPI):
# #     logger.info("🚀 Booting Causant Enterprise Cloud Gateway...")
    
# #     # 1. Initialize Postgres Database Pool
# #     try:
# #         await init_db_pool(settings.SUPABASE_DB_URL)
# #         logger.info("✅ Database connection pool established. Accepting traffic.")
# #     except Exception as e:
# #         logger.critical(f"❌ Database connection failed: {e}")
# #         raise e

# #     # 2. Verify Redis Connection (Fails open if offline)
# #     try:
# #         await redis_client.ping()
# #         logger.info("✅ Redis distributed cache established.")
# #     except Exception as e:
# #         logger.warning(f"⚠️ Redis connection failed: {e}. Rate limiter failing OPEN.")
        
# #     yield
    
# #     logger.info("🛑 Shutting down Causant Gateway. Draining connections...")
# #     await close_db_pool()
# #     try:
# #         await redis_client.aclose()
# #     except Exception:
# #         pass
# #     logger.info("Shutdown complete.")

# # # Initialize FastAPI application
# # app = FastAPI(
# #     title=settings.PROJECT_NAME,
# #     version="1.0.0",
# #     lifespan=lifespan,
# #     docs_url="/docs" if ENVIRONMENT == "dev" else None,
# #     redoc_url=None,
# #     openapi_url="/openapi.json" if ENVIRONMENT == "dev" else None,
# # )

# # # CORS Middleware configuration
# # app.add_middleware(
# #     CORSMiddleware,
# #     allow_origins=["http://localhost:3000", "https://app.causant.com"] if ENVIRONMENT == "prod" else ["*"],
# #     allow_credentials=True if ENVIRONMENT == "prod" else False, # Prevents CORS error with wildcard origin
# #     allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
# #     allow_headers=["Authorization", "Content-Type", "X-Causant-Api-Key", "x-causant-workspace-id"],
# # )
# # @app.exception_handler(RequestValidationError)
# # async def validation_exception_handler(request: Request, exc: RequestValidationError):
# #     # Prints the exact field, location, and reason for the 422
# #     logging.error(f"Validation error on {request.url.path}: {exc.errors()}")
# #     logging.error(f"Raw body received: {await request.body()}")
    
# #     return JSONResponse(
# #         status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
# #         content={"detail": exc.errors()},
# #     )
# # # Global Exception Handler
# # @app.exception_handler(Exception)
# # async def global_exception_handler(request: Request, exc: Exception):
# #     logger.error(f"Unhandled Exception on {request.url.path}: {str(exc)}")
# #     return JSONResponse(
# #         status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
# #         content={"detail": "An internal server error occurred. Causant engineers have been notified."}
# #     )

# # # Mount Routers
# # app.include_router(api_keys.router, prefix=settings.API_V1_STR)
# # app.include_router(models.router, prefix=settings.API_V1_STR)
# # app.include_router(policy.router, prefix=settings.API_V1_STR)
# # app.include_router(telemetry.router, prefix=settings.API_V1_STR)
# # app.include_router(billing.router, prefix=settings.API_V1_STR)
# # app.include_router(dashboard.router, prefix=settings.API_V1_STR)
# # app.include_router(organization.router, prefix=settings.API_V1_STR)
# # app.include_router(analytics.router,prefix = settings.API_V1_STR)
# # app.include_router(forensics.router, prefix=settings.API_V1_STR)
# # app.include_router(vault_gateway.router, prefix=settings.API_V1_STR)
# # app.include_router(analytics.router, prefix=settings.API_V1_STR)



# # @app.get("/health", tags=["System"])
# # async def health_check():
# #     """Load balancer health check probe."""
# #     return {"status": "healthy", "environment": ENVIRONMENT}

# # if __name__ == "__main__":
# #     logger.info("Starting Uvicorn server...")
# #     is_dev = (ENVIRONMENT == "dev")
# #     uvicorn.run(
# #         "main:app", 
# #         host="0.0.0.0", 
# #         port=8000, 
# #         reload=is_dev,
# #         workers=1 if is_dev else 4
# #     )
















# # apps/causant-cloud/main.py

# import os
# import uvicorn
# import asyncio
# import logging
# from contextlib import asynccontextmanager
# from fastapi import FastAPI, Request, status
# from fastapi.middleware.cors import CORSMiddleware
# from fastapi.exceptions import RequestValidationError
# from fastapi.responses import JSONResponse

# from src.core.config import get_settings
# from src.core.database import init_db_pool, close_db_pool, _pool
# from src.core.rate_limiter import rate_limiter, redis_client
# from src.services.neurotaint_auditor import NeuroTaintAuditor

# # Import API Routers
# from src.api.v1 import (
#     api_keys, policy, models, telemetry, 
#     billing, dashboard, organization, analytics, 
#     forensics, vault_gateway, integrations, mcp_gateway,rag,mcp_proxy
# )

# logging.basicConfig(
#     level=logging.INFO,
#     format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
# )
# logger = logging.getLogger("causant.gateway")
# settings = get_settings()
# ENVIRONMENT = os.getenv("CAUSANT_ENV", "dev")

# @asynccontextmanager
# async def lifespan(app: FastAPI):
#     logger.info("Booting Causant Enterprise Cloud Gateway...")
    
#     # 1. Initialize Postgres Connection Pool
#     await init_db_pool(settings.SUPABASE_DB_URL)
#     app.state.db_pool = _pool
#     logger.info("Database pool connected.")

#     # 2. Redis Connection Check
#     try:
#         await redis_client.ping()
#         logger.info("Redis distributed rate-limiter connected.")
#     except Exception as e:
#         logger.warning(f"Redis unavailable: {e}. Rate limiter failing OPEN.")

#     # 3. Boot NeuroTaint Offline Forensic Auditor
#     auditor = NeuroTaintAuditor(app.state.db_pool)
#     auditor_task = asyncio.create_task(auditor.run_audit_cycle())
#     logger.info("NeuroTaint Asynchronous Graph Auditor started.")

#     yield
    
#     logger.info("Draining connections...")
#     auditor_task.cancel()
#     await close_db_pool()
#     try:
#         await redis_client.aclose()
#     except Exception:
#         pass
#     logger.info("Shutdown complete.")

# app = FastAPI(
#     title=settings.PROJECT_NAME,
#     version="1.0.0",
#     lifespan=lifespan,
#     docs_url="/docs" if ENVIRONMENT == "dev" else None,
#     redoc_url=None,
#     openapi_url="/openapi.json" if ENVIRONMENT == "dev" else None,
# )

# # CORS Configuration
# app.add_middleware(
#     CORSMiddleware,
#     allow_origins=["http://localhost:3000", "https://app.causant.com"] if ENVIRONMENT == "prod" else ["*"],
#     allow_credentials=True,
#     allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
#     allow_headers=["Authorization", "Content-Type", "X-Causant-Api-Key", "x-causant-workspace-id"],
# )

# @app.exception_handler(RequestValidationError)
# async def validation_exception_handler(request: Request, exc: RequestValidationError):
#     logger.error(f"Validation error on {request.url.path}: {exc.errors()}")
#     return JSONResponse(
#         status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
#         content={"detail": exc.errors()},
#     )

# @app.exception_handler(Exception)
# async def global_exception_handler(request: Request, exc: Exception):
#     logger.error(f"Unhandled Exception on {request.url.path}: {str(exc)}")
#     return JSONResponse(
#         status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
#         content={"detail": "Internal server error. Incident logged."}
#     )

# # Mount Routers
# app.include_router(api_keys.router, prefix=settings.API_V1_STR)
# app.include_router(vault_gateway.router, prefix=settings.API_V1_STR)
# app.include_router(policy.router, prefix=settings.API_V1_STR)
# # app.include_router(telemetry.router, prefix=settings.API_V1_STR)
# app.include_router(telemetry.router, prefix=settings.API_V1_STR)
# app.include_router(billing.router, prefix=settings.API_V1_STR)
# app.include_router(dashboard.router, prefix=settings.API_V1_STR)
# app.include_router(organization.router, prefix=settings.API_V1_STR)
# app.include_router(analytics.router, prefix=settings.API_V1_STR)
# app.include_router(forensics.router, prefix=settings.API_V1_STR)
# app.include_router(integrations.router, prefix=settings.API_V1_STR)
# app.include_router(mcp_gateway.router, prefix=settings.API_V1_STR)
# app.include_router(rag.router, prefix=settings.API_V1_STR)
# app.include_router(mcp_proxy.router, prefix=settings.API_V1_STR)

# @app.get("/health", tags=["System"])
# async def health_check():
#     return {"status": "healthy", "environment": ENVIRONMENT}


# if __name__ == "__main__":
#     is_dev = (ENVIRONMENT == "dev")
#     uvicorn.run(
#         "main:app", 
#         host="0.0.0.0", 
#         port=8000, 
#         reload=is_dev,
#         workers=1 if is_dev else 4
#     )








# apps/causant-cloud/main.py

import sys, os
_curr_dir = os.path.dirname(os.path.abspath(__file__))
if _curr_dir not in sys.path:
    sys.path.insert(0, _curr_dir)
_core_src = os.path.abspath(os.path.join(_curr_dir, "../../packages/causant-core/src"))
if _core_src not in sys.path:
    sys.path.insert(0, _core_src)

from dotenv import load_dotenv
load_dotenv(os.path.join(_curr_dir, ".env"))

import uvicorn
import asyncio
import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from src.core.config import get_settings
from src.core import database  # <--- FIXED: Import the module, not the variables
from src.core.rate_limiter import rate_limiter, redis_client
from src.services.neurotaint_auditor import NeuroTaintAuditor

# Import API Routers
from src.api.v1 import (
    api_keys, policy, telemetry,
    billing, dashboard, organization, analytics,
    forensics, vault_gateway, integrations, rag, mcp_proxy, team, workspaces
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("causant.gateway")
from src.proxy.telemetry_shipper import ZeroKnowledgeTelemetryShipper

settings = get_settings()
ENVIRONMENT = os.getenv("CAUSANT_ENV", "dev").strip().lower()
DEPLOYMENT_MODE = (
    "CONTROL_PLANE"
    if ENVIRONMENT in ("prod", "production") and not os.getenv("CAUSANT_DEPLOYMENT_MODE")
    else getattr(settings, "CAUSANT_DEPLOYMENT_MODE", "HYBRID_DEV")
)
ENABLE_BG_AUDITOR = os.getenv("CAUSANT_ENABLE_BG_AUDITOR", "false").strip().lower() in ("1", "true", "yes")

@asynccontextmanager
async def lifespan(app: FastAPI):
    mode = DEPLOYMENT_MODE
    logger.info(f"Booting Causant Enterprise Cloud Gateway in [{mode}] mode...")
    
    # Initialize Zero-Knowledge Telemetry Shipper for Enforcer & Hybrid pipelines
    control_plane_url = getattr(settings, "CONTROL_PLANE_URL", "http://localhost:8000")
    api_key = getattr(settings, "CONTROL_PLANE_API_KEY", "") or os.getenv("CAUSANT_API_KEY", "causant_internal_key")
    shipper = ZeroKnowledgeTelemetryShipper(
        cloud_gateway_url=control_plane_url,
        api_key=api_key
    )
    await shipper.start()
    app.state.telemetry_shipper = shipper
    auditor_task = None

    if mode == "ENFORCER":
        # ====================================================================
        # CUSTOMER-HOSTED DATA PLANE (ENFORCER)
        # Bypasses cloud DB initialization entirely. Zero credentials required.
        # ====================================================================
        app.state.db_pool = None
        logger.info("[ENFORCER Mode] Customer VPC data plane active. Zero cloud DB credentials required.")

        if redis_client is not None:
            try:
                await redis_client.ping()
                logger.info("[ENFORCER Mode] Customer local Redis connected.")
            except Exception as e:
                rate_limiter._use_in_memory = True
                logger.warning(f"[ENFORCER Mode] Local Redis offline: {e}. Using in-memory token-bucket rate limiter.")
        else:
            rate_limiter._use_in_memory = True
            logger.info("[ENFORCER Mode] REDIS_URL unset; using in-memory token-bucket rate limiter.")

        yield

        logger.info("[ENFORCER Mode] Draining connections...")
        await shipper.stop()
        if redis_client is not None:
            try:
                await redis_client.aclose()
            except Exception:
                pass

    elif mode == "CONTROL_PLANE":
        # ====================================================================
        # HOSTED SAAS CONTROL PLANE
        # Backed by Supabase; heavy ONNX models skipped to save cloud RAM.
        # ====================================================================
        await database.init_db_pool(settings.SUPABASE_DB_URL)
        app.state.db_pool = database._pool
        logger.info("[CONTROL_PLANE Mode] Database pool connected.")

        if redis_client is not None:
            try:
                await redis_client.ping()
                logger.info("[CONTROL_PLANE Mode] Redis distributed rate-limiter connected.")
            except Exception as e:
                rate_limiter._use_in_memory = True
                logger.warning(f"Redis unavailable: {e}. Switched to in-memory token-bucket rate limiter.")
        else:
            rate_limiter._use_in_memory = True
            logger.info("[CONTROL_PLANE Mode] REDIS_URL unset; using in-memory token-bucket rate limiter.")

        if app.state.db_pool and ENABLE_BG_AUDITOR:
            auditor = NeuroTaintAuditor(app.state.db_pool)
            auditor_task = asyncio.create_task(auditor.run_audit_cycle())
            logger.info("[CONTROL_PLANE Mode] NeuroTaint Asynchronous Graph Auditor started.")
        else:
            logger.info("[CONTROL_PLANE Mode] Background auditor disabled (set CAUSANT_ENABLE_BG_AUDITOR=true to enable).")

        yield

        logger.info("[CONTROL_PLANE Mode] Draining connections...")
        bg_tasks = []
        if auditor_task:
            auditor_task.cancel()
            bg_tasks.append(auditor_task)
        bg_tasks.append(asyncio.create_task(shipper.stop()))
        try:
            await asyncio.wait_for(asyncio.gather(*bg_tasks, return_exceptions=True), timeout=3.0)
        except Exception:
            pass
        try:
            await asyncio.wait_for(database.close_db_pool(), timeout=3.0)
        except Exception:
            pass
        if redis_client is not None:
            try:
                await asyncio.wait_for(redis_client.aclose(), timeout=2.0)
            except Exception:
                pass

    else:
        # ====================================================================
        # HYBRID_DEV MODE (Local Unified Development)
        # ====================================================================
        await database.init_db_pool(settings.SUPABASE_DB_URL)
        app.state.db_pool = database._pool
        if app.state.db_pool:
            logger.info("[HYBRID_DEV Mode] Database pool connected.")
        else:
            logger.info("[HYBRID_DEV Mode] Operating with in-memory stores (offline DB mode).")

        if redis_client is not None:
            try:
                await redis_client.ping()
                logger.info("Redis distributed rate-limiter connected.")
            except Exception as e:
                rate_limiter._use_in_memory = True
                logger.warning(f"Redis unavailable: {e}. Switched to in-memory token-bucket rate limiter.")
        else:
            rate_limiter._use_in_memory = True
            logger.info("[HYBRID_DEV Mode] REDIS_URL unset; using in-memory token-bucket rate limiter.")

        if app.state.db_pool and ENABLE_BG_AUDITOR:
            auditor = NeuroTaintAuditor(app.state.db_pool)
            auditor_task = asyncio.create_task(auditor.run_audit_cycle())

        yield

        logger.info("Draining connections...")
        bg_tasks = []
        if auditor_task:
            auditor_task.cancel()
            bg_tasks.append(auditor_task)
        bg_tasks.append(asyncio.create_task(shipper.stop()))
        try:
            await asyncio.wait_for(asyncio.gather(*bg_tasks, return_exceptions=True), timeout=3.0)
        except Exception:
            pass
        try:
            await asyncio.wait_for(database.close_db_pool(), timeout=3.0)
        except Exception:
            pass
        if redis_client is not None:
            try:
                await asyncio.wait_for(redis_client.aclose(), timeout=2.0)
            except Exception:
                pass

    logger.info("Shutdown complete.")

app = FastAPI(
    title=settings.PROJECT_NAME,
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs" if ENVIRONMENT == "dev" else None,
    redoc_url=None,
    openapi_url="/openapi.json" if ENVIRONMENT == "dev" else None,
)

# CORS Configuration
cors_origins_env = os.getenv("CAUSANT_ALLOWED_ORIGINS", "")
if cors_origins_env:
    allowed_origins = [orig.strip() for orig in cors_origins_env.split(",") if orig.strip()]
else:
    allowed_origins = ["http://localhost:3000", "http://127.0.0.1:3000", "https://app.causant.com"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    logger.error(f"Validation error on {request.url.path}: {exc.errors()}")
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"detail": exc.errors()},
    )

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    import traceback
    trace = traceback.format_exc()
    logger.error(f"Unhandled Exception on {request.url.path}: {str(exc)}\n{trace}")
    is_prod = (ENVIRONMENT in ("prod", "production") or os.getenv("CAUSANT_ENV") in ("prod", "production"))
    detail_msg = "An internal server error occurred." if is_prod else f"Internal server error: {str(exc)}"
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": detail_msg}
    )

# ============================================================================
# ROUTER MOUNTING BY DEPLOYMENT MODE
# ============================================================================
if DEPLOYMENT_MODE == "ENFORCER":
    # Lightweight Customer Data Plane
    app.include_router(mcp_proxy.router, prefix=settings.API_V1_STR)
    app.include_router(mcp_proxy.router, prefix="/api/v1")
    app.include_router(rag.router, prefix=settings.API_V1_STR)
    app.include_router(vault_gateway.router, prefix=settings.API_V1_STR)
elif DEPLOYMENT_MODE == "CONTROL_PLANE":
    # Hosted SaaS Control Plane Backed by Supabase
    app.include_router(dashboard.router, prefix=settings.API_V1_STR)
    app.include_router(dashboard.router, prefix="/api/v1")
    app.include_router(forensics.router, prefix=settings.API_V1_STR)
    app.include_router(forensics.router, prefix="/api/v1")
    app.include_router(telemetry.router, prefix=settings.API_V1_STR)
    app.include_router(telemetry.router, prefix="/api/v1")
    app.include_router(policy.router, prefix=settings.API_V1_STR)
    app.include_router(policy.router, prefix="/api/v1")
    app.include_router(billing.router, prefix=settings.API_V1_STR)
    app.include_router(organization.router, prefix=settings.API_V1_STR)
    app.include_router(analytics.router, prefix=settings.API_V1_STR)
    app.include_router(analytics.router, prefix="/api/v1")
    app.include_router(team.router, prefix=settings.API_V1_STR)
    app.include_router(team.router, prefix="/api/v1")
    app.include_router(team.orgs_router, prefix=settings.API_V1_STR)
    app.include_router(team.orgs_router, prefix="/api/v1")
    app.include_router(api_keys.router, prefix=settings.API_V1_STR)
    app.include_router(api_keys.router, prefix="/api/v1")
    app.include_router(workspaces.router, prefix=settings.API_V1_STR)
    app.include_router(workspaces.router, prefix="/api/v1")
    app.include_router(integrations.router, prefix=settings.API_V1_STR)
    app.include_router(integrations.router, prefix="/api/v1")
    app.include_router(vault_gateway.router, prefix=settings.API_V1_STR)
    app.include_router(vault_gateway.router, prefix="/api/v1")
else:
    # HYBRID_DEV: Mount all routers
    app.include_router(workspaces.router, prefix=settings.API_V1_STR)
    app.include_router(workspaces.router, prefix="/api/v1")
    app.include_router(api_keys.router, prefix=settings.API_V1_STR)
    app.include_router(api_keys.router, prefix="/api/v1")
    app.include_router(vault_gateway.router, prefix=settings.API_V1_STR)
    app.include_router(policy.router, prefix=settings.API_V1_STR)
    app.include_router(policy.router, prefix="/api/v1")
    app.include_router(telemetry.router, prefix=settings.API_V1_STR)
    app.include_router(telemetry.router, prefix="/api/v1")
    app.include_router(billing.router, prefix=settings.API_V1_STR)
    app.include_router(dashboard.router, prefix=settings.API_V1_STR)
    app.include_router(dashboard.router, prefix="/api/v1")
    app.include_router(organization.router, prefix=settings.API_V1_STR)
    app.include_router(organization.router, prefix="/api/v1")
    app.include_router(analytics.router, prefix=settings.API_V1_STR)
    app.include_router(analytics.router, prefix="/api/v1")
    app.include_router(forensics.router, prefix=settings.API_V1_STR)
    app.include_router(forensics.router, prefix="/api/v1")
    app.include_router(integrations.router, prefix=settings.API_V1_STR)
    app.include_router(integrations.router, prefix="/api/v1")
    app.include_router(rag.router, prefix=settings.API_V1_STR)
    app.include_router(mcp_proxy.router, prefix=settings.API_V1_STR)
    app.include_router(mcp_proxy.router, prefix="/api/v1")
    app.include_router(team.router, prefix=settings.API_V1_STR)
    app.include_router(team.router, prefix="/api/v1")
    app.include_router(team.orgs_router, prefix=settings.API_V1_STR)
    app.include_router(team.orgs_router, prefix="/api/v1")

@app.get("/health", tags=["System"])
async def health_check():
    return {
        "status": "healthy",
        "deployment_mode": DEPLOYMENT_MODE,
        "environment": ENVIRONMENT
    }

if __name__ == "__main__":
    is_dev = (ENVIRONMENT == "dev")
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=is_dev, reload_dirs=[_curr_dir])
