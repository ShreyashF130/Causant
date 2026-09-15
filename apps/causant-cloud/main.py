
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
# # from src.core.rate_limiter import redis_client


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
# from src.core.rate_limiter import redis_client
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

import os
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
from src.core.rate_limiter import redis_client
from src.services.neurotaint_auditor import NeuroTaintAuditor

# Import API Routers
from src.api.v1 import (
    api_keys, policy, models, telemetry, 
    billing, dashboard, organization, analytics, 
    forensics, vault_gateway, integrations, mcp_gateway, rag, mcp_proxy,team
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("causant.gateway")
settings = get_settings()
ENVIRONMENT = os.getenv("CAUSANT_ENV", "dev")

@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Booting Causant Enterprise Cloud Gateway...")
    
    # 1. Initialize Postgres Connection Pool
    await database.init_db_pool(settings.SUPABASE_DB_URL)
    
    # <--- FIXED: Fetch the live memory reference from the module
    app.state.db_pool = database._pool 
    logger.info("Database pool connected.")

    # 2. Redis Connection Check
    try:
        await redis_client.ping()
        logger.info("Redis distributed rate-limiter connected.")
    except Exception as e:
        logger.warning(f"Redis unavailable: {e}. Rate limiter failing OPEN.")

    # 3. Boot NeuroTaint Offline Forensic Auditor
    auditor = NeuroTaintAuditor(app.state.db_pool)
    auditor_task = asyncio.create_task(auditor.run_audit_cycle())
    logger.info("NeuroTaint Asynchronous Graph Auditor started.")

    yield
    
    logger.info("Draining connections...")
    auditor_task.cancel()
    await database.close_db_pool()
    try:
        await redis_client.aclose()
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
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "https://app.causant.com"] if ENVIRONMENT == "prod" else ["*"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Causant-Api-Key", "x-causant-workspace-id"],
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
    logger.error(f"Unhandled Exception on {request.url.path}: {str(exc)}")
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "Internal server error. Incident logged."}
    )

# Mount Routers (Using exact consistent prefixes)
app.include_router(api_keys.router, prefix=settings.API_V1_STR)
app.include_router(vault_gateway.router, prefix=settings.API_V1_STR)
app.include_router(policy.router, prefix=settings.API_V1_STR)
app.include_router(telemetry.router, prefix=settings.API_V1_STR)
app.include_router(billing.router, prefix=settings.API_V1_STR)
app.include_router(dashboard.router, prefix=settings.API_V1_STR)
app.include_router(organization.router, prefix=settings.API_V1_STR)
app.include_router(analytics.router, prefix=settings.API_V1_STR)
app.include_router(forensics.router, prefix=settings.API_V1_STR)
app.include_router(integrations.router, prefix=settings.API_V1_STR)
app.include_router(mcp_gateway.router, prefix=settings.API_V1_STR)
app.include_router(rag.router, prefix=settings.API_V1_STR)
app.include_router(mcp_proxy.router, prefix=settings.API_V1_STR)
app.include_router(team.router, prefix=settings.API_V1_STR)


@app.get("/health", tags=["System"])
async def health_check():
    return {"status": "healthy", "environment": ENVIRONMENT}

if __name__ == "__main__":
    is_dev = (ENVIRONMENT == "dev")
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=is_dev, workers=1 if is_dev else 4)