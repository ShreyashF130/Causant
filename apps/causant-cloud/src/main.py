# from contextlib import asynccontextmanager
# from fastapi import FastAPI
# from fastapi.middleware.cors import CORSMiddleware

# from src.core.config import get_settings
# from src.core.database import init_db_pool, close_db_pool

# # Import your routers
# from src.api.v1 import dashboard, ingestion, telemetry, policy, billing

# settings = get_settings()

# @asynccontextmanager
# async def lifespan(app: FastAPI):
#     # Startup
#     await init_db_pool(settings.SUPABASE_DB_URL)
#     yield
#     # Shutdown
#     await close_db_pool()

# app = FastAPI(
#     title=settings.PROJECT_NAME, 
#     lifespan=lifespan
# )

# # CORS configuration for your Next.js dashboard
# app.add_middleware(
#     CORSMiddleware,
#     allow_origins=["http://localhost:3000", "https://your-dashboard.com"],
#     allow_credentials=True,
#     allow_methods=["*"],
#     allow_headers=["*"],
# )

# # Registering Routes
# app.include_router(ingestion.router, prefix=settings.API_V1_STR)
# app.include_router(telemetry.router, prefix=settings.API_V1_STR)
# app.include_router(dashboard.router, prefix=settings.API_V1_STR)
# app.include_router(policy.router, prefix=settings.API_V1_STR)
# app.include_router(billing.router, prefix=settings.API_V1_STR)