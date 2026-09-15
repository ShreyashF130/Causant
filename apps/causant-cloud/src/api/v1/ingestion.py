from fastapi import APIRouter, BackgroundTasks, HTTPException, Depends
# from schemas.telemetry import TelemetryPayload
from ...schemas.telemetry import TelemetryPayload
from ...services.forensics import SinkDrivenCausalAnalyzer
# from core.supabase_client import get_supabase_client

router = APIRouter()
forensics_engine = SinkDrivenCausalAnalyzer()

@router.post("/ingest", status_code=202)
async def ingest_telemetry(
    payload: TelemetryPayload,
    background_tasks: BackgroundTasks,
    # db = Depends(get_supabase_client) 
):
    """
    Receives the real-time AgentSentry and NeuroTaint execution graphs from the local SDK.
    """
    try:
        # 1. Fast Insert to Supabase PostgreSQL (The DCPG)
        # In a real app, use the supabase-py client or SQLAlchemy to bulk insert.
        # db.table("provenance_nodes").insert([node.dict() for node in payload.nodes]).execute()
        # db.table("provenance_edges").insert([edge.dict() for edge in payload.edges]).execute()
        # db.table("security_interceptions").insert([ev.dict() for ev in payload.interceptions]).execute()
        
        # 2. Asynchronous Forensics Routing
        # If there's an interception, queue the heavy Causal Analyzer in the background.
        for event in payload.interceptions:
            background_tasks.add_task(
                forensics_engine.analyze_implicit_control,
                session_id=payload.nodes[0].session_id,  # Assumes payload is scoped to a session
                intercepted_action=event.intercepted_action,
                context_hash=payload.nodes[0].artifact_hash
            )

        return {"status": "accepted", "message": "Telemetry queued for forensic processing."}

    except Exception as e:
        # We never want the telemetry API to crash the caller.
        raise HTTPException(status_code=500, detail="Ingestion pipeline failure.")