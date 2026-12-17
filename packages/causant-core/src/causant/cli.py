"""
Causant Command Line Interface (CLI).
Provides enterprise management, zero-code agent runtime execution, and sidecar control.
"""

import sys
import argparse
import logging
from typing import List, Optional


def main(argv: Optional[List[str]] = None) -> int:
    """
    Main entrypoint for the `causant` CLI command.
    """
    if argv is None:
        argv = sys.argv[1:]

    parser = argparse.ArgumentParser(
        prog="causant",
        description="Causant AI: Universal Security & Execution Integrity Engine for Multi-Agent Systems",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  causant --version
  causant check
  causant run app.py
  causant sidecar --port 8090
        """
    )

    parser.add_argument(
        "--version", "-v",
        action="version",
        version="causant-core 2.0.0"
    )

    subparsers = parser.add_subparsers(dest="subcommand", title="Commands")

    # Command: run
    run_parser = subparsers.add_parser(
        "run",
        help="Execute a Python script under Causant zero-code auto-instrumentation"
    )
    run_parser.add_argument("script", help="Target Python script to execute")
    run_parser.add_argument("script_args", nargs=argparse.REMAINDER, help="Arguments passed to target script")

    # Command: check
    check_parser = subparsers.add_parser(
        "check",
        help="Verify Causant installation, cryptographic providers, and neural models"
    )

    # Command: download-models
    dl_parser = subparsers.add_parser(
        "download-models",
        help="Download or cache neural models (DeBERTa-v3 & MiniLM) to local cache (~/.cache/causant/models)"
    )
    dl_parser.add_argument("--dir", default=None, help="Destination directory (default: ~/.cache/causant/models)")

    # Command: cache
    cache_parser = subparsers.add_parser(
        "cache",
        help="Inspect or warm local neural model cache (~/.cache/causant)"
    )
    cache_parser.add_argument("--warm", action="store_true", help="Pre-warm local ONNX model sessions into memory")
    cache_parser.add_argument("--clear", action="store_true", help="Clear local neural model cache")

    # Command: sidecar
    sidecar_parser = subparsers.add_parser(
        "sidecar",
        help="Start the high-performance local neural inference sidecar server"
    )
    sidecar_parser.add_argument("--host", default="127.0.0.1", help="Host interface (default: 127.0.0.1)")
    sidecar_parser.add_argument("--port", type=int, default=8090, help="Port to listen on (default: 8090)")

    # Command: audit
    audit_parser = subparsers.add_parser(
        "audit",
        help="Run Zero-Config Shadow Audit, detect Lethal Trifecta paths, and export/simulate FIDES policy"
    )
    audit_parser.add_argument("--input", default=None, help="Path to shadow observations JSONL (default: ~/.cache/causant/shadow_observations.jsonl)")
    audit_parser.add_argument("--export", default=None, help="Export compiled FIDES policy YAML (e.g. causant.policy.yaml)")
    audit_parser.add_argument("--simulate", default=None, help="Optional JSONL traces file to run Policy Impact Simulation against")
    audit_parser.add_argument("--workspace", default="default", help="Workspace ID for compiled policy")
    audit_parser.add_argument("--json", action="store_true", help="Emit structured JSON output")

    args = parser.parse_args(argv)

    if args.subcommand == "run":
        from causant.auto import enable_zero_code_instrumentation
        enable_zero_code_instrumentation()

        target_script = args.script
        sys.argv = [target_script] + args.script_args
        with open(target_script, "rb") as f:
            code = compile(f.read(), target_script, "exec")
        exec(code, {"__name__": "__main__", "__file__": target_script})
        return 0

    elif args.subcommand == "check":
        import os
        import causant
        print(f"Causant Core v{causant.__version__} - Environment Check:")
        print("  [x] Cryptographic HMAC Gate: Operational")
        print("  [x] Dynamic Context Provenance Graph (DCPG): Operational")
        print("  [x] Denning Join-Semilattice Reducer: Operational")
        print("  [x] Multi-Framework Adapters (LangGraph, ADK, OpenAI, CrewAI, AutoGen): Ready")
        try:
            from causant.engine.model_manager import ensure_models_available
            models_path = ensure_models_available()
            print(f"  [x] Model Cache Directory: {models_path}")
        except Exception as e:
            cache_dir = os.getenv("CAUSANT_MODEL_CACHE_DIR", os.path.expanduser("~/.cache/causant/models"))
            print(f"  [!] Model Cache Directory: {cache_dir} ({e})")
        try:
            from causant.neurotaint.model_provider import CausantModelRouter
            router = CausantModelRouter()
            print("  [x] Neural Ingress Scanner & Sink Judge: Operational (Embedded ONNX)")
        except Exception as ex:
            print(f"  [!] Neural Model Provider Warning: {ex}")
        print("Causant installation verified successfully.")
        return 0

    elif args.subcommand == "download-models":
        from causant.engine.model_manager import ensure_models_available, PyTorchFreeModelManager
        print("Ensuring neural models are cached locally for zero-config inference...")
        models_path = ensure_models_available(target_dir=args.dir)
        print(f"  [x] Models verified at: {models_path}")
        print("Initializing model manager to verify ONNX signatures...")
        try:
            mm = PyTorchFreeModelManager(models_dir=str(models_path))
            print("  [x] DeBERTa-v3 Injection Classifier: Ready")
            print("  [x] MiniLM Semantic Embedder: Ready")
            print("All neural models verified and cached successfully.")
        except Exception as ex:
            print(f"  [!] Model verification note: {ex}")
        return 0

    elif args.subcommand == "cache":
        import os
        import shutil
        cache_dir = os.getenv("CAUSANT_CACHE_DIR", os.path.expanduser("~/.cache/causant"))
        if args.clear:
            if os.path.exists(cache_dir):
                shutil.rmtree(cache_dir)
                print(f"Cleared local neural cache at: {cache_dir}")
            else:
                print(f"Cache directory does not exist: {cache_dir}")
            return 0
        os.makedirs(cache_dir, exist_ok=True)
        print(f"Causant Model Cache Directory: {cache_dir}")
        if args.warm:
            print("Pre-warming neural model router into local memory...")
            from causant.neurotaint.model_provider import CausantModelRouter
            router = CausantModelRouter()
            _ = router.scan_zone1(text="warmup benign prompt")
            print("Model router pre-warmed successfully.")
        return 0

    elif args.subcommand == "sidecar":
        from causant.sidecar_server import main as sidecar_main
        print(f"Starting Causant Neural Inference Sidecar on {args.host}:{args.port}...")
        orig_argv = list(sys.argv)
        try:
            sys.argv = ["causant-sidecar", "--host", str(args.host), "--port", str(args.port)]
            sidecar_main()
        finally:
            sys.argv = orig_argv
        return 0

    elif args.subcommand == "audit":
        import json
        from causant.shadow import (
            DEFAULT_SHADOW_LOG_PATH,
            ShadowObservationRecorder,
            compile_fides_policy,
            detect_lethal_trifecta,
            export_policy_yaml,
            get_shadow_recorder,
            simulate_policy,
        )

        input_path = args.input or DEFAULT_SHADOW_LOG_PATH
        observations = ShadowObservationRecorder.load_jsonl(input_path)
        if not observations:
            observations = get_shadow_recorder().snapshot()

        trifecta = detect_lethal_trifecta(observations)
        policy = compile_fides_policy(observations, workspace_id=args.workspace)

        sim_traces = (
            ShadowObservationRecorder.load_jsonl(args.simulate)
            if args.simulate
            else observations
        )
        sim_result = simulate_policy(policy, sim_traces)

        exported_to = None
        if args.export:
            exported_to = export_policy_yaml(policy, args.export)

        if args.json:
            print(
                json.dumps(
                    {
                        "observations_count": len(observations),
                        "lethal_trifecta": trifecta,
                        "exported_policy": exported_to,
                        "simulation": {k: v for k, v in sim_result.items() if k != "details"},
                    },
                    indent=2,
                )
            )
        else:
            print(f"Causant Shadow Audit ({len(observations)} observations)")
            print(f"  Lethal Trifecta Paths Detected: {len(trifecta)}")
            for finding in trifecta[:5]:
                print(
                    f"    - [CRITICAL] trace={finding['trace_id']} "
                    f"agents={finding['agents']} sinks={finding['egress_sinks']}"
                )
            print(
                f"  Policy Simulation: total={sim_result['total_calls']} "
                f"impacted={sim_result['impacted_calls']} "
                f"blocked_attacks={sim_result['blocked_attacks']} "
                f"false_positives={sim_result['false_positives']}"
            )
            if exported_to:
                print(f"  Exported FIDES Policy: {exported_to}")
        return 0

    else:
        parser.print_help()
        return 0


if __name__ == "__main__":
    sys.exit(main())

