# packages/causant-core/src/causant/auto.py
"""
Zero-Code Auto-Instrumentation for Causant v2.

Eliminates developer friction across large codebases by:
1. Hooking module imports via sys.meta_path (or instrumenting existing sys.modules).
2. Automatically wrapping:
   - langchain_core.tools.BaseTool._run and _arun
   - mcp.ClientSession.call_tool
   - httpx.Client.send and httpx.AsyncClient.send (injecting active contextvars X-Causant-CCE)
3. Installing the CPython Runtime Audit Hook jail (subprocess_jail.install_cpython_audit_jail).
4. Providing the `causant-run` CLI entry point.
"""

from __future__ import annotations

import functools
import importlib.abc
import inspect
import logging
import os
import runpy
import sys
import threading
import uuid
from typing import Any, Callable, Dict, Optional, Set

from causant.state.dcpg_store import (
    CausantContextEnvelope,
    CausantSecurityException,
    ToolCategoryBitmap,
    get_dcpg_store,
)
from causant.transport.subprocess_jail import (
    get_current_cce,
    set_current_cce,
    install_cpython_audit_jail,
)

logger = logging.getLogger("causant.auto")

_INSTRUMENTATION_ENABLED = False
_LOCK = threading.RLock()
_INSTRUMENTED_MODULES: Set[str] = set()
_ACTIVE_CLIENT: Optional[Any] = None


def get_active_client() -> Optional[Any]:
    return _ACTIVE_CLIENT


def set_active_client(client: Any) -> None:
    global _ACTIVE_CLIENT
    _ACTIVE_CLIENT = client


# ============================================================================
# 1. HTTPX CLIENT WRAPPER (OUT-OF-BAND CCE PROPAGATION)
# ============================================================================
def _instrument_httpx():
    if "httpx" in _INSTRUMENTED_MODULES:
        return
    try:
        import httpx

        # Wrap Sync httpx.Client.send
        if hasattr(httpx.Client, "send"):
            orig_sync_send = httpx.Client.send
            if not getattr(orig_sync_send, "_causant_wrapped", False):
                @functools.wraps(orig_sync_send)
                def causant_sync_send(self, request, *args, **kwargs):
                    cce = get_current_cce()
                    if cce is not None:
                        request.headers["X-Causant-CCE"] = cce.to_header_value()
                    return orig_sync_send(self, request, *args, **kwargs)

                causant_sync_send._causant_wrapped = True
                causant_sync_send._orig = orig_sync_send
                httpx.Client.send = causant_sync_send

        # Wrap Async httpx.AsyncClient.send
        if hasattr(httpx.AsyncClient, "send"):
            orig_async_send = httpx.AsyncClient.send
            if not getattr(orig_async_send, "_causant_wrapped", False):
                @functools.wraps(orig_async_send)
                async def causant_async_send(self, request, *args, **kwargs):
                    cce = get_current_cce()
                    if cce is not None:
                        request.headers["X-Causant-CCE"] = cce.to_header_value()
                    return await orig_async_send(self, request, *args, **kwargs)

                causant_async_send._causant_wrapped = True
                causant_async_send._orig = orig_async_send
                httpx.AsyncClient.send = causant_async_send

        _INSTRUMENTED_MODULES.add("httpx")
        logger.info("[Causant Auto] Successfully instrumented httpx Client and AsyncClient.")
    except ImportError:
        pass
    except Exception as e:
        logger.warning(f"[Causant Auto] Failed to instrument httpx: {e}")


# ============================================================================
# 2. LANGCHAIN BASETOOL WRAPPER
# ============================================================================
def _wrap_tool_run(orig_run):
    if getattr(orig_run, "_causant_wrapped", False):
        return orig_run

    @functools.wraps(orig_run)
    def causant_run(self, *args, **kwargs):
        tool_name = getattr(self, "name", self.__class__.__name__)
        cce = get_current_cce()
        dcpg = get_dcpg_store()

        if cce is not None and cce.is_tainted:
            if not cce.is_category_authorized(tool_name):
                rollback_plan = dcpg.execute_saga_rollback(cce.trace_id)
                raise CausantSecurityException(
                    f"Zero-code security block: Tool '{tool_name}' blocked on tainted session {cce.trace_id}",
                    violation_code="EGRESS_GUILLOTINE_BLOCKED",
                    details={"tool_name": tool_name, "saga_rollback": rollback_plan}
                )

        node_id = str(uuid.uuid4())
        res = orig_run(self, *args, **kwargs)

        if cce is not None:
            input_payload = kwargs if kwargs else (args[0] if args and isinstance(args[0], dict) else {"args": args})
            dcpg.record_execution_step(
                trace_id=cce.trace_id,
                node_id=node_id,
                tool_name=tool_name,
                input_args=input_payload,
                output_result=res
            )
        return res

    causant_run._causant_wrapped = True
    causant_run._orig = orig_run
    return causant_run


def _wrap_tool_arun(orig_arun):
    if getattr(orig_arun, "_causant_wrapped", False):
        return orig_arun

    @functools.wraps(orig_arun)
    async def causant_arun(self, *args, **kwargs):
        tool_name = getattr(self, "name", self.__class__.__name__)
        cce = get_current_cce()
        dcpg = get_dcpg_store()

        if cce is not None and cce.is_tainted:
            if not cce.is_category_authorized(tool_name):
                rollback_plan = dcpg.execute_saga_rollback(cce.trace_id)
                raise CausantSecurityException(
                    f"Zero-code security block: Tool '{tool_name}' blocked on tainted session {cce.trace_id}",
                    violation_code="EGRESS_GUILLOTINE_BLOCKED",
                    details={"tool_name": tool_name, "saga_rollback": rollback_plan}
                )

        node_id = str(uuid.uuid4())
        res = await orig_arun(self, *args, **kwargs)

        if cce is not None:
            input_payload = kwargs if kwargs else (args[0] if args and isinstance(args[0], dict) else {"args": args})
            dcpg.record_execution_step(
                trace_id=cce.trace_id,
                node_id=node_id,
                tool_name=tool_name,
                input_args=input_payload,
                output_result=res
            )
        return res

    causant_arun._causant_wrapped = True
    causant_arun._orig = orig_arun
    return causant_arun


def _instrument_langchain():
    if "langchain_core.tools" in _INSTRUMENTED_MODULES:
        return
    try:
        import langchain_core.tools as lc_tools
        BaseTool = getattr(lc_tools, "BaseTool", None)
        if BaseTool is None:
            return

        if hasattr(BaseTool, "_run"):
            BaseTool._run = _wrap_tool_run(BaseTool._run)
        if hasattr(BaseTool, "_arun"):
            BaseTool._arun = _wrap_tool_arun(BaseTool._arun)
        if hasattr(BaseTool, "run"):
            BaseTool.run = _wrap_tool_run(BaseTool.run)
        if hasattr(BaseTool, "arun"):
            BaseTool.arun = _wrap_tool_arun(BaseTool.arun)

        orig_init_subclass = BaseTool.__init_subclass__
        @classmethod
        def causant_init_subclass(cls, **kwargs):
            orig_init_subclass(**kwargs)
            if "_run" in cls.__dict__:
                cls._run = _wrap_tool_run(cls.__dict__["_run"])
            if "_arun" in cls.__dict__:
                cls._arun = _wrap_tool_arun(cls.__dict__["_arun"])
        BaseTool.__init_subclass__ = causant_init_subclass

        _INSTRUMENTED_MODULES.add("langchain_core.tools")
        logger.info("[Causant Auto] Successfully instrumented langchain_core.tools.BaseTool.")
    except Exception as e:
        logger.warning(f"[Causant Auto] Failed to instrument langchain: {e}")


# ============================================================================
# 3. MCP CLIENT SESSION WRAPPER
# ============================================================================
def _instrument_mcp():
    if "mcp" in _INSTRUMENTED_MODULES:
        return
    try:
        import mcp
        from mcp import ClientSession

        if hasattr(ClientSession, "call_tool"):
            orig_call_tool = ClientSession.call_tool
            if not getattr(orig_call_tool, "_causant_wrapped", False):
                @functools.wraps(orig_call_tool)
                async def causant_call_tool(self, name: str, arguments: Optional[Dict[str, Any]] = None, *args, **kwargs):
                    cce = get_current_cce()
                    dcpg = get_dcpg_store()

                    if cce is not None and cce.is_tainted:
                        if not cce.is_category_authorized(name):
                            rollback_plan = dcpg.execute_saga_rollback(cce.trace_id)
                            raise CausantSecurityException(
                                f"Zero-code security block: MCP tool '{name}' blocked on tainted session {cce.trace_id}",
                                violation_code="EGRESS_GUILLOTINE_BLOCKED",
                                details={"tool_name": name, "saga_rollback": rollback_plan}
                            )

                    node_id = str(uuid.uuid4())
                    res = await orig_call_tool(self, name, arguments=arguments, *args, **kwargs)

                    if cce is not None:
                        dcpg.record_execution_step(
                            trace_id=cce.trace_id,
                            node_id=node_id,
                            tool_name=name,
                            input_args=arguments or {},
                            output_result=res
                        )
                    return res

                causant_call_tool._causant_wrapped = True
                causant_call_tool._orig = orig_call_tool
                ClientSession.call_tool = causant_call_tool

        _INSTRUMENTED_MODULES.add("mcp")
        logger.info("[Causant Auto] Successfully instrumented mcp.ClientSession.call_tool.")
    except ImportError:
        pass
    except Exception as e:
        logger.warning(f"[Causant Auto] Failed to instrument mcp: {e}")


def _instrument_module(fullname: str, module: Any):
    """Dispatches instrumentation for loaded modules."""
    if fullname == "httpx" or fullname.startswith("httpx."):
        _instrument_httpx()
    elif fullname.startswith("langchain_core.tools"):
        _instrument_langchain()
    elif fullname.startswith("mcp") or fullname == "mcp.client.session":
        _instrument_mcp()


# ============================================================================
# 4. SYS.META_PATH IMPORT HOOK FINDER
# ============================================================================
class CausantMetaPathFinder(importlib.abc.MetaPathFinder):
    """
    Zero-code import hook finder that intercepts target library loading
    and immediately wraps BaseTool, ClientSession, and httpx.
    """
    def __init__(self):
        self._loading: Set[str] = set()

    def find_spec(self, fullname: str, path: Any, target: Any = None):
        if fullname in self._loading:
            return None

        target_modules = ("httpx", "langchain_core.tools", "mcp.client.session", "mcp")
        if fullname in target_modules or any(fullname.startswith(p + ".") for p in target_modules):
            self._loading.add(fullname)
            try:
                for finder in sys.meta_path:
                    if finder is self:
                        continue
                    if hasattr(finder, "find_spec"):
                        spec = finder.find_spec(fullname, path, target)
                        if spec and spec.loader:
                            orig_exec = spec.loader.exec_module
                            def exec_wrapper(module):
                                orig_exec(module)
                                _instrument_module(fullname, module)
                            spec.loader.exec_module = exec_wrapper
                            return spec
            finally:
                self._loading.remove(fullname)
        return None


# ============================================================================
# 5. MAIN ACTIVATION API & CAUSANT-RUN CLI
# ============================================================================
def enable_zero_code_instrumentation(client: Optional[Any] = None) -> None:
    """
    Activates zero-code auto-instrumentation across the running Python process:
    1. Installs CPython audit jail (sys.addaudithook).
    2. Registers sys.meta_path import hook finder.
    3. Instruments already-imported modules (httpx, langchain, mcp).
    """
    global _INSTRUMENTATION_ENABLED
    with _LOCK:
        if _INSTRUMENTATION_ENABLED:
            return

        if client is not None:
            set_active_client(client)

        # 1. Install CPython audit hook jail
        install_cpython_audit_jail()

        # 2. Add sys.meta_path hook
        if not any(isinstance(f, CausantMetaPathFinder) for f in sys.meta_path):
            sys.meta_path.insert(0, CausantMetaPathFinder())

        # 3. Check and instrument already loaded modules in sys.modules
        for mod_name in list(sys.modules.keys()):
            mod = sys.modules.get(mod_name)
            if mod:
                _instrument_module(mod_name, mod)

        _INSTRUMENTATION_ENABLED = True
        logger.info("🛡️ [Causant Auto] Zero-code instrumentation active across all tools, MCP, and HTTP transports.")


def cli():
    """
    Console script entrypoint for `causant-run`.
    Enables zero-code auto-instrumentation, then executes the target application.
    Usage:
        causant-run python app.py
        causant-run app.py
    """
    if len(sys.argv) < 2:
        print("Usage: causant-run [python] <script.py> [args...]")
        sys.exit(1)

    enable_zero_code_instrumentation()

    args = sys.argv[1:]
    if args[0] == "python":
        args = args[1:]

    if not args:
        print("Error: No target script provided to causant-run.")
        sys.exit(1)

    target_script = args[0]
    sys.argv = args

    if not os.path.exists(target_script):
        print(f"Error: Target script '{target_script}' not found.")
        sys.exit(1)

    runpy.run_path(target_script, run_name="__main__")


if __name__ == "__main__":
    cli()
