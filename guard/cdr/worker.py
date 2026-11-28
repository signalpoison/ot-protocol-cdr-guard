"""Runs each file in a separate process so a parser crash or hang fails closed."""
import multiprocessing

from .engine import Result, entry, process


def _child(conn, name, data, policy):
    try:
        import resource

        limit = policy["worker_memory_mb"] * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    except (ImportError, ValueError, OSError):
        pass  # not available on Windows or macOS
    result = process(name, data, policy)
    conn.send((result.name, result.data, result.entries))
    conn.close()


def run_isolated(name: str, data: bytes, policy: dict) -> Result:
    context = multiprocessing.get_context("spawn")
    parent, child = context.Pipe(duplex=False)
    proc = context.Process(target=_child, args=(child, name, data, policy), daemon=True)
    proc.start()
    child.close()
    reason = "parser process crashed"
    try:
        if parent.poll(policy["worker_timeout_seconds"]):
            return Result(*parent.recv())
        reason = "parser timed out"
    except (EOFError, OSError):
        pass
    finally:
        proc.join(2)
        if proc.is_alive():
            proc.kill()
            proc.join()
        parent.close()
    return Result(name, None, [entry(name, "DROPPED", data, reason=reason)])
