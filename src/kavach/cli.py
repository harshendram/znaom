"""`kavach` command line.

kavach serve                              run the broker (config from environment variables)
kavach audit verify LOG [--expect-key-id ID]   exit 0 if the audit log is intact, 1 if tampered
kavach audit show LOG [--run ID] [--decision D] [-v]   human-readable view
kavach audit export LOG --format ocsf|ecs|jsonl [-o FILE]   SIEM export
kavach policy validate [DIR]              validate policy files
kavach policy apply FILE --url URL --token T   push a policy file to a running broker (no restart)
"""

from __future__ import annotations

import argparse
import contextlib
import sys
from pathlib import Path


def _verify(args) -> int:
    from kavach.audit.verify import verify

    if not Path(args.log).is_file():
        print(f"error: {args.log} not found", file=sys.stderr)
        return 2
    res = verify(Path(args.log), expect_key_ids=args.expect_key_id or None, require_head=args.require_head)
    if not args.quiet or not res.ok:
        print(res.message())
        for w in res.warnings:
            print(f"warning: {w}", file=sys.stderr)
    return 0 if res.ok else 1


def _show(args) -> int:
    from kavach.audit.export import human, read

    records = read(Path(args.log))
    if args.run:
        records = [r for r in records if str(r.get("run_id", "")).startswith(args.run)]
    if args.decision:
        records = [r for r in records if r.get("decision") == args.decision.upper()]
    if args.agent:
        records = [r for r in records if r.get("agent") == args.agent]
    if args.tail:
        records = records[-args.tail :]
    print(human(records, color=sys.stdout.isatty() and not args.no_color, verbose=args.verbose))
    return 0


def _export(args) -> int:
    from kavach.audit.export import export, read

    text = export(read(Path(args.log)), args.format)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"wrote {args.output}")
    else:
        sys.stdout.write(text)
    return 0


def _policy_validate(args) -> int:
    from kavach.policy.loader import PolicyError, load_bundle

    directory = Path(args.dir) if args.dir else None
    if directory is None:
        from kavach.config import Settings

        directory = Settings().policy_dir
    try:
        bundle = load_bundle(directory)
    except PolicyError as e:
        print(f"INVALID: {e}")
        return 1
    print(
        f"OK: {directory} sha256 {bundle.sha256[:16]}; profiles {', '.join(bundle.agents.profiles)}; "
        f"{sum(o.enabled for o in bundle.rules.overrides)} active override(s)"
    )
    return 0


def _policy_apply(args) -> int:
    import httpx

    path = Path(args.file)
    resp = httpx.put(
        f"{args.url.rstrip('/')}/admin/policy/{path.name}",
        content=path.read_bytes(),
        headers={"Authorization": f"Bearer {args.token}"},
        timeout=10,
    )
    print(resp.text)
    return 0 if resp.status_code == 200 else 1


def safe_console() -> None:
    """Never crash on a console that cannot encode a character.

    On Windows, redirected output uses the ANSI code page (cp1252), which has no arrow or ellipsis; the human view
    would raise UnicodeEncodeError. Unencodable characters are replaced instead.
    """
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(AttributeError, ValueError, OSError):
            stream.reconfigure(errors="replace")


def main(argv: list[str] | None = None) -> int:
    safe_console()
    p = argparse.ArgumentParser(prog="kavach", description="Kavach zero-trust MCP security broker")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve", help="run the broker")

    audit = sub.add_parser("audit", help="audit log tools").add_subparsers(dest="audit_cmd", required=True)
    v = audit.add_parser("verify", help="verify integrity (exit 0 intact, 1 tampered)")
    v.add_argument("log")
    v.add_argument("--expect-key-id", action="append", help="pin the signing key id(s) printed at broker start")
    v.add_argument("--require-head", action="store_true", help="fail if the signed head anchor is missing")
    v.add_argument("-q", "--quiet", action="store_true")
    v.set_defaults(func=_verify)
    s = audit.add_parser("show", help="human-readable view")
    s.add_argument("log")
    s.add_argument("--run")
    s.add_argument("--decision")
    s.add_argument("--agent")
    s.add_argument("--tail", type=int)
    s.add_argument("-v", "--verbose", action="store_true")
    s.add_argument("--no-color", action="store_true")
    s.set_defaults(func=_show)
    e = audit.add_parser("export", help="export for SIEM ingestion")
    e.add_argument("log")
    e.add_argument("--format", choices=["ocsf", "ecs", "jsonl"], default="ocsf")
    e.add_argument("-o", "--output")
    e.set_defaults(func=_export)

    policy = sub.add_parser("policy", help="policy tools").add_subparsers(dest="policy_cmd", required=True)
    pv = policy.add_parser("validate")
    pv.add_argument("dir", nargs="?")
    pv.set_defaults(func=_policy_validate)
    pa = policy.add_parser("apply")
    pa.add_argument("file")
    pa.add_argument("--url", default="http://127.0.0.1:8200")
    pa.add_argument("--token", required=True)
    pa.set_defaults(func=_policy_apply)

    args = p.parse_args(argv)
    if args.cmd == "serve":
        from kavach.server import serve

        serve()
        return 0
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
