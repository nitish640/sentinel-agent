"""CLI: sentinel chat|serve|hash|policy|memory|reverse|external-tools|
scope-parse|audit|config|version"""
from __future__ import annotations
import argparse, json, sys
from . import __version__
from .agent import Sentinel
from .audit import verify_file
from .scope_parse import parse_scope
from .config import Config
from .crypto_tools import identify_hash, hash_text
from .external_tools import check_external_tool, list_tools
from .policy import check_action
from .reverse import analyze_file
from .server import serve

def main(argv=None):
    p = argparse.ArgumentParser(prog="sentinel")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("chat"); c.add_argument("message", nargs="+")
    sub.add_parser("serve")
    h = sub.add_parser("hash"); h.add_argument("value")
    pol = sub.add_parser("policy"); pol.add_argument("technique"); pol.add_argument("--target", default="")
    pol.add_argument("--allowed", default=""); pol.add_argument("--banned", default="")
    pol.add_argument("--in-scope", default="")
    r = sub.add_parser("reverse"); r.add_argument("path")
    m = sub.add_parser("memory"); m.add_argument("query", nargs="?", default="")
    ext = sub.add_parser("external-tools",
                         help="list gated external tools, or check one (never runs it)")
    ext.add_argument("tool", nargs="?", default="")
    ext.add_argument("--target", default=""); ext.add_argument("--technique", default="")
    ext.add_argument("--subject-owner", default="other",
                     choices=["own", "test", "other"])
    ext.add_argument("--approved", action="store_true")
    ext.add_argument("--allowed", default=""); ext.add_argument("--banned", default="")
    ext.add_argument("--in-scope", default="")
    sp = sub.add_parser("scope-parse",
                        help="parse a program scope document into rules JSON "
                             "(review_required: check before use)")
    sp.add_argument("path", help="scope text file, or - for stdin")
    sp.add_argument("--name", default="")
    au = sub.add_parser("audit", help="verify a hash-chained audit JSONL file")
    au.add_argument("action", choices=["verify"])
    au.add_argument("path")
    sub.add_parser("config", help="show redacted config + warnings")
    sub.add_parser("version")
    args = p.parse_args(argv)

    if args.cmd == "version":
        print(json.dumps({"name": "sentinel-agent", "version": __version__})); return
    if args.cmd == "config":
        config = Config.from_env()
        print(json.dumps({"config": config.redacted(),
                          "warnings": config.warnings()}, indent=2)); return
    if args.cmd == "scope-parse":
        text = sys.stdin.read() if args.path == "-" else \
            open(args.path, encoding="utf-8").read()
        print(json.dumps(parse_scope(text, args.name), indent=2)); return
    if args.cmd == "audit":
        result = verify_file(args.path)
        print(json.dumps(result, indent=2))
        if not result["ok"]:
            raise SystemExit(1)
        return

    if args.cmd == "serve":
        serve(); return
    if args.cmd == "hash":
        print(json.dumps({"identify": identify_hash(args.value), "sha256": hash_text(args.value)})); return
    if args.cmd == "policy":
        rules = {"allowed_techniques": [x for x in args.allowed.split(",") if x],
                 "banned_techniques": [x for x in args.banned.split(",") if x],
                 "in_scope": [x for x in args.in_scope.split(",") if x]}
        d = check_action(args.technique, args.target, rules)
        print(json.dumps(d.__dict__, indent=2)); return
    if args.cmd == "reverse":
        print(json.dumps(analyze_file(args.path), indent=2, default=str)); return
    if args.cmd == "external-tools":
        if not args.tool:
            print(json.dumps({"tools": list_tools()}, indent=2)); return
        rules = {"allowed_techniques": [x for x in args.allowed.split(",") if x],
                 "banned_techniques": [x for x in args.banned.split(",") if x],
                 "in_scope": [x for x in args.in_scope.split(",") if x]}
        result = check_external_tool(
            args.tool, target=args.target, technique=args.technique,
            subject_owner=args.subject_owner, approved=args.approved,
            program_rules=rules)
        print(json.dumps(result, indent=2)); return
    agent = Sentinel(Config.from_env())
    if args.cmd == "chat":
        print(json.dumps(agent.run(" ".join(args.message)), indent=2, default=str))
    elif args.cmd == "memory":
        print(json.dumps(agent.memory.search(args.query) if args.query else agent.memory.recent(),
                         indent=2, default=str))

if __name__ == "__main__":
    main()
