"""Run the dashboard:  python main.py
Command line:        python main.py https://your-website.com --authorized"""
import argparse
import json
import os
import sys
import traceback


def _log_path():
    base = os.path.dirname(sys.executable if getattr(sys, "frozen", False) else os.path.abspath(__file__))
    return os.path.join(base, "vulnora-error.log")


def _pause():
    if getattr(sys, "frozen", False):
        try:
            input("\nPress Enter to close this window...")
        except Exception:
            pass


def main():
    from vulnora import verify
    from vulnora.core import normalize_url
    from vulnora.scanner import MODULES, NotVerified, scan

    p = argparse.ArgumentParser(description="Vulnora - website security checks")
    p.add_argument("target", nargs="?")
    p.add_argument("--modules", nargs="+", choices=MODULES, default=list(MODULES))
    p.add_argument("--pages", type=int, default=20)
    p.add_argument("--json", metavar="FILE", help="save the report as JSON")
    p.add_argument("--authorized", action="store_true", help="confirm you may test this site")
    p.add_argument("--delay", type=float, default=0.2, help="seconds between requests")
    p.add_argument("--port", type=int, default=5000)
    args = p.parse_args()
    if not args.target:
        from vulnora.web import app
        print(f"Vulnora dashboard: http://127.0.0.1:{args.port}")
        print("Keep this window open while you use Vulnora. Close it to stop the server.")
        app.run(host="127.0.0.1", port=args.port)
        return
    if not args.authorized:
        sys.exit("Add --authorized to confirm you own the site or have permission to test it.")
    try:
        report = scan(args.target, args.modules, max_pages=args.pages, delay=max(args.delay, 0.1))
    except NotVerified:
        info = verify.instructions(normalize_url(args.target))
        sys.exit(f"Verify ownership first, using one of:\n  DNS TXT  {info['dns_name']} = {info['token']}\n"
                 f"  File     {info['file_url']} containing {info['token']}")
    except ValueError as exc:
        sys.exit(str(exc))
    for e in report["errors"]:
        print("ERROR:", e)
    for f in report["findings"]:
        print(f"[{f['severity'].upper():6}] {f['title']} ({f['confidence']})\n         {f['url']}\n         Fix: {f['fix']}")
    for r in report["owasp"]:
        print(f"{r['code']}  {r['name']}: {r['status']}")
    print(report["summary"])
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except KeyboardInterrupt:
        pass
    except Exception:
        text = traceback.format_exc()
        print(text)
        try:
            with open(_log_path(), "w", encoding="utf-8") as fh:
                fh.write(text)
            print(f"\nFull error saved to: {_log_path()}")
        except Exception:
            pass
        _pause()
        sys.exit(1)
