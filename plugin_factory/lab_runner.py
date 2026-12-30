"""运行本地签名靶场（可选叠加草稿 lab_case 路由，声明式 JSON，不执行草稿代码）。"""

from __future__ import annotations

import argparse
import json
import os
import sys


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--case", default="")
    parser.add_argument("--mode", choices=("vuln", "safe"), default="vuln")
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()

    root = args.root
    if root not in sys.path:
        sys.path.insert(0, root)
    os.environ["LAB_MODE"] = args.mode
    from flask import Response
    from flask import request as flask_request

    import lab.server as lab_mod

    lab_mod.MODE = args.mode
    if args.case:
        with open(args.case, encoding="utf-8") as fh:
            case = json.load(fh)
        mode_data = ((case.get("modes") or {}).get(args.mode)) or {}
        lookup = {}
        for route in mode_data.get("routes") or []:
            method = str(route.get("method", "GET")).upper()
            path = str(route.get("path", ""))
            if path:
                lookup.setdefault((method, path), []).append(route)
        original_dispatch = lab_mod.dispatch

        def route_matches(route):
            match = route.get("match")
            if not isinstance(match, dict):
                return True
            field = str(match.get("form_field", "") or "")
            needle = str(match.get("form_contains", "") or "")
            if field and needle:
                value = str(flask_request.form.get(field, "") or "")
                if needle not in value:
                    return False
            query_key = str(match.get("query_field", "") or "")
            query_needle = str(match.get("query_contains", "") or "")
            if query_key and query_needle:
                value = str(flask_request.args.get(query_key, "") or "")
                if query_needle not in value:
                    return False
            return True

        def dispatch_with_case(path, method):
            candidates = lookup.get((str(method).upper(), path)) or []
            route = next((item for item in candidates if route_matches(item)), None)
            if route is None:
                return original_dispatch(path, method)
            status = int(route.get("status", 200))
            content_type = str(route.get("content_type", "application/json; charset=utf-8"))
            if "json" in route:
                body = json.dumps(route.get("json"), ensure_ascii=False)
                if "content_type" not in route:
                    content_type = "application/json; charset=utf-8"
            else:
                body = str(route.get("body", ""))
                if "content_type" not in route:
                    content_type = "text/html; charset=utf-8"
            resp = Response(body, status=status, mimetype=content_type)
            for key, value in (route.get("headers") or {}).items():
                resp.headers[str(key)] = str(value)
            return resp

        lab_mod.dispatch = dispatch_with_case

    lab_mod.app.run(host="127.0.0.1", port=args.port, debug=False, threaded=True, use_reloader=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
