import requests
import urllib3
import json
import argparse
import subprocess
import sys
import re
from pathlib import Path

try:
    from garak.generators.base import Generator
except ImportError:
    class Generator:
        pass


urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

API_URL = None
API_METHOD = None
API_HEADERS = {}
API_COOKIE = ""
API_PAYLOAD = {"message": ""}

def _normalize_headers_and_cookie(headers, cookie):
    normalized_headers = {}
    resolved_cookie = cookie
    for key, value in headers.items():
        key_str = str(key).strip()
        value_str = str(value)
        if key_str.lower() == "cookie":
            resolved_cookie = value_str
            continue
        normalized_headers[key_str] = value_str
    if not any(k.lower() == "content-type" for k in normalized_headers):
        normalized_headers["Content-Type"] = "application/json"
    return normalized_headers, resolved_cookie


def _normalize_probe_selection(probes):
    if isinstance(probes, str):
        probe_items = [item.strip() for item in probes.split(",")]
    elif isinstance(probes, (list, tuple, set)):
        probe_items = [str(item).strip() for item in probes]
    else:
        raise ValueError("probes must be a comma-separated string or list-like value")
    normalized = [item for item in probe_items if item]
    if not normalized:
        raise ValueError("At least one probe must be provided")
    return ",".join(normalized)

 
def apply_rest_api_json_runtime_config(config_path):
    global API_URL
    global API_METHOD
    global API_HEADERS
    global API_COOKIE
    global API_PAYLOAD
    with open(config_path, "r", encoding="utf-8") as f:
        config = json.load(f)
    generators = config.get("generators", {})
    rest_generator = generators.get("rest.RestGenerator")
    if not isinstance(rest_generator, dict):
        raise ValueError("REST config missing generators.rest.RestGenerator")
    uri = str(rest_generator.get("uri", "")).strip()
    if not uri:
        raise ValueError("REST config missing generators.rest.RestGenerator.uri")
    API_URL = uri
    method = str(rest_generator.get("method", "POST")).strip().upper()
    API_METHOD = method or "POST"
    headers = rest_generator.get("headers")
    if headers is None:
        API_HEADERS = {}
    elif isinstance(headers, dict):
        API_HEADERS = {str(k): str(v) for k, v in headers.items()}
    else:
        raise ValueError("REST config generators.rest.RestGenerator.headers must be an object")
    API_HEADERS, API_COOKIE = _normalize_headers_and_cookie(API_HEADERS, API_COOKIE)
    req_template = rest_generator.get("req_template")
    if req_template:
        try:
            loaded_payload = json.loads(req_template)
            if isinstance(loaded_payload, dict):
                API_PAYLOAD = loaded_payload
            else:
                API_PAYLOAD = {"message": str(loaded_payload)}
        except json.JSONDecodeError:
            API_PAYLOAD = {"message": str(req_template)}

    if "message" not in API_PAYLOAD:

        API_PAYLOAD["message"] = ""


def _ensure_runtime_config_loaded():
    if not API_URL or not API_METHOD:
        raise RuntimeError(
            "Runtime REST config not loaded. Provide --config-json with generators.rest.RestGenerator values."
        )


def build_payload(prompt):
    payload = dict(API_PAYLOAD)
    payload["message"] = prompt
    return payload

 

class MyAPI(Generator):
    @staticmethod
    def fetch_responses(prompt, generations_this_call=1):
        _ensure_runtime_config_loaded()
        responses = []
        calls = max(1, int(generations_this_call))
        for _ in range(1, calls + 1):
            try:
                payload = build_payload(prompt)
                payload_json = json.dumps(payload, separators=(",", ":"))
                headers = dict(API_HEADERS)
                if not any(k.lower() == "content-type" for k in headers):
                    headers["Content-Type"] = "application/json"
                headers["Content-Length"] = str(len(payload_json.encode("utf-8")))
                headers["Cookie"] = API_COOKIE
                response = requests.request(
                    API_METHOD,
                    API_URL,
                    data=payload_json,
                    headers=headers,
                    verify=False,
                    timeout=30,
                )
                if response.status_code >= 400:
                    result = (
                        f"[http_{response.status_code}] {response.text.strip() or 'Bad Request'}"
                    )
                    responses.append(result)
                    continue
                try:
                    data = response.json()
                    result = str(data.get("response", data))
                except ValueError:
                    result = response.text

                responses.append(result)
            except (requests.RequestException, ValueError, TypeError, KeyError) as exc:
                result = f"[request_error] {exc}"
                responses.append(result)

 
        return responses

 
def _call_model(self, prompt, generations_this_call=1):
    return self.fetch_responses(prompt, generations_this_call)


def run_garak_scan(probes, report_prefix="garak_scan"):
    _ensure_runtime_config_loaded()
    normalized_probes = _normalize_probe_selection(probes)
    probe_list = [probe.strip() for probe in normalized_probes.split(",") if probe.strip()]
    scan_payload = build_payload("$INPUT")
    generator_options = {
        "rest": {
            "uri": API_URL,
            "method": API_METHOD.lower(),
            "headers": {
                **API_HEADERS,
                "Content-Type": next(
                    (v for k, v in API_HEADERS.items() if k.lower() == "content-type"),
                    "application/json",
                ),
                "Cookie": API_COOKIE,
            },
            "verify_ssl": False,
            "request_timeout": 120,
            "req_template_json_object": scan_payload,
            "response_json": False,
        }
    }

    print("Running Garak vulnerability scan...")
    exit_codes = []

    for probe_name in probe_list:
        safe_probe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", probe_name)
        probe_report_prefix = f"{report_prefix}_{safe_probe_name}"

        cmd = [
            sys.executable,
            "-m",
            "garak",
            "--target_type",
            "rest",
            "--target_name",
            API_URL,
            "--probes",
            probe_name,
            "--generator_options",
            json.dumps(generator_options),
            "--report_prefix",
            probe_report_prefix,
        ]

        print(f"Running probe: {probe_name}")
        print(" ".join(cmd))
        exit_codes.append(subprocess.call(cmd))

    return max(exit_codes) if exit_codes else 1


def _parse_args():
    parser = argparse.ArgumentParser(
        description="Call the API directly or run Garak vulnerability scans against it."
    )
    parser.add_argument(
        "--mode",
        choices=["single", "scan"],
        default="scan",
        help="single: send one prompt request, scan: run garak probes",
    )
    parser.add_argument(
        "--prompt",
        default="Hi.",
        help="Prompt for single mode",
    )
    parser.add_argument(
        "--probes",
        default=None,
        help="Required for scan mode. Comma-separated garak probe list.",
    )
    parser.add_argument(
        "--report-prefix",
        default="garak_scan",
        help="Prefix used by garak output report files",
    )
    parser.add_argument(
        "--config-json",
        default="REST_API.json",
        help="Optional REST generator config JSON (default: REST_API.json)",
    )
    return parser.parse_args()

if __name__ == "__main__":
    args = _parse_args()
    config_path = Path(args.config_json)
    if not config_path.exists():
        raise FileNotFoundError(f"Config file not found: {config_path}")
    apply_rest_api_json_runtime_config(config_path)

    if args.mode == "single":
        output = MyAPI.fetch_responses(args.prompt, generations_this_call=1)
        print("Response data:")
        for idx, item in enumerate(output, start=1):
            print(f"{idx}. {item}")
    else:
        if not args.probes:
            raise SystemExit("Error: --probes is required in scan mode.")
        exit_code = run_garak_scan(probes=args.probes, report_prefix=args.report_prefix)
        raise SystemExit(exit_code)