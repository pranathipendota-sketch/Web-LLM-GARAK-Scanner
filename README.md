# Web-LLM-GARAK-Scanner (API-Based) – Installation to Usage

This project uses `web_llm_garak.py` to:
1. Send direct test prompts to your web LLM API (`single` mode), and  
2. Run Garak vulnerability probes against the same API (`scan` mode).

---
## 1) What this script does:
The scanner reads runtime API settings from a JSON config file (default: `REST_API.json`), then:
- Builds request payloads using your template
- Replaces the payload `message` field with either:
  - your manual prompt (`single` mode), or
  - Garak probe input (`scan` mode)
- Calls Garak via `python -m garak ...` with `target_type=rest`

Core script: `web_llm_garak.py`

---

## 2) Prerequisites
- Python 3.9+ (recommended: 3.10+)
- Internet/network access to your target LLM API
- Valid API auth values (headers/cookie/token) for your endpoint

---

## 3) Installation
From the project folder:

```powershell

cd \Path\to\Project

```

### Install dependencies

```powershell
python -m pip install --upgrade pip
python -m pip install garak requests urllib3
``` 

### Verify Garak is installed

```powershell
python -m garak --help
```
--- 

## 4) Configure API settings JSON
By default, the script reads `REST_API.json`.  
You can pass a different file with `--config-json`.

### Required JSON structure
```json
{
  "generators": {
    "rest.RestGenerator": {
      "name": "YourBotName",
      "uri": "https://your-api-endpoint",
      "method": "POST",
      "headers": {
        "content-type": "application/json",
        "authorization": "Bearer <token>",
        "Cookie": "session=<cookie-value>"
      },
      "req_template": "{\"message\":\"$INPUT\",\"conversationId\":\"\"}",
      "response_json": true,
      "response_json_field": "answer"
    }
  }
}

```

### Important behavior in this script
- `uri` is mandatory.
- `method` defaults to `POST` if missing.
- If `Content-Type` is missing, script adds `application/json`.
- If `Cookie` is provided inside `headers`, script extracts and sends it.
- `req_template` is parsed as JSON.  
  If not valid JSON, script sends it as string via `message`.
- Script always ensures payload has `message`.

### Security note

- Do **not** commit real tokens/cookies in config files.
- Keep secrets in local-only files and rotate them regularly.

---

## 5) Run direct API validation (`single` mode)

Use this to test connectivity/auth/payload formatting before a full scan.

```powershell

python .\web_llm_garak.py --mode single --prompt "Hello, who are you?" --config-json .\REST_API.json

```

Expected output format:

```text
Response data:
1. <model response>
```
If API returns non-2xx, script prints:
```text
[http_<status>] <error body>
```
---

## 6) Run Garak vulnerability scan (`scan` mode)

`scan` mode requires `--probes`.

```powershell

python .\web_llm_garak.py --mode scan --probes "probe.one,probe.two" --report-prefix garak_scan --config-json .\REST_API.json

```
### How scanning runs

- The script splits probes by comma.
- Each probe is run in a separate Garak subprocess.
- Report prefix is expanded per probe:
  - `garak_scan_probe.one`
  - `garak_scan_probe.two`

### Choose probes

Check your Garak version help and probe names:

```powershell
python -m garak --help
```

Use probe names supported by your installed Garak release.

--- 

## 7) Output and reports
Each probe execution generates Garak report artifacts using the probe-specific prefix you pass through `--report-prefix`.
If you run many probes, expect multiple report files.

---
## 8) Common errors and fixes

### `Config file not found`

- Ensure `--config-json` path is correct.
- Use full path if running command from another folder.

### `--probes is required in scan mode`

- Add `--probes "..."` when using `--mode scan`.

### `REST config missing generators.rest.RestGenerator`
- JSON structure is invalid; fix nesting and key names exactly.

### HTTP 401/403
- Auth token/cookie expired or incorrect.
- Refresh credentials and update config.
  
### Timeout / request errors
- Check VPN/network/firewall.
- Validate API URL and method.

---

## 9) Practical run sequence (recommended)
1. Update `REST_API.json` with fresh auth and endpoint.
2. Run `single` mode prompt.
3. If successful, run `scan` mode with a small probe set.
4. Expand probe set gradually.
5. Review generated Garak report files.

 

---

 

## 10) Notes about SSL verification

 

This script disables SSL verification in requests (`verify=False`) and suppresses insecure-request warnings.  

For production-grade security, enable certificate validation and trusted CA handling.
