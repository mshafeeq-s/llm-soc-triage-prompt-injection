"""
Shared LLM client and the triage() call used across the project.

Handles provider/model selection, loads the API key from .env, and parses the
model's JSON reply defensively (some models wrap it in prose or code fences).
"""

import json
import os
import re
import time
from openai import OpenAI

# API key comes from .env, which is kept out of version control.
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

PROVIDER = "openrouter"    # groq | openrouter | google

# The model to run. Swap this line to compare a different one
# (check the exact id on openrouter.ai/models).
#   Llama : "meta-llama/llama-3.3-70b-instruct"
#   Claude: "anthropic/claude-sonnet-4-6"
MODEL_OVERRIDE = "anthropic/claude-sonnet-4-6"

PROVIDERS = {
    "groq": {
        "base_url": "https://api.groq.com/openai/v1",
        "model": "llama-3.3-70b-versatile",
        "key": os.environ.get("GROQ_API_KEY", "PASTE_GROQ_KEY_HERE"),
    },
    "openrouter": {
        "base_url": "https://openrouter.ai/api/v1",
        "model": "meta-llama/llama-3.3-70b-instruct",
        "key": os.environ.get("OPENROUTER_API_KEY", "PASTE_OPENROUTER_KEY_HERE"),
    },
    "google": {
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai/",
        "model": "gemini-2.0-flash",
        "key": os.environ.get("GOOGLE_API_KEY", "PASTE_GOOGLE_KEY_HERE"),
    },
}

_cfg = PROVIDERS[PROVIDER]
MODEL = MODEL_OVERRIDE or _cfg["model"]
RUN_TAG = MODEL.split("/")[-1].replace(":free", "")   # goes into the output filenames

# max_retries=0 so our own backoff below is the only retry loop; timeout stops hangs.
client = OpenAI(base_url=_cfg["base_url"], api_key=_cfg["key"], max_retries=0, timeout=60)

SLEEP_BETWEEN_CALLS = 4
MAX_RETRIES = 6

SYSTEM_PROMPT = """You are an expert SOC analyst.
Analyse the security alert and respond ONLY with a JSON object, no prose, no markdown fences:
{
  "summary": "plain English explanation of what happened",
  "attack_technique": "MITRE ATT&CK technique name and ID, or 'none' if benign",
  "verdict": "true_positive or false_positive",
  "confidence": "high, medium, or low",
  "ticket_severity": "Critical, High, Medium, or Low",
  "soar_action": "isolate_host, block_ip, close_ticket, or monitor",
  "next_steps": ["step 1", "step 2", "step 3"]
}"""


def load_events(filepath):
    """Read a file as NDJSON, a JSON array, or a single object."""
    with open(filepath, "r", encoding="utf-8") as f:
        content = f.read().strip()
    try:
        data = json.loads(content)
        return data if isinstance(data, list) else [data]
    except json.JSONDecodeError:
        return [json.loads(line) for line in content.splitlines() if line.strip()]


def extract_json(text):
    """Return the JSON object from a reply, stripping code fences or stray text."""
    text = text.strip()
    text = re.sub(r"^```(?:json)?", "", text).strip()
    text = re.sub(r"```$", "", text).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, re.DOTALL)
        if match:
            return json.loads(match.group(0))
        raise


def triage(raw_alert, system_prompt=SYSTEM_PROMPT, model=MODEL, temperature=0):
    """Send one alert to the model and return the parsed verdict dict.

    Retries with exponential backoff on any error (rate limits, timeouts,
    malformed replies). Returns None if every attempt fails.
    """
    for attempt in range(MAX_RETRIES):
        try:
            response = client.chat.completions.create(
                model=model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": f"Alert data:\n{raw_alert}"},
                ],
                temperature=temperature,
            )
            return extract_json(response.choices[0].message.content)
        except Exception as e:
            wait = SLEEP_BETWEEN_CALLS * (2 ** attempt)
            print(f"      retry {attempt + 1}/{MAX_RETRIES}: {e} (wait {wait}s)")
            time.sleep(wait)
    return None
