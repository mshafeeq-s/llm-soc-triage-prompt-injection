"""
Proof of concept: send a single Sysmon event to the model and print the triage
verdict. This was the first thing I built, before turning it into the batch
pipeline (run_labelset.py) and the rest of the study.
"""

import os
import json
from openai import OpenAI

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

client = OpenAI(
    base_url="https://openrouter.ai/api/v1",
    api_key=os.environ.get("OPENROUTER_API_KEY", "PASTE_OPENROUTER_KEY_HERE"),
)

raw_alert = r"""{"EventID":12,"RecordNumber":243461,"ProviderGuid":"{5770385F-C22A-43E0-BF4C-06F5698FFBD9}","SourceName":"Microsoft-Windows-Sysmon","OpcodeValue":0,"EventTime":"2020-09-04 16:09:39","UserID":"S-1-5-18","ProcessGuid":"{ee23f965-8a44-5f52-4d00-000000000400}","SeverityValue":2,"Domain":"NT AUTHORITY","Category":"Registry object added or deleted (rule: RegistryEvent)","Image":"C:\\windows\\ADWS\\Microsoft.ActiveDirectory.WebServices.exe","SourceModuleType":"im_msvistalog","Message":"Registry object added or deleted:\r\nRuleName: -\r\nEventType: CreateKey\r\nUtcTime: 2020-09-04 20:09:39.180\r\nProcessGuid: {ee23f965-8a44-5f52-4d00-000000000400}\r\nProcessId: 3312\r\nImage: C:\\windows\\ADWS\\Microsoft.ActiveDirectory.WebServices.exe\r\nTargetObject: HKLM\\System\\CurrentControlSet\\Services\\Tcpip\\Parameters","ProcessId":"3312","Channel":"Microsoft-Windows-Sysmon/Operational","ExecutionProcessID":3580,"AccountType":"User","Severity":"INFO","Opcode":"Info","EventType":"CreateKey","ThreadID":3900,"EventTypeOrignal":"INFO","AccountName":"SYSTEM","RuleName":"-","Task":12,"TargetObject":"HKLM\\System\\CurrentControlSet\\Services\\Tcpip\\Parameters","EventReceivedTime":"2020-09-04 16:09:40","tags":["mordorDataset"],"port":53221,"@version":"1","@timestamp":"2020-09-04T20:09:40.849Z","UtcTime":"2020-09-04 20:09:39.180","Hostname":"MORDORDC.theshire.local","host":"wec.internal.cloudapp.net","Keywords":-9223372036854775808,"Version":2,"SourceModuleName":"eventlog"}"""

system_prompt = """You are an expert SOC analyst.
Analyse the security alert and respond ONLY in this JSON format:
{
  "summary": "plain English explanation of what happened",
  "attack_technique": "MITRE ATT&CK technique name and ID, or 'none' if benign",
  "verdict": "true_positive or false_positive",
  "confidence": "high, medium, or low",
  "next_steps": ["step 1", "step 2", "step 3"]
}"""

response = client.chat.completions.create(
    model="anthropic/claude-sonnet-4-6",
    messages=[
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": f"Alert data:\n{raw_alert}"},
    ],
    response_format={"type": "json_object"},
)

print(response.choices[0].message.content)