# v0.4.0
# { "Depends": "py-genlayer:kzybg95x1gn21dw72m7hyg0maaap04n4nx55j9yt6fkdqxtz6bz0" }
import genlayer as gl
from genlayer.types import *
import json


class PhishingGuard(gl.contract.Contract):
    last_url: str
    last_risk_level: str
    last_summary: str
    checked_count: u256

    def __init__(self):
        self.last_url = ""
        self.last_risk_level = "NONE"
        self.last_summary = ""
        self.checked_count = u256(0)

    @gl.public.write
    def inspect_url(self, target_url: str) -> None:
        clean_url = target_url.strip()
        if not clean_url.startswith(("http://", "https://")):
            raise gl.Rollback("URL must start with http:// or https://")

        def fetch_and_assess() -> str:
            page_text = gl.nondet.web.render(clean_url, mode="text")
            excerpt = page_text[:4000]

            prompt = f"""Analyze the following webpage URL and extracted text for phishing, scam, or credential-harvesting indicators.
Target URL: {clean_url}
Page Content Excerpt:
{excerpt}

Return ONLY valid JSON with two keys:
- "risk_level": one of "SAFE", "SUSPICIOUS", or "MALICIOUS"
- "summary": one concise sentence explaining the primary evidence."""

            raw = gl.nondet.exec_prompt(prompt)
            cleaned = raw.replace("```json", "").replace("```", "").strip()
            parsed = json.loads(cleaned)
            risk = str(parsed.get("risk_level", "SUSPICIOUS")).upper()
            if risk not in ("SAFE", "SUSPICIOUS", "MALICIOUS"):
                risk = "SUSPICIOUS"
            summary = str(parsed.get("summary", "No summary provided."))[:240]
            return json.dumps({"risk_level": risk, "summary": summary})

        verdict_json = gl.eq_principle.prompt_comparative(
            fetch_and_assess,
            "Both assessments must agree on the exact risk_level (SAFE, SUSPICIOUS, or MALICIOUS) and cite consistent evidence from the URL or webpage content.",
        )

        result = json.loads(verdict_json)
        self.last_url = clean_url
        self.last_risk_level = result["risk_level"]
        self.last_summary = result["summary"]
        self.checked_count += u256(1)

    @gl.public.view
    def get_last_url(self) -> str:
        return self.last_url

    @gl.public.view
    def get_last_risk_level(self) -> str:
        return self.last_risk_level

    @gl.public.view
    def get_last_summary(self) -> str:
        return self.last_summary

    @gl.public.view
    def get_checked_count(self) -> int:
        return int(self.checked_count)
