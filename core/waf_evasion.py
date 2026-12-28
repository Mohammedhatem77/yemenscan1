"""
WAF Evasion & Adaptive Request Throttling Engine for YemenScan.

Provides:
  1. Internal origin/proxy simulation headers (X-Forwarded-For, X-Real-IP, etc.)
  2. Realistic modern desktop User-Agent masking and rotation
  3. Adaptive rate throttling and jitter delay for stealthy benchmark scanning
  4. Non-destructive payload obfuscation helpers (double URL encoding, SQL comments)
"""

import os
import random
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# Trusted Internal Headers (Bypass through Reverse Proxy Trust Simulation)
# ---------------------------------------------------------------------------
DEFAULT_SPOOFED_HEADERS: Dict[str, str] = {
    "X-Forwarded-For": "127.0.0.1",
    "X-Real-IP": "127.0.0.1",
    "X-Originating-IP": "127.0.0.1",
    "Client-IP": "127.0.0.1",
    "X-Remote-IP": "127.0.0.1",
    "X-Client-IP": "127.0.0.1"
}

# ---------------------------------------------------------------------------
# Modern Desktop Browser User-Agents (Masking scanner signatures)
# ---------------------------------------------------------------------------
REALISTIC_USER_AGENTS: List[str] = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:123.0) Gecko/20100101 Firefox/123.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"
]


@dataclass
class WAFEvasionConfig:
    """Holds calculated evasion configuration for a scan session."""
    is_behind_waf: bool = False
    waf_bypassed_via_origin: bool = False
    waf_provider: Optional[str] = None
    evasion_active: bool = False
    spoofed_headers: Dict[str, str] = field(default_factory=dict)
    user_agent: str = REALISTIC_USER_AGENTS[0]
    nuclei_delay: Optional[str] = None
    wapiti_tasks: Optional[int] = None
    policy: str = "passive_telemetry_only"


class WAFEvasionEngine:
    """
    Coordinates explicit opt-in application-layer evasion headers while keeping
    the unified comprehensive sequential scan unmodified and free from automatic
    spoofed-header distortion or legacy safe/deep profile splits.
    """

    @staticmethod
    def resolve_evasion_config(
        session_dir: str,
        scan_profile: str = "comprehensive",
        force_evasion: bool = False
    ) -> WAFEvasionConfig:
        """
        Resolves WAF telemetry and explicit evasion opt-in for a scan session.

        Unified Policy:
          - Stage 0 WAF/CDN detection provides passive telemetry only and NEVER
            injects spoofed proxy headers or throttles scan tools automatically.
          - Legacy 'safe'/'deep' profile flags are ignored in sequential scans.
          - Evasion header injection is active ONLY when explicitly opted in via
            `force_evasion=True`.
        """
        _ = scan_profile
        from core.origin_recon import load_waf_bypass_info
        waf_info = load_waf_bypass_info(session_dir)

        is_behind_waf = bool(waf_info.get("is_behind_waf"))
        waf_bypassed = bool(waf_info.get("waf_bypassed") and waf_info.get("verified_origins"))
        waf_provider = waf_info.get("waf_provider")

        evasion_active = bool(force_evasion)

        cfg = WAFEvasionConfig(
            is_behind_waf=is_behind_waf,
            waf_bypassed_via_origin=waf_bypassed,
            waf_provider=waf_provider,
            evasion_active=evasion_active,
            spoofed_headers={},
            user_agent=REALISTIC_USER_AGENTS[0],
            nuclei_delay=None,
            wapiti_tasks=None,
            policy="explicit_opt_in" if evasion_active else "passive_telemetry_only",
        )

        return cfg

    @staticmethod
    def build_nuclei_args(config: WAFEvasionConfig) -> List[str]:
        """
        Builds extra Nuclei CLI flags for explicit opt-in evasion.
        Returns empty list if evasion_active is False. Never emits unsupported -delay.
        """
        if not config.evasion_active:
            return []

        args: List[str] = []
        for h_name, h_val in config.spoofed_headers.items():
            args.extend(["-H", f"{h_name}: {h_val}"])
        if config.user_agent:
            args.extend(["-H", f"User-Agent: {config.user_agent}"])

        return args

    @staticmethod
    def build_wapiti_args(config: WAFEvasionConfig) -> List[str]:
        """
        Builds extra Wapiti CLI flags for WAF evasion.
        Returns empty list if evasion_active is False.
        """
        if not config.evasion_active:
            return []

        args: List[str] = []
        # User-Agent
        if config.user_agent:
            args.extend(["--user-agent", config.user_agent])
        # Custom headers
        for h_name, h_val in config.spoofed_headers.items():
            args.extend(["--header", f"{h_name}: {h_val}"])

        return args

    @staticmethod
    def build_httpx_args(config: WAFEvasionConfig) -> List[str]:
        """
        Builds extra HTTPX CLI flags for WAF evasion.
        Returns empty list if evasion_active is False.
        """
        if not config.evasion_active:
            return []

        args: List[str] = []
        # Spoofed headers
        for h_name, h_val in config.spoofed_headers.items():
            args.extend(["-H", f"{h_name}: {h_val}"])
        # Realistic User-Agent
        if config.user_agent:
            args.extend(["-H", f"User-Agent: {config.user_agent}"])

        return args

    @staticmethod
    def build_kiterunner_args(config: WAFEvasionConfig) -> List[str]:
        """
        Builds extra Kiterunner CLI flags for WAF evasion.
        Returns empty list if evasion_active is False.
        """
        if not config.evasion_active:
            return []

        args: List[str] = []
        if config.user_agent:
            args.extend(["--user-agent", config.user_agent])
        for h_name, h_val in config.spoofed_headers.items():
            args.extend(["-H", f"{h_name}: {h_val}"])

        return args

    @staticmethod
    def obfuscate_sql_payload(payload: str) -> str:
        """
        Non-destructive SQL obfuscation using SQL comment inline substitution:
        e.g. 'UNION SELECT' -> 'UN/**/ION/**/SE/**/LECT'
        """
        substitutions = {
            "UNION": "UN/**/ION",
            "SELECT": "SE/**/LECT",
            "FROM": "FR/**/OM",
            "WHERE": "WH/**/ERE",
            "AND": "A/**/ND",
            "OR": "O/**/R",
            " ": "/**/"
        }
        obf = payload
        for k, v in substitutions.items():
            obf = obf.replace(k, v)
        return obf

    @staticmethod
    def double_url_encode(char_or_str: str) -> str:
        """
        Double URL encoding helper for non-destructive path / parameter validation:
        e.g. '/' -> '%252f', '\'' -> '%2527'
        """
        from urllib.parse import quote
        return quote(quote(char_or_str, safe=""), safe="")
