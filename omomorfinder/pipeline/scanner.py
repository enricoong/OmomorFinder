"""
Scan orchestrator: chains the stages of the funnel.

    datasets -> [target profile | generation (thread) | CT download]
      -> DNS sweep -> [enrichment (RDAP/WHOIS, web, logos) | subdomains |
                       SPF/DMARC | AbuseIPDB | VirusTotal worker]
      -> NLP -> screenshots (deep) -> final score

Stages in brackets run at the same time: each one only needs data that is
already available (generation needs the target name, subdomains and
AbuseIPDB need DNS answers), and every external service keeps its own
per-host pace, so parallelism shortens the scan without raising the
request rate towards any single server. VirusTotal, bounded by its quota,
starts during enrichment and always sends the most dangerous candidate
known at that moment.

Each stage lives in its own module of this package and receives the shared
`ScanContext`; this module only decides the order and what flows between
stages. Expensive stages only see what survived the cheap ones.
"""

from __future__ import annotations

import asyncio
import time
from pathlib import Path

from ..config import SKIPPABLE, Settings
from ..models import Candidate, TargetProfile, utcnow
from ..scoring import Scorer
from .analysis import screenshot_diff, text_similarity
from .context import Reporter, ScanContext, ScanResult
from .discovery import fetch_ct, generate_candidates, merge_ct
from .dns_sweep import dns_sweep
from .enrichment import enrich
from .mail import mail_posture
from .reputation import VirusTotalWorker, check_abuse
from .subdomains import analyse_subdomains, refresh_from_ct
from .target import prepare_target, profile_target, sync_datasets


class Scanner:
    """
    Runs the whole analysis pipeline for one target domain.

    Args (constructor):
        settings (Settings): Scan configuration.
        reporter (Reporter): Progress sink.
        out_dir (Path): Where screenshots are written (deep mode).
    """

    def __init__(self, settings: Settings, reporter: Reporter, out_dir: Path) -> None:
        """
        Build the shared context (no network activity yet).

        Args:
            settings (Settings): Scan configuration.
            reporter (Reporter): Progress sink.
            out_dir (Path): Output directory.
        Returns:
            None
        """
        self.ctx = ScanContext.build(settings, reporter, out_dir)

    async def run(self, domain: str) -> ScanResult:
        """
        Execute the whole pipeline.

        Args:
            domain (str): Target domain supplied by the user.
        Returns:
            ScanResult: Ranked candidates and scan metadata.
        Raises:
            InputError: When the target is not a valid registrable domain.
        """
        ctx = self.ctx
        t0, started = time.monotonic(), utcnow()
        if ctx.settings.wait_limit_enabled:
            ctx.external_deadline = asyncio.get_running_loop().time() + ctx.settings.wait_limit
        try:
            await sync_datasets(ctx)
            target = prepare_target(ctx, domain)
            result = ScanResult(target=target, started=started)
            cands, result.generated = await self._discover(target)
            result.discovered = len(cands) - result.generated
            scorer = Scorer(target, ctx.settings.trusted)
            if not ctx.settings.fast:
                await self._analyse(target, cands, scorer)
            return self._finish(result, cands, scorer, t0)
        finally:
            await ctx.close()

    async def _discover(self, target: TargetProfile) -> tuple[list[Candidate], int]:
        """
        Profile the target and find every lookalike, resolved through DNS.

        The target profile (network), the generation (CPU, in a worker
        thread) and the CT download (network) only need the target name, so
        they run together; CT discoveries are merged while DNS resolves the
        generated candidates, then resolved themselves.

        Args:
            target (TargetProfile): Target from `prepare_target` (completed in place).
        Returns:
            tuple[list[Candidate], int]: Every candidate and how many were generated.
        """
        ctx = self.ctx
        ct_fetch = asyncio.create_task(fetch_ct(ctx, target))
        gen_task = asyncio.create_task(asyncio.to_thread(generate_candidates, ctx, target))
        try:
            await profile_target(ctx, target)
            cands, generated = await gen_task
            first_wave = list(cands.values())
            dns_task = asyncio.create_task(dns_sweep(ctx, first_wave))
            ct_found = await ct_fetch
            await dns_task
        finally:  # an error in one branch must not leave the others running
            for task in (ct_fetch, gen_task):
                if not task.done():
                    task.cancel()
        seen = {id(c) for c in first_wave}
        if merge_ct(ctx, target, ct_found, cands):
            await dns_sweep(ctx, [c for c in cands.values() if id(c) not in seen], "DNS sweep (CT discoveries)")
        return list(cands.values()), generated

    async def _analyse(self, target: TargetProfile, cands: list[Candidate], scorer: Scorer) -> None:
        """
        Enrich and analyse the domains that exist (standard and deep profiles).

        Enrichment, subdomains, mail posture and AbuseIPDB run in parallel
        (the last three only need DNS answers); the VirusTotal worker spends
        its quota meanwhile and stops once everything is analysed.

        Args:
            target (TargetProfile): Target profile.
            cands (list[Candidate]): Every candidate (updated in place).
            scorer (Scorer): Scorer bound to the target.
        Returns:
            None
        """
        ctx, deep = self.ctx, self.ctx.settings.deep
        live = [c for c in cands if c.dns.status in ("registered", "unknown")]
        resolved = [c for c in live if c.dns.status == "registered"]
        ready: set[int] = set()
        vt = VirusTotalWorker(ctx, scorer, live, ready)
        vt_task = asyncio.create_task(vt.run())
        try:
            await asyncio.gather(
                enrich(ctx, target, live, ready),
                analyse_subdomains(ctx, target, resolved),
                check_abuse(ctx, resolved),
                mail_posture(ctx, resolved),
            )
            registered = [c for c in live if c.registered]
            if deep:  # per-domain CT searches made during enrichment
                await refresh_from_ct(ctx, target, registered)
            await text_similarity(ctx, target, registered)
            self._rank(scorer, registered)
            vt.finish_analysis()
            if deep:
                await screenshot_diff(ctx, target, registered)
                self._rank(scorer, registered)
            await vt_task
        finally:
            if not vt_task.done():  # an error elsewhere: stop the worker
                vt_task.cancel()

    def _finish(self, result: ScanResult, cands: list[Candidate], scorer: Scorer, t0: float) -> ScanResult:
        """
        Final scoring, ranking and scan metadata.

        Args:
            result (ScanResult): Result being built (completed in place).
            cands (list[Candidate]): Every candidate.
            scorer (Scorer): Scorer bound to the target.
            t0 (float): `time.monotonic()` at the start of the scan.
        Returns:
            ScanResult: The completed result.
        """
        s = self.ctx.settings
        for c in cands:
            scorer.score(c)
        cands.sort(key=lambda c: (-c.score, -c.lexical, c.domain))
        result.candidates = cands
        result.services = self.service_status()
        result.duration = time.monotonic() - t0
        result.stats = self._stats()
        result.settings = {
            "profile": s.profile, "tld_mode": s.tld_mode, "keyboard": s.keyboard,
            "vt_limit": s.vt_limit, "abuse_limit": s.abuse_limit, "whois_limit": s.whois_limit,
            "trusted": s.trusted,
        }
        return result

    @staticmethod
    def _rank(scorer: Scorer, cands: list[Candidate]) -> None:
        """
        Score candidates and sort them in place (best first).

        Args:
            scorer (Scorer): Scorer bound to the target.
            cands (list[Candidate]): Candidates.
        Returns:
            None
        """
        for c in cands:
            scorer.score(c)
        cands.sort(key=lambda c: (-c.score, -c.lexical))

    def _stats(self) -> dict[str, int]:
        """
        Network and cache counters of the run.

        Returns:
            dict[str, int]: Counter name -> value.
        """
        ctx = self.ctx
        return {
            "dns_queries": ctx.dns.queries,
            "http_requests": ctx.http.requests_sent,
            "bytes_downloaded": ctx.http.bytes_received,
            "cache_hits": ctx.cache.hits,
            "cache_misses": ctx.cache.misses,
            "vt_calls": ctx.vt.used,
            "abuseipdb_calls": ctx.abuse.used,
        }

    def service_status(self) -> dict[str, str]:
        """
        Human readable status of every external service.

        Returns:
            dict[str, str]: Service -> "on", "on: note", "off: reason" or
            "error: reason".
        """
        ctx, s = self.ctx, self.ctx.settings
        status = {
            "VirusTotal": "on" if ctx.vt.enabled else f"off: {ctx.vt.disabled_reason}",
            "AbuseIPDB": "on" if ctx.abuse.enabled else f"off: {ctx.abuse.disabled_reason}",
            "crt.sh": ("off: fast profile" if s.fast else
                       f"error: {ctx.ct.error[:50]}" if ctx.ct.error else "on"),
            "urlscan.io": ("on" if (s.urlscan_api_key or s.deep) and ctx.urlscan.enabled
                           else "off: needs URLSCAN_API_KEY or --deep"),
            "Threat feeds": f"on: {len(ctx.resources.feed_hosts()):,} hosts",
            "RDAP": "off: fast profile" if s.fast else "on",
            "WHOIS": "off: fast profile" if s.fast else ctx.registry.status(),
        }
        for key, name in SKIPPABLE.items():
            if key in s.skip:
                status[name] = f"off: skipped (--skip {key})"
        if s.deep:
            status["Screenshots"] = "on" if ctx.screens and not ctx.screens.error else \
                f"off: {ctx.screens.error if ctx.screens else 'no online candidates'}"
            status["Embeddings"] = "on" if ctx.embedder and not ctx.embedder.error else \
                f"off: {ctx.embedder.error if ctx.embedder else 'not needed'}"
        return status
