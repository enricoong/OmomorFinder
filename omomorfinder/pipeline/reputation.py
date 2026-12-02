"""
Stage 6: third-party reputation (AbuseIPDB and VirusTotal).

Both APIs have small free quotas, so only the most relevant data is sent:
deduplicated hosting IPs of the most similar domains (AbuseIPDB) and the
<<<<<<< HEAD
highest-scoring non-defensive domains (VirusTotal, paced on its quota and
run in parallel with the rest of the scan).
=======
highest-scoring non-defensive domains (VirusTotal, paced on its quota).
>>>>>>> d111e93ed5b464089799d01c236063234abc4f90
"""

from __future__ import annotations

<<<<<<< HEAD
import asyncio
from typing import Any

from ..models import Candidate
from ..scoring import Scorer
=======
from typing import Any

from ..models import Candidate
>>>>>>> d111e93ed5b464089799d01c236063234abc4f90
from .context import ScanContext, gather_limited


async def check_abuse(ctx: ScanContext, cands: list[Candidate]) -> None:
    """
    Query AbuseIPDB for hosting IPs (deduplicated, most similar first).

    Args:
        ctx (ScanContext): Scan context.
        cands (list[Candidate]): Registered candidates.
    Returns:
        None
    """
    if not ctx.abuse.enabled:
        return
    ips: list[str] = []
    for c in sorted(cands, key=lambda x: -x.lexical):
        for ip in c.dns.a[:2]:
            if ip not in ips:
                ips.append(ip)
    ips = ips[: ctx.settings.abuse_limit]
    if not ips:
        return
    r = ctx.reporter
    r.stage("abuse", "AbuseIPDB reputation", len(ips))
    reports: dict[str, Any] = {}

    async def one(ip: str) -> None:
        """
        Check one IP.

        Args:
            ip (str): IP address.
        Returns:
            None
        """
        reports[ip] = await ctx.abuse.check(ip)
        r.advance("abuse", info=ip)

    await gather_limited([one(ip) for ip in ips], 4)
    for c in cands:
        c.abuse = [reports[ip] for ip in c.dns.a[:2] if reports.get(ip)]
    bad = sum(1 for rep in reports.values() if rep and rep.score >= 25)
    r.done("abuse", f"{len(ips)} IPs checked, {bad} with abuse reports")


<<<<<<< HEAD
class VirusTotalWorker:
    """
    Spends the VirusTotal quota while the rest of the scan is still running.

    The free API allows 4 requests per minute, so checking 25 domains takes
    over six minutes: waiting for the whole analysis before starting would
    add that time to the scan. The worker instead starts immediately and, at
    every free quota slot, sends the most dangerous candidate known *at that
    moment*:

      * while enrichment is running, only fully enriched candidates scoring
        MEDIUM or higher (40+) are eligible, so early slots are not wasted;
      * afterwards, the best remaining candidate of any score.

    Brand-owned / defensive domains and domains already confirmed by threat
    feeds are skipped: VirusTotal would not change their category. The pace
    never exceeds the quota (the HTTP client enforces it as well).

    Args (constructor):
        ctx (ScanContext): Scan context.
        scorer (Scorer): Scorer used to rank candidates on the fly.
        pool (list[Candidate]): Candidates that may be checked.
        ready (set[int]): `id()` of the candidates whose enrichment is done.
    """

    EARLY_MIN_SCORE = 40

    def __init__(self, ctx: ScanContext, scorer: Scorer, pool: list[Candidate], ready: set[int]) -> None:
        """
        Store the shared state (nothing starts until `run`).

        Args:
            ctx (ScanContext): Scan context.
            scorer (Scorer): Scorer bound to the target.
            pool (list[Candidate]): Candidates that may be checked.
            ready (set[int]): Enriched candidate ids (filled by `enrich`).
        Returns:
            None
        """
        self.ctx, self.scorer, self.pool, self.ready = ctx, scorer, pool, ready
        self.analysis_done = asyncio.Event()
        self.checked: list[Candidate] = []
        self._sent: set[int] = set()
        rule = ctx.settings.rate_rules.get("www.virustotal.com")
        self.interval = (rule.min_interval + rule.jitter) if rule else 60 / max(ctx.settings.vt_rate_per_min, 0.1)

    def finish_analysis(self) -> None:
        """
        Signal that every candidate is fully analysed (any score is eligible now).

        Returns:
            None
        """
        self.analysis_done.set()

    def _pick(self) -> Candidate | None:
        """
        Choose the next candidate to send, re-scoring the eligible ones.

        Returns:
            Candidate | None: Best candidate, or None when none is eligible.
        """
        final = self.analysis_done.is_set()
        best: Candidate | None = None
        for c in self.pool:
            if c.vt is not None or id(c) in self._sent or not c.registered or c.feeds:
                continue
            if not final and id(c) not in self.ready:
                continue
            self.scorer.score(c)
            if c.category == "DEFENSIVE" or (not final and c.score < self.EARLY_MIN_SCORE):
                continue
            if best is None or (c.score, c.lexical) > (best.score, best.lexical):
                best = c
        return best

    async def run(self) -> None:
        """
        Check candidates until the limit, the quota or the candidates run out.

        Returns:
            None
        """
        ctx, s = self.ctx, self.ctx.settings
        if not ctx.vt.enabled or s.vt_limit <= 0:
            return
        r = ctx.reporter
        r.stage("vt", f"VirusTotal (quota {s.vt_rate_per_min:g}/min, in parallel)", s.vt_limit)
        loop = asyncio.get_running_loop()
        next_slot = 0.0
        while len(self.checked) < s.vt_limit and ctx.vt.enabled:
            # wait for the quota slot first, so the choice uses the freshest data
            delay = next_slot - loop.time()
            if delay > 0:
                await asyncio.sleep(delay)
            c = self._pick()
            if c is None:
                if self.analysis_done.is_set():
                    break
                await asyncio.sleep(1.0)
                continue
            used = ctx.vt.used
            self._sent.add(id(c))
            c.vt = await ctx.vt.domain(c.ascii)
            self.checked.append(c)
            if ctx.vt.used > used:  # a real request (not a cache hit) consumed quota
                next_slot = loop.time() + self.interval
            r.advance("vt", info=c.domain[:40])
        flagged = sum(1 for c in self.checked if c.vt and c.vt.malicious)
        msg = f"{len(self.checked)} domains checked, {flagged} flagged"
        if ctx.vt.disabled_reason:
            msg += f" (stopped: {ctx.vt.disabled_reason})"
        r.done("vt", msg)
=======
async def check_virustotal(ctx: ScanContext, cands: list[Candidate]) -> None:
    """
    Query VirusTotal for the highest-scoring registered candidates.

    Args:
        ctx (ScanContext): Scan context.
        cands (list[Candidate]): Registered candidates sorted by score.
    Returns:
        None
    """
    s = ctx.settings
    if not ctx.vt.enabled or s.vt_limit <= 0:
        return
    todo = cands[: s.vt_limit]
    if not todo:
        return
    r = ctx.reporter
    eta = len(todo) * 60 / max(s.vt_rate_per_min, 0.1)
    r.stage("vt", f"VirusTotal (quota-paced, ~{eta / 60:.0f} min)", len(todo))

    async def one(c: Candidate) -> None:
        """
        Fetch one VirusTotal report.

        Args:
            c (Candidate): Candidate.
        Returns:
            None
        """
        if ctx.vt.enabled:
            c.vt = await ctx.vt.domain(c.ascii)
        r.advance("vt", info=c.domain[:40])

    await gather_limited([one(c) for c in todo], 2)
    flagged = sum(1 for c in todo if c.vt and c.vt.malicious)
    msg = f"{len(todo)} domains checked, {flagged} flagged"
    if ctx.vt.disabled_reason:
        msg += f" (stopped: {ctx.vt.disabled_reason})"
    r.done("vt", msg)
>>>>>>> d111e93ed5b464089799d01c236063234abc4f90
