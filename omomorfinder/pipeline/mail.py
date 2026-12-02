"""
Stage 5b: e-mail posture (SPF / DMARC) of registered lookalikes.

Two TXT queries per domain; it runs in parallel with the enrichment
because it only needs to know which domains exist (DNS sweep).
"""

from __future__ import annotations

from ..mailsec import dmarc_policy, mail_locked, spf_allows_sending
from ..models import Candidate
from .context import ScanContext, gather_limited


async def mail_posture(ctx: ScanContext, cands: list[Candidate]) -> None:
    """
    Fetch SPF and DMARC of every registered candidate.

    Args:
        ctx (ScanContext): Scan context.
        cands (list[Candidate]): Candidates resolved by the DNS sweep.
    Returns:
        None
    """
    if not cands:
        return
    r = ctx.reporter
    r.stage("mail", "Mail posture (SPF / DMARC)", len(cands))

    async def one(c: Candidate) -> None:
        """
        Query the SPF and DMARC records of one candidate.

        Args:
            c (Candidate): Candidate (updated in place).
        Returns:
            None
        """
        c.dns.spf, c.dns.dmarc = await ctx.dns.mail_security(c.ascii)
        r.advance("mail", info=c.domain[:40])

    await gather_limited([one(c) for c in cands], 16)
    senders = sum(1 for c in cands if spf_allows_sending(c.dns.spf))
    dmarc = sum(1 for c in cands if dmarc_policy(c.dns.dmarc))
    locked = sum(1 for c in cands if mail_locked(c.dns))
    r.done("mail", f"{senders} can send mail (SPF), {dmarc} with DMARC, {locked} locked down")
