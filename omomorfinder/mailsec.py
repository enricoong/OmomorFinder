"""
E-mail posture of a lookalike domain (SPF and DMARC).

An MX record only says that a domain can *receive* mail. What makes a
lookalike ready for spoofing / BEC campaigns is the ability to *send*
mail that passes the receivers' checks:

  * an SPF record that authorises senders (ip4, include, a, mx, ...);
  * a DMARC policy, which attackers also publish to improve delivery.

The opposite configuration (no MX, "v=spf1 -all", DMARC p=reject) is how
brand owners lock down defensive or parked domains, and lowers the risk.
"""

from __future__ import annotations

import re

from .models import DnsInfo

# SPF terms that authorise at least one sender (RFC 7208).
_SENDER_TERMS = re.compile(r"^[+?~]?(a|mx|ip4|ip6|include|exists|ptr)(:|/|$)|^redirect=|^[+?]all$", re.I)


def spf_allows_sending(spf: str | None) -> bool | None:
    """
    Whether an SPF record authorises any sender.

    Args:
        spf (str | None): Raw SPF TXT record.
    Returns:
        bool | None: True when some sender is authorised, False for a
        "null" policy such as "v=spf1 -all", None when there is no SPF.
    """
    if not spf:
        return None
    terms = spf.split()[1:]  # drop "v=spf1"
    return any(_SENDER_TERMS.match(t) for t in terms)


def dmarc_policy(dmarc: str | None) -> str | None:
    """
    The policy ("none", "quarantine", "reject") of a DMARC record.

    Args:
        dmarc (str | None): Raw DMARC TXT record.
    Returns:
        str | None: Lower-case policy, None when missing or unparsable.
    """
    if not dmarc:
        return None
    m = re.search(r"(?:^|;)\s*p\s*=\s*(none|quarantine|reject)\b", dmarc, re.I)
    return m.group(1).lower() if m else None


def mail_locked(dns: DnsInfo) -> bool:
    """
    Whether a domain is explicitly locked against sending mail.

    Args:
        dns (DnsInfo): DNS footprint with SPF/DMARC filled in.
    Returns:
        bool: True for no MX + null SPF + DMARC p=reject.
    """
    return not dns.mx and spf_allows_sending(dns.spf) is False and dmarc_policy(dns.dmarc) == "reject"


def describe(dns: DnsInfo) -> str:
    """
    One-line human summary of a lookalike's mail posture.

    Args:
        dns (DnsInfo): DNS footprint with SPF/DMARC filled in.
    Returns:
        str: e.g. "can send (SPF), DMARC p=reject" or "no SPF, no DMARC".
    """
    sends = spf_allows_sending(dns.spf)
    spf = {True: "can send (SPF)", False: "sending forbidden (SPF -all)", None: "no SPF"}[sends]
    policy = dmarc_policy(dns.dmarc)
    dmarc = f"DMARC p={policy}" if policy else ("DMARC unparsable" if dns.dmarc else "no DMARC")
    return f"{spf}, {dmarc}"
