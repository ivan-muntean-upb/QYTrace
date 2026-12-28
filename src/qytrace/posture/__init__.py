"""Security-posture checks qytrace works out itself, beyond what the tools report.

* :mod:`qytrace.posture.tls` — certificate health from httpx's ``-tls-grab`` data;
* :mod:`qytrace.posture.mail` — whether mail can be forged as the seed domain;
* :mod:`qytrace.posture.takeover` — subdomains pointing at an unclaimed third-party service;
* :mod:`qytrace.posture.forgotten` — old addresses that still answer and no page links to.
* :mod:`qytrace.posture.surface` — hosts that certificates, pages and redirects give away.

The first three emit :class:`~qytrace.pipeline.schemas.PostureFinding` records shaped like
nuclei findings, so the report and ``report.json`` readers need nothing new.
"""
