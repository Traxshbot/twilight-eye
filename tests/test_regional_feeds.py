from __future__ import annotations

import httpx
import pytest
import respx

from twilight.core.config import Settings
from twilight.intel.regional_feeds import (
    RegionalFeedService,
    extract_exploit_refs,
    parse_certfr,
    parse_jvn,
)

JVN_XML = """<?xml version="1.0" encoding="UTF-8"?>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
         xmlns:sec="http://jvn.jp/rss/mod_sec/3.0/"
         xmlns:dc="http://purl.org/dc/elements/1.1/">
  <item rdf:about="https://jvndb.jvn.jp/ja/contents/2024/JVNDB-2024-000001.html">
    <title>Example product vulnerability</title>
    <link>https://jvndb.jvn.jp/ja/contents/2024/JVNDB-2024-000001.html</link>
    <description>CVE-2024-1234 affects Example.</description>
    <dc:identifier>JVNDB-2024-000001</dc:identifier>
    <sec:cvss score="9.8" severity="Critical"/>
  </item>
</rdf:RDF>
"""

CERTFR_RSS = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>CERT-FR</title>
<item>
  <title>CERTFR-2024-AVI-0001 — Vulnérabilité dans Example (CVE-2024-1234)</title>
  <link>https://www.cert.ssi.gouv.fr/avis/CERTFR-2024-AVI-0001/</link>
  <description>Correctif disponible.</description>
  <pubDate>Wed, 10 Jan 2024 00:00:00 GMT</pubDate>
</item>
</channel></rss>
"""


def test_parse_jvn_xml():
    advisories = parse_jvn(JVN_XML)
    assert len(advisories) == 1
    advisory = advisories[0]
    assert advisory.advisory_id == "JVNDB-2024-000001"
    assert advisory.title == "Example product vulnerability"
    assert advisory.cve_ids == ["CVE-2024-1234"]
    assert advisory.cvss_score == 9.8


def test_parse_certfr_rss_and_json():
    rss = parse_certfr(CERTFR_RSS)
    assert rss[0].advisory_id == "CERTFR-2024-AVI-0001"
    assert rss[0].cve_ids == ["CVE-2024-1234"]
    payload = {
        "items": [
            {
                "reference": "CERTFR-2024-ALE-0002",
                "title": "Alerte Example",
                "url": "https://www.cert.ssi.gouv.fr/alerte/CERTFR-2024-ALE-0002/",
                "summary": "CVE-2024-5555",
            }
        ]
    }
    json_rows = parse_certfr(payload)
    assert json_rows[0].advisory_id == "CERTFR-2024-ALE-0002"


def test_extract_exploit_references():
    refs = extract_exploit_refs(
        [
            "https://www.exploit-db.com/exploits/51234",
            "EDB-50123",
            "https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/linux/http/example.rb",
            "https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2024/CVE-2024-1234.yaml",
            "https://nvd.nist.gov/vuln/detail/CVE-2024-1234",
        ],
        source="nvd",
    )
    assert {item["type"] for item in refs} >= {"exploit-db", "metasploit", "nuclei"}
    assert any(item["id"] == "EDB-51234" for item in refs)
    assert all(item["source"] == "nvd" for item in refs)


@pytest.mark.asyncio
@respx.mock
async def test_regional_service_fetches_and_correlates(settings: Settings):
    respx.get(settings.jvn_api_url).mock(
        return_value=httpx.Response(200, text=JVN_XML)
    )
    respx.get(settings.certfr_avis_feed_url).mock(
        return_value=httpx.Response(200, text=CERTFR_RSS)
    )
    respx.get(settings.certfr_alerte_feed_url).mock(
        return_value=httpx.Response(200, text=CERTFR_RSS)
    )
    respx.get(url__regex=r"https://cve\.circl\.lu/api/cve/CVE-2024-1234.*").mock(
        return_value=httpx.Response(
            200,
            json={
                "references": [
                    "https://www.exploit-db.com/exploits/51234",
                    "https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2024/CVE-2024-1234.yaml",
                ]
            },
        )
    )
    service = RegionalFeedService(settings)
    try:
        result = await service.enrich_many(
            ["CVE-2024-1234"],
            {"CVE-2024-1234": ["https://nvd.nist.gov/vuln/detail/CVE-2024-1234"]},
        )
    finally:
        await service.close()
    entry = result["CVE-2024-1234"]
    assert {item["source"] for item in entry["regional_refs"]} == {"JVN iPedia", "CERT-FR"}
    assert {item["type"] for item in entry["exploit_refs"]} >= {"exploit-db", "nuclei"}
    assert entry["cna_cvss"] == 9.8
