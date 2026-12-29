"""The places a brief may send its reader."""

from __future__ import annotations

import pytest

from aegisnet.domain.briefs.sources import is_host_name, listed, page_of

pytestmark = pytest.mark.unit

SOURCES = ("attack.mitre.org", "cisa.gov")


@pytest.mark.parametrize(
    ("url", "shown"),
    [
        (
            "https://attack.mitre.org/techniques/T1071/",
            "https://attack.mitre.org/techniques/T1071/",
        ),
        ("https://ATTACK.mitre.org", "https://attack.mitre.org"),
        ("https://www.cisa.gov/news/a-page", "https://www.cisa.gov/news/a-page"),
        # On a site that forwards its visitors, this is where they would be forwarded to.
        ("https://www.cisa.gov/out?to=https://evil.example#x", "https://www.cisa.gov/out"),
    ],
)
def test_a_listed_site_and_everything_below_it_may_be_shown(url: str, shown: str) -> None:
    assert listed(url, SOURCES) == shown


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example/attack.mitre.org",
        "https://attack.mitre.org.evil.example/",
        "https://notcisa.gov/",
        "https://mitre.org/",
        "https://attack.mitre.org:8443/",
        "https://attack.mitre.org@evil.example/",
        "https://user:pass@attack.mitre.org/",
        "https://evil.example\\@attack.mitre.org/",
        "https://evil.example\\.attack.mitre.org/",
        "https://evil.example%2F.attack.mitre.org/",
        "https://attack.mitre.org/\\evil.example/",
        "https://attack.mitre.org/\u0430/",
        "https://attack.mitre.org\\.evil.example/",
        "https://attack.mitre.org./",
        "https://\u0430ttack.mitre.org/",
        "https://attack\u3002mitre.org/",
        "https://203.0.113.5/",
        "https://[2001:db8::1]/",
        "https://[broken/",
        "https://attack.mitre.org:port/",
        "http://attack.mitre.org/",
        "https:///attack.mitre.org/",
        "",
    ],
)
def test_nothing_that_only_looks_like_a_listed_site_is_shown(url: str) -> None:
    assert listed(url, SOURCES) is None


PAGE = "https://www.cisa.gov/news/a-page"


@pytest.mark.parametrize(
    "url",
    [
        "https://www.cisa.gov/news/a-page/",
        "https://cisa.gov/news/a-page",
        "http://WWW.CISA.gov/news/a-page?from=search#top",
    ],
)
def test_two_spellings_of_one_address_lead_to_one_page(url: str) -> None:
    assert page_of(url) == page_of(PAGE)


@pytest.mark.parametrize(
    "url",
    [
        "https://www.cisa.gov/news/A-page",
        "https://www.cisa.gov/news/a-page.html",
        "https://www.cisa.gov/",
        "https://us.cisa.gov/news/a-page",
        "https://www.cisa.gov.evil.example/news/a-page",
        "https://evil.example/www.cisa.gov/news/a-page",
        "https://www./news/a-page",
        "https://[broken/news/a-page",
        "",
    ],
)
def test_any_other_address_leads_to_another_page(url: str) -> None:
    assert page_of(url) != page_of(PAGE)


@pytest.mark.parametrize("name", ["attack.mitre.org", "ncsc.gov.uk", "a-b.example"])
def test_a_bare_public_name_is_a_host_name(name: str) -> None:
    assert is_host_name(name)


@pytest.mark.parametrize(
    "name",
    [
        "",
        "localhost",
        "org",
        "https://cisa.gov",
        "cisa.gov/",
        "cisa.gov:443",
        "*.cisa.gov",
        ".cisa.gov",
        "cisa.gov.",
        "CISA.gov",
        "10.0.0.1",
        "a b.org",
        "-a.org",
        "cisa.gov\n",
        f"{'a' * 64}.org",
        f"{'a.' * 130}org",
    ],
)
def test_anything_else_is_not(name: str) -> None:
    assert not is_host_name(name)
