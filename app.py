from __future__ import annotations

import csv
import io
import ipaddress
import json
import html as html_lib
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs, urljoin, urlsplit, urlunsplit
from xml.etree import ElementTree as ET

import dns.exception
import dns.resolver
import requests
import streamlit as st
from bs4 import BeautifulSoup

APP_NAME = "ReconDesk Lite"
APP_VERSION = "1.2"
USER_AGENT = "ReconDeskLite/1.0 (authorized-recon; contact: local-user)"
REQUEST_TIMEOUT = 12
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_REDIRECTS = 5
MAX_SUBDOMAINS = 300
MAX_SUBDOMAIN_DNS_CHECKS = 100
MAX_SITEMAPS = 5
MAX_SITEMAP_URLS = 300
MAX_URL_ROWS = 1000
DNS_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA"]

st.set_page_config(
    page_title=APP_NAME,
    page_icon="🛰️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    :root { color-scheme: dark; }
    .stApp { background: #0B1220; color: #F8FAFC; }
    [data-testid="stHeader"] { background: rgba(11,18,32,.92); }
    [data-testid="stSidebar"] { background: #111C2E; border-right: 1px solid #26364D; }
    [data-testid="stMetric"] { background: #172338; border: 1px solid #26364D; padding: 15px 16px; border-radius: 12px; }
    [data-testid="stMetricLabel"] { color: #94A3B8; }
    [data-testid="stMetricValue"] { color: #F8FAFC; }
    .recon-brand { font-size: 2.05rem; font-weight: 850; letter-spacing: .04em; color: #F8FAFC; line-height: 1.1; }
    .recon-brand span { color: #22D3EE; }
    .recon-kicker { color: #94A3B8; letter-spacing: .13em; font-size: .72rem; font-weight: 700; }
    .recon-panel { background: #111C2E; border: 1px solid #26364D; border-radius: 14px; padding: 18px; }
    .recon-note { color: #94A3B8; font-size: .88rem; }
    .stButton > button[kind="primary"] { background: #F97316; color: #FFFFFF; border: 0; font-weight: 800; min-height: 2.8rem; }
    .stButton > button[kind="primary"]:hover { background: #EA580C; color: #FFFFFF; border: 0; }
    .stButton > button { border-radius: 9px; }
    div[data-baseweb="input"] input { background: #172338; }
    .stTabs [data-baseweb="tab"] { color: #CBD5E1; }
    .stTabs [aria-selected="true"] { color: #22D3EE !important; }
    a { color: #22D3EE !important; }
    .recon-table-wrap { width: 100%; overflow-x: auto; border: 1px solid #26364D; border-radius: 10px; margin: .45rem 0 1rem; }
    table.recon-table { width: 100%; border-collapse: collapse; font-size: .88rem; background: #111C2E; }
    table.recon-table th { position: sticky; top: 0; background: #1D2D45; color: #F8FAFC; text-align: left; font-weight: 700; padding: 10px 12px; border-bottom: 1px solid #3B4E68; white-space: nowrap; }
    table.recon-table td { color: #D7E0EC; padding: 9px 12px; border-bottom: 1px solid #26364D; vertical-align: top; overflow-wrap: anywhere; min-width: 110px; }
    table.recon-table tr:nth-child(even) td { background: #142137; }
    table.recon-table tr:last-child td { border-bottom: 0; }
    .recon-report-hint { background: #132A37; border-left: 3px solid #22D3EE; padding: 12px 14px; border-radius: 6px; color: #D7E0EC; margin: 8px 0 14px; }
    </style>
    """,
    unsafe_allow_html=True,
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def normalize_domain(raw: str) -> str:
    """Accept a hostname only; reject URLs, IP literals, and malformed names."""
    value = (raw or "").strip().lower().rstrip(".")
    if not value:
        raise ValueError("Enter a domain name, for example example.com.")
    if "://" in value or "/" in value or "@" in value or "\\" in value:
        raise ValueError("Enter only the domain name, without a URL path or protocol.")
    if value.startswith("*. ") or value.startswith("*."):
        raise ValueError("Wildcard input is not accepted. Enter the base domain instead.")
    try:
        ipaddress.ip_address(value.strip("[]"))
        raise ValueError("IP addresses are not accepted. Enter an authorized domain name.")
    except ValueError as exc:
        if "not accepted" in str(exc):
            raise
    try:
        ascii_domain = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("The domain name could not be normalized.") from exc
    if len(ascii_domain) > 253 or "." not in ascii_domain:
        raise ValueError("Enter a fully qualified domain such as example.com.")
    labels = ascii_domain.split(".")
    label_re = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    if any(not label_re.fullmatch(label) for label in labels):
        raise ValueError("The domain contains an invalid hostname label.")
    if labels[-1].isdigit():
        raise ValueError("The domain ending is invalid. Enter a public domain name.")
    if ascii_domain in {"localhost", "localhost.localdomain"} or ascii_domain.endswith(".localhost"):
        raise ValueError("Localhost targets are not allowed.")
    return ascii_domain


def in_scope(hostname: str, root_domain: str) -> bool:
    host = (hostname or "").lower().rstrip(".")
    return host == root_domain or host.endswith("." + root_domain)


def resolve_public_addresses(hostname: str) -> list[str]:
    """Resolve a hostname and reject it if any returned address is non-public."""
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise RuntimeError(f"DNS resolution failed: {exc}") from exc
    addresses: list[str] = []
    for info in infos:
        address = info[4][0].split("%", 1)[0]
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise RuntimeError("The hostname did not resolve to an IP address.")
    non_public = [addr for addr in addresses if not ipaddress.ip_address(addr).is_global]
    if non_public:
        raise RuntimeError("The hostname resolves to a private, reserved, or otherwise non-public IP address; request blocked.")
    return addresses


def safe_target_url(url: str, root_domain: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise RuntimeError("Only HTTP and HTTPS URLs are permitted.")
    if not parsed.hostname:
        raise RuntimeError("The URL has no valid hostname.")
    host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    if not in_scope(host, root_domain):
        raise RuntimeError("Out-of-scope redirect or host blocked.")
    if parsed.username or parsed.password:
        raise RuntimeError("URLs containing credentials are blocked.")
    port = parsed.port
    if port not in (None, 80, 443):
        raise RuntimeError("Only standard HTTP/HTTPS ports are permitted.")
    resolve_public_addresses(host)
    netloc = host
    if port:
        netloc = f"{host}:{port}"
    path = parsed.path or "/"
    return urlunsplit((parsed.scheme.lower(), netloc, path, parsed.query, ""))


def safe_fetch(url: str, root_domain: str, *, max_bytes: int = MAX_RESPONSE_BYTES) -> dict[str, Any]:
    """Fetch a scoped public URL; manually validate every redirect and cap body size."""
    current = url
    started = time.perf_counter()
    session = requests.Session()
    session.trust_env = False  # Do not inherit proxy settings from the environment.
    headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    try:
        for redirect_count in range(MAX_REDIRECTS + 1):
            current = safe_target_url(current, root_domain)
            response = session.get(
                current,
                headers=headers,
                timeout=REQUEST_TIMEOUT,
                allow_redirects=False,
                stream=True,
                verify=True,
            )
            status = response.status_code
            response_headers = dict(response.headers)
            if status in {301, 302, 303, 307, 308} and response_headers.get("Location"):
                location = urljoin(current, response_headers["Location"])
                response.close()
                if redirect_count >= MAX_REDIRECTS:
                    raise RuntimeError("Redirect limit reached.")
                current_parts = urlsplit(current)
                next_parts = urlsplit(location)
                if current_parts.scheme == "https" and next_parts.scheme == "http":
                    raise RuntimeError("HTTPS-to-HTTP downgrade redirect blocked.")
                current = location
                continue
            body = bytearray()
            truncated = False
            for chunk in response.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                remaining = max_bytes - len(body)
                if len(chunk) > remaining:
                    body.extend(chunk[:remaining])
                    truncated = True
                    break
                body.extend(chunk)
            elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
            result = {
                "requested_url": url,
                "final_url": current,
                "status_code": status,
                "headers": response_headers,
                "body": bytes(body),
                "truncated": truncated,
                "response_time_ms": elapsed_ms,
                "content_type": response_headers.get("Content-Type", ""),
            }
            response.close()
            return result
        raise RuntimeError("Redirect limit reached.")
    except requests.RequestException as exc:
        raise RuntimeError(f"HTTP request failed: {exc}") from exc
    finally:
        session.close()


def safe_text(result: dict[str, Any]) -> str:
    return result.get("body", b"").decode("utf-8", errors="replace")


def discover_subdomains(domain: str) -> tuple[list[dict[str, Any]], str]:
    """Passive Certificate Transparency lookup through crt.sh, with one bounded retry."""
    url = "https://crt.sh/"
    params = {"q": f"%.{domain}", "output": "json"}
    response = None
    last_timeout: requests.Timeout | None = None

    # crt.sh can be slow. Retry once rather than treating one transient timeout as no results.
    for attempt in range(2):
        try:
            response = requests.get(
                url,
                params=params,
                headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
                timeout=(8, 30),
            )
            break
        except requests.Timeout as exc:
            last_timeout = exc
            if attempt == 0:
                time.sleep(1)
                continue
            raise RuntimeError(
                "crt.sh timed out on both attempts (8-second connection / 30-second response limit). "
                "Other hostname sources will still be checked."
            ) from exc
        except requests.RequestException as exc:
            raise RuntimeError(f"Could not query crt.sh: {exc}") from exc

    if response is None:
        raise RuntimeError(f"Could not query crt.sh: {last_timeout or 'unknown request failure'}")
    if response.status_code == 429:
        raise RuntimeError("crt.sh rate-limited the request. Other hostname sources will still be checked.")
    response.raise_for_status()
    if len(response.content) > 8 * 1024 * 1024:
        raise RuntimeError("The Certificate Transparency response was too large to process safely.")
    try:
        rows = response.json()
    except ValueError as exc:
        raise RuntimeError("crt.sh returned data that was not valid JSON.") from exc

    names: set[str] = set()
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        raw_names = str(row.get("name_value", "")).splitlines()
        for raw_name in raw_names:
            host = raw_name.strip().lower().rstrip(".")
            if host.startswith("*."):
                host = host[2:]
            try:
                host = host.encode("idna").decode("ascii")
            except UnicodeError:
                continue
            if host and in_scope(host, domain) and host != domain:
                names.add(host)

    output = [
        {"Subdomain": host, "Source": "Certificate Transparency (crt.sh)", "DNS status": "Not checked", "IP addresses": ""}
        for host in sorted(names)[:MAX_SUBDOMAINS]
    ]
    note = f"crt.sh returned {len(output)} unique in-scope hostnames. Certificate Transparency is not a complete subdomain inventory."
    return output, note


def _collect_referenced_subdomains(
    domain: str,
    *,
    ct_rows: list[dict[str, Any]],
    web_data: dict[str, Any],
    sitemap_data: dict[str, Any],
    robots_data: dict[str, Any],
) -> list[dict[str, str]]:
    """Combine CT names with in-scope hostnames explicitly referenced by collected pages."""
    sources: dict[str, set[str]] = {}

    def add_host(raw_host: str | None, source: str) -> None:
        if not raw_host:
            return
        host = raw_host.strip().lower().rstrip(".")
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return
        if host != domain and in_scope(host, domain):
            sources.setdefault(host, set()).add(source)

    for row in ct_rows:
        add_host(str(row.get("Subdomain", "")), "Certificate Transparency (crt.sh)")

    for row in web_data.get("urls", []):
        url_value = str(row.get("URL", ""))
        hostname = urlsplit(url_value).hostname
        kind = str(row.get("Type", ""))
        if kind == "Internal link":
            source = "Homepage link"
        elif kind == "JavaScript reference (not fetched)":
            source = "Homepage JavaScript reference"
        elif kind == "Stylesheet reference (not fetched)":
            source = "Homepage stylesheet reference"
        else:
            source = "Homepage resource reference"
        add_host(hostname, source)

    for row in sitemap_data.get("urls", []):
        add_host(urlsplit(str(row.get("URL", ""))).hostname, "Sitemap URL")
    for row in sitemap_data.get("sitemaps", []):
        add_host(urlsplit(str(row.get("Sitemap URL", ""))).hostname, "Sitemap file")
    for sitemap_url in robots_data.get("sitemaps", []):
        add_host(urlsplit(str(sitemap_url)).hostname, "robots.txt sitemap reference")

    # The final page URL may reveal a canonical www host after a redirect.
    for row in web_data.get("http", []):
        if row.get("Field") == "Final URL":
            add_host(urlsplit(str(row.get("Value", ""))).hostname, "Final page URL")

    output: list[dict[str, str]] = []
    for index, host in enumerate(sorted(sources)[:MAX_SUBDOMAINS]):
        source_text = "; ".join(sorted(sources[host]))
        if index >= MAX_SUBDOMAIN_DNS_CHECKS:
            output.append({
                "Subdomain": host,
                "Source": source_text,
                "DNS status": "Not checked (per-run DNS limit)",
                "IP addresses": "",
            })
            continue
        try:
            addresses = resolve_public_addresses(host)
            output.append({
                "Subdomain": host,
                "Source": source_text,
                "DNS status": "Resolves to public IP",
                "IP addresses": ", ".join(addresses),
            })
        except Exception as exc:
            output.append({
                "Subdomain": host,
                "Source": source_text,
                "DNS status": f"Unresolved / blocked: {str(exc)[:110]}",
                "IP addresses": "",
            })
    return output


def collect_dns(domain: str, names: list[str]) -> list[dict[str, str]]:
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5
    results: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    query_names = list(dict.fromkeys([domain] + names[:100]))
    for hostname in query_names:
        for record_type in DNS_TYPES:
            try:
                answers = resolver.resolve(hostname, record_type, raise_on_no_answer=False)
                if answers.rrset is None:
                    continue
                for answer in answers:
                    value = answer.to_text()
                    key = (hostname, record_type, value)
                    if key in seen:
                        continue
                    seen.add(key)
                    results.append({"Hostname": hostname, "Type": record_type, "Value": value, "TTL (seconds)": str(answers.rrset.ttl)})
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout, dns.resolver.LifetimeTimeout):
                continue
            except Exception:
                continue
    return results


def collect_robots(domain: str) -> dict[str, Any]:
    errors: list[str] = []
    fetched = None
    for scheme in ("https", "http"):
        url = f"{scheme}://{domain}/robots.txt"
        try:
            fetched = safe_fetch(url, domain, max_bytes=512 * 1024)
            break
        except Exception as exc:
            errors.append(str(exc))
    if fetched is None:
        raise RuntimeError("Could not retrieve robots.txt over HTTPS or HTTP: " + "; ".join(errors))
    text_body = safe_text(fetched)
    directives: list[dict[str, str]] = []
    sitemaps: list[str] = []
    for line in text_body.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key, value = key.strip(), value.strip()
        if key.lower() == "sitemap":
            absolute = urljoin(url, value)
            if urlsplit(absolute).hostname and in_scope(urlsplit(absolute).hostname or "", domain):
                sitemaps.append(absolute)
        if key.lower() in {"user-agent", "allow", "disallow", "crawl-delay", "host"}:
            directives.append({"Directive": key, "Value": value})
    return {"status": fetched["status_code"], "url": fetched["final_url"], "directives": directives, "sitemaps": sorted(set(sitemaps)), "raw": text_body, "truncated": fetched["truncated"]}


def collect_sitemaps(domain: str, starting_urls: list[str]) -> dict[str, Any]:
    queue = list(dict.fromkeys(starting_urls))
    if not queue:
        queue = [f"https://{domain}/sitemap.xml"]
    visited: set[str] = set()
    page_rows: list[dict[str, str]] = []
    sitemap_rows: list[dict[str, str]] = []
    while queue and len(visited) < MAX_SITEMAPS and len(page_rows) < MAX_SITEMAP_URLS:
        sitemap_url = queue.pop(0)
        try:
            validated = safe_target_url(sitemap_url, domain)
            if validated in visited:
                continue
            visited.add(validated)
            fetched = safe_fetch(validated, domain, max_bytes=2 * 1024 * 1024)
            content = safe_text(fetched)
            root = ET.fromstring(content)
            root_tag = root.tag.rsplit("}", 1)[-1].lower()
            is_index = root_tag == "sitemapindex"
            sitemap_rows.append({"Sitemap URL": validated, "HTTP status": str(fetched["status_code"]), "Type": "Sitemap index" if is_index else "URL sitemap"})
            if is_index:
                for node in root.iter():
                    if node.tag.rsplit("}", 1)[-1].lower() == "loc" and node.text:
                        queue.append(node.text.strip())
            else:
                for node in root.iter():
                    if node.tag.rsplit("}", 1)[-1].lower() != "url":
                        continue
                    loc_text = ""
                    lastmod_text = ""
                    for child in list(node):
                        child_tag = child.tag.rsplit("}", 1)[-1].lower()
                        if child_tag == "loc" and child.text:
                            loc_text = child.text.strip()
                        elif child_tag == "lastmod" and child.text:
                            lastmod_text = child.text.strip()
                    parts = urlsplit(loc_text)
                    if not parts.hostname or not in_scope(parts.hostname, domain):
                        continue
                    page_rows.append({"URL": loc_text, "Last modified": lastmod_text})
                    if len(page_rows) >= MAX_SITEMAP_URLS:
                        break
        except Exception as exc:
            sitemap_rows.append({"Sitemap URL": sitemap_url, "HTTP status": "Unavailable", "Type": str(exc)[:140]})
    return {"sitemaps": sitemap_rows, "urls": page_rows}


def collect_security_txt(domain: str) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for path in ("/.well-known/security.txt", "/security.txt"):
        fetched = None
        errors: list[str] = []
        for scheme in ("https", "http"):
            try:
                fetched = safe_fetch(f"{scheme}://{domain}{path}", domain, max_bytes=256 * 1024)
                break
            except Exception as exc:
                errors.append(str(exc))
        if fetched is not None:
            body = safe_text(fetched)
            rows.append({"Location": path, "HTTP status": str(fetched["status_code"]), "Content": body[:12000]})
            if fetched["status_code"] == 200 and body.strip():
                break
        else:
            rows.append({"Location": path, "HTTP status": "Unavailable", "Content": "; ".join(errors)[:300]})
    return rows


def collect_http_and_page(domain: str) -> dict[str, Any]:
    candidates = [f"https://{domain}/", f"http://{domain}/"]
    errors: list[str] = []
    fetched = None
    for url in candidates:
        try:
            fetched = safe_fetch(url, domain)
            break
        except Exception as exc:
            errors.append(f"{url}: {exc}")
    if fetched is None:
        raise RuntimeError("; ".join(errors))
    html = safe_text(fetched)
    content_type = fetched.get("content_type", "").lower()
    soup = BeautifulSoup(html, "html.parser") if ("html" in content_type or "<html" in html[:500].lower()) else BeautifulSoup("", "html.parser")
    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    canonical = soup.find("link", rel=lambda value: value and "canonical" in value)
    generator = soup.find("meta", attrs={"name": re.compile("^generator$", re.I)})
    technology_evidence: list[dict[str, str]] = []
    headers = fetched.get("headers", {})
    server = headers.get("Server", "")
    powered = headers.get("X-Powered-By", "")
    if server:
        technology_evidence.append({"Technology / clue": server, "Evidence": "Server response header", "Confidence": "Medium"})
    if powered:
        technology_evidence.append({"Technology / clue": powered, "Evidence": "X-Powered-By response header", "Confidence": "Medium"})
    if generator:
        generator_value = generator.get("content", "").strip()
        if generator_value:
            technology_evidence.append({"Technology / clue": generator_value, "Evidence": "HTML generator metadata", "Confidence": "High"})
    scripts: set[str] = set()
    stylesheets: set[str] = set()
    internal_links: set[str] = set()
    external_links: set[str] = set()
    forms: list[dict[str, str]] = []
    parameter_names: set[str] = set()
    for node in soup.find_all("script", src=True):
        ref = urljoin(fetched["final_url"], node.get("src", ""))
        if urlsplit(ref).scheme in {"http", "https"}:
            scripts.add(ref)
    for node in soup.find_all("link", href=True):
        rel = node.get("rel") or []
        rel_text = " ".join(rel).lower() if isinstance(rel, list) else str(rel).lower()
        if "stylesheet" in rel_text:
            ref = urljoin(fetched["final_url"], node.get("href", ""))
            if urlsplit(ref).scheme in {"http", "https"}:
                stylesheets.add(ref)
    # Lightweight fingerprints based only on evidence already present in the main-page response.
    haystack = html.lower() + "\n" + "\n".join(sorted(scripts | stylesheets)).lower()
    fingerprints = [
        ("WordPress", ("/wp-content/", "/wp-includes/"), "WordPress asset path in page markup", "Medium"),
        ("Next.js", ("/_next/", "__next_data__"), "Next.js asset or bootstrap marker", "Medium"),
        ("React", ("data-reactroot", "react-dom", "react.production.min.js"), "React-related page marker or asset", "Low"),
        ("Angular", ("ng-version=", "angular.min.js"), "Angular-related page marker or asset", "Low"),
        ("Vue.js", ("data-v-", "vue.runtime", "vue.global"), "Vue-related page marker or asset", "Low"),
        ("Shopify", ("cdn.shopify.com", "shopify.theme"), "Shopify-related asset or page marker", "Medium"),
        ("Bootstrap", ("bootstrap.min.css", "bootstrap.min.js"), "Bootstrap asset reference", "Medium"),
        ("jQuery", ("jquery.min.js", "jquery-"), "jQuery asset reference", "Medium"),
    ]
    existing_technology_names = {row["Technology / clue"].lower() for row in technology_evidence}
    for technology, markers, evidence, confidence in fingerprints:
        if any(marker in haystack for marker in markers) and technology.lower() not in existing_technology_names:
            technology_evidence.append({"Technology / clue": technology, "Evidence": evidence, "Confidence": confidence})
    if "cf-ray" in {key.lower() for key in headers}:
        technology_evidence.append({"Technology / clue": "Cloudflare", "Evidence": "CF-Ray response header", "Confidence": "Medium"})
    for node in soup.find_all("a", href=True):
        ref = urljoin(fetched["final_url"], node.get("href", ""))
        parts = urlsplit(ref)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            continue
        if in_scope(parts.hostname, domain):
            internal_links.add(ref)
        else:
            external_links.add(ref)
        for key in parse_qs(parts.query, keep_blank_values=True):
            parameter_names.add(key)
    for form in soup.find_all("form"):
        action = urljoin(fetched["final_url"], form.get("action", ""))
        inputs = []
        for field in form.find_all(["input", "select", "textarea", "button"]):
            name = field.get("name")
            if name:
                inputs.append(name)
                parameter_names.add(name)
        forms.append({"Action": action, "Method": str(form.get("method", "GET")).upper(), "Input names": ", ".join(sorted(set(inputs)))})
    url_rows = [{"URL": item, "Type": "Internal link"} for item in sorted(internal_links)]
    url_rows += [{"URL": item, "Type": "External reference (not fetched)"} for item in sorted(external_links)]
    url_rows += [{"URL": item, "Type": "JavaScript reference (not fetched)"} for item in sorted(scripts)]
    url_rows += [{"URL": item, "Type": "Stylesheet reference (not fetched)"} for item in sorted(stylesheets)]
    url_rows = url_rows[:MAX_URL_ROWS]
    security_header_names = ["Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"]
    security_headers = [{"Header": name, "Value": headers.get(name, "Not present")} for name in security_header_names]
    cookie_rows: list[dict[str, str]] = []
    for cookie in headers.get("Set-Cookie", "").split("\n"):
        if cookie.strip():
            lower = cookie.lower()
            cookie_rows.append({"Cookie metadata": cookie.split(";", 1)[0], "Secure": "Yes" if "secure" in lower else "No", "HttpOnly": "Yes" if "httponly" in lower else "No", "SameSite": next((part.strip().split("=", 1)[-1] for part in cookie.split(";") if part.strip().lower().startswith("samesite=")), "Not specified")})
    http_rows = [
        {"Field": "Final URL", "Value": fetched["final_url"]},
        {"Field": "HTTP status", "Value": str(fetched["status_code"])},
        {"Field": "Response time", "Value": f"{fetched['response_time_ms']} ms"},
        {"Field": "Page title", "Value": title or "Not found"},
        {"Field": "Server", "Value": server or "Not disclosed"},
        {"Field": "X-Powered-By", "Value": powered or "Not disclosed"},
        {"Field": "Content-Type", "Value": fetched.get("content_type", "")},
        {"Field": "Content-Length header", "Value": headers.get("Content-Length", "Not provided")},
        {"Field": "Canonical URL", "Value": canonical.get("href", "") if canonical else "Not found"},
        {"Field": "Body truncated at safety limit", "Value": "Yes" if fetched["truncated"] else "No"},
    ]
    return {
        "http": http_rows,
        "headers": [{"Header": str(k), "Value": str(v)} for k, v in headers.items()],
        "security_headers": security_headers,
        "cookies": cookie_rows,
        "technologies": technology_evidence,
        "urls": url_rows,
        "forms": forms,
        "parameters": [{"Parameter": p} for p in sorted(parameter_names)],
        "page_title": title,
        "status_code": fetched["status_code"],
    }


def collect_rdap(domain: str) -> list[dict[str, str]]:
    response = requests.get(
        f"https://rdap.org/domain/{domain}",
        headers={"User-Agent": USER_AGENT, "Accept": "application/rdap+json, application/json"},
        timeout=15,
        allow_redirects=True,
    )
    response.raise_for_status()
    if len(response.content) > 2 * 1024 * 1024:
        raise RuntimeError("RDAP response exceeded the processing limit.")
    data = response.json()
    rows: list[dict[str, str]] = []
    rows.append({"Field": "Domain", "Value": str(data.get("ldhName") or data.get("unicodeName") or domain)})
    rows.append({"Field": "Handle", "Value": str(data.get("handle", "Not provided"))})
    rows.append({"Field": "Status", "Value": ", ".join(data.get("status", [])) or "Not provided"})
    for event in data.get("events", []):
        action = str(event.get("eventAction", "")).replace("registration", "Registration").replace("expiration", "Expiration").replace("last changed", "Last updated")
        rows.append({"Field": action or "Event", "Value": str(event.get("eventDate", ""))})
    nameservers = [item.get("ldhName", "") for item in data.get("nameservers", []) if item.get("ldhName")]
    if nameservers:
        rows.append({"Field": "Nameservers", "Value": ", ".join(nameservers)})
    secure_dns = data.get("secureDNS", {})
    rows.append({"Field": "DNSSEC signed", "Value": str(secure_dns.get("delegationSigned", "Not provided"))})
    for entity in data.get("entities", []):
        roles = ", ".join(entity.get("roles", []))
        if "registrar" in roles.lower():
            vcard = entity.get("vcardArray", [])
            registrar = ""
            if len(vcard) > 1:
                for item in vcard[1]:
                    if len(item) > 3 and item[0] == "fn":
                        registrar = str(item[3])
                        break
            if registrar:
                rows.append({"Field": "Registrar", "Value": registrar})
    return rows


def collect_tls(domain: str) -> list[dict[str, str]]:
    ips = resolve_public_addresses(domain)
    context = ssl.create_default_context()
    last_error: Exception | None = None
    for address in ips:
        try:
            raw_sock = socket.create_connection((address, 443), timeout=REQUEST_TIMEOUT)
            with context.wrap_socket(raw_sock, server_hostname=domain) as tls_sock:
                cert = tls_sock.getpeercert()
                cipher = tls_sock.cipher()
            def flatten_name(value: Any) -> str:
                return ", ".join("=".join(pair) for group in value for pair in group)
            sans = [value for kind, value in cert.get("subjectAltName", []) if kind == "DNS"]
            rows = [
                {"Field": "Subject", "Value": flatten_name(cert.get("subject", [])) or "Not provided"},
                {"Field": "Issuer", "Value": flatten_name(cert.get("issuer", [])) or "Not provided"},
                {"Field": "Valid from", "Value": str(cert.get("notBefore", "Not provided"))},
                {"Field": "Valid until", "Value": str(cert.get("notAfter", "Not provided"))},
                {"Field": "Subject Alternative Names", "Value": ", ".join(sans[:100]) or "Not provided"},
                {"Field": "TLS certificate verification", "Value": "Verified by the system trust store"},
                {"Field": "TLS version", "Value": tls_sock.version() or "Not provided"},
                {"Field": "Cipher", "Value": str(cipher[0]) if cipher else "Not provided"},
            ]
            return rows
        except Exception as exc:
            last_error = exc
    raise RuntimeError(f"TLS certificate retrieval failed: {last_error}")


def to_csv(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return ""
    output = io.StringIO()
    fieldnames = list(dict.fromkeys(key for row in rows for key in row.keys()))
    writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    return output.getvalue()


def run_recon(domain: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "target": domain,
        "started_at": utc_now(),
        "modules": {},
        "subdomains": [],
        "dns": [],
        "robots": {},
        "sitemap": {},
        "security_txt": [],
        "web": {},
        "rdap": [],
        "tls": [],
    }

    def module(name: str, function, fallback: Any) -> Any:
        try:
            value = function()
            result["modules"][name] = {"status": "Completed", "detail": "Collection finished."}
            return value
        except Exception as exc:
            result["modules"][name] = {"status": "Unavailable", "detail": str(exc)[:350]}
            return fallback

    # Keep CT failure separate from the other collection modules. Page and sitemap
    # references can still provide useful subdomain candidates if crt.sh is unavailable.
    ct_rows: list[dict[str, Any]] = []
    ct_error: str | None = None
    try:
        ct_rows, _ct_note = discover_subdomains(domain)
    except Exception as exc:
        ct_error = str(exc)[:350]

    result["robots"] = module("robots.txt", lambda: collect_robots(domain), {})
    sitemap_urls = result["robots"].get("sitemaps", []) if result["robots"] else []
    result["sitemap"] = module(
        "Sitemap",
        lambda: collect_sitemaps(domain, sitemap_urls),
        {"sitemaps": [], "urls": []},
    )
    result["security_txt"] = module("security.txt", lambda: collect_security_txt(domain), [])
    result["web"] = module("HTTP and page metadata", lambda: collect_http_and_page(domain), {})

    result["subdomains"] = _collect_referenced_subdomains(
        domain,
        ct_rows=ct_rows,
        web_data=result["web"],
        sitemap_data=result["sitemap"],
        robots_data=result["robots"],
    )
    ct_count = len(ct_rows)
    total_count = len(result["subdomains"])
    referenced_count = sum(
        1 for row in result["subdomains"]
        if any(source != "Certificate Transparency (crt.sh)" for source in row.get("Source", "").split("; "))
    )
    if ct_error:
        if total_count:
            result["modules"]["Subdomain discovery"] = {
                "status": "Partial",
                "detail": f"crt.sh unavailable: {ct_error} Recovered {total_count} in-scope hostname(s) from the collected page and sitemap references; verify DNS status individually.",
            }
        else:
            result["modules"]["Subdomain discovery"] = {
                "status": "Unavailable",
                "detail": f"crt.sh unavailable: {ct_error} No in-scope hostnames were found in the page or sitemap references.",
            }
        result["subdomain_note"] = (
            f"Certificate Transparency lookup was unavailable. ReconDesk still checked the homepage, "
            f"sitemap and robots.txt references and found {total_count} in-scope hostname(s). "
            "This is a partial, source-limited view, not a complete subdomain inventory."
        )
    else:
        result["modules"]["Subdomain discovery"] = {
            "status": "Completed",
            "detail": f"Collected {ct_count} hostname(s) from crt.sh and identified {total_count} unique in-scope hostname(s) in total, including page and sitemap references.",
        }
        result["subdomain_note"] = (
            f"Combined Certificate Transparency with hostnames explicitly referenced by the homepage, "
            f"sitemap and robots.txt. {referenced_count} hostname(s) were identified through page/sitemap references. "
            "Results are not a complete inventory."
        )

    names = [row["Subdomain"] for row in result["subdomains"]]
    result["dns"] = module("DNS records", lambda: collect_dns(domain, names), [])
    result["rdap"] = module("Domain registration (RDAP)", lambda: collect_rdap(domain), [])
    result["tls"] = module("TLS certificate", lambda: collect_tls(domain), [])
    result["finished_at"] = utc_now()
    result["summary"] = {
        "subdomains": len(result["subdomains"]),
        "resolving_subdomains": sum(1 for row in result["subdomains"] if row["DNS status"] == "Resolves to public IP"),
        "dns_records": len(result["dns"]),
        "urls": len(result["web"].get("urls", [])) + len(result["sitemap"].get("urls", [])),
        "technologies": len(result["web"].get("technologies", [])),
        "http_status": result["web"].get("status_code", "Unavailable"),
    }
    return result


def _html_table(rows: list[dict[str, Any]], *, max_rows: int = 1000) -> str:
    """Render a safe, dependency-light HTML table; never interpret target data as markup."""
    if not rows:
        return ""
    columns = list(dict.fromkeys(key for row in rows for key in row.keys()))
    header = "".join(f"<th>{html_lib.escape(str(column))}</th>" for column in columns)
    body_parts: list[str] = []
    visible_rows = rows[:max_rows]
    for row in visible_rows:
        cells = "".join(
            f"<td>{html_lib.escape(str(row.get(column, '') if row.get(column, '') is not None else ''))}</td>"
            for column in columns
        )
        body_parts.append(f"<tr>{cells}</tr>")
    return (
        '<div class="recon-table-wrap"><table class="recon-table">'
        f"<thead><tr>{header}</tr></thead><tbody>{''.join(body_parts)}</tbody>"
        "</table></div>"
    )


def show_table(rows: list[dict[str, Any]], empty_message: str = "No records were collected.", *, max_rows: int = 1000) -> None:
    if not rows:
        st.info(empty_message)
        return
    st.markdown(_html_table(rows, max_rows=max_rows), unsafe_allow_html=True)
    if len(rows) > max_rows:
        st.caption(f"Showing the first {max_rows:,} of {len(rows):,} records. Download the CSV or complete report to access every record.")
    else:
        st.caption(f"{len(rows):,} record(s) collected.")


def _report_section(title: str, rows: list[dict[str, Any]], empty_message: str = "No records collected.") -> str:
    safe_title = html_lib.escape(title)
    if not rows:
        return f'<section class="report-section"><h2>{safe_title}</h2><p class="empty">{html_lib.escape(empty_message)}</p></section>'
    columns = list(dict.fromkeys(key for row in rows for key in row.keys()))
    header = "".join(f"<th>{html_lib.escape(str(column))}</th>" for column in columns)
    body = []
    for row in rows:
        cells = "".join(
            f"<td>{html_lib.escape(str(row.get(column, '') if row.get(column, '') is not None else ''))}</td>"
            for column in columns
        )
        body.append(f"<tr>{cells}</tr>")
    table = f'<div class="table-wrap"><table><thead><tr>{header}</tr></thead><tbody>{"".join(body)}</tbody></table></div>'
    return f'<section class="report-section"><h2>{safe_title}</h2>{table}</section>'


def build_html_report(data: dict[str, Any]) -> str:
    """Build a standalone, printable HTML report containing all collected result sections."""
    target = html_lib.escape(str(data.get("target", "Unknown target")))
    summary = data.get("summary", {})
    metrics = [
        ("Subdomains", summary.get("subdomains", 0)),
        ("Resolved subdomains", summary.get("resolving_subdomains", 0)),
        ("DNS records", summary.get("dns_records", 0)),
        ("Collected URLs", summary.get("urls", 0)),
        ("Technologies", summary.get("technologies", 0)),
        ("HTTP status", summary.get("http_status", "Unavailable")),
        ("Sitemap URLs", len(data.get("sitemap", {}).get("urls", []))),
    ]
    metric_cards = "".join(
        f'<div class="metric"><span>{html_lib.escape(str(label))}</span><strong>{html_lib.escape(str(value))}</strong></div>'
        for label, value in metrics
    )
    status_rows = [
        {"Module": name, "Status": info.get("status", "Unknown"), "Details": info.get("detail", "")}
        for name, info in data.get("modules", {}).items()
    ]
    robots_data = data.get("robots", {})
    robots_details = ([{"HTTP status": robots_data.get("status", "Not recorded"), "Fetched URL": robots_data.get("url", "Not recorded"), "Body truncated": robots_data.get("truncated", False)}] if robots_data else [])
    sections = [
        _report_section("Module status", status_rows),
        _report_section("Subdomains", data.get("subdomains", []), "No in-scope hostnames were found from the available passive sources."),
        _report_section("DNS records", data.get("dns", [])),
        _report_section("robots.txt retrieval", robots_details, "robots.txt could not be retrieved."),
        _report_section("robots.txt directives", data.get("robots", {}).get("directives", [])),
        _report_section("Sitemap references in robots.txt", [{"Sitemap URL": item} for item in data.get("robots", {}).get("sitemaps", [])]),
        _report_section("Sitemap files", data.get("sitemap", {}).get("sitemaps", [])),
        _report_section("Sitemap URLs", data.get("sitemap", {}).get("urls", [])),
        _report_section("HTTP information", data.get("web", {}).get("http", [])),
        _report_section("HTTP response headers", data.get("web", {}).get("headers", [])),
        _report_section("Security-related headers", data.get("web", {}).get("security_headers", [])),
        _report_section("Cookie metadata", data.get("web", {}).get("cookies", [])),
        _report_section("security.txt", data.get("security_txt", [])),
        _report_section("Technology clues", data.get("web", {}).get("technologies", [])),
        _report_section("URLs and resource references", data.get("web", {}).get("urls", [])),
        _report_section("HTML forms", data.get("web", {}).get("forms", [])),
        _report_section("Query and input parameters", data.get("web", {}).get("parameters", [])),
        _report_section("RDAP registration details", data.get("rdap", [])),
        _report_section("TLS certificate details", data.get("tls", [])),
    ]
    robots_raw = data.get("robots", {}).get("raw", "")
    if robots_raw:
        sections.insert(4, '<section class="report-section"><h2>Raw robots.txt</h2><pre>' + html_lib.escape(str(robots_raw)) + "</pre></section>")
    started = html_lib.escape(str(data.get("started_at", "Not recorded")))
    finished = html_lib.escape(str(data.get("finished_at", "Not recorded")))
    note = html_lib.escape(str(data.get("subdomain_note", "Passive discovery results are incomplete.")))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>ReconDesk Lite Report - {target}</title>
<style>
:root{{--navy:#0B1220;--cyan:#0891B2;--orange:#F97316;--ink:#172033;--muted:#64748B;--line:#D9E2EC;}}
*{{box-sizing:border-box}}body{{margin:0;background:#EEF2F7;color:var(--ink);font:14px/1.5 Arial,Helvetica,sans-serif}}
.report{{max-width:1180px;margin:28px auto;background:#fff;padding:34px 38px;box-shadow:0 8px 32px rgba(15,23,42,.12)}}
.hero{{background:var(--navy);color:#F8FAFC;padding:26px 30px;border-radius:12px;border-bottom:5px solid var(--orange)}}
.brand{{font-size:24px;font-weight:800;letter-spacing:2px}}.brand span{{color:#22D3EE}}.kicker{{color:#9FB0C6;font-size:11px;letter-spacing:1.4px;margin-top:6px}}
.hero h1{{font-size:25px;margin:20px 0 5px;overflow-wrap:anywhere}}.meta{{color:#CBD5E1;font-size:12px}}
h2{{font-size:17px;margin:24px 0 10px;color:#0F2038;border-bottom:2px solid #22D3EE;padding-bottom:7px}}
.metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:18px 0 22px}}
.metric{{border:1px solid var(--line);border-radius:9px;padding:12px;background:#F8FAFC}}.metric span{{display:block;color:var(--muted);font-size:11px}}.metric strong{{display:block;color:#0F2038;font-size:23px;margin-top:4px;overflow-wrap:anywhere}}
.table-wrap{{width:100%;overflow:visible}}table{{width:100%;border-collapse:collapse;font-size:11px;table-layout:fixed;word-break:break-word}}th{{background:#172338;color:#fff;text-align:left;padding:8px;border:1px solid #26364D}}td{{padding:7px 8px;border:1px solid var(--line);vertical-align:top;white-space:pre-wrap}}tr:nth-child(even) td{{background:#F3F6FA}}.empty{{color:var(--muted);font-style:italic}}
pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#F1F5F9;padding:12px;border-radius:7px;font-size:11px}}.notice{{background:#ECFEFF;border-left:4px solid var(--cyan);padding:12px 14px;margin:16px 0;border-radius:4px}}
.footer{{border-top:1px solid var(--line);margin-top:30px;padding-top:12px;color:var(--muted);font-size:11px}}
@media print{{body{{background:#fff}}.report{{margin:0;max-width:none;padding:12mm;box-shadow:none}}.hero{{-webkit-print-color-adjust:exact;print-color-adjust:exact}}th{{-webkit-print-color-adjust:exact;print-color-adjust:exact}}.metric{{break-inside:avoid}}.report-section{{break-inside:auto}}h2{{break-after:avoid}}table{{font-size:9px}}tr{{break-inside:avoid}}}}
@media screen and (max-width:700px){{.report{{margin:0;padding:18px}}.hero{{padding:20px}}}}
</style></head><body><main class="report">
<header class="hero"><div class="brand">RECON<span>DESK</span> LITE</div><div class="kicker">INFORMATION GATHERING · ATTACK SURFACE DISCOVERY</div>
<h1>Reconnaissance Report: {target}</h1><div class="meta">Started: {started}<br>Finished: {finished}</div></header>
<div class="metrics">{metric_cards}</div><div class="notice"><strong>Collection note:</strong> {note}<br>This report records reconnaissance observations only. Missing information is not proof of a vulnerability. Use only for domains you own or are authorized to assess.</div>
{''.join(sections)}
<footer class="footer">Generated by ReconDesk Lite · Authorized reconnaissance only · Verify results manually before relying on them.</footer>
</main></body></html>"""


def section_download(label: str, rows: list[dict[str, Any]], filename: str, *, key: str) -> None:
    if rows:
        st.download_button(label, data=to_csv(rows).encode("utf-8-sig"), file_name=filename, mime="text/csv", key=key)


def render_results(data: dict[str, Any]) -> None:
    summary = data.get("summary", {})
    st.markdown("### Reconnaissance overview")
    metrics = st.columns(4)
    metrics[0].metric("Subdomains", summary.get("subdomains", 0))
    metrics[1].metric("Resolved subdomains", summary.get("resolving_subdomains", 0))
    metrics[2].metric("DNS records", summary.get("dns_records", 0))
    metrics[3].metric("Collected URLs", summary.get("urls", 0))
    metrics2 = st.columns(4)
    metrics2[0].metric("Technologies", summary.get("technologies", 0))
    metrics2[1].metric("HTTP status", summary.get("http_status", "Unavailable"))
    metrics2[2].metric("robots.txt", "Found" if data.get("robots", {}).get("status") == 200 else "Not confirmed")
    metrics2[3].metric("Sitemap URLs", len(data.get("sitemap", {}).get("urls", [])))

    st.markdown("#### Module status")
    statuses = []
    for name, info in data.get("modules", {}).items():
        statuses.append({"Module": name, "Status": info.get("status", "Unknown"), "Details": info.get("detail", "")})
    show_table(statuses)
    st.caption(f"Target: {data['target']} · Started: {data.get('started_at')} · Finished: {data.get('finished_at')}")

    st.info("Open the result tabs below to inspect the actual collected records. Use the Export tab to download the full HTML report or the individual CSV / JSON files.")
    tabs = st.tabs(["Overview", "Subdomains", "DNS", "robots.txt", "Sitemap", "HTTP & Headers", "security.txt", "Technologies", "URLs & Parameters", "RDAP", "TLS", "Export"])
    with tabs[0]:
        st.markdown("**HTTP details**")
        show_table(data.get("web", {}).get("http", []))
        st.markdown("**Collection notes**")
        st.info(data.get("subdomain_note", "Passive discovery results are incomplete by nature."))
    with tabs[1]:
        subdomain_status = data.get("modules", {}).get("Subdomain discovery", {})
        if subdomain_status.get("status") in {"Partial", "Unavailable"}:
            st.warning(subdomain_status.get("detail", "Subdomain discovery was incomplete."))
        show_table(data.get("subdomains", []), "No in-scope hostnames were found from the available passive sources.")
        section_download("Download subdomains CSV", data.get("subdomains", []), "recondesk_subdomains.csv", key="tab_subdomains_csv")
    with tabs[2]:
        show_table(data.get("dns", []))
        section_download("Download DNS CSV", data.get("dns", []), "recondesk_dns.csv", key="tab_dns_csv")
    with tabs[3]:
        robots = data.get("robots", {})
        if robots:
            st.write(f"HTTP status: **{robots.get('status')}** · {robots.get('url')}")
            show_table(robots.get("directives", []), "No recognized robots.txt directives were found.")
            if robots.get("sitemaps"):
                st.markdown("**Sitemap references in robots.txt**")
                show_table([{"Sitemap URL": value} for value in robots["sitemaps"]])
            with st.expander("View raw robots.txt"):
                st.code(robots.get("raw", ""), language="text")
        else:
            st.info("robots.txt could not be retrieved.")
    with tabs[4]:
        st.markdown("**Sitemap files**")
        show_table(data.get("sitemap", {}).get("sitemaps", []))
        st.markdown("**Discovered URLs**")
        show_table(data.get("sitemap", {}).get("urls", []))
        section_download("Download sitemap URLs CSV", data.get("sitemap", {}).get("urls", []), "recondesk_sitemap_urls.csv", key="tab_sitemap_urls_csv")
    with tabs[5]:
        web = data.get("web", {})
        st.markdown("**HTTP response**")
        show_table(web.get("http", []))
        st.markdown("**Response headers**")
        show_table(web.get("headers", []))
        st.markdown("**Security-related header presence**")
        show_table(web.get("security_headers", []))
        st.caption("A missing header is an observation, not a confirmed vulnerability.")
        st.markdown("**Cookie attributes**")
        show_table(web.get("cookies", []), "No Set-Cookie metadata was observed on the main page response.")
    with tabs[6]:
        show_table(data.get("security_txt", []))
    with tabs[7]:
        show_table(data.get("web", {}).get("technologies", []), "No technology fingerprints were identified from the available evidence.")
        st.caption("Fingerprinting is heuristic. Absence of a result does not mean a technology is not present.")
    with tabs[8]:
        web = data.get("web", {})
        st.markdown("**Collected URL and resource references**")
        show_table(web.get("urls", []))
        section_download("Download URL references CSV", web.get("urls", []), "recondesk_urls.csv", key="tab_url_references_csv")
        st.markdown("**Forms**")
        show_table(web.get("forms", []))
        st.markdown("**Query and input parameter names**")
        show_table(web.get("parameters", []))
        section_download("Download parameters CSV", web.get("parameters", []), "recondesk_parameters.csv", key="tab_parameters_csv")
        st.caption("External links and script/style references are recorded only; they are not fetched or crawled.")
    with tabs[9]:
        show_table(data.get("rdap", []), "RDAP registration details were unavailable or redacted.")
    with tabs[10]:
        show_table(data.get("tls", []), "TLS certificate information was unavailable. The target may not support HTTPS on port 443.")
    with tabs[11]:
        st.markdown("**Complete reconnaissance report**")
        report_html = build_html_report(data)
        safe_target_name = re.sub(r"[^a-zA-Z0-9_-]+", "_", data["target"]).strip("_") or "target"
        st.download_button(
            "Download printable HTML report",
            data=report_html.encode("utf-8"),
            file_name=f"recondesk_{safe_target_name}_report.html",
            mime="text/html",
            key="export_full_html_report",
            type="primary",
            help="The standalone report contains all collected sections and can be printed or saved as PDF from your browser.",
        )
        st.markdown('<div class="recon-report-hint"><strong>To save the report as PDF:</strong> Download the HTML report, open it in your browser, press Ctrl + P, choose <em>Save as PDF</em>, and save the file.</div>', unsafe_allow_html=True)
        json_data = json.dumps(data, indent=2, ensure_ascii=False)
        st.download_button("Download complete JSON report", data=json_data.encode("utf-8"), file_name=f"recondesk_{safe_target_name}.json", mime="application/json", key="export_complete_json_report")
        st.markdown("**Individual CSV downloads**")
        all_csv_sections = {
            "Subdomains": data.get("subdomains", []),
            "DNS": data.get("dns", []),
            "Sitemap URLs": data.get("sitemap", {}).get("urls", []),
            "URL references": data.get("web", {}).get("urls", []),
            "Parameters": data.get("web", {}).get("parameters", []),
            "Technologies": data.get("web", {}).get("technologies", []),
            "HTTP headers": data.get("web", {}).get("headers", []),
            "Forms": data.get("web", {}).get("forms", []),
            "RDAP": data.get("rdap", []),
            "TLS": data.get("tls", []),
        }
        for label, rows in all_csv_sections.items():
            export_key = re.sub(r"[^a-z0-9]+", "_", label.lower()).strip("_")
            section_download(f"Download {label} CSV", rows, f"recondesk_{label.lower().replace(' ', '_')}.csv", key=f"export_{export_key}_csv")


def main() -> None:
    st.markdown('<div class="recon-brand">RECON<span>DESK</span> LITE</div>', unsafe_allow_html=True)
    st.markdown('<div class="recon-kicker">INFORMATION GATHERING · ATTACK SURFACE DISCOVERY</div>', unsafe_allow_html=True)
    st.write("")
    st.markdown("Collect public domain, DNS, subdomain, and web metadata for an authorized target. This tool does not perform vulnerability testing.")

    with st.sidebar:
        st.markdown("## ReconDesk Lite")
        st.caption(f"Lightweight reconnaissance dashboard · v{APP_VERSION}")
        st.markdown("---")
        st.markdown("**Collection modules**")
        for label in ["Passive subdomain discovery", "DNS records", "robots.txt & sitemap", "HTTP headers & cookies", "Technology clues", "URLs & parameters", "RDAP & TLS details"]:
            st.markdown(f"<span style='color:#CBD5E1'>• {label}</span>", unsafe_allow_html=True)
        st.markdown("---")
        st.caption("Only assess domains you own or have explicit permission to assess.")

    if "recon_result" not in st.session_state:
        st.session_state.recon_result = None

    with st.container(border=True):
        st.markdown("### Start reconnaissance")
        domain_input = st.text_input("Target domain", placeholder="example.com", help="Enter a domain only. Do not include a URL path, IP address, or wildcard.")
        authorized = st.checkbox("I own this domain or have explicit authorization to perform reconnaissance against it.")
        st.caption("Collection is passive-first. The tool makes a limited number of HTTP requests to the target and public information services.")
        run_clicked = st.button("🛰️  RUN RECONNAISSANCE", type="primary", use_container_width=True, disabled=not authorized)
        if run_clicked:
            try:
                domain = normalize_domain(domain_input)
            except ValueError as exc:
                st.error(str(exc))
            else:
                with st.spinner(f"Collecting public information for {domain}…"):
                    st.session_state.recon_result = run_recon(domain)
                st.success("Reconnaissance run completed. Some modules may be unavailable depending on the target and external services.")

    result = st.session_state.get("recon_result")
    if result:
        if result.get("target"):
            st.markdown(f"## Results for `{result['target']}`")
        render_results(result)
    else:
        st.markdown("### What this tool collects")
        cards = st.columns(3)
        cards[0].markdown("<div class='recon-panel'><h4>Subdomains & DNS</h4><p class='recon-note'>Passive Certificate Transparency discovery, DNS records, and public IP resolution.</p></div>", unsafe_allow_html=True)
        cards[1].markdown("<div class='recon-panel'><h4>Web intelligence</h4><p class='recon-note'>robots.txt, sitemap, HTTP metadata, security.txt, TLS, and technology clues.</p></div>", unsafe_allow_html=True)
        cards[2].markdown("<div class='recon-panel'><h4>Surface mapping</h4><p class='recon-note'>Homepage links, JavaScript references, forms, and discovered parameter names.</p></div>", unsafe_allow_html=True)
        st.info("Enter an authorized domain and confirm permission to begin. Results are generated from live sources; no sample scan data is shown.")

    st.markdown("---")
    st.caption(f"ReconDesk Lite v{APP_VERSION} · Authorized reconnaissance only · Passive results are incomplete and should be manually verified.")


if __name__ == "__main__":
    main()
