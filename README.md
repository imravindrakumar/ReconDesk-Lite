# ReconDesk Lite

A lightweight, browser-based reconnaissance dashboard built with Python and Streamlit. It gathers public domain and web metadata for domains you own or are explicitly authorized to assess.

## What it does

- Subdomain discovery combines Certificate Transparency data from crt.sh with in-scope hostnames explicitly referenced by the homepage, sitemap, and robots.txt
- crt.sh lookup retries once after a timeout; page/sitemap hostname discovery still works if crt.sh is unavailable
- DNS record lookup (A, AAAA, CNAME, MX, NS, TXT, SOA)
- robots.txt retrieval and directive parsing
- Sitemap discovery and bounded URL extraction
- Main-page HTTP status, response time, headers, cookies, title, and canonical URL
- Security-related response-header observations
- `security.txt` discovery
- Basic, evidence-based technology clues
- Homepage internal/external links, script/style references, forms, and parameter names
- Public RDAP registration information where available
- TLS certificate metadata with normal certificate verification
- Complete, standalone HTML reconnaissance report (printable / saveable as PDF)
- JSON and CSV exports

## What it does not do

This is not a vulnerability scanner. It does not exploit vulnerabilities, brute-force subdomains, scan ports, fuzz endpoints, brute-force directories, crawl external links, or test credentials. It does not automatically visit paths listed in `Disallow` directives. External links and script references are recorded but not fetched.

Subdomain findings are incomplete by design. Certificate Transparency can time out or omit names; homepage and sitemap references only reveal hosts explicitly linked by the collected pages. ReconDesk labels the source for each hostname and checks DNS separately. DNS results and public registration data can also be incomplete, rate-limited, redacted, or unavailable.

## Requirements

- Windows, macOS, or Linux
- Python 3.11 or newer (Python 3.14 is supported by current Streamlit documentation)
- Internet connectivity for live lookups

## Windows installation

1. Download and extract the `ReconDesk-Lite` ZIP.
2. Open the extracted `ReconDesk-Lite` folder in File Explorer.
3. Click the folder address bar, type `powershell`, and press Enter. PowerShell opens in the project folder.
4. Create a virtual environment:

   ```powershell
   py -m venv .venv
   ```

5. Activate it:

   ```powershell
   .\.venv\Scripts\Activate.ps1
   ```

   If PowerShell blocks activation, use this command in the same terminal for the current window only, then activate again:

   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   .\.venv\Scripts\Activate.ps1
   ```

6. Install the dependencies:

   ```powershell
   python -m pip install --upgrade pip
   python -m pip install -r requirements.txt
   ```

7. Launch the dashboard:

   ```powershell
   python -m streamlit run app.py
   ```

8. Streamlit will show a local address, usually `http://localhost:8501`. Open it in your browser.

## Run it again later

Open PowerShell in the project folder, activate the environment, and start Streamlit:

```powershell
.\.venv\Scripts\Activate.ps1
python -m streamlit run app.py
```

To stop the local server, return to PowerShell and press `Ctrl+C`.

## Usage

1. Enter a domain name only, for example `example.com`.
2. Confirm that you own the domain or have explicit authorization.
3. Select **RUN RECONNAISSANCE**.
4. Review the module status table. It shows which collection modules completed and which were unavailable.
5. Open the result tabs (Subdomains, DNS, robots.txt, Sitemap, HTTP & Headers, and the remaining tabs) to inspect the collected records.
6. Open the **Export** tab and select **Download printable HTML report** to save the complete report.
7. To create a PDF, open the downloaded HTML file in your browser, press **Ctrl + P**, choose **Save as PDF**, and save it. The JSON and individual CSV exports are also available.

## Safety controls and limitations

- Target input accepts a hostname, not an IP address or arbitrary URL.
- Hostnames must remain within the entered domain scope.
- Localhost and private/reserved IP resolutions are blocked before target requests.
- Redirects are checked individually, out-of-scope redirects and HTTPS-to-HTTP downgrades are blocked, and redirect count is capped.
- Requests use standard TLS certificate verification, bounded timeouts, and a response-size cap.
- External links found on the page are recorded, not fetched.
- Subdomain DNS checks are capped to keep collection bounded.
- A hostname can change DNS answers between validation and connection (DNS rebinding); use this tool only for authorized targets and do not expose it as a public scanning service.
- The app is intended for local use. Do not deploy it as a public multi-user scanning service without a separate security review and stronger isolation / egress controls.

## Version 1.2 updates

- Subdomain discovery now combines Certificate Transparency results with in-scope hostnames found in homepage links, script/style references, sitemap URLs, and sitemap references.
- If crt.sh is unavailable, the Subdomains tab still shows hostnames found from the other collected sources and marks the module as Partial or Unavailable instead of silently implying that no subdomains exist.
- crt.sh receives one bounded retry with a longer response timeout.
- Each CSV download button has a unique Streamlit key, fixing the duplicate DNS CSV button error.

## Troubleshooting

**`py` is not recognized**: Install Python from the official Python website and enable the Python launcher / PATH options, or use `python` instead of `py` if that command is available.

**PowerShell does not allow environment activation**: Run the process-scoped execution-policy command shown in the installation steps, then activate again.

**A module is unavailable**: Check the module status table. Public sources can time out, rate-limit requests, or return incomplete information. For subdomains, check the Source column: Certificate Transparency and page/sitemap references are separate discovery sources. A module failure does not stop the other collection modules.

**A Pandas import error appears while displaying results**: Close the running app with Ctrl+C in PowerShell. In the project folder, run `.\.venv\Scripts\python.exe -m pip install --force-reinstall pandas==2.3.3`, then start the app again. This project pins Pandas 2.3.3, which supports Python 3.14. If the environment remains damaged, create a fresh `.venv` and reinstall the packages.

**The dashboard does not open**: Confirm that the terminal is still running Streamlit and open the `Local URL` printed in the terminal. Do not close the terminal while using the app.

**A scan reports that a target was blocked**: Check that you entered the authorized public domain name only and that it resolves to public IP addresses.

## Responsible use

Use this tool only on domains you own or have explicit written authorization to assess. Follow applicable laws, service terms, and the target's rules of engagement. Treat collected information as sensitive assessment data and store/share it responsibly.

## License

No license is assigned yet. Add a license before accepting contributions or redistributing modified versions.
