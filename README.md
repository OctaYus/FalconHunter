# FalconHunter - Active Recon & Vulnerability Scanner  

**FalconHunter** is a hands-on security tool built for pentesters and security researchers. It helps you dig into targets, find weaknesses, and get the data you need—fast.  

## Why Use This?

* **Tool Integration**: Leverages a wide array of tools like `httpx`, `nuclei`, `dnsx`, `subfinder`, and `cname finder` to automate the reconnaissance process.
* **Logging Support**: Includes a logging system to track scan progress and results, making debugging and auditing easier.
* **Telegram Bot Alerts**: Optionally integrates with Telegram to send real-time updates or final scan results directly to your chat.
* **Modular & Customisable**: Easily tweak which tools or modules to run, based on your recon scope or target type. 

## Get It Running  

### Option 1 — `go install` (Recommended)

If you have Go 1.22+ installed, grab the binary in one line:

```bash
go install github.com/OctaYus/FalconHunter/cmd/falcon@latest
```

This drops the `falcon` binary into `$(go env GOPATH)/bin`. Make sure that directory is on your `PATH`:

```bash
export PATH="$PATH:$(go env GOPATH)/bin"
```

Then run it:

```bash
falcon -h
```

### Option 2 — Build from source

1. **Grab the code**:  
   ```bash
   git clone https://github.com/OctaYus/FalconHunter.git
   cd FalconHunter
   ```  

2. **Install the recon tools it drives**:  
   ```bash
   bash install.sh
   ```  

   `requirements.txt` is only needed for the Python fallback scanner
   (`main.py`) — the Go binary does not use it:
   ```bash
   pip install -r requirements.txt
   ```  

3. **Build the binary**:  
   ```bash
   go build -o falcon ./cmd/falcon
   ```  

## Updating

Once you're on a recent build, updating is one command — it checks GitHub directly and self-updates from any directory:

```bash
falcon -up
```

It compares the commit baked into your binary against the latest on `main`. If you're behind, it pulls and rebuilds in place (inside a clone) or `go install`s the newest commit straight from GitHub.

### Coming from an older version (one-time manual reinstall)

Older binaries don't have `-up`, so do this once:

1. **Remove the old binary** (check every location first):
   ```bash
   type -a falcon                       # lists all copies on your PATH
   rm -f ~/go/bin/falcon /usr/local/bin/falcon ~/.local/bin/falcon
   ```

2. **Install the latest** — tip of `main`, no module-proxy lag:
   ```bash
   GOPROXY=direct go install github.com/OctaYus/FalconHunter/cmd/falcon@main
   ```
   *(or clone + build: `git clone https://github.com/OctaYus/FalconHunter && cd FalconHunter && go build -o ~/go/bin/falcon ./cmd/falcon/`)*

3. **Install the JS-analysis dependencies** the new version uses:
   ```bash
   go install github.com/BishopFox/jsluice/cmd/jsluice@latest
   go install github.com/OctaYus/depfusion@latest
   # or just re-run: bash install.sh
   ```

4. **Verify:**
   ```bash
   which falcon && falcon -h | grep -E "mantra|update"
   ```

After that, every future update is just `falcon -up`.

## Notification Setup (Telegram, Discord, Slack)

FalconHunter can send real-time alerts via Telegram, Discord, and Slack. Credentials are read from environment variables first, then from `config.yaml` as a fallback.

### Option A — Environment Variables (Recommended)

Keeps secrets off disk and out of version control.

**For the current terminal session only** (lost when you close the terminal):
```bash
export TELEGRAM_TOKEN="7123456789:AAFxxx..."
export TELEGRAM_CHAT_ID="123456789"
export DISCORD_WEBHOOK_URL="https://discord.com/api/webhooks/..."
export SLACK_WEBHOOK_URL="https://hooks.slack.com/services/..."
```

**To make them permanent** (survive reboots and new terminal sessions):

1. Open your shell config file:
   ```bash
   nano ~/.bashrc        # if you use bash
   # or
   nano ~/.zshrc         # if you use zsh
   ```
2. Add these lines at the bottom:
   ```bash
   export TELEGRAM_TOKEN="7123456789:AAFxxx..."
   export TELEGRAM_CHAT_ID="123456789"
   export DISCORD_WEBHOOK_URL="https://discord.com/api/webhooks/..."
   export SLACK_WEBHOOK_URL="https://hooks.slack.com/services/..."
   ```
3. Save and apply the changes:
   ```bash
   source ~/.bashrc      # or source ~/.zshrc
   ```
4. Verify they are set:
   ```bash
   echo $TELEGRAM_TOKEN
   echo $TELEGRAM_CHAT_ID
   ```

### Option B — config.yaml (Fine for local/private use)

Start from the shipped example — it lists every key with its default:

```bash
cp config.yaml.example config.yaml
```

Then fill in whichever transports you use:

```yaml
telegram:
  token: "your_bot_token"
  chat_id: "your_chat_id"

discord:
  webhook_url: "https://discord.com/api/webhooks/..."

slack:
  webhook_url: "https://hooks.slack.com/services/..."
```

> **Do not commit real tokens to git.** `config.yaml` is already in `.gitignore` — keep it that way, and prefer the env vars above on any shared machine.

### How to get your Telegram credentials

**Step 1 — Create a bot and get the token**
1. Open Telegram and search for `@BotFather`
2. Send `/newbot`
3. Give your bot a name (e.g. `FalconHunter Alerts`)
4. Give your bot a username ending in `bot` (e.g. `falconhunter_bot`)
5. BotFather replies with your token — looks like `7123456789:AAFxxx...`
6. Copy that — that is your `TELEGRAM_TOKEN`

**Step 2 — Get your chat ID**
1. Search for your new bot in Telegram and press **Start** (or send it any message)
2. Open this URL in your browser (replace `<YOUR_TOKEN>` with the token from Step 1):
   ```
   https://api.telegram.org/bot<YOUR_TOKEN>/getUpdates
   ```
3. Look for `"chat":{"id":` in the JSON response — the number after it is your `TELEGRAM_CHAT_ID`
4. Example response:
   ```json
   {"message":{"chat":{"id": 123456789, "type":"private"}, ...}}
   ```
   So `TELEGRAM_CHAT_ID` would be `123456789`

**Step 3 — Test it works**

Run this in your terminal (replace the placeholders):
```bash
curl -s "https://api.telegram.org/bot<YOUR_TOKEN>/sendMessage?chat_id=<YOUR_CHAT_ID>&text=FalconHunter+connected"
```
If you get a JSON response with `"ok":true`, it's working.

---

## How to Use It

Basic scan:  
```bash
falcon -d example_list.txt -o results
```  

Single target, no input file:  
```bash
falcon -s example.com -o results
```  

Need help? Run:  

```bash
falcon -h

  -d, --domains string    Path to file containing list of domains
  -s, --single string     Single target domain
  -o, --output string     Output directory name
  -c, --config string     Path to config file (default "config.yaml")
  -all                    Enable ALL optional modules
  -skip string            Comma-separated modules to skip with -all
  -subs-cnames            Collect subdomains + CNAMEs only, then exit
  -subs-only              Alias for -subs-cnames
  -resume                 Resume an interrupted scan
  -max-phase-time         Wall-clock cap per tool run, e.g. 90m or 2h (default 2h, 0 = none)
  -max-output-gb          Abort if the output directory exceeds this many GB (0 = none)
  -check-tools            Check required/optional CLI tools and exit
```  

### Subdomains and CNAMEs only

For a recon sweep where you just want the attack surface — no crawling, no
fuzzing, no vuln modules:

```bash
falcon -d targets.txt -o results -subs-cnames
```

It runs the same `dirs` → `subdomains` → `cnames` phases a full scan runs, then
stops, writing:

| File | Contents |
|------|----------|
| `hosts/subs.txt` | subdomains that resolve (after `dnsx`) |
| `hosts/subs-all.txt` | every subdomain found, resolving or not |
| `hosts/alive-hosts.txt` | hosts answering HTTP, from `httpx` |
| `hosts/cnames.txt` | every CNAME hop, one `host > target` line each |
| `summary.json` | counts |

`subs-all.txt` is the one to keep for takeover hunting: `dnsx` drops exactly the
dangling names you are looking for, and the CNAME step reads the unfiltered list.

CNAMEs come from `dnsx -cname`, walked **one hop at a time**: each round's
targets are fed back in as the next round's input, up to 5 deep. One `dnsx` pass
reports only a chain's first hop, so walking it is what makes the middle visible
— and the middle is where takeover fingerprints often sit.

```
www.microsoft.com > www.microsoft.com-c-3.edgekey.net
www.microsoft.com-c-3.edgekey.net > e13678.dscb.akamaiedge.net
```

`cnfinder` is the **fallback**, used only when `dnsx` is missing. It is not run
alongside it: measured over 19 hosts with known CNAMEs the two agreed on 8 of 9
results, and the one disagreement was `cnfinder` reporting
`www.microsoft.com > e13678.dscb.akamaiedge.net` — the end of the chain
attributed to the host that was queried, which is an edge that does not exist.
The walk returns both real edges instead, so it is complete *and* correctly
attributed.

With neither tool installed the phase logs that and skips.

Because the phase names match a full scan, the two modes compose — run
`-subs-cnames` first, then re-run without it plus `-resume` to carry straight on
without re-enumerating.

### Python fallback

A Python implementation lives in `main.py` for machines without a Go
toolchain. It takes the same `-d` / `-o` flags:

```bash
pip install -r requirements.txt
python3 main.py -d example_list.txt -o results
```  

The Go binary is the primary implementation and the one to prefer: the Python
fallback has no Discord or Slack notifications, no `jsluice`, `depfusion` or
`trufflehog` stages, no self-update, and none of the resource limits below.

### Scan behaviour

- **Resume:** every scan records finished phases in `<output>/.scan_state.json`. Re-run the same command with `--resume` to skip them; a phase that crashed is not marked done and runs again.
- **Parallelism:** after subdomain discovery, email/DNS checks, takeover checks and URL collection run side by side. Optional modules then run up to 4 at a time. Brute-forcers that hammer the same hosts (ffuf, dirsearch, api, 403 bypass, arjun) still run one after another. Change the limit in `config.yaml` (`python3 main.py` only):
  ```yaml
  max_parallel_modules: 2   # 1 = fully sequential
  ```
- **Resource limits:** every external tool run is capped at `-max-phase-time`
  (default 2h), so one unresponsive target cannot stall a scan forever. A stage
  that hits the cap is killed and its partial output kept. Set
  `-max-output-gb` to abort the whole scan if the output directory outgrows
  your disk — useful for `katana` on a wide scope. Both default via
  `config.yaml`:
  ```yaml
  limits:
    max_phase_time: "2h"   # 0 = no limit
    max_output_gb: 50      # 0 = no limit
  ```
- **Tool logs:** each tool's raw output goes to `<output>/logs/<tool>.log`, so check there when a module finds nothing.

### Tests

```bash
go test ./cmd/falcon/              # Go scanner
python3 -m unittest discover tests # Python fallback
```

Some Go tests stub out external tools with shell scripts, so run them on
Linux/WSL rather than native Windows.

## Contribute  

Found a bug? Got a killer feature idea?  
- Open an **issue**  
- Send a **pull request**  
- No BS—just practical improvements  

## License  

**MIT License** - Do what you want, just don't blame us.  
