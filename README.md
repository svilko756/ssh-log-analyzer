# Log Analyzer & Threat Checker

This project finds hackers who try to break into a Linux computer.

Linux keeps a diary of every login attempt. It is called a **log file** (usually `/var/log/auth.log`). When someone guesses passwords over and over, the log fills up with "Failed password" lines. This is called a **brute-force attack**.

This tool reads that log for you. It:

1. Finds every IP address (a computer's internet address) that failed to log in many times.
2. Asks [AbuseIPDB](https://www.abuseipdb.com/), a free website that tracks bad IPs, whether each address is known for attacks.
3. Shows you a colour-coded list, worst attackers first, and saves it as a spreadsheet (CSV file).

Security teams (called a **SOC**, Security Operations Center) do this job by hand every day. This tool does it in seconds.

## Screenshots

The desktop app, showing demo data. The red banner warns that an IP guessed a password and then logged in.

![Desktop app: Threat Table with breach banner](docs/desktop-threat-table.png)

The Firewall & Port Scans tab, showing a port scan picked up from the firewall log:

![Desktop app: Firewall and Port Scans tab](docs/desktop-firewall.png)

## What It Can Do

- **Find password-guessing attacks.** It counts "Failed password" lines for each IP. If an IP fails more times than your limit (the **threshold**, 5 by default), it is flagged.
- **Find sneaky probes too.** Some attackers don't type passwords. They try fake usernames or connect and quickly hang up to scan the computer. The tool counts these too, but never counts the same attempt twice. You can turn this off if you only want failed passwords.
- **Find port scans.** A **port** is like a door on a computer. An attacker who knocks on many doors is "scanning". The tool reads the firewall log (`/var/log/ufw.log`). If one IP knocks on 10 or more different ports, it is marked as a **Port Scan**.
- **Show who actually got in.** It lists every successful login: time, user, IP, and how they logged in.
- **Raise a Breach Alert.** If an IP failed many times and then **succeeded**, the password was probably guessed. That IP is marked as **compromised** and is always shown, even if it is below the threshold.
- **Check each IP's reputation.** AbuseIPDB gives a score from 0 to 100:
  - **Malicious**: 50 or more
  - **Suspicious**: 10 to 49
  - **Low Risk**: under 10
- **Only real internet IPs.** Fake addresses (like the `203.0.113.x` example ranges) are always ignored. Private home or lab addresses (like `192.168.x.x` or `172.26.x.x`) are hidden by default. You can show them for lab testing, and they never use up your AbuseIPDB checks.
- **Three ways to use it:**
  - a **command-line tool** (type commands in a terminal),
  - a **web dashboard** (opens in your browser),
  - a **desktop app** (a normal Windows window).
- **Won't crash on bad data.** A wrong API key, too many requests, or a slow internet connection is shown as a message for that IP, and the rest keeps working.

## The Files

```
ssh-log-analyzer/
├── main.py              # Command-line tool: runs everything
├── app.py               # Web dashboard (opens in your browser)
├── desktop_app.py       # Desktop app (a normal Windows window)
├── log_sources.py       # Opens a log from your computer or downloads it from the VM
├── kali_log_server.py   # Runs on the Kali VM and shares its logs with your PC
├── network_parser.py    # Reads firewall logs and finds port scans
├── log_parser.py        # Reads the SSH log and counts failed logins per IP
├── ip_utils.py          # Decides if an IP is real, private, or fake
├── threat_checker.py    # Talks to AbuseIPDB
├── reporter.py          # Prints the coloured table and saves CSV files
├── tests/               # Automatic tests (no internet needed)
├── .streamlit/config.toml  # Dark colours for the web dashboard
├── requirements.txt     # List of Python packages to install
├── .env.example         # Example file for your API key
├── docs/                # Screenshots used in this README
├── LICENSE              # MIT license: you may reuse this code
└── .gitignore           # Stops secret and personal files from going on GitHub
```

How the pieces work together:

```
main.py ─▶ LogParser   reads the log         ─▶ list of IPs and their failed attempts
        ─▶ ThreatChecker asks AbuseIPDB       ─▶ score, country, ISP for each IP
        ─▶ Reporter    shows the table and saves the CSV
```

## Setup

You need **Python 3.10 or newer** and a free [AbuseIPDB account](https://www.abuseipdb.com/register). A free account allows 1,000 IP checks per day.

```bash
# 1. Download the project
git clone https://github.com/svilko756/ssh-log-analyzer.git
cd ssh-log-analyzer

# 2. Make a private Python space for this project (a "virtual environment")
python -m venv venv
venv\Scripts\activate          # Windows (PowerShell)
source venv/bin/activate       # Linux / macOS

# 3. Install the packages it needs
pip install -r requirements.txt
#    Linux only: the desktop app also needs Tk
#    sudo apt install python3-tk

# 4. Make your own settings file
copy .env.example .env         # Windows
cp .env.example .env           # Linux / macOS
```

Open `.env` and paste your key. You find it on AbuseIPDB under **Account → API**:

```
ABUSEIPDB_API_KEY=your_80_character_key
```

Keep this key secret. Never share it or upload it.

## Using the Command-Line Tool

```bash
# Check a log. Flag IPs with 5 or more failed attempts. Save to report.csv
python main.py --file /var/log/auth.log --threshold 5 --output report.csv

# Use a copy of the VM's log, a limit of 10, and a different report name
python main.py -f kali_auth.log -t 10 -o reports/today.csv

# Lab testing: also show private IPs (172.26.x.x, 192.168.x.x, 127.0.0.1 ...)
python main.py -f kali_auth.log --include-private

# Also save the successful logins to their own CSV
python main.py -f /var/log/auth.log --logins-csv logins.csv

# Count only failed passwords (ignore the other probes)
python main.py -f /var/log/auth.log --no-probes

# Check a firewall log for port scans (alone, or together with -f)
python main.py --perimeter /var/log/ufw.log --perimeter-csv perimeter.csv
python main.py -f /var/log/auth.log --perimeter /var/log/ufw.log --port-scan-ports 20

# Show every option
python main.py --help
```

| Option | Needed? | Default | What it does |
|---|---|---|---|
| `-f`, `--file` | yes | | The SSH log to check (`/var/log/auth.log` or a copy). |
| `-t`, `--threshold` | no | `5` | How many failed attempts before an IP is flagged. |
| `-o`, `--output` | no | `report.csv` | Where to save the report. |
| `--no-probes` | no | off | Count only failed passwords. Normally fake-username tries, quick hang-ups and "too many tries" are counted too. |
| `--perimeter` | no | | A firewall log to check (e.g. `/var/log/ufw.log`). When you use this, `-f` is not needed. |
| `--perimeter-csv` | no | | Save the firewall results to a CSV file. |
| `--port-scan-ports` | no | `10` | How many different ports one IP must hit to count as a **Port Scan**. |
| `--logins-csv` | no | | Save the successful logins to a CSV file. They are always printed on screen too. |
| `--include-private` | no | off | Also show private lab IPs. They are labelled *Internal IP* and are not sent to AbuseIPDB. |

If no IP reaches the threshold, the tool tells you (and how many private or fake IPs it skipped). It then stops without using any API checks.

You can also test one part at a time:

```bash
python log_parser.py /var/log/auth.log 5       # only read the log, no internet
python threat_checker.py 185.220.101.4 8.8.8.8 # look up these IPs on AbuseIPDB
```

### Where to find real logs

The project comes with **no sample logs**. Use your own.

| System | Log file | Notes |
|---|---|---|
| Linux (SSH logins) | `/var/log/auth.log` on Debian, Ubuntu and Kali. `/var/log/secure` on Red Hat. | Some systems have no log file and keep logs in "journald" instead. `kali_log_server.py` handles that for you. |

If you attack your own Kali VM from your PC, the log shows private addresses like `172.26.x.x`. To see them, use `--include-private` or turn off **Real Public IPs Only** in the apps.

## Web Dashboard

A dark dashboard that opens in your browser. It uses the same code as the command-line tool.

```bash
streamlit run app.py
```

Then open the address it shows (usually http://localhost:8501).

- **Pick a log** in the left sidebar: a file on your PC, an upload, or **Fetch from Kali / Remote VM**.
- **Controls:** a threshold slider (results update right away), the *Real Public IPs Only* switch, a status filter and an IP search box.
- **Tabs:** *Threat Overview* (numbers, table, charts, CSV download), *Single IP Lookup* and *Raw Log Viewer*.

### Getting logs from a Kali VM (simple way)

On Kali, copy the log into its own folder and share **only that folder**:

```bash
sudo systemctl start ssh
mkdir -p ~/logshare
# Most systems:
sudo cp /var/log/auth.log ~/logshare/kali_auth.log && sudo chown $USER ~/logshare/kali_auth.log
# Systems without /var/log/auth.log:
journalctl -u ssh --no-pager > ~/logshare/kali_auth.log
cd ~/logshare && python3 -m http.server 8000
```

In the dashboard, choose **Fetch from Kali / Remote VM**. Enter the VM's IP (run `ip -4 addr` on Kali to find it), port `8000` and `kali_auth.log`. Click **Fetch & Analyze**.

Press Ctrl+C on Kali when you are done. This simple server has no password, so anyone on your network could read that folder while it runs.

### Live monitoring from a Kali VM (better way)

`kali_log_server.py` is a small server that runs on Kali. Every time your PC asks, it reads the newest log straight from disk. It shares only the log files and returns "404 not found" for everything else, so no other file on the VM can be read.

```bash
# Copy it to the VM (run this on Windows):  scp kali_log_server.py kali@<vm-ip>:~/
sudo python3 kali_log_server.py            # or: --port 9000
```

It prints the IP, port and file name to type into the dashboard. Click **Fetch & Analyze** once, then turn on **Live Auto-Refresh** (every 2, 5, 10 or 30 seconds). The numbers, charts and log viewer then update by themselves.

Each IP is checked on AbuseIPDB only once and then remembered, so live updates don't use up your daily checks. If the VM goes offline, the last results stay on screen with a warning until it comes back.

Your settings are saved in the page address (for example `?src=remote&ip=172.26.212.118&port=8000&live=1&every=5`). Reloading or bookmarking the page reconnects automatically. IP results are remembered for 6 hours across reloads.

This server has no password. Only run it on a private lab network, and stop it with Ctrl+C when you are done.

## Desktop App (Windows, no browser)

A normal dark-mode Windows app:

```bash
python desktop_app.py
```

**How it looks**

- **Left sidebar** with three parts:
  - **Source:** where the log comes from (a file on your PC, or the Kali VM's IP and port).
  - **Detection:** the attempt threshold and two switches.
  - **Live Status:** a small dot (green = live, amber = paused), when the data last changed, Pause / Resume, the refresh speed (5, 10 or 30 seconds) and **Sync Now**.
- **Number strip across the top:** Flagged IPs, Compromised, Port Scans, Malicious and Successful Logins. A number turns red or amber only when there is a real threat.
- **Red breach banner:** appears only when an IP failed and then logged in. **Review** jumps straight to that IP.
- **Five tabs:**
  - **Threat Table:** every flagged IP. You can search, filter by status, and click a column name to sort. Click a row to see details below the table: usernames tried, first and last time seen, country, ISP, and ready-to-copy block commands (`sudo ufw deny from <IP>` and `sudo iptables -A INPUT -s <IP> -j DROP`). This area also has **View Logs** and **Export CSV**.
  - **Successful Logins:** who logged in. Logins that came after failed attempts are shown in red.
  - **Firewall & Port Scans:** blocked traffic and port scans (see the next section).
  - **Single IP Check:** type one IP and check it on AbuseIPDB.
  - **Raw Logs:** the original log lines, with a filter box.
- **Status bar at the bottom:** messages, errors (VM offline, file missing, API key missing) and the current source.

**How it works**

- **No button needed to start.** The app connects to the Kali VM by itself. If you pick a log file instead, it is read right away.
- **Updates by itself** every 5, 10 or 30 seconds (5 by default) for both the SSH log and the firewall log. If nothing changed, it skips the work, so the screen doesn't flicker. Your search, filters, sorting and selected row stay the same after each update. The window never freezes, because the downloading happens in the background.
- **Real Public IPs Only** (on by default) shows only real internet IPs. Turn it off to see your lab traffic, like `172.26.x.x`. If something is hidden, the status bar tells you how many.
- **Include Non-Password Probes** (on by default) also counts fake-username tries, quick hang-ups and "too many tries". Turn it off to count only failed passwords. When you click an IP, its **Activity** field shows the mix (for example `Failed Password: 3 | Invalid User: 4`).
- **Changing a switch or the threshold is instant.** The app reuses the log it already has and makes no new AbuseIPDB checks.
- **Single IP Check refuses bad input.** Typos, example ranges, and private or special addresses are explained instead of being sent to AbuseIPDB.
- **Saves your AbuseIPDB checks.** Each IP is checked only once while the app is open.
  - If AbuseIPDB says "too many requests", the app waits as long as AbuseIPDB asks.
  - If the connection is slow, it waits 30 seconds.
  - If the key is wrong, it stops checking until you fix `.env`.
  - The app keeps running and explains why in the status bar.
- **If the VM goes offline,** the last data stays on screen and the app tries again: after 5, 10, 20, 40, then every 60 seconds until the VM is back. No pop-ups.
- **Export CSV** saves only the rows you can currently see (after filters). It is greyed out when the table is empty.

## Firewall & Port Scans

The desktop app's **Firewall & Port Scans** tab (and `python main.py --perimeter <log>`) reads the Linux firewall log. That is ufw (`/var/log/ufw.log`) or iptables lines in the kernel log. Only **blocked** traffic counts. Allowed traffic (`[UFW ALLOW]`) is ignored.

For each IP it shows:
- how many times it was blocked,
- which computers and ports it tried,
- when it was first and last seen,
- the original log lines.

If one IP tried **10 or more different ports** (you can change this with **Scan threshold (ports)**), it is a **Port Scan**. Otherwise it is a **Firewall Block**.

**Using the tab:**
1. Choose **Local File** (a log on your PC) or **Kali VM Live** (the VM's `/ufw.log`, using the IP and port from the sidebar).
2. The table fills in and updates by itself.
3. Small counters show blocked events, port scans, firewall blocks and malicious IPs.
4. Search by IP or port, or filter by *Port Scan* or *Firewall Block*.
5. Click a row to see which ports were scanned. You can then use **Copy UFW Rule** (copies `sudo ufw deny from <ip>`) or **Export CSV**.

**Real Public IPs Only** hides your own lab traffic (for example, your PC scanning the VM from `172.26.x.x`). Fake example addresses are always ignored.

Don't copy a block rule for your own PC's IP, or you will lock yourself out of the VM.

**What `kali_log_server.py` shares** (everything else returns 404):

| Address | What it shares | Setting |
|---|---|---|
| `/kali_auth.log` | The SSH log (`/var/log/auth.log`, or journald if that file doesn't exist) | `--log`, `--journal` |
| `/ufw.log` | The firewall log (`/var/log/ufw.log`, or the firewall lines from the kernel log until that file exists) | `--ufw-log` |
| `/status` | A health check: which logs are being shared and whether they can be read | |

The firewall log only works if ufw is turned on with logging. Allow SSH and the server port first, or you may lock yourself out:

```bash
sudo ufw allow 22/tcp; sudo ufw allow 8000/tcp; sudo ufw enable; sudo ufw logging on
```

If logging is off, `/ufw.log` returns 404 with a hint telling you this.

## Tests

The `tests/` folder has automatic tests. They pretend to be AbuseIPDB, so they need no internet and use none of your daily checks:

```bash
python -m unittest discover -s tests -v
```

They check:
- IP address checking,
- the SSH and firewall log readers (probes, no double counting, Breach Alert, port scans),
- the AbuseIPDB client and its memory (normal answers, "too many requests", slow connection, missing key),
- CSV files and the command-line tool,
- `kali_log_server.py` (started on a free local port),
- the desktop app (change detection, sorting, filters, every button works, clean closing).

The window tests are skipped on computers with no screen.

## Security

- **No passwords or keys in the code.** The API key is read from `.env` when the program runs. Only `.env.example` (with a fake placeholder) is shared.
- **Private files stay off GitHub.** `.gitignore` blocks `.env`, `venv/`, `__pycache__/` and every `.csv` report, because reports contain real IP addresses.
- **Clear errors early.** If the key is missing, the program says so before going online. The key is never printed.
- **Doesn't trust its input.** Log lines and AbuseIPDB answers are treated as possibly harmful:
  - IPs are checked before use.
  - The IP is read from the end of each line, so a fake IP hidden in a username can't trick it.
  - Spreadsheet cells that start with `=`, `+`, `-` or `@` are made safe, so a CSV can't run formulas when opened in Excel.
- **Saves your daily checks.** Invalid IPs are rejected before contacting AbuseIPDB, and every request gives up after 10 seconds.

## License

This project uses the [MIT License](LICENSE). You may use, change and share the code, as long as you keep the license notice.
