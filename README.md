# OT to IT Protocol Break and CDR Guard

A proof of concept showing two controls at an OT to IT boundary: **protocol break** for telemetry and **content disarm and reconstruction (CDR)** for files.

> A data diode controls direction. It does not judge what is inside the data.

**This is a demonstration, not a product.** The one way link is **simulated in software** over UDP. It is not a hardware data diode, and nothing here has been certified or independently security tested. Do not connect it to a live plant.

![Interactive demo portal](docs/portal.png)

## Interactive demo portal

Click an attack and watch where it is blocked, rejected or released.

```bash
.venv/bin/python run_local.py --portal      # Windows: .venv\Scripts\python run_local.py --portal
```

Open http://localhost:8502 in a current Chromium or Chrome browser. Install first (see Install and run).

- **Buttons** send a normal Modbus read, blocked requests, an abnormal PLC value and seven sample files.
- **Live flow** shows each result moving through the guard. The animation illustrates the path. The verdicts come from the guard's own replies, receipts and audit logs.
- **Upload** your own lab file, up to the policy size limit, then compare before and after. Never use real client data.
- **Click any box** to see its rules, records or quarantine.

**Demo only.** The portal can act on the OT side and reads both sides, which a real deployment must never allow. It has no sign in, so anyone using this computer can use it. It listens on `127.0.0.1` only, refuses requests from other web pages, and is not part of the Docker setup. Press Ctrl+C when you finish.

## Dashboard

![Dashboard](docs/dashboard.png)

## Architecture

![Architecture overview](docs/architecture.png)

### Detailed flow

```mermaid
flowchart LR
  subgraph OT["OT zone"]
    PLC["Simulated PLC (Modbus TCP)"]
    UA["Simulated OPC UA server"]
    DROP["File drop folder"]
    TX["OT side connector<br/>Modbus gate, OPC UA subscriber, file sender"]
    OTLOG["OT audit log<br/>stays in OT"]
  end
  subgraph LINK["Simulated one way link"]
    UDP["UDP, no acknowledgement"]
  end
  subgraph GUARD["IT side guard"]
    TEL["Schema and range rebuild<br/>SQLite buffer"]
    CDR["File CDR in a separate process"]
    Q["Quarantine and receipts"]
    OUT["Released files<br/>outbox"]
    GLOG["Guard audit log<br/>stays on the guard"]
  end
  subgraph IT["IT zone"]
    REC["IT receiver<br/>telemetry only"]
  end
  PLC <--> TX
  UA <--> TX
  DROP --> TX
  TX --> UDP
  UDP --> TEL --> REC
  UDP --> CDR --> OUT
  CDR --> Q
  TX -.-> OTLOG
  TEL -.-> GLOG
  CDR -.-> GLOG
```

The Modbus gate sits on the **OT side** because Modbus needs a request and a response, which cannot cross a one way link. It is not placed inline between a PLC and its HMI. In this demo, "released to IT" means written to the guard's `outbox` folder.

### Application data flow

How data moves between the scripts, from the OT sources to the IT receiver.

<img src="docs/data-flow.svg" alt="Application data flow between the Python scripts" width="600">

- **Collect:** `modbus.py` and `tx.py` take OT data and files. `diode.py` sends them one way.
- **Control:** `rx.py` passes telemetry to `telemetry.py` and files to `worker.py`, which runs `engine.py` and `sanitizers.py` in a separate process.
- **Deliver:** only telemetry reaches the IT receiver. Released files stay in the guard's `outbox` folder. Delivering them to IT users is not built.
- `tx.py` runs the `modbus.py` gate inside its own process. The dashed lines are audit logging. `modbus.py` and `diode.py` also write to the OT log.
- Not drawn: `scenarios.py` also sends test Modbus requests to the gate, writes one abnormal value straight to the simulated PLC, and uses `samples.py` to create the test files. `policy.py` (settings) and `audit.py` (logging) are shared helpers.
- `run_local.py` starts the scripts in this order: simulators, `rx.py`, `tx.py`, the dashboard (with `--ui`), then `scenarios.py`. With `--portal` it starts the portal instead of `scenarios.py` and waits for your clicks.

### Where data is kept

| Folder | Zone | Contents | Docker volume |
|---|---|---|---|
| `data/ot/` | OT | File drop, sent files, OT audit log | `ot-data` |
| `data/idmz/` | IT side guard | Inbox, outbox, quarantine, receipts, originals, buffer, guard audit log | `guard-data` |
| `data/it/` | IT | Delivered telemetry | `it-data` |

- No service on one side reads or writes the other side's folder. The exception is the **dashboard**, a demo viewer that reads all three so you can compare them.
- OT audit events stay in OT. Sending them to an IT SIEM would mean passing them across the one way link as a checked data type of their own. That is not built here.
- No SIEM is included. Each log is JSON, one event per line, ready for an agent to collect.
- `data/services.log` is the console output of all services from `run_local.py`, for troubleshooting only.

## Install and run the demo

Tested on **Linux** (102 automated tests pass, and the portal was driven end to end in Chromium). The Windows, macOS, Docker and Firefox paths are **not yet tested**.

### 1. What you need

- Python 3.11 or later (`python --version`)
- Git, or a ZIP download of this repository
- Internet access for the first install
- These local ports free: 4840, 5020, 5021, 8088, 8501 and 8502 (TCP), and 9999 (UDP)

### 2. Get the code

```bash
git clone https://github.com/signalpoison/ot-protocol-cdr-guard.git
cd ot-protocol-cdr-guard
```

### 3. Install

**Windows** (PowerShell or Command Prompt)

```powershell
py -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
```

**macOS or Linux**

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

### 4. Run

Start the interactive demo (recommended). Use a current Chromium or Chrome browser.

**Windows**

```powershell
.venv\Scripts\python run_local.py --portal
```

**macOS or Linux (including Kali)**

```bash
.venv/bin/python run_local.py --portal
```

Open **http://localhost:8502** and click the buttons. Press Ctrl+C in the terminal to stop.

Optional: the Streamlit dashboard runs on a different port. Replace `--portal` with `--ui` and open http://localhost:8501.

| Command option | What it does |
|---|---|
| (none) | Starts the services and plays the scenario in the terminal |
| `--ui` | Also starts the dashboard |
| `--portal` | Starts the interactive demo on port 8502 and waits for your clicks |
| `--keep` | Keeps data from the previous run. Without it, `data/` is cleared |

### 5. What you should see

**With `--portal`:** open http://localhost:8502, click **Normal read**, then the attack and sample file buttons. Each result card shows allowed, blocked, rejected or released, and **Compare before and after** shows a file's changes.

**Without `--portal`** (scripted run in the terminal):

1. Modbus reads marked `allowed`
2. Writes and probes marked `BLOCKED`
3. An abnormal value written directly to the simulated PLC
4. Sample files `01` to `07` dropped on the OT side
5. `Scenario complete`, then `Services are still running`

With `--ui`, review the **Files: before and after**, **Telemetry** and **Security events** tabs. Press **Ctrl+C** in the terminal to stop everything.

### Docker (optional)

The Compose file is provided but **not yet tested**.

```bash
docker compose up -d --build
docker compose --profile demo run --rm scenario
docker compose down
```

### Troubleshooting

| Problem | What to do |
|---|---|
| `A service failed to start` | Read `data/services.log`. Usually a port is already in use, often by an earlier run. Stop it and try again |
| `py` or `python3` is not found | Install Python 3.11 or later and open a new terminal |
| `No module named ...` | Run the install command again and start the demo with the `.venv` Python shown above |
| Dashboard does not load | Confirm you used `--ui` and open port 8501. The interactive portal uses `--portal` and port 8502 |
| Dashboard page stays blank | Use a current Chromium, Chrome or Edge. Streamlit supports only recent browser versions, and an old Firefox ESR can show a blank page |
| Portal does not load | Open http://localhost:8502, not 8501. Start with `--portal` and keep the terminal open |
| `.venv\Scripts\python` not found on Linux or macOS | Use `.venv/bin/python` |

## What the guard enforces

| Area | Rule |
|---|---|
| Modbus | Function codes 01 to 04 only (policy narrows addresses to holding registers 40001 to 40003). Unit ID allow list. Exact request length. Requests are parsed and rebuilt, never forwarded as received. |
| OPC UA | Subscribes to listed nodes. The collector has no write or method calls. |
| Telemetry | Exact field set, known tag, numeric type, engineering range. A new record is built on the IT side. |
| Delivery | Records are buffered in SQLite and replayed if the receiver is down. Oldest records are discarded past the row cap. |
| Default deny | Any file type not listed in the policy is dropped. Executables are detected from content. |
| CSV | Strict UTF-8 and parsing. Formula cells are neutralised. Plain negative numbers are left unchanged. All fields are quoted on output. |
| JSON and text | JSON is parsed and rewritten (duplicate keys and NaN rejected). Control characters are removed from text. |
| PDF | Pages are rendered to pixels and written as a new image only PDF. |
| Zip | Rebuilt member by member. Encrypted archives, unsafe paths, duplicate names, high compression ratios, size, count and depth limits block the archive. |
| Vendor binaries | `.acd` and `.zap16` pass unchanged only if their SHA-256 is in `approved_sha256`. |
| Failure | A parser error, crash or timeout blocks the file. |
| Evidence | Receipt with SHA-256 per file, quarantine copy of anything removed, a separate JSON audit log for each side. |

All limits live in `config/policy.yaml`.

## Client demo script (about 10 minutes)

For a click through demo, use the interactive portal above: click **Normal read**, **Write command**, **Abnormal PLC value**, then the sample file buttons. The steps below use the dashboard.

1. Show the architecture and say clearly that the link is simulated and that one computer does not isolate the zones.
2. Start the demo with `--portal` or `--ui` (see Install and run). The terminal shows reads allowed and writes blocked.
3. Dashboard, **Telemetry** tab: clean values arriving on the IT side.
4. **Security events** tab: blocked function codes and the rejected value of 9999.
5. **Files** tab: compare `03_shift_bundle.zip`. Show the neutralised formulas, the removed executable and that `-15.2` is unchanged.
6. Show the password protected zip being blocked, and ask how their site handles one today.
7. Close with the limitations below and ask which file types cross their boundary.

All sample files are harmless imitations generated by `sim/samples.py`.

## Tests

**Windows**

```powershell
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python -m pytest
```

**macOS or Linux**

```bash
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest
```

## Known limitations

- **No hardware one way enforcement.** Only hardware can enforce one way traffic.
- **A single computer does not isolate the zones.** `run_local.py` runs every service as one user on one machine. Separate folders show the intended boundary. They do not enforce it.
- **Docker networks are two way.** Each zone has its own volume, but the guard container shares the `link` network with the OT connector and can reach its Modbus gate port.
- **The dashboard reads every zone.** It exists for the demo. A real deployment would not have one screen with access to both sides.
- **The portal reads every zone and acts on the OT side.** It has no sign in. It lists original archives in its own process to show them, outside the isolated parser.
- **No sender authentication on the link.** Anything that can reach the receiver port can inject data. It still has to pass policy.
- **Loss is not recoverable.** There is no acknowledgement. Partly received objects are discarded and logged. An object lost entirely leaves no trace on the IT side.
- **Process isolation is not a sandbox.** The parser runs as the same user. The memory limit applies on Linux only.
- **No antivirus or malware scanning.**
- **No schema check on CSV or JSON file content.** JSON string values are not formula neutralised.
- **PDF output loses** selectable text, links and forms.
- **Large, highly repetitive logs** (over 1 MB and over 100:1) are rejected as possible zip bombs.
- **Approved binaries are trusted completely.**
- **Receipts are not signed.** No retention or cleanup for originals, quarantine or logs.
- **OPC UA demo runs without security.** Use signed and encrypted sessions with certificates for anything real.

## Changes from v1

- Real Modbus TCP and OPC UA connections replace Python dictionaries.
- Negative numbers are no longer altered by the CSV formula filter.
- Password protected zips are blocked and logged instead of crashing the engine.
- Compression checks no longer reject small repetitive logs.
- Receipts are stored outside the archive, so a file inside it cannot pose as one.
- The OT side and the IT side guard have separate storage and separate audit logs.

## Licence

Licensed under the [Apache License 2.0](LICENSE). Third party dependencies keep their own licences.
