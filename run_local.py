"""Start the whole demo on one machine (Windows, macOS or Linux). No Docker needed.

    python run_local.py            start the stack and play the scenario
    python run_local.py --ui       also start the dashboard on http://localhost:8501
    python run_local.py --portal   interactive demo on http://localhost:8502 (you click the attacks)
"""
import argparse
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ui", action="store_true", help="start the Streamlit dashboard")
    parser.add_argument("--portal", action="store_true", help="start the interactive demo and wait for clicks")
    parser.add_argument("--keep", action="store_true", help="keep data from the previous run")
    args = parser.parse_args()

    data = ROOT / "data"
    if data.exists() and not args.keep:
        shutil.rmtree(data)
    data.mkdir(exist_ok=True)
    env = dict(os.environ, GUARD_DATA=str(data), PYTHONUNBUFFERED="1",
               OPCUA_URL="opc.tcp://127.0.0.1:4840/demo/", POLL_SECONDS="2")
    log = open(data / "services.log", "w", encoding="utf-8")
    processes = []

    def start(*command):
        processes.append(subprocess.Popen([sys.executable, *command], cwd=ROOT, env=env,
                                          stdout=log, stderr=subprocess.STDOUT))

    try:
        for module in ("sim.mock_plc", "sim.mock_opcua", "sim.it_receiver"):
            start("-m", module)
        time.sleep(3)
        start("-m", "guard.rx")
        start("-m", "guard.tx")
        if args.ui:
            start("-m", "streamlit", "run", "dashboard/app.py", "--server.headless=true",
                  "--server.address=127.0.0.1", "--browser.gatherUsageStats=false")
        if args.portal:
            start("-m", "portal.server")
        time.sleep(4)
        if any(p.poll() is not None for p in processes):
            sys.exit("A service failed to start. See data/services.log (is a port already in use?)")
        if args.portal:  # the presenter drives the story from the browser
            print("\nOpen http://localhost:8502 and click the buttons.", flush=True)
        else:
            subprocess.run([sys.executable, "-m", "sim.scenarios"], cwd=ROOT,
                           env=dict(env, PLC_HOST="127.0.0.1"), check=True)
        print("\nServices are still running. Press Ctrl+C to stop.", flush=True)
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        for process in processes:
            process.terminate()
        log.close()


if __name__ == "__main__":
    main()
