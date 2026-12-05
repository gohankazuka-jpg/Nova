# This file is part of NeuraSelf-UwU.
# Copyright (c) 2025-Present Routo
#
# NeuraSelf-UwU is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# You should have received a copy of the GNU General Public License
# along with NeuraSelf-UwU. If not, see <https://www.gnu.org/licenses/>.


"""
Author: Routo
NeuraSelf-UwU - https://github.com/routo-loop/neura-self
"""

import sys
import os

if sys.stdout.encoding != 'utf-8':
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass
import subprocess
import asyncio
import random
import json
import threading
import time
from rich.console import Console
from rich.align import Align

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from neura_engines.setup_engine import NeuraSetupEngine
from core.bot import NeuraBot
from dashboard.app import app as flask_app
import core.state as state
from utils import proxy_manager

console = Console()
engine = NeuraSetupEngine()

if not engine.environment_healthy():
    console.print("[yellow]Environment not healthy – running setup...[/yellow]")
    if not engine.run_full_setup(force_bootstrap=True):
        console.print("[red]Setup failed. Please run 'python neura_setup.py' manually.[/red]")
        sys.exit(1)
    console.print("[green]Setup complete. Restarting...[/green]")
    os.execv(sys.executable, [sys.executable] + sys.argv)

def show_banner():
    from neuraself_ascii import neura_ascii
    neura_ascii.show_banner('main')

def detect_platform():
    if "TERMUX_VERSION" in os.environ or "com.termux" in os.environ.get("PREFIX", ""):
        platform = "Mobile (Termux)"
        is_termux = True
    elif sys.platform.startswith("linux"):
        platform = "Linux (Server/Desktop)"
        is_termux = False
    elif sys.platform == "darwin":
        platform = "MacOS"
        is_termux = False
    elif os.name == "nt":
        platform = "PC (Windows)"
        is_termux = False
    else:
        platform = f"Unknown ({sys.platform})"
        is_termux = False
    console.print(f"[bold green]Detected Platform: {platform}[/bold green]")
    return is_termux

def run_dashboard():
    flask_app.run(host='0.0.0.0', port=8000, debug=False, use_reloader=False)

def load_enabled_accounts():
    """Read config/accounts.json fresh every call (the dashboard rewrites it while we run)."""
    acc_path = os.path.join(state.CONFIG_DIR, 'accounts.json')
    try:
        with open(acc_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, ValueError):
        return []
    if isinstance(data, dict):
        data = data.get('accounts', [])
    if not isinstance(data, list):
        return []
    return [a for a in data if isinstance(a, dict) and a.get('enabled', True)]

def clean_channels(channels):
    valid = []
    for ch in channels or []:
        if ch and "YOUR_CHANNEL_ID_HERE" not in str(ch) and "PLACEHOLDER" not in str(ch):
            valid.append(ch)
    return valid

async def run_bot_guarded(bot, label):
    """Run one bot; a failure (bad token, network) is logged and removed from the live list
    instead of leaving a dead instance that the dashboard still lists."""
    try:
        await bot.run_bot()
    except asyncio.CancelledError:
        raise
    except BaseException as e:
        console.print(f"[bold red]Account {label} stopped: {e}[/bold red]")
    finally:
        if bot in state.bot_instances:
            state.bot_instances.remove(bot)

async def start_new_accounts(started_tokens, tasks):
    """Start every enabled account whose token is not running yet. Returns how many were started."""
    started = 0
    for acc in load_enabled_accounts():
        token = acc.get('token')
        if not token or "YOUR_TOKEN_HERE" in token or "PLACEHOLDER" in token:
            continue
        if token in started_tokens:
            continue
        label = acc.get('name', 'Unknown')
        try:
            proxy_url, proxy_auth, proxy_label = proxy_manager.resolve_account_proxy(acc)
            bot = NeuraBot(
                token=token,
                channels=clean_channels(acc.get('channels')),
                proxy_url=proxy_url,
                proxy_auth=proxy_auth,
                proxy_label=proxy_label,
            )
        except Exception as e:
            console.print(f"[bold red]Failed to initialize account {label}: {e}[/bold red]")
            continue
        if started:
            delay = random.uniform(2.5, 4.5)
            console.print(f"[dim]Waiting {delay:.1f}s for next account...[/dim]")
            await asyncio.sleep(delay)  # never time.sleep here: it freezes bots that are already connecting
        started_tokens.add(token)
        state.bot_instances.append(bot)
        tasks.append(asyncio.create_task(run_bot_guarded(bot, label)))
        started += 1
        console.print(f"[green]Starting account {label}[/green]")
    return started

async def main():
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    show_banner()
    detect_platform()
    state.load_account_stats()
    console.print(f"[cyan]Config Directory:[/cyan] {state.CONFIG_DIR}")
    console.print(f"[cyan]Accounts File:[/cyan] {os.path.join(state.CONFIG_DIR, 'accounts.json')}\n")

    import utils.history_tracker as ht
    ht.start_session()

    # Dashboard first: accounts are added there, so it must be up even when there are none yet.
    dashboard_thread = threading.Thread(target=run_dashboard, daemon=True)
    dashboard_thread.start()
    console.print("[bold cyan]Dashboard running on port 8000[/bold cyan]")

    started_tokens = set()
    tasks = []
    count = await start_new_accounts(started_tokens, tasks)
    if count:
        console.print(f"[bold green]{count} account(s) connecting in background...[/bold green]")
    else:
        console.print("[bold yellow]No enabled accounts yet. Add one in the dashboard, it will start automatically.[/bold yellow]")

    # Pick up accounts that are added or enabled from the dashboard while running.
    while True:
        await asyncio.sleep(10)
        count = await start_new_accounts(started_tokens, tasks)
        if count:
            console.print(f"[bold green]{count} new account(s) started from dashboard.[/bold green]")

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        try:
            import utils.history_tracker as ht
            ht.end_session()
            state.save_account_stats()
            console.print("\n[bold yellow][!] Systems shut down. History saved.[/bold yellow]")
        except Exception:
            pass