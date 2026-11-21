# Start all Bounty Radar processes (pipeline + API). Ctrl+C stops everything.
Set-Location (Join-Path $PSScriptRoot "..")
& .\.venv\Scripts\python.exe scripts\run_all.py @args
