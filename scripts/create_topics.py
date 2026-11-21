"""Create the Kafka topics explicitly (alternative to the kafka-init compose service)."""
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from bounty_radar.db.kafka import create_topics  # noqa: E402
from bounty_radar.util import windows_event_loop_policy  # noqa: E402

if __name__ == "__main__":
    windows_event_loop_policy()
    created = asyncio.run(create_topics())
    print("created:", created or "nothing (all topics exist)")
