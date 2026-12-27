
import time
import sqlite3
from datetime import datetime, timezone
from correlator import main

CHECK_INTERVAL = 30

print("Automatic Correlation Engine Started")
print("Checking alerts every 30 seconds")

try:
    while True:
        print("\nCorrelation check:",
              datetime.now(timezone.utc).isoformat())

        try:
            main()

        except sqlite3.Error as error:
            print("Database error:", error)

        time.sleep(CHECK_INTERVAL)

except KeyboardInterrupt:
    print("\nAutomatic correlation stopped.")
