# SentinelLite

A small security operations tool. It reads login logs, finds attacks, saves them as alerts, and lets an analyst work through them in a dashboard or a terminal menu.

I started it as a simple failed login counter. That first version is in the early commits.

![SentinelLite dashboard showing five alerts, one of them a possible break-in](sentinellite-dashboard.png)

## What it detects

| Detection | How | MITRE ATT&CK |
| --- | --- | --- |
| Brute force | Many failures from one address in a short time | T1110.001 |
| Password spraying | A few guesses each on many accounts | T1110.003 |
| Possible break-in | A successful login from the attacking address, during the attack or soon after | |

An attack with a possible break-in is always Critical and is listed first.

## Try it

Requires Python 3.10 or later.

```sh
pip install -r requirements.txt
python main.py ssh_sample.log
streamlit run dashboard.py
```

```text
=== SentinelLite Security Monitor ===
23 login events, 21 failed, 1 other lines skipped, 2 attacks
[NEW] Critical: Brute force from 203.0.113.45, 12 failed attempts since 2026-12-20 02:00:00 (T1110.001 Password Guessing)
    BREAK-IN: a login from this address worked at 2026-12-20 02:00:52
[NEW] Medium: Password spraying from 198.51.100.23, 8 failed attempts since 2026-12-20 02:30:00 (T1110.003 Password Spraying)
```

Other options:

```sh
python main.py ssh_sample.log --watch                    # keep checking for new lines
python main.py ssh_sample.log --threshold 10 --window 2  # 10 failures in 2 minutes
python alert_manager.py                                  # terminal menu
```

The scanner and the menu need only the standard library. The dashboard needs Streamlit and pandas.

## How it works

```mermaid
flowchart LR
    A[Log file] --> B[log_parser.py]
    B --> C[detector.py]
    C --> D[(database.py)]
    D --> E[dashboard.py]
    D --> F[alert_manager.py]
```

1. **Parse.** Two formats are read: sshd lines with ISO 8601 timestamps, and `2026-10-31 14:01:00 FAILED 192.168.1.50 [username]`.
2. **Group.** Failures from one address belong to the same attack until it has been quiet for a full window. A second attack later in the day gets its own alert.
3. **Score.** Severity uses the busiest window: 5 failures is Medium, 10 is High, 20 is Critical.
4. **Save.** If an attack grows, its alert is updated. If an analyst closed the alert and the attack continues, it reopens.
5. **Respond.** Alerts move from Open to Investigating to Closed. Every change is kept in a history with an optional note.

## Problems in the first version

Testing the first version showed that it:

- stopped after the first attack from each address, so a small attempt in the morning hid a large one at night
- kept the first count forever, so an attack that grew from 6 to 40 attempts still showed as Medium
- ignored a successful login after the failures
- crashed on one malformed log line

Each of these now has a test.

## Security choices

- An attacker picks the username in an SSH log and can hide a fake address in it. The real address is read from the end of the line.
- Usernames are shown as plain text in the dashboard, and control characters are removed in the terminal.
- All values reach the database through SQL parameters.
- The dashboard has no login, so it only listens on `localhost`.

## Limitations

- An attack spread over many addresses is not joined into one alert.
- An attacker slower than the threshold is not detected.
- Many people behind one address can look like an attack, or a break-in.
- `--watch` reads the whole file again after each change, so it does not suit very large logs.
- sshd times are converted to UTC. Times in the simple format are used as written.

The sample logs are made up and use private or documentation addresses.

## Tests

```sh
python -m unittest discover -s tests -v
```
