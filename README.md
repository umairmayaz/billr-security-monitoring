# Billr Security Monitoring

Login monitoring and brute-force detection for Billr, my B2B invoicing app
(React, Express, PostgreSQL), using Splunk.
All testing was on a local copy with a test account.

![Dashboard](screenshots/11-dashboard.png)

## How it works

Express writes JSON events to `security.log`, Splunk monitors the file,
and a scheduled alert checks it every minute.

| Event | Meaning |
|---|---|
| `login_success` | Correct credentials |
| `login_failed` | Wrong password or unknown email |
| `login_blocked` | Stopped by the rate limiter |
| `login_error` | Server error |

Passwords and tokens are never logged.

## 1. Attack

A PowerShell loop sent 10 wrong passwords to one account. All 10 returned `401`.
Login had no rate limiting: the package was installed but never used.

![Attack before the fix](screenshots/01-attack-before-fix.png)

The events reached Splunk:

![Logs in Splunk](screenshots/02-logs-in-splunk.png)

## 2. Detection

My first rule counted 5 or more failures in fixed one-minute buckets:

```
index=billr event=login_failed
| bin _time span=1m
| stats count by _time, ip, email
| where count >= 5
```

![Alert settings](screenshots/03-alert-settings.png)
![Alert triggered](screenshots/04-alert-triggered.png)

## 3. A blind spot in my rule

The alert fired, but showed only 6 of the 10 attempts.

![Old rule shows 6](screenshots/05-old-rule-shows-6.png)

The attack had crossed a minute boundary (4 + 6).
A slightly different split could have avoided detection.

![Attack split across minutes](screenshots/06-attack-split-across-minutes.png)

I changed the rule to use a sliding window, which counted all 10:

```
index=billr event=login_failed
| sort 0 _time
| streamstats time_window=1m count by ip, email
| where count >= 5
| stats max(count) as failures, latest(_time) as last_seen by ip, email
| convert ctime(last_seen)
```

![Sliding window shows 10](screenshots/07-sliding-window-shows-10.png)

## 4. Fix

I added a limit of 5 failed logins per 15 minutes per IP and email.
Successful logins don't count.

![Rate limiter](screenshots/08-rate-limiter.png)

| | `401` | `429` |
|---|---|---|
| Before | 10 | 0 |
| After | 5 | 5 |

![Attack after the fix](screenshots/09-attack-after-fix.png)
![Blocked events in Splunk](screenshots/10-blocked-events-in-splunk.png)

## Limitations

- One password tried across many accounts isn't detected
- An attacker using many IP addresses gets more guesses
- Tested locally only
