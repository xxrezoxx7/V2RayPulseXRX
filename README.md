# V2RayPulseXRX

Automated public subscription-list collector and Xray connectivity checker.

## What the scheduled workflow does

The GitHub Actions workflow runs on a five-hour cron schedule (UTC) and can also be started manually from the **Actions** tab. It collects public Telegram channel posts, deduplicates configs, checks connectivity through Xray, updates the Green lists, and commits changed output files.

GitHub scheduled jobs can start late during busy periods. The cron expression `0 */5 * * *` runs at hours 00, 05, 10, 15 and 20 UTC; it is not an exact rolling five-hour timer.

## Public-repository warning

This repository is public. Every committed configuration in `data/` and the database may be read and copied by anyone. Do not publish configs or credentials unless you accept that exposure. Public subscription URLs are intentionally accessible without a GitHub login.

## Subscription files

- `data/all_configs.txt` — all collected configs
- `data/all_configs_green.txt` — configs that passed the latest completed health run
- `data/all_vless.txt`, `data/all_vmess.txt`, `data/all_trojan.txt`, `data/all_shadowsocks.txt`
- `data/green_vless.txt`, `data/green_vmess.txt`, `data/green_trojan.txt`, `data/green_shadowsocks.txt`

Raw links can be used as subscription URLs, for example:

`https://raw.githubusercontent.com/OWNER/REPOSITORY/main/data/all_configs_green.txt`

Replace `OWNER` and `REPOSITORY` with the actual GitHub owner and repository names.

## Manual run

Open **Actions** → **Update V2Ray subscriptions** → **Run workflow**.

The first run should be monitored in the Actions log. GitHub-hosted runner network access to Telegram and individual proxy servers is not guaranteed. The workflow currently uses four concurrent Xray tests as a conservative starting point; tune only after reviewing a complete run.
