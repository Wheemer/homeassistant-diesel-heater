# Testing Release between polls from this fork

This fork's `main` contains upstream v2.1.5.3 plus PR #202, including the
failed-poll cleanup fix and the AA66 notification cleanup correction. The build is labelled `2.1.5.3+pr202.2`.

The matching BLE dependency installs automatically from an immutable commit
archive in this fork, verified with SHA256. Its version is `0.3.17.dev2021`,
so it is distinguishable from the forthcoming upstream 0.3.17 release. No
manual pip command or unpublished PyPI package is required.

## Install and enable

Use this repository's `main` branch through your custom-integration installer,
or download its source ZIP and copy `custom_components/diesel_heater` into your
Home Assistant configuration's `custom_components` directory. Keep your existing
heater configuration. Restart Home Assistant after updating the files.

Open **Settings → Devices & services → Diesel Heater → Configure → Connection
settings** and choose **Release between polls** under **Bluetooth connection
policy**. Persistent remains the default.

## Hcalory MVP2 / TB-MAX V1

Nigel James (@njames2000-sketch) reported a held-connection failure on his
Hcalory TB-MAX V1/MVP2 via an ESPHome proxy: after 10–15 minutes the heater
remained unavailable until Home Assistant restarted. His separate fork ran
successfully through several days of use with poll-then-disconnect enabled,
including recovery after a proxy Wi-Fi interruption (upstream #225/#226).
That report supports testing the shared policy here; it is not yet a hardware
confirmation of this exact build. Credit to Nigel for the report and explicit
failed-poll cleanup finding, and wlatic for the original release-policy work.

With Release between polls enabled, completed transactions release the link;
controls reconnect and obtain fresh status first. Healthy burn-off keeps its
connection and normal monitoring. Failed burn-off polling releases the failed
session without cancelling the cycle, and cooldown keeps its normal cadence.

Close the phone app while testing, since the controller accepts only one BLE
connection. Report whether status, controls and reconnects work on your heater.

The upstream PRs and their BLE 0.3.17 publication safeguard are unchanged.
