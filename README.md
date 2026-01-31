# Cisco EWC Device Tracker (Legacy) for Home Assistant

This is a Home Assistant **legacy `device_tracker` platform** that polls a Cisco Embedded Wireless Controller (EWC on Catalyst AP) via **SSH CLI** and reports connected wireless clients as `device_tracker` entities.

It can optionally pull a friendly device name via:
- `show device classifier mac-address <mac> detail`

and cache that name to reduce repeated lookups.

## Features
- Polls wireless clients with: `show wireless client summary detail`
- Approximate feature parity with Mobility Express legacy
- IPV6 support: IPV6 clients, APs and WLC management addresses
- Marks devices home/not_home based on client state (e.g. `Run`)
- Stores friendly names in `.storage` (cached; refreshed after an aging period)

## Requirements
- Home Assistant with custom components enabled
- SSH access to the EWC, tested against C9800-AP Software (C9800-AP-K9_IOSXE-UNIVERSALK9-M), Version 17.15.4d
- EWC user permitted to run:
  - `show wireless client summary detail`
  - `show device classifier mac-address xxxx.xxxx.xxxx detail` (optional)

## Installation
1. Copy this folder into your Home Assistant config:

   `custom_components/cisco_ios/`

   so you end up with:

   `/config/custom_components/cisco_ios/device_tracker.py`

2. Restart Home Assistant.

## Configuration (configuration.yaml)

```yaml
device_tracker:
  - platform: cisco_ios
    host: cisco-capwap-controller.example.com
    username: !secret login
    password: !secret ewc_password
    port: 22
    consider_home: 180
