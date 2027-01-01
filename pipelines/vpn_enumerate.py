#!/usr/bin/env python3
"""VPN Exit Node Enumeration for NordVPN and ExpressVPN.

Faithful implementation of the script in the ipapi.is post "Systematically
detecting VPN Services" (Method 1 - VPN Exit Node Enumeration):

  - a paid plan from each VPN provider is used
  - for every region: connect, wait, query the public IP address, store
    [ip, timestamp] per region, disconnect
  - run periodically via cron; data is appended to a JSON state file
  - false positives are virtually impossible: each IP was observed as the
    actual exit address of the provider.

Example crontab from the blog:
  0 1,5,9,13,17,21 * * * /usr/bin/python3 /root/vpn/vpn_enumeration.py nordvpn
  0 0,4,8,12,16,20 * * * /usr/bin/python3 /root/vpn/vpn_enumeration.py expressvpn

On GitHub Actions runners the vendor CLIs are not installed and no VPN
subscription exists, so the workflow uses vpn_tor.py's provider-published
server lists instead; this script is the production enumerator to run on a
host that holds the subscriptions. Its JSON output can be imported with
`vpn_tor.py --import-json <file> --import-service NordVPN`.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time

API_IP_ECHO = os.environ.get("IP_ECHO_URL", "https://api.ipify.org?format=json")

NORDVPN_COUNTRIES = [
    "Albania", "Germany", "Netherlands", "Algeria", "Ghana", "New_Zealand", "Andorra", "Greece", "Nigeria",
    "Argentina", "Greenland", "North_Macedonia", "Armenia", "Guam", "Norway", "Australia", "Guatemala",
    "Pakistan", "Austria", "Honduras", "Panama", "Azerbaijan", "Hong_Kong", "Papua_New_Guinea", "Bahamas",
    "Hungary", "Paraguay", "Bangladesh", "Iceland", "Peru", "Belgium", "India", "Philippines", "Belize",
    "Indonesia", "Poland", "Bermuda", "Ireland", "Portugal", "Bhutan", "Isle_Of_Man", "Puerto_Rico",
    "Bolivia", "Israel", "Romania", "Bosnia_And_Herzegovina", "Italy", "Serbia", "Brazil", "Jamaica",
    "Singapore", "Brunei_Darussalam", "Japan", "Slovakia", "Bulgaria", "Jersey", "Slovenia", "Cambodia",
    "Kazakhstan", "South_Africa", "Canada", "Kenya", "South_Korea", "Cayman_Islands",
    "Lao_People'S_Democratic_Republic", "Spain", "Chile", "Latvia", "Sri_Lanka", "Colombia", "Lebanon",
    "Sweden", "Costa_Rica", "Liechtenstein", "Switzerland", "Croatia", "Lithuania", "Taiwan", "Cyprus",
    "Luxembourg", "Thailand", "Czech_Republic", "Malaysia", "Trinidad_And_Tobago", "Denmark", "Malta",
    "Turkey", "Dominican_Republic", "Mexico", "Ukraine", "Ecuador", "Moldova", "United_Arab_Emirates",
    "Egypt", "Monaco", "United_Kingdom", "El_Salvador", "Mongolia", "United_States", "Estonia", "Montenegro",
    "Uruguay", "Finland", "Morocco", "Uzbekistan", "France", "Myanmar", "Venezuela", "Georgia", "Nepal", "Vietnam",
]

EXPRESSVPN_SHORT = [
    "ausy", "aume", "auwo", "aubr", "aupe", "auad", "defr1", "denu", "defr3", "usny", "uswd", "usnj1", "usnj3",
    "usat", "usmi", "usmi2", "usda", "usch", "uslp", "usal", "tr", "nlam", "nlro", "nlth", "ukdo", "ukel",
    "uklo", "ukmi", "ch", "pl", "at", "cz", "esma", "frst", "frma", "frpa2", "itco", "itna", "hr", "dk", "se2", "se",
]

EXPRESSVPN_REGIONS = [
    "Argentina", "Bahamas", "Bermuda", "Bolivia", "Brazil", "Canada", "Canada - Montreal", "Canada - Toronto",
    "Canada - Toronto - 2", "Canada - Vancouver", "Cayman Islands", "Chile", "Colombia", "Costa Rica", "Cuba",
    "Dominican Republic", "Ecuador", "Guatemala", "Honduras", "Jamaica", "Mexico", "Panama", "Peru",
    "Puerto Rico", "Trinidad and Tobago", "United States", "USA - Albuquerque", "USA - Atlanta", "USA - Chicago",
    "USA - Dallas", "USA - Dallas - 2", "USA - Denver", "USA - Lincoln Park", "USA - Los Angeles - 1",
    "USA - Los Angeles - 2", "USA - Los Angeles - 3", "USA - Los Angeles - 5", "USA - Miami", "USA - Miami - 2",
    "USA - New Jersey - 1", "USA - New Jersey - 2", "USA - New Jersey - 3", "USA - New York", "USA - Phoenix",
    "USA - Salt Lake City", "USA - San Francisco", "USA - Santa Monica", "USA - Seattle", "USA - Tampa - 1",
    "USA - Washington DC", "Uruguay", "Venezuela", "Albania", "Andorra", "Armenia", "Austria", "Belarus",
    "Belgium", "Bosnia & Herzegovina", "Bulgaria", "Croatia", "Cyprus", "Czech Republic", "Denmark", "Estonia",
    "Finland", "France", "France - Alsace", "France - Marseille", "France - Paris - 1", "France - Paris - 2",
    "France - Strasbourg", "Georgia", "Germany", "Germany - Frankfurt - 1", "Germany - Frankfurt - 3", "Greece",
    "Hungary", "Iceland", "Ireland", "Isle of Man", "Italy", "Italy - Milan", "Jersey", "Latvia", "Liechtenstein",
    "Lithuania", "Luxembourg", "Malta", "Moldova", "Monaco", "Montenegro", "Netherlands", "Netherlands - Amsterdam",
    "Netherlands - Rotterdam", "Netherlands - The Hague", "Norway", "Poland", "Portugal", "Romania", "Serbia",
    "Slovakia", "Slovenia", "Spain", "Spain - Barcelona", "Spain - Barcelona - 2", "Spain - Madrid", "Sweden",
    "Switzerland", "Turkey", "Ukraine", "United Kingdom", "UK - Docklands", "UK - East London", "UK - London",
    "UK - Wembley", "Australia", "Australia - Adelaide", "Australia - Brisbane", "Australia - Melbourne",
    "Australia - Perth", "Australia - Sydney", "Australia - Sydney - 2", "Australia - Woolloomooloo",
    "Bangladesh", "Bhutan", "Brunei Darussalam", "Cambodia", "Guam", "Hong Kong", "India", "Indonesia", "Japan",
    "Japan - Shibuya", "Japan - Tokyo", "Japan - Tokyo - 2", "Japan - Yokohama", "Kazakhstan", "Laos", "Macau",
    "Malaysia", "Mongolia", "Myanmar", "Nepal", "New Zealand", "Pakistan", "Philippines", "Singapore",
    "South Korea", "Sri Lanka", "Taiwan", "Thailand", "Uzbekistan", "Vietnam", "Algeria", "Egypt", "Ghana",
    "Israel", "Kenya", "Lebanon", "Morocco", "South Africa",
]


def get_public_ip(api_key: str = "", tries: int = 5) -> str | None:
    import urllib.request
    from common import UA
    for _ in range(tries):
        try:
            if "ipify" in API_IP_ECHO:
                req = urllib.request.Request(API_IP_ECHO, headers={"User-Agent": UA})
                with urllib.request.urlopen(req, timeout=15) as r:
                    return json.loads(r.read())["ip"]
            url = "https://api.ipapi.is/"
            if api_key:
                url += f"?key={api_key}"
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=15) as r:
                return json.loads(r.read())["ip"]
        except Exception:  # noqa: BLE001
            time.sleep(4)
    return None


def main():
    if len(sys.argv) < 2:
        print("Usage: vpn_enumerate.py nordvpn|expressvpn [stopAfter]")
        sys.exit(2)
    which = sys.argv[1] if sys.argv[1] in ("nordvpn", "expressvpn") else "nordvpn"
    stop_after = int(sys.argv[2]) if len(sys.argv) > 2 else None
    api_key = os.environ.get("IPAPI_KEY", "")
    data_dir = os.environ.get("VPN_DATA_DIR", "/root/vpn/data")
    os.makedirs(data_dir, exist_ok=True)
    if which == "nordvpn":
        all_regions = NORDVPN_COUNTRIES
        binary = os.environ.get("NORDVPN_BIN", "/usr/bin/nordvpn")
        filename = os.path.join(data_dir, "nord.json")
        sleep_time = 7
    else:
        all_regions = EXPRESSVPN_REGIONS + EXPRESSVPN_SHORT
        binary = os.environ.get("EXPRESSVPN_BIN", "/usr/bin/expressvpn")
        filename = os.path.join(data_dir, "express.json")
        sleep_time = 2
    error_timeout = 61
    connection_failure_timeout = 91

    def log(msg):
        line = f"[{which}] - {time.asctime()} - {msg}"
        print(line, flush=True)
        with open(os.path.join(data_dir, f"{which}.log"), "a") as lf:
            lf.write(line + "\n")

    data = {}
    try:
        data = json.load(open(filename))
        log(f"Loaded {len(data)} results from {filename}")
    except Exception as err:  # noqa: BLE001
        log(f"Could not open {filename}, starting from scratch: {err}")

    num = 0
    for region in all_regions:
        try:
            cmd = f'{binary} connect "{region}"'
            log(cmd)
            attempt = subprocess.check_output(cmd, shell=True).decode("utf-8", "replace")
            if "The VPN connection has failed." in attempt:
                log("connection failed, waiting...")
                time.sleep(connection_failure_timeout)
                continue
            time.sleep(sleep_time)
            ip = get_public_ip(api_key)
            if ip is None:
                log(f"no internet connection on region {region}")
                os.system(f"{binary} disconnect")
                continue
            log(f"Harvested IP {ip} for region {region}")
            data.setdefault(region, []).append([ip, time.time()])
            os.system(f"{binary} disconnect")
            with open(filename, "w") as fd:
                json.dump(data, fd, indent=2, sort_keys=True)
            time.sleep(1)
            num += 1
            if stop_after is not None and num >= stop_after:
                os.system(f"{binary} disconnect")
                break
        except Exception as err:  # noqa: BLE001
            log(str(err))
            os.system(f"{binary} disconnect")
            time.sleep(error_timeout)


if __name__ == "__main__":
    main()
