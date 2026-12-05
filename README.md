# vpn-list

VPN policy lists for GL.iNet routers. Paste the raw URL into **VPN → Policy → Target Domain or IP**.

| List | Traffic policy |
| --- | --- |
| [`list.txt`](https://raw.githubusercontent.com/hjamzat/vpn-list/main/list.txt) | Only listed destinations use the VPN. |
| [`direct.txt`](https://raw.githubusercontent.com/hjamzat/vpn-list/main/direct.txt) | All traffic uses the VPN except listed destinations. |

Edit [`recipes/`](recipes/), not the generated lists. Domains include their subdomains; prefix an entry with `-` to exclude it. GitHub Actions rebuilds the lists after recipe changes and daily at 04:00 UTC. To build locally, run `python3 build.py`.
