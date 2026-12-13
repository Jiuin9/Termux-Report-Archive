#!/data/data/com.termux/files/usr/bin/sh
# OnePlus 5T (dumpling) Wi-Fi connected but no usable internet: read-only ADB diagnostic.
# Run on the OnePlus 9 Pro Termux host after wireless ADB pairing.
set +e
D="${1:-192.168.0.166:40798}"
A="adb -s $D"
echo "=== OnePlus 5T network diagnostic ==="
echo "HOST_TIME: $(date -Iseconds)"
echo "ADB_TARGET: $D"
echo
echo "[DEVICE]"
$A get-state
$A shell getprop ro.product.model
$A shell getprop ro.product.device
$A shell getprop ro.build.version.release
$A shell getprop ro.build.fingerprint
echo
echo "[WIFI SUMMARY]"
$A shell dumpsys wifi | grep -iE 'Wi-Fi is|mWifiInfo|SSID:|BSSID:|NetworkId:|Supplicant state|WifiInfo|IP address|RSSI|connected|Disconnected' | tail -n 100
echo
echo "[INTERFACES]"
$A shell ip -brief addr 2>&1
echo
echo "[ROUTES]"
$A shell ip route 2>&1
echo
echo "[DNS]"
$A shell getprop | grep -iE '\[net\.dns|\[.*dns.*\]'
$A shell settings get global private_dns_mode 2>&1
$A shell settings get global private_dns_specifier 2>&1
echo
echo "[CONNECTIVITY STATE]"
$A shell dumpsys connectivity 2>&1 | grep -iE 'Active default network|NetworkAgentInfo|WIFI|VALIDATED|INTERNET|CAPTIVE_PORTAL|LinkProperties|DnsAddresses|Routes:|PrivateDns|validation|NetworkMonitor' | tail -n 180
echo
echo "[IP REACHABILITY]"
$A shell ping -c 3 -W 3 1.1.1.1 2>&1
echo
echo "[DNS TEST]"
$A shell ping -c 3 -W 3 connectivitycheck.gstatic.com 2>&1
$A shell ping -c 3 -W 3 www.baidu.com 2>&1
echo
echo "[CAPTIVE PORTAL SETTINGS]"
for K in captive_portal_mode captive_portal_use_https captive_portal_http_url captive_portal_https_url captive_portal_fallback_url; do
  printf '%s=' "$K"
  $A shell settings get global "$K" 2>&1
done
echo
echo "[NETWORK SERVICES]"
$A shell service list 2>&1 | grep -iE 'connectivity|network|dns|wifi'
echo
echo "[RECENT NETWORK LOGS]"
$A logcat -d -t 2500 2>&1 | grep -iE 'NetworkMonitor|ConnectivityService|CaptivePortal|DnsResolver|NetworkStack|netd|wlan0|DHCP|UnknownHostException|validation failed|PROBE_' | tail -n 250
echo
echo "=== DIAGNOSTIC COMPLETE ==="
