# Hunt queries — Wi-Fi AP-stack class (behaviour, not CVEs)

## 1. Deauth / disassoc storm against an AP (pre-auth DoS behaviour)
Elastic EQL (linux host integration, system/syslog dataset):
```
process where true and
any where message like~ "*deauth*" or message like~ "*disassoc*"
```
Then timeline by `source.ip`/MAC and count per minute. Alert if >25/min from a
single source or if ALL clients drop simultaneously.

Splunk:
```
index=linux_logs ("deauth" OR "disassociate" OR "IEEE 802.11: deauthenticated")
| timechart span=1m count by host
| where count > 25
```

## 2. EAPOL retransmit bursts (handshake abuse / forced-reauth churn)
```
index=linux_logs ("EAPOL-Key" OR "WPA: 4-Way Handshake" OR "SAE")
| stats count by host, src_mac
| where count > 20 and time_difference < 60s
```
(Adapt src_mac field extraction to your AP log format; wpa_supplicant logs
`IEEE 802.11: authenticated/authentication timed out` per event.)

## 3. AP reboot loops (crash→reboot from a driver fault)
```
index=linux_logs ("kernel BUG" OR "Oops" OR "Call Trace" OR "firmware crashed")
   (mt_wifi OR mt76 OR ath10k OR ath12k OR iwlwifi OR rtw88 OR brcmfmac OR wlcore)
| stats count by host
| where count >= 3
```
Also hunt `hostapd` service restarts: `systemd[1]: Started hostapd` more than
twice in 10 minutes on the same host.

## 4. Inventory question (answer before the next advisory)
On every Linux AP/gateway:
```
ls /sys/class/net/*/wireless 2>/dev/null        # wireless interfaces present?
cat /proc/modules | grep -E 'mt_wifi|mt76|ath|iwl|rtw|brcmf|^wl '
ps aux | grep -E 'hostapd|wpa_supplicant' | grep -v grep
```
`mt_wifi` present = vendor blob = treat as exposed until firmware is patched or
device is moved to OpenWrt+mt76. (Our check_exposure.py automates exactly this,
read-only.)

## 5. New-association storm right after a DoS window
Correlate #1 with `wpa_supplicant: associated`/hostapd `AP-ENABLED` +
`STA ... associated` spikes from many unknown MACs — post-bypass probing.