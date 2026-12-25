# IoT Messaging/Discovery Command Arsenal — `godmode-iot-protocols`

Exhaustive, copy-paste command set for authorized IoT messaging/discovery testing. Pick by protocol; every block notes what it proves. `SKILL.md` carries the curated subset and methodology. Test only brokers/devices/backends you own or are authorized to assess — subscribing to `#` on a shared broker pulls everyone's data; scope it and prefer a test topic. Never generate amplification traffic toward third parties. Actuator writes only on reversible test devices you control.

---

## 1. Discovery

```bash
# Port sweep the usual IoT message/discovery ports (TCP + UDP)
nmap -sSU -p T:1883,8883,5672,T:5683,U:5683,U:5353,U:1900,T:554,T:8554 --open <target-or-cidr>
# Passive LAN capture surfaces mDNS/SSDP chatter and cleartext MQTT/CoAP
tshark -i wlan0 -Y 'mqtt||coap||mdns||ssdp||http||rtsp' -T fields -e ip.src -e _ws.col.Info
# Cleartext (1883/5683) vs TLS/DTLS (8883/5684) is itself a transport finding (CWE-319).
```

## 2. MQTT

```bash
# --- Anonymous connect + enumerate (if this returns data, auth is OFF = CWE-306) ---
mosquitto_sub -h <broker> -p 1883 -t '#' -v              # ALL topics, verbose (topic + payload)
mosquitto_sub -h <broker> -p 1883 -t '$SYS/#' -v         # broker stats: version, clients, uptime, bytes
mosquitto_sub -h <broker> -p 8883 --cafile ca.crt -t '#' -v   # TLS listener

# --- ACL / authorization (authenticated != authorized) ---
mosquitto_sub -h <broker> -u test -P test -t 'other-tenant/#' -v     # cross-tenant read?
mosquitto_pub -h <broker> -t 'devices/light1/set' -m '{"on":true}'   # write to control topic (test dev only)

# --- Retained + Last Will (hold last state/creds/config) ---
mosquitto_sub -h <broker> -t '#' -v | grep -i 'retain\|user\|pass\|token'   # retained shown on connect
mosquitto_sub -h <broker> -t '#' -v --retained-only                          # only retained

# --- Broker version -> CVE (read it; don't assume) ---
mosquitto_sub -h <broker> -t '$SYS/broker/version' -v
mosquitto_sub -h <broker> -t '$SYS/broker/clients/connected' -v
# GUI: MQTT Explorer / MQTTX give a live topic tree (fast mapping of an unfamiliar broker).
# MQTT 5 enhanced auth / properties: confirm the broker enforces per-client topic ACLs, not just CONNECT.
```

## 3. CoAP (REST-like over UDP, RFC 7252)

```bash
coap-client -m get coap://<target>/.well-known/core          # resource "sitemap"
coap-client -m get coap://<target>/sensors/temp              # unauth GET
coap-client -m put coap://<target>/actuators/relay -e '0'    # PUT changes state (authorized test only)
coap-client -m post coap://<target>/cfg -e '{"k":"v"}'
# DTLS posture (plain coap:// 5683 = cleartext/spoofable; coaps:// 5684 = DTLS)
coap-client -m get coaps://<target>/.well-known/core         # confirm DTLS offered/required
# Python alternative
aiocoap-client coap://<target>/.well-known/core
# Amplification exposure (report, DO NOT weaponize): an internet-exposed CoAP server with a
# large resource vs small request is a reflection/DDoS risk (Trend Micro ~up to 32x).
```

## 4. mDNS / DNS-SD (LAN discovery, zero-auth)

```bash
avahi-browse -art                                   # all service types, resolve (Linux)
dns-sd -B _services._dns-sd._udp                    # enumerate service types (macOS)
nmap -sU -p 5353 --script dns-service-discovery <target>
# Common service types: _http._tcp _ipp._tcp _googlecast._tcp _hap._tcp(HomeKit) _airplay._tcp _ssh._tcp
# Exposure IS the finding: device names, models, IPs, often hostnames/usernames (privacy leak).
```

## 5. SSDP / UPnP

```bash
# Discover via SSDP multicast M-SEARCH, then pull descriptions
nmap -sU -p 1900 --script upnp-info <target>
# manual M-SEARCH:
python3 - <<'PY'
import socket
m=('M-SEARCH * HTTP/1.1\r\nHOST:239.255.255.250:1900\r\nMAN:"ssdp:discover"\r\nMX:2\r\nST:ssdp:all\r\n\r\n')
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3); s.sendto(m.encode(),('239.255.255.250',1900))
try:
  while True: print(s.recvfrom(65507)[0].decode(errors='replace'))   # read LOCATION headers
except socket.timeout: pass
PY
curl -s http://<device>:<port>/rootDesc.xml         # device + service list + controlURLs
curl -s http://<device>:<port>/<service>.xml        # SCPD: actions + arguments
# Read-only SOAP action (authorized) — prove exposure without changing state:
curl -s -X POST http://<device>/ctl/IPConn \
  -H 'SOAPAction: "urn:schemas-upnp-org:service:WANIPConnection:1#GetExternalIPAddress"' \
  -H 'Content-Type: text/xml' \
  --data '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetExternalIPAddress xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"/></s:Body></s:Envelope>'
# IGD AddPortMapping (opens inbound forwards) = pivot risk (CWE-284) — demonstrate exposure, don't
# add mappings on production. WAN-exposed UPnP (CallStranger-class SUBSCRIBE, SSDP reflection) = report.
```

## 6. Zigbee / BLE-to-cloud bridges, RTSP (adjacent surfaces)

```bash
# BLE: enumerate a device-to-cloud bridge's GATT (own device)
bluetoothctl              # scan on; then: menu gatt; list-attributes
gatttool -b <MAC> --characteristics
# Zigbee (needs a radio, e.g. CC2531/zigbee2mqtt): sniff joins, test weak install codes / open-network pairing.
# RTSP cameras (often behind the same app): enumerate streams
nmap -p 554 --script rtsp-url-brute <target>
ffprobe rtsp://<cam>:554/<path>          # default-cred / no-auth stream exposure
```

## 7. IoT cloud / REST backend (often the richest surface)

```bash
# Device-to-cloud APIs (recovered from firmware/traffic) = normal web/API target:
#   - IDOR across device IDs (swap deviceId in requests)
#   - device-claim/ownership flow abuse (claim a device you don't own?)
#   - SSRF via device-registration callbacks (godmode-ssrf)
#   - weak per-object authorization
curl -s https://api.<vendor>.com/v1/devices/<other-device-id> -H "Authorization: Bearer <your-token>"
# The 2024 backend study: most leaks were backend misconfig, not protocol bugs — focus here.
```
