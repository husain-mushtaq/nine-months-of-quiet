# Commands and Queries

Every command and query used in the investigation, exactly as run.

## Lab setup (Kali)

### Zui

```bash
wget https://github.com/superdb/zui/releases/download/v1.18.0/zui_1.18.0_amd64.deb
```

```bash
sudo apt install ./zui_1.18.0_amd64.deb
```

### NetworkMiner

```bash
sudo apt install mono-devel libgtk2.0-common
```

```bash
curl -o /tmp/nm.zip "https://www.netresec.com/?download=NetworkMiner"
```

```bash
sudo unzip /tmp/nm.zip -d /opt/
```

```bash
sudo chmod +x /opt/NetworkMiner_*/NetworkMiner.exe
```

```bash
mono /opt/NetworkMiner_*/NetworkMiner.exe --noupdatecheck
```

### nfdump و Wireshark

```bash
sudo apt install nfdump
```

### نقل الدليل من ويندوز إلى Kali

```bash
sudo mkdir -p /mnt/hgfs
```

```bash
sudo vmhgfs-fuse .host:/ /mnt/hgfs -o allow_other
```

```bash
cp "/mnt/hgfs/nuclie template/traffic_analysis-gld.pcap" ~/Desktop/
```

## Investigation

### inventory

```
count() by _path | sort -r count
```

### alerts

```
event_type=="alert" | count() by alert.signature, alert.severity | sort -r count
```

### alert-order

```
event_type=="alert" | cut ts, src_ip, src_port, dest_ip, dest_port, alert.signature, alert.severity | sort ts
```

### victim

```
_path=="dhcp" | cut ts, client_addr, host_name, mac
```

### user

```
_path=="kerberos" | cut ts, id.orig_h, client, service
```

### names

```
_path=="dns" id.orig_h==10.1.17.215 | count() by query | sort -r count
```

### lure

```
_path=="dns" (query=="authenticatoor.org" or query=="google-authenticator.burleson-appliance.net" or query=="appointedtimeagriculture.com" or query=="master16.teamviewer.com") | cut ts, query, answers | sort ts
```

### beacon

```
_path=="http" id.resp_h==5.252.153.241 | count() by method, uri, user_agent | sort -r count
```

### answers

```
_path=="http" id.resp_h==5.252.153.241 uri=="/1517096937" | count() by status_code, response_body_len | sort -r count
```

### arrivals

```
_path=="http" id.resp_h==5.252.153.241 uri!="/1517096937" | cut ts, uri, status_code, resp_mime_types, response_body_len | sort ts
```

### long

```
_path=="conn" id.orig_h==10.1.17.215 | sort -r duration | cut ts, dst:=id.resp_h, port:=id.resp_p, service, duration, orig_bytes, resp_bytes | head 10
```

### subnet

```
_path=="conn" cidr_match(45.125.66.0/24, id.resp_h) | count() by dst:=id.resp_h, port:=id.resp_p | sort -r count
```

### tls

```
_path=="ssl" id.resp_h==45.125.66.32 | cut ts, server_name, version, cipher, curve | sort ts
```

### hash

```
find . -path "*5.252.153.241*" -type f ! -name "1517096937*" -exec sha256sum {} \;
```

### decode

```
D=~/.local/share/NetworkMiner/AssembledFiles/5.252.153.241/TCP-80/api/file/get-file
python3 -I ~/Desktop/s17/deob.py "$D/29842.ps1.octet-stream" > ~/Desktop/s17/29842_decoded.txt
```

### diff

```
diff ~/Desktop/s17/29842_decoded.txt ~/Desktop/s17/pas_decoded.txt && echo "IDENTICAL"
```

### to-flows

```
TZ=UTC nfpcapd -r ~/Desktop/traffic_analysis-gld.pcap -w ~/Desktop/s17/flows -t 600
```

### biggest

```
TZ=UTC nfdump -R ~/Desktop/s17/flows -s ip/bytes -n 10
```

### largest

```
TZ=UTC nfdump -R ~/Desktop/s17/flows -s record/bytes -n 10
```

### outbound

```
TZ=UTC nfdump -R ~/Desktop/s17/flows 'src ip 10.1.17.215 and (dst net 45.125.66.0/24 or dst ip 5.252.153.241 or dst ip 82.221.136.26)' -s dstip/bytes -n 5
```

### frame-8000

```
ip.src == 5.252.153.241 && http.response.code == 200 && http.content_length == 2761
```

### frame-13677

```
http.request.uri contains "startup"
```

