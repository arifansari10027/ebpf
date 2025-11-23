# XDP TCP Port Dropper (eBPF)

This project implements an eBPF XDP program that drops all TCP packets destined for a specified port (default: **4040**).  
The port value is configurable dynamically from user space using a **BPF map** and a **Go loader program**.

---

## Features
- Drops TCP packets for a configurable port
- Runs at XDP hook (very early in packet path, before kernel networking stack)
- Dynamic port configuration without recompiling eBPF code
- Clean demo showing packet drop behavior via `nc`

---

## Architecture

| Layer | Function |
|-------|----------|
| XDP eBPF Program (C) | Inspect packet & drop based on TCP destination port |
| BPF Map | Stores port value |
| Go Loader | Loads eBPF program, attaches it to interface, updates port map |
| XDP Hook | Runs at NIC layer for high performance |

### Packet Lifecycle

NIC → XDP/eBPF → (Drop or Pass) → Network Stack → Application


---

## 📦 Build & Run

### 1. Compile eBPF Program
```bash
clang -O2 -target bpf -I/usr/include/x86_64-linux-gnu \
  -c xdp_drop_tcp.c -o xdp_drop_tcp.o
```

### 2. Build Go Loader 
```bash
go build -o dropper main.go
```

### 3. Run sudo 
```bash
./dropper -iface wlan0 -port 4040
```
---
## Expected output: 

XDP program attached to interface wlan0 

Dropping TCP packets to destination port: 4040 

Press Ctrl+C to exit

---

## Testing

### Start listener on remote/local machine 
```bash
nc -lnvp 4040
```

### Attempt to connect 
```bash 
nc -v <server-ip> 4040
```


| XDP state | Result                                       |
| --------- | -------------------------------------------- |
| Disabled  | Connect succeeds                             |
| Enabled   | Connection stalls / timeout (packet dropped) |

### Detach
```bash
Ctrl + C
```

