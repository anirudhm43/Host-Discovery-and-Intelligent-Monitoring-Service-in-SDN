
-----

# Host Discovery and Intelligent Monitoring Service in SDN

> **Course Project** — SDN Mininet-based Simulation (Orange Problem)  
> **Environment:** Python 3.8 (`ryu_env38`) | **Controller:** Ryu (OpenFlow 1.3) | **Topology:** Mininet

-----

## Table of Contents

1.  [Problem Statement](https://www.google.com/search?q=%231-problem-statement)
2.  [Design Choices & Justification](https://www.google.com/search?q=%232-design-choices--justification)
3.  [Architecture Overview](https://www.google.com/search?q=%233-architecture-overview)
4.  [Setup & Installation (UPDATED)](https://www.google.com/search?q=%234-setup--installation-updated)
5.  [Execution Steps (FULLY UPDATED)](https://www.google.com/search?q=%235-execution-steps-fully-updated)
6.  [Expected Output](https://www.google.com/search?q=%236-expected-output)
7.  [Test Scenarios](https://www.google.com/search?q=%237-test-scenarios)
8.  [Engineering Depth — Versioned Development](https://www.google.com/search?q=%238-engineering-depth--versioned-development)
9.  [Performance Analysis](https://www.google.com/search?q=%239-performance-analysis)
10. [Failure Scenarios & Fixes](https://www.google.com/search?q=%2310-failure-scenarios--fixes)
11. [REST API Reference](https://www.google.com/search?q=%2311-rest-api-reference)
12. [Evaluation Criteria Report](https://www.google.com/search?q=%2312-evaluation-criteria-report)
13. [References](https://www.google.com/search?q=%2313-references)

-----

## 1\. Problem Statement

Traditional networks require manual configuration of each switch. SDN separates the **control plane** (controller) from the **data plane** (switches), enabling programmatic network management.

**Objective:** Build a Ryu SDN controller that:

  - Automatically **discovers hosts** (MAC, IP, switch, port) using `packet_in` events.
  - Maintains a **dynamic host database** with live status.
  - Detects **host mobility** (MAC moving between ports/switches).
  - **Classifies** hosts as `ACTIVE / IDLE / SUSPICIOUS`.
  - Installs **efficient OpenFlow rules** (match on `eth_dst` only).
  - Exposes a **REST API** for live monitoring.
  - Scales from 10 to 100+ hosts without degradation.

-----

## 2\. Design Choices & Justification

### Why MAC as Primary Key?

MAC addresses are **globally unique**. Using MAC as the dictionary key gives **O(1) average lookup**, which is critical when scaling to 100+ hosts.

### Why `eth_dst`-Only Match?

| Match Fields | Flow Entries | Reason |
|---|---|---|
| `in_port + eth_dst` (V1) | O(H × P) = up to $n^2$ | Every port × every destination |
| `eth_dst` only (V2/V3) | O(H) | One entry per destination MAC |

### Why ARP Proxy? (V3)

ARP requests are broadcast. By answering ARP requests from the controller's host database, V3 eliminates flooding entirely, resulting in a **100x reduction** in ARP-related traffic at scale.

-----

## 3\. Architecture Overview

```
┌─────────────────────────────────────────────────────┐
│                  Ryu Controller                      │
│                                                      │
│  packet_in ──► Host Discovery ──► host_db            │
│                    │                  │              │
│                    ▼                  ▼              │
│             Mobility Detect    Classifier            │
│                    │         ACTIVE/IDLE/SUSPICIOUS  │
│                    ▼                  │              │
│            Flow Installation         ▼              │
│          (eth_dst match only)   REST API             │
│                                /hosts /stats         │
└─────────────────────────────────────────────────────┘
         │  OpenFlow 1.3 (port 6653)
         ▼
┌────────────────────────────────┐
│     Mininet OVS Switches       │
│   s1 ─── s2 ─── s3 ...        │
│   │       │       │            │
│ h1..h10  h11..h25 h26..h50    │
└────────────────────────────────┘
```

-----

## 4\. Setup & Installation (UPDATED)

Follow these steps to ensure a clean environment using **Python 3.8**, which is required for Ryu stability.

```bash
# 1. Install system dependencies
sudo apt update
sudo apt install -y python3 python3-pip mininet openvswitch-switch

# 2. Install Python 3.8 (using deadsnakes PPA)
sudo apt install -y software-properties-common
sudo add-apt-repository ppa:deadsnakes/ppa -y
sudo apt update
sudo apt install -y python3.8 python3.8-venv

# 3. Create and activate virtual environment
cd ~/SDN
python3.8 -m venv ryu_env38
source ryu_env38/bin/activate

# 4. Fix Ryu dependency issues
pip install setuptools==57.5.0
pip install wheel

# 5. Install Ryu WITHOUT build isolation
pip install ryu --no-build-isolation

# 6. Install compatible dependencies
pip install eventlet==0.30.2 dnspython==1.16.0 webob

# 7. Verify
which ryu-manager
python --version  # Should be 3.8.x
```

-----

## 5\. Execution Steps (FULLY UPDATED)

### 🟢 MODE 1: NORMAL DEMO (Recommended for Evaluation)

**Step 0: Activate Environment**

```bash
cd ~/SDN
source ryu_env38/bin/activate
```

**Step 1: Start Controller (Terminal 1)**

```bash
export EVENTLET_NO_GREENDNS=yes
~/SDN/ryu_env38/bin/ryu-manager controller_v3.py
```

  * **Expected:** "Host Discovery V3 — PRODUCTION controller started" and REST API running on port 8080.

  ![Screenshot 1](image1.png)


**Step 2: Start Topology (Terminal 2)**

```bash
cd ~/SDN
sudo python3 topology.py --topo small
```

  * **Expected:** 10 hosts created, 1 switch (s1), Mininet CLI opens.
  **T2**
  ![Screenshot 2](image2.png)

  **T1**
  ![Screenshot 3](image3.png)

**Step 3: Connectivity & Traffic**

```bash
mininet> pingall
mininet> iperf h1 h2
```
**Pingall**
**T2**
![Screenshot 4](image4.png)

**T1**
![Screenshot 5](image5.png)

**iperf**
![Screenshot 6](image6.png)



**Step 4: Query Monitoring Data (Terminal 3)**

```bash
# View discovered hosts
curl http://127.0.0.1:8080/hosts
```
![Screenshot 7](image7.png)

```bash
# View global performance stats
curl http://127.0.0.1:8080/stats
```
![Screenshot 8](image8.png)

**Step 7: Flow Table Size**
```bash
sudo ovs-ofctl dump-flows s1 
```
![Screenshot 9](image9.png)


-----


### 🔴 MODE 2: HARDCORE TESTING (For Bonus Marks)

**Step 1: Run Large Topology**

```bash
sudo python3 topology.py --topo large --stress
```

**Step 2: Heavy Load Generation**

```bash
mininet> pingall
mininet> iperf h1 h50
mininet> iperf h20 h70
```

**Step 3: Multi-switch Flow Verification (Terminal 4)**

```bash
for s in s1 s2 s3 s4 s5; do
  echo "===== $s ====="
  sudo ovs-ofctl dump-flows $s
done
```

-----

## 6\. Expected Output

### Controller Startup

```text
[V3] INFO  Host Discovery V3 — PRODUCTION controller started
[V3] INFO  ARP_PROXY=True  FLOW_IDLE=20s  FLOW_HARD=60s
[V3] INFO  REST API:  GET /hosts  /stats  /flows
[V3] INFO  Switch s1 connected
```

### Classification (Monitor Log)

```text
[V3] INFO  MONITOR  hosts=10  ACT=9  IDLE=0  SUSP=1  pkt_in=1240
```

-----

## 7\. Performance Analysis

| Metric | V1 (Baseline) | V3 (Production) |
|---|---|---|
| Avg Detection Time | \~5.0 s | \~3.0 s |
| Ping Latency (subsequent) | \~1 ms | \~0.4 ms |
| Flow Entries (100 hosts) | \~400+ | \~100 |
| ARP Flood Events | Many | **None (Proxy)** |

-----

## 8\. Failure Scenarios & Fixes

1.  **Controller Overload:** Fixed in V3 using **ARP Proxying** to prevent broadcast storms.
2.  **Flow Table Explosion:** Fixed by using **eth\_dst-only** matching, reducing entries from $O(n^2)$ to $O(n)$.
3.  **Host Churn:** Handled by `EventOFPFlowRemoved` and mobility detection to update MAC mappings instantly.

-----

## 9\. Quick Troubleshooting

If the controller fails to start or ports are blocked:

```bash
sudo mn -c              # Clean Mininet
sudo fuser -k 6653/tcp  # Kill stuck controller
sudo fuser -k 8080/tcp  # Kill stuck REST API
```

-----

## 10\. Key Viva Talking Points 🧠

  - "The controller dynamically discovers hosts using **packet\_in** events."
  - "Flow rules match only **destination MAC** to ensure $O(n)$ scalability."
  - "Monitoring continuously classifies hosts as **ACTIVE, IDLE, or SUSPICIOUS**."
  - "Packet\_in overhead is reduced after flow installation; the system scales to 100 hosts while maintaining performance."

-----

## References

1.  OpenFlow Switch Specification v1.3.
2.  Ryu SDN Framework Documentation.
3.  Mininet Walkthrough & Custom Topologies.