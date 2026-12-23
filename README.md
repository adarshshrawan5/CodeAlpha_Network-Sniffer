# Basic Network Sniffer

## Project Description
The Basic Network Sniffer is a Python-based network monitoring tool that captures and analyzes network packets in real time. It uses the Scapy library to inspect packet information such as source IP, destination IP, protocol, port numbers, packet size, and timestamp.

This project helps beginners understand how network communication works and learn the fundamentals of packet analysis.

## Features
- Capture network packets in real time.
- Display source and destination IP addresses.
- Identify common network protocols such as TCP, UDP, ICMP, and DNS.
- Display source and destination port numbers.
- Show packet size and timestamp.
- Apply protocol-based packet filters.
- Save captured packets in PCAP format.
- Export packet information to a CSV file.

## Technologies Used
- **Programming Language:** Python
- **Library:** Scapy
- **Packet Capture Driver:** Npcap
- **Code Editor:** Visual Studio Code
- **Operating System:** Windows

## Project Structure

```text
Network-Sniffer/
│
├── venv/
├── sniffer.py
├── interfaces.py
├── requirements.txt
├── README.md
└── captures/
```

## Requirements
- Python 3.10 or later
- Npcap
- Scapy
- Visual Studio Code (recommended)

## Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/adarshshrawan5/CodeAlpha_Network-Sniffer.git
```

### 2. Navigate to the Project Folder

```bash
cd Network-Sniffer
```

### 3. Create a Virtual Environment

```bash
python -m venv venv
```

### 4. Activate the Virtual Environment

For Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

### 5. Install Dependencies

```bash
python -m pip install -r requirements.txt
```

### 6. Install Npcap

Download and install Npcap from:

https://npcap.com/

## How to Run

### Step 1: Check Available Network Interfaces

```bash
python interfaces.py
```

### Step 2: Run the Network Sniffer

Open the terminal as Administrator if required, activate your virtual environment, and execute:

```bash
python sniffer.py
```

### Step 3: Select a Network Interface

Choose the appropriate Wi-Fi or Ethernet interface from the displayed list.

### Step 4: Select a Packet Filter

Choose the desired protocol filter to monitor network traffic.

### Step 5: View Captured Packets

The program displays captured packet information in the terminal and saves the configured output files.

## Output
The sniffer can display:
- Timestamp
- Source IP address
- Destination IP address
- Protocol
- Source port
- Destination port
- Packet size

Captured packet files can be inspected using Wireshark.

## Learning Outcomes
- Understanding computer networks and packet transmission.
- Learning packet capture using Python and Scapy.
- Understanding TCP, UDP, ICMP, DNS, and IP protocols.
- Working with network interfaces.
- Learning basic network traffic analysis.

## Security and Ethical Considerations
This tool is intended for educational and authorized network monitoring only.

- Capture traffic only on networks you own or have permission to monitor.
- Do not attempt to access private communications or sensitive information.
- Be aware that encrypted traffic generally cannot be read as plain text.
- Follow applicable privacy laws and network policies.

## Future Enhancements
- Develop a graphical user interface (GUI).
- Add real-time packet statistics.
- Add protocol-wise traffic visualization.
- Improve packet filtering options.
- Add network traffic logging and reporting.

## Author
**Adarsh Yadav**

## License
This project is developed for educational purposes.
