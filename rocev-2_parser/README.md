# RoCEv2 BTH Parser

A C++17 parser that reads PCAP files, identifies RoCEv2 packets over UDP (destination port 4791), extracts Base Transport Header (BTH) fields, and detects ECN Congestion Experienced (CE) markings.

## Compilation

From the project root:

```bash
g++ -std=c++17 -Iinclude src/main.cpp src/bth_parser.cpp -o parser.exe
```

## Execution

```powershell
.\parser.exe .\rocev2_test.pcap
```

## Sample Console Output

```text
Pcap file opened
Byte order:Little Endian
Snaplen:65535


Frame 1: 74 bytes
Source IP: 10.0.0.1 | Destination IP: 10.0.0.2 | ECN Congestion Experienced: No | OpCode: 0xa | Operation: RC RDMA Write Only | P_Key: 0xffff | Destination QP: 0x1234 | PSN: 0x100



Frame 2: 74 bytes
Source IP: 10.0.0.1 | Destination IP: 10.0.0.2 | ECN Congestion Experienced: No | OpCode: 0xa | Operation: RC RDMA Write Only | P_Key: 0xffff | Destination QP: 0x1234 | PSN: 0x101



Frame 3: 66 bytes
Not a valid RoCEv2 packet


Frame 4: 90 bytes
Source IP: 10.0.0.1 | Destination IP: 10.0.0.2 | ECN Congestion Experienced: Yes | OpCode: 0xa | Operation: RC RDMA Write Only | P_Key: 0xffff | Destination QP: 0x1234 | PSN: 0x105



Frame 5: 74 bytes
Source IP: 10.0.0.3 | Destination IP: 10.0.0.4 | ECN Congestion Experienced: No | OpCode: 0x4 | Operation: RC Send Only | P_Key: 0x8001 | Destination QP: 0xabcdef | PSN: 0xfffffe



Frame 6: 40 bytes
Not a valid RoCEv2 packet


Frame 7: 74 bytes
Source IP: 10.0.0.3 | Destination IP: 10.0.0.4 | ECN Congestion Experienced: Yes | OpCode: 0x4 | Operation: RC Send Only | P_Key: 0x8001 | Destination QP: 0xabcdef | PSN: 0xffffff



Frame 8: 59 bytes
Not a valid RoCEv2 packet


Frame 9: 58 bytes
Source IP: 10.0.0.3 | Destination IP: 10.0.0.4 | ECN Congestion Experienced: No | OpCode: 0x4 | Operation: RC Send Only | P_Key: 0x8001 | Destination QP: 0xabcdef | PSN: 0x0



Frame 10: 74 bytes
Source IP: 10.0.1.10 | Destination IP: 10.0.1.11 | ECN Congestion Experienced: No | OpCode: 0xc | Operation: RC RDMA Read Request | P_Key: 0xffff | Destination QP: 0x5678 | PSN: 0x10



Frame 11: 60 bytes
Not a valid RoCEv2 packet


Frame 12: 122 bytes
Source IP: 10.0.1.10 | Destination IP: 10.0.1.11 | ECN Congestion Experienced: Yes | OpCode: 0xc | Operation: RC RDMA Read Request | P_Key: 0xffff | Destination QP: 0x5678 | PSN: 0x11



Frame 13: 53 bytes
Not a valid RoCEv2 packet


Frame 14: 74 bytes
Source IP: 10.0.1.10 | Destination IP: 10.0.1.11 | ECN Congestion Experienced: No | OpCode: 0xc | Operation: RC RDMA Read Request | P_Key: 0xffff | Destination QP: 0x5678 | PSN: 0x12



Frame 15: 74 bytes
Source IP: 10.0.0.1 | Destination IP: 10.0.0.2 | ECN Congestion Experienced: No | OpCode: 0xa | Operation: RC RDMA Write Only | P_Key: 0xffff | Destination QP: 0x1234 | PSN: 0x106

----------------------PACKET SUMMARY-------------------


Total frames read:15
Valid RoCEv2 packets:10
Skipped/Malformed Frames:5
```

## Reference Sources

- InfiniBand Trade Association, *InfiniBand Architecture Specification* — Base Transport Header and transport opcodes.
- RFC 3168 — The Addition of Explicit Congestion Notification (ECN) to IP.
- RFC 768 — User Datagram Protocol (UDP).
