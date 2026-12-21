#pragma once

#include<cstdint>
#include<cstddef>
#include<optional>
#include<vector>
#include"packet_utils.hpp"
#include<array>

#include "ethernet_parser.hpp"
#include "ipv4_parser.hpp"
#include "udp_parser.hpp"

using namespace std;

struct BTHHeader{
    uint8_t opcode;
    uint16_t pkey;
    uint32_t destination_qp;
    uint32_t psn;
};

struct RoCEv2Header{
    array<uint8_t,4> source_ip;
    array<uint8_t,4> destination_ip;
    bool ecn_ce;
    uint8_t opcode;
    uint16_t pkey;
    uint32_t dest_qp;
    uint32_t psn;
};

inline const char* opcodename(uint8_t opcode){
    switch(opcode){
        case 0x00:return "RC Send First";
        case 0x01:return "RC Send Middle";
        case 0x02:return "RC Send Last";
        case 0x03:return "RC Send Last with Immediate";
        case 0x04:return "RC Send Only";
        case 0x05:return "RC Send Only with Immediate";

        case 0x06:return "RC RDMA Write First";
        case 0x07:return "RC RDMA Write Middle";
        case 0x08:return "RC RDMA Write Last";
        case 0x09:return "RC RDMA Write Last with Immediate";
        case 0x0A:return "RC RDMA Write Only";
        case 0x0B:return "RC RDMA Write Only with Immediate";

        case 0x0C:return "RC RDMA Read Request";

        default: return "Unknown OpCode";
    }
}

inline optional<BTHHeader> parse_bth(
    const vector<uint8_t>& packet,
    size_t bth_offset,
    size_t payload_end_offset
){
    if(bth_offset>packet.size()||payload_end_offset>packet.size()) return nullopt;
    if(bth_offset>payload_end_offset||payload_end_offset-bth_offset<12) return nullopt;

    auto pkey=read_be16(packet.data(),packet.size(),bth_offset+2);
    auto destination_qp=read_be24(packet.data(),packet.size(),bth_offset+5);
    auto psn=read_be24(packet.data(),packet.size(),bth_offset+9);

    if(!pkey||!destination_qp||!psn) return nullopt;

    BTHHeader header{};
    header.opcode=packet[bth_offset];
    header.pkey=*pkey;
    header.destination_qp=*destination_qp;
    header.psn=*psn;

    return header;

}

inline optional<RoCEv2Header> parse_rocev2(
    const uint8_t* frame,
    size_t len
){
    if(frame==nullptr || len==0) {
        return nullopt;
    }
    if(len<54) return nullopt;
    vector<uint8_t> packet(frame,frame+len);

    auto ethernet=parse_ethernet(packet);

    if(!ethernet) return nullopt;
    if(ethernet->ethertype!=0x0800) return nullopt;
    size_t ip_offset=14;

    auto ipv4=parse_ipv4(packet, ip_offset);
    if (!ipv4) return nullopt;
    if (ipv4->protocol!=17) return nullopt;
    
    size_t udp_offset=ip_offset+ipv4->ihl*4;
    size_t ip_end_offset=ip_offset+ipv4->total_length;

    auto udp=parse_udp(packet,udp_offset,ip_end_offset);

    if(!udp) return nullopt;

    //Only RoCEv2 destination port
    if(udp->destination_port!=4791) return nullopt;

    size_t bth_offset=udp_offset+8;

    size_t udp_end_offset=udp_offset+udp->length;
    
    auto bth=parse_bth(
        packet,
        bth_offset,
        udp_end_offset
    );

    if(!bth) return nullopt;
    
    RoCEv2Header result{};

    result.source_ip=ipv4->source_ip;
    result.destination_ip=ipv4->destination_ip;

    result.ecn_ce=ipv4->congestion_experienced;

    result.opcode=bth->opcode;
    result.pkey=bth->pkey;
    result.dest_qp=bth->destination_qp;
    result.psn=bth->psn;

    return result;
}