#pragma once

#include<cstdint>
#include<cstddef>
#include<optional>
#include<vector>
#include"packet_utils.hpp"
#include<array>
using namespace std;

struct BTHHeader{
    uint8_t opcode;
    uint16_t pkey;
    uint32_t destination_qp;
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