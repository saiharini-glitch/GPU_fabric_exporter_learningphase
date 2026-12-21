
#pragma once

#include<cstdint>
#include<cstddef>
#include<optional>
#include<vector>
#include"packet_utils.hpp"

using namespace std;

struct UDPHeader{
    uint16_t source_port;
    uint16_t destination_port;
    uint16_t length;
    uint16_t checksum;
};

inline optional<UDPHeader> parse_udp(
    const vector<uint8_t>& packet,
    size_t udp_offset,
    size_t ipend_offset){
    if(udp_offset>packet.size() || packet.size()-udp_offset<8)
        return nullopt;

    if(ipend_offset>packet.size() || udp_offset>ipend_offset)
        return nullopt;

    if(ipend_offset-udp_offset<8)
        return nullopt;

    auto source_port=read_be16(packet.data(),packet.size(),udp_offset);
    auto destination_port=read_be16(packet.data(),packet.size(),udp_offset+2);
    auto length=read_be16(packet.data(),packet.size(),udp_offset+4);
    auto checksum=read_be16(packet.data(),packet.size(),udp_offset+6);
    if(!source_port||!destination_port||!length||!checksum)
        return nullopt;

    if(*length<8||*length>ipend_offset-udp_offset)
        return nullopt;

    UDPHeader header{};
    header.source_port=*source_port;
    header.destination_port=*destination_port;
    header.length=*length;
    header.checksum=*checksum;

    return header;
}