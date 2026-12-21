
#pragma once

#include<cstdint>
#include<cstddef>
#include<array>
#include<optional>
#include<vector>

#include"packet_utils.hpp"
using namespace std;

struct IPv4Header {
    uint8_t version;
    uint8_t ihl;
    uint16_t total_length;
    uint8_t protocol;
    uint8_t ecn;
    bool congestion_experienced;
    array<uint8_t, 4> source_ip;
    array<uint8_t, 4> destination_ip;
};

inline optional<IPv4Header> parse_ipv4(
    const vector<uint8_t>& packet,
    size_t ip_offset
){
    if(ip_offset>packet.size()||packet.size()-ip_offset<20) return nullopt;
    IPv4Header header{};
    uint8_t firstbyte=packet[ip_offset];
    header.version=firstbyte>>4;
    header.ihl=firstbyte&0x0F;
    if(header.version!=4) return nullopt;
    if(header.ihl<5) return nullopt;
    size_t header_length=header.ihl*4;
    
    if(packet.size()-ip_offset<header_length) return nullopt;
    auto total_length=read_be16(packet.data(),packet.size(),ip_offset+2);
    
    if(!total_length) return nullopt;

    if(*total_length<header_length||*total_length>packet.size()-ip_offset) return nullopt;
    header.total_length=*total_length;
    
    uint8_t ds_field=packet[ip_offset+1];
    header.ecn=ds_field&0x03;
    header.congestion_experienced=(header.ecn==3);
    header.protocol=packet[ip_offset+9];

    for(size_t i=0;i<4;i++) 
    header.source_ip[i]=packet[ip_offset+12+i];

    for(size_t i=0;i<4;i++) 
    header.destination_ip[i]=packet[ip_offset+16+i];

    return header;
}