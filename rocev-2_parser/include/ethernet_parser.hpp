#pragma once

#include<cstdint>
#include<cstddef>
#include<array>
#include<optional>
#include<vector>

#include"packet_utils.hpp"
using namespace std;

struct Ethernetheader{
    array<uint8_t,6>destination_mac;
    array<uint8_t,6>source_mac;
    uint16_t ethertype;
};

inline optional<Ethernetheader> parse_ethernet(
    const vector<uint8_t>& packet
){
    if(packet.size()<14){ //6+6+2
        return nullopt;
    }

    Ethernetheader header{};

    for(size_t i=0;i<6;i++){
        header.destination_mac[i]=packet[i];
    }
    for(size_t i=0;i<6;i++) header.source_mac[i]=packet[i+6];
    auto ether_type=read_be16(packet.data(),packet.size(),12);
    if(!ether_type) return nullopt;
    header.ethertype=*ether_type;
    return header; 
}