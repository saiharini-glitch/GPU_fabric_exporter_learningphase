#pragma once

#include<vector>
#include<string>
#include<iostream>
#include<cstddef>
#include<fstream>
#include<cstdint>
using namespace std;

struct Pcapinfo{
    bool little_endian;
    bool nanosecond_timestamps;
    uint32_t snaplen;
    uint32_t network;
};

inline uint16_t decode_u16(
    const uint8_t* data,
    bool little_endian
){
    if(little_endian){
        return static_cast<uint16_t>(data[0])|(static_cast<uint16_t>(data[1])<<8);
    }
    return static_cast<uint16_t>(data[0])<<8|(static_cast<uint16_t>(data[1]));
}

inline uint32_t decode_u32(
    const uint8_t* data,
    bool little_endian
){
    if(little_endian){
        return static_cast<uint16_t>(data[0])|(static_cast<uint16_t>(data[1])<<8)|(static_cast<uint16_t>(data[2])<<16)|(static_cast<uint16_t>(data[3])<<24);
    }
    return static_cast<uint16_t>(data[0])<<24|(static_cast<uint16_t>(data[1])<<16)|(static_cast<uint16_t>(data[2])<<8)|(static_cast<uint16_t>(data[3]));
}

inline bool read_exact(
    std::ifstream& file,
    uint8_t* buffer,
    size_t count
){
    file.read(reinterpret_cast<char*>(buffer),static_cast<streamsize>(count));
    return static_cast<size_t>(file.gcount())==count;
}

inline bool read_pcap_header(ifstream& file,Pcapinfo& info){
    uint8_t header[24];
    if(!read_exact(file,header,sizeof(header))){
        cerr<<"Invalid or incomplete pcap global header\n";
        return false;
    }
    if(header[0]==0xD4 && header[1]==0xC3 && header[2]==0xB2 &&header[3]==0xA1){
        info.little_endian=true;
        info.nanosecond_timestamps=false;
    }
    else if(header[0]==0x4D && header[1]==0x3C && header[2]==0xB2 &&header[3]==0xA1){
        info.little_endian=true;
        info.nanosecond_timestamps=true;
    }
    else if(header[0]==0xA1 && header[1]==0xB2 && header[2]==0xC3 &&header[3]==0xD4){
        info.little_endian=false;
        info.nanosecond_timestamps=false;
    }
    else if(header[0]==0xA1 && header[1]==0xB2 && header[2]==0x3C &&header[3]==0x4D){
        info.little_endian=false;
        info.nanosecond_timestamps=true;
    }
    else{
        cerr<<"Unknown pcap format\n";
        return false;
    }

    uint16_t major=decode_u16(header+4,info.little_endian);
    uint16_t minor=decode_u16(header+6,info.little_endian);
    if(major!=2||minor!=4){
        cerr<<"Unsupported pcap version";
        return false;
    }

    info.snaplen=decode_u32(header+16,info.little_endian);
    info.network=decode_u32(header+20,info.little_endian);

    if(info.snaplen==0){
        cerr<<"invalid PCAP snaplen\n";
        return false;
    }
    if(info.network!=1){
        cerr<<"PCAP does not contain Ethernet frames\n";
        return false;
    }
    return true;

}


inline bool read_packet(
    ifstream& file,
    const Pcapinfo& info,
    vector<uint8_t>& packet

){
    uint8_t record_header[16];
    file.read(reinterpret_cast<char*>(record_header),sizeof(record_header));
    streamsize bytes_read=file.gcount();
    if(bytes_read==0 && file.eof()){
    return false;
    }
    if(bytes_read!=sizeof(record_header)){
        throw runtime_error("Incomplete packet record header");
    }
    uint32_t included_length=decode_u32(record_header+8,info.little_endian);
    uint32_t original_length=decode_u32(record_header+12,info.little_endian);

    if(included_length>info.snaplen||included_length>original_length||included_length>64*1024*1024){
        throw runtime_error("Invalid packet length in PCAP");
    }
    packet.resize(included_length);
    if(!read_exact(file,packet.data(),included_length)){
        throw runtime_error("Incomplete packet data");
    }

    return true;

}