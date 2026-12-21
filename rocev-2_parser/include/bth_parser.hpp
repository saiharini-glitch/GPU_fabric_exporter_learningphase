#pragma once

#include<cstdint>
#include<cstddef>
#include<optional>
#include<vector>
#include<array>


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

const char* opcodename(uint8_t opcode);

optional<BTHHeader> parse_bth(
    const vector<uint8_t>& packet,
    size_t bth_offset,
    size_t payload_end_offset
);

optional<RoCEv2Header> parse_rocev2(
    const uint8_t* frame,
    size_t len
);