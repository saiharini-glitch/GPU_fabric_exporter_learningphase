#pragma once

#include<cstdint>
#include<cstddef>
#include<optional>

inline std::optional<uint8_t> read_u8(
    const uint8_t* data,
    size_t len,
    size_t offset
){
    if(data==nullptr || offset>=len){
        return std::nullopt;
    }
    return data[offset];
}

inline std::optional<uint16_t> read_be16(
    const uint8_t* data,
    size_t len,
    size_t offset
){
    if(data==nullptr || offset>len || len-offset<2){
        return std::nullopt;
    }
    return static_cast<uint16_t>(data[offset])<<8|(static_cast<uint16_t>(data[offset+1]));
}


inline std::optional<uint32_t> read_be24(
    const uint8_t* data,
    size_t len,
    size_t offset
){
    if(data==nullptr || offset>len || len-offset<3){
        return std::nullopt;
    }
    return static_cast<uint32_t>(data[offset])<<16|(static_cast<uint32_t>(data[offset+1])<<8)|(static_cast<uint32_t>(data[offset+2]));
}

inline std::optional<uint32_t> read_be32(
    const uint8_t* data,
    size_t len,
    size_t offset
){
    if(data==nullptr || offset>len || len-offset<4){
        return std::nullopt;
    }
    return static_cast<uint32_t>(data[offset])<<24|(static_cast<uint32_t>(data[offset+1])<<16)|(static_cast<uint32_t>(data[offset+2])<<8)|(static_cast<uint32_t>(data[offset+3]));
}