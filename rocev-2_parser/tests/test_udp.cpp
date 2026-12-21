
#include <iostream>
#include <vector>
#include "udp_parser.hpp"

using namespace std;

int main(){
    vector<uint8_t> packet={
        
        0x00,0x1A,0x2B,0x3C,0x4D,0x5E,
        0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,
        0x08,0x00,

        0x45,0x00,
        0x00,0x20,
        0x00,0x01,
        0x00,0x00,
        0x40,0x11,
        0x00,0x00,
        192,168,1,10,
        192,168,1,20,

        
        0x30,0x39,       //Source port:12345
        0x12,0xB7,       //Destination port:4791
        0x00,0x0C,       //UDP length:12
        0x00,0x00,       //Checksum

        0x11,0x22,0x33,0x44
    };

    auto result=parse_udp(packet,34,46);
    if(!result){
        cout<<"Invalid UDP header\n";
        return 1;
    }

    cout<<"Source port: "<<result->source_port<<'\n';
    cout<<"Destination port: "<<result->destination_port<<'\n';
    cout<<"UDP length: "<<result->length<<'\n';
    cout<<"Checksum: "<<result->checksum<<'\n';

    if(result->destination_port==4791)
        cout<<"RoCEv2 traffic detected\n";
    else
        cout<<"Not RoCEv2 traffic\n";

    return 0;
}
