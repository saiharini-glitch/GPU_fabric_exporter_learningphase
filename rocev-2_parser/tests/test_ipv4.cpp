
#include <iostream>
#include <vector>

#include "ipv4_parser.hpp"

using namespace std;

int main(){
    vector<uint8_t> packet={
        0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E,
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x08, 0x00,

        // IPv4 header
        0x45,             // Version 4, IHL 5
        0x03,             // DSCP 0, ECN = 3 (CE)
        0x00, 0x14,       // Total length = 20
        0x00, 0x01,       // Identification
        0x00, 0x00,       // Flags and fragment offset
        0x40,             // TTL
        0x11,             // Protocol = UDP
        0x00, 0x00,       // Header checksum
        192, 168, 1, 10,  // Source IP
        192, 168, 1, 20   // Destination IP
    };

    auto result=parse_ipv4(packet,14);
    if(!result){
        cout<<"Invalid IPv4 header\n";
        return 1;
    }
    cout<<"Version: "<<static_cast<int>(result->version)<<'\n';

    cout<<"IHL: "<<static_cast<int>(result->ihl)<<'\n';

    cout<<"Header length: "<< static_cast<int>(result->ihl)*4<<" bytes\n";
    cout<<"Total length: "<<result->total_length<<'\n';

    cout<<"Protocol: "<<static_cast<int>(result->protocol)<<'\n';
    cout<<"Source IP: ";

    for(size_t i=0;i<4;i++) {
        if(i!=0) cout<<".";
        cout<<static_cast<int>(result->source_ip[i]);
    }

    cout<<"\nDestination IP: ";

    for(size_t i=0;i<4;i++) {
        if(i!=0) cout<<".";
        cout<<static_cast<int>(result->destination_ip[i]);
    }

    cout<<"\nECN: "<<static_cast<int>(result->ecn);

    cout<<"\nCongestion Experienced: "
        <<(result->congestion_experienced?"Yes":"No")
        <<'\n';

    return 0;
}
