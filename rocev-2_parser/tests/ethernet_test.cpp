
#include<iostream>
#include<vector>
#include<iomanip>

#include"ethernet_parser.hpp"
using namespace std;
int main(){
    vector<uint8_t> packet={
        0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E,
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x08, 0x00
    };

    auto result=parse_ethernet(packet);

    if(!result){
        cout<<"Invalid Ethernet header\n";
        return 1;
    }
    cout<<"Destination MAC: ";

    for (auto byte:result->destination_mac) {
        cout<<hex<<setw(2)<<setfill('0')<<static_cast<int>(byte)<<":";
    }
    cout<<"\nSource MAC: ";
    for(auto byte:result->source_mac){
        cout<<hex<<setw(2)
            <<setfill('0')
            <<static_cast<int>(byte)<<":";
    }

    cout<<"\nEtherType: 0x"
        <<hex<<result->ethertype<<'\n';

    return 0;
}
